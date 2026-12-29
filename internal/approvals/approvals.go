// Package approvals 是审批中心域：领域模型、决策状态机（pending→approved|denied）、
// 创建接缝（进程内窄接口，v1.0 唯一写入面）与存储接缝（窄接口 + MemStore 替身）。
//
// 职责分离（SoD）硬约束在决策路径（handler 层）强制：decided_by != requester，违者 403。
// body_retained 服务端留存 ≤1MiB、永不序列化到任何 API 响应，仅回显 body_preview ≤200。
package approvals

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// status 枚举（§7：pending/approved/denied 实现 + executed/failed v1.x 预留）。
const (
	StatusPending  = "pending"
	StatusApproved = "approved"
	StatusDenied   = "denied"
	StatusExecuted = "executed"
	StatusFailed   = "failed"
)

// action_type 枚举（§7：5 实现 + 2 预留，对齐参考 HIGH_RISK_PATHS 五类）。
const (
	ActionC2Command       = "c2_command"
	ActionWebshellExec    = "webshell_exec"
	ActionTerminalCommand = "terminal_command"
	ActionSkillExec       = "skill_exec"
	ActionPayloadGenerate = "payload_generate"
	ActionCodeAuditPatch  = "code_audit_patch" // 预留（code-audit §8 自动补丁线）
	ActionToolInstall     = "tool_install"     // 预留（tools §8 自动安装线）
)

// 限额（§6 资源耗尽上限 + §2.1 字段长度）。
const (
	MaxBodyBytes       = 1 << 20 // 1MiB 原始请求体留存上限
	MaxBodyPreview     = 200
	MaxDisplayLen      = 200
	MaxNoteLen         = 500
	MaxDecisionNoteLen = 500
	MaxMethodLen       = 8
	MaxPathQueryLen    = 2000
)

// TimeLayout 是平台统一本地时区时间格式（对齐 tokenmeter.TimeLayout）。
const TimeLayout = "2006-01-02T15:04:05"

// ApprovalTicket 是审批单（§2.1）。
type ApprovalTicket struct {
	ID           string `json:"id"`
	ActionType   string `json:"action_type"`
	Display      string `json:"display"`
	Note         string `json:"note"`
	Method       string `json:"method"`
	Path         string `json:"path"`
	Query        string `json:"query"`
	BodyPreview  string `json:"body_preview"`
	BodyRetained []byte `json:"-"` // 原始请求体留存，永不序列化到 API 响应
	ContentType  string `json:"-"` // v1.2 §9.2: only this header is retained
	Attempts     int    `json:"attempts"`
	ProjectID    string `json:"project_id"`
	Requester    string `json:"requester"`
	Status       string `json:"status"`
	DecidedBy    string `json:"decided_by"`
	DecidedAt    string `json:"decided_at"`
	DecisionNote string `json:"decision_note"`
	Result       string `json:"result"`      // v1.x 回放执行预留，v1.0 恒空
	HTTPStatus   int    `json:"http_status"` // v1.x 回放执行预留，v1.0 恒 0
	CreatedAt    string `json:"created_at"`
}

// TicketRequest 是创建接缝的入参（被拦截原始请求的快照）。
type TicketRequest struct {
	ActionType  string
	Display     string
	Note        string
	Method      string
	Path        string
	Query       string
	Body        []byte // ≤1MiB，超限拒收
	ContentType string
	ProjectID   string
	Requester   string
}

// Store 是审批中心存储接缝（进程内窄接口）。
type Store interface {
	// CreateApprovalTicket 创建 pending 审批单（触发 approval_create 审计，由调用方/handler 装配）。
	CreateApprovalTicket(req TicketRequest) (ApprovalTicket, error)
	// ListApprovals 按 status 过滤返回 created_at 降序分页结果。
	ListApprovals(status string, limit, offset int) ([]ApprovalTicket, int, error)
	// GetApproval 按 ID 取审批单，ok=false 表示不存在。
	GetApproval(id string) (ApprovalTicket, bool)
	// Decide 对 pending 单做 approve/deny 决策；已决策返回 AlreadyDecidedError（含当前状态）。
	Decide(id, decision, decider, note string) (ApprovalTicket, error)
}

var (
	// ErrBodyTooLarge 表示 body 超 1MiB 上限。
	ErrBodyTooLarge = errors.New("请求体超出 1MiB 上限")
	// ErrNotFound 表示审批单不存在。
	ErrNotFound = errors.New("审批单不存在")
	// ErrInvalidActionType 表示非法 action_type。
	ErrInvalidActionType = errors.New("非法 action_type")
	// ErrInvalidDecision 表示非法决策值。
	ErrInvalidDecision = errors.New("非法决策值")
)

// AlreadyDecidedError 表示对已决策单再次决策（409），携带当前状态。
type AlreadyDecidedError struct{ Status string }

func (e AlreadyDecidedError) Error() string { return "审批单已决策：" + e.Status }

var validStatuses = map[string]bool{
	StatusPending: true, StatusApproved: true, StatusDenied: true,
	StatusExecuted: true, StatusFailed: true,
}

var validActionTypes = map[string]bool{
	ActionC2Command: true, ActionWebshellExec: true, ActionTerminalCommand: true,
	ActionSkillExec: true, ActionPayloadGenerate: true,
	ActionCodeAuditPatch: true, ActionToolInstall: true,
}

// ValidStatus 返回 status 是否为冻结枚举值（列表过滤白名单）。
func ValidStatus(s string) bool { return validStatuses[s] }

// ValidActionType 返回 action_type 是否为冻结枚举值（创建接缝校验）。
func ValidActionType(a string) bool { return validActionTypes[a] }

// NewID 生成契约规范的纯小写 ASCII ID：<prefix>-<unixms>-<rand4>（平台随机方案，禁自增）。
func NewID(prefix string, now time.Time) string {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%d-%s", prefix, now.UnixMilli(), hex.EncodeToString(b[:]))
}

func clamp(s string, max int) string {
	if len(s) > max {
		return s[:max]
	}
	return s
}

func bodyPreview(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	b := body
	if len(b) > MaxBodyPreview {
		b = b[:MaxBodyPreview]
	}
	return string(b)
}

// ClampText 裁剪不可信文本到 ≤max 字符（供 database 存储适配器落库复用）。
func ClampText(s string, max int) string { return clamp(s, max) }

// BodyPreview 返回 body 首 ≤200 字符回显（供 database 存储适配器复用）。
func BodyPreview(body []byte) string { return bodyPreview(body) }

// BuildTicket 完成入参校验 + 字段裁剪 + 构造 pending 单（MemStore 与 SQLite store 共用，保证双实现语义一致）。
func BuildTicket(req TicketRequest, id string, now time.Time) (ApprovalTicket, error) {
	if len(req.Body) > MaxBodyBytes {
		return ApprovalTicket{}, ErrBodyTooLarge
	}
	if !ValidActionType(req.ActionType) {
		return ApprovalTicket{}, ErrInvalidActionType
	}
	requester := req.Requester
	if requester == "" {
		requester = "anonymous"
	}
	return ApprovalTicket{
		ID:           id,
		ActionType:   req.ActionType,
		Display:      clamp(req.Display, MaxDisplayLen),
		Note:         clamp(req.Note, MaxNoteLen),
		Method:       clamp(req.Method, MaxMethodLen),
		Path:         clamp(req.Path, MaxPathQueryLen),
		Query:        clamp(req.Query, MaxPathQueryLen),
		BodyPreview:  bodyPreview(req.Body),
		BodyRetained: append([]byte(nil), req.Body...),
		ContentType:  req.ContentType,
		ProjectID:    req.ProjectID,
		Requester:    requester,
		Status:       StatusPending,
		CreatedAt:    now.Format(TimeLayout),
	}, nil
}

// CreateAuditFunc 是 approval_create 审计钩子（回调注册）：接缝成功创建审批单后触发。
// 装配层注入绑定 audit.RecordOK 的适配器（category="approvals"、action="approval_create"、
// detail 含 id/action_type/requester），与既有审计范式一致。
type CreateAuditFunc func(id, actionType, requester string)

// MemStore 是 Store 的内存实现（单测替身 + handler 测试）。
type MemStore struct {
	mu       sync.Mutex
	now      func() time.Time
	onCreate CreateAuditFunc
	tickets  []ApprovalTicket
}

// NewMemStore 构造空内存审批台账。
func NewMemStore() *MemStore { return &MemStore{now: time.Now} }

// SetCreateAudit 装配 approval_create 审计钩子（nil 安全，未装配则不触发）。
func (m *MemStore) SetCreateAudit(f CreateAuditFunc) { m.onCreate = f }

// FireCreateAudit 触发 approval_create 审计钩子（nil 安全）。
// MemStore 与 SQLite store 共用，防双实现漂移。
func FireCreateAudit(onCreate CreateAuditFunc, t ApprovalTicket) {
	if onCreate != nil {
		onCreate(t.ID, t.ActionType, t.Requester)
	}
}

// CreateApprovalTicket 实现 Store。
func (m *MemStore) CreateApprovalTicket(req TicketRequest) (ApprovalTicket, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	ticket, err := BuildTicket(req, NewID("apr", now), now)
	if err != nil {
		return ApprovalTicket{}, err
	}
	m.tickets = append(m.tickets, ticket)
	FireCreateAudit(m.onCreate, ticket)
	return ticket, nil
}

// ListApprovals 实现 Store：status 过滤 + created_at 降序分页。
func (m *MemStore) ListApprovals(status string, limit, offset int) ([]ApprovalTicket, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	filtered := []ApprovalTicket{}
	for _, t := range m.tickets {
		if status != "" && t.Status != status {
			continue
		}
		filtered = append(filtered, t)
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		return filtered[i].CreatedAt > filtered[j].CreatedAt
	})
	total := len(filtered)
	if offset >= total {
		return []ApprovalTicket{}, total, nil
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return filtered[offset:end], total, nil
}

// GetApproval 实现 Store。
func (m *MemStore) GetApproval(id string) (ApprovalTicket, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.tickets {
		if t.ID == id {
			return t, true
		}
	}
	return ApprovalTicket{}, false
}

// Decide 实现 Store：pending → approved|denied；已决策返回 AlreadyDecidedError。
func (m *MemStore) Decide(id, decision, decider, note string) (ApprovalTicket, error) {
	if decision != StatusApproved && decision != StatusDenied {
		return ApprovalTicket{}, ErrInvalidDecision
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.tickets {
		t := &m.tickets[i]
		if t.ID != id {
			continue
		}
		if t.Status != StatusPending {
			return *t, AlreadyDecidedError{Status: t.Status}
		}
		t.Status = decision
		t.DecidedBy = decider
		t.DecidedAt = m.now().Format(TimeLayout)
		t.DecisionNote = clamp(note, MaxDecisionNoteLen)
		return *t, nil
	}
	return ApprovalTicket{}, ErrNotFound
}
