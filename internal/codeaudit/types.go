package codeaudit

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// TimeLayout 对齐 tokenmeter.TimeLayout（本地时区，精确到秒）。
	TimeLayout = "2006-01-02T15:04:05"

	// 引擎枚举（契约 v1.3 §1.3 & §7）
	EngineOCR     = "ocr"
	EngineLLM     = "llm"
	EngineDemo    = "demo"
	EngineSemgrep = "semgrep"

	// 作业状态严格六态（契约 v1.3 §4）
	StatusPending   = "pending"
	StatusPlanning  = "planning"
	StatusRunning   = "running"
	StatusCompleted = "completed"
	StatusFailed    = "failed"
	StatusCancelled = "cancelled"

	// 代码来源模式（契约 v1.3 §2.2）
	RepoModeUpload     = "upload"
	RepoModeServerPath = "server_path"

	// 扫描步骤动作枚举（契约 v1.3 §2.3 & §7）
	ActionIndex     = "index"
	ActionSAST      = "sast"
	ActionLLMReview = "llm_review"
	ActionCorrelate = "correlate"
	ActionReport    = "report"

	// 严重度枚举（契约 v1.3 §2.4 & §7）
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"

	// 漏洞类别 9 枚举（契约 v1.3 §2.4 & §7）
	CategoryInjection       = "injection"
	CategoryAuthz           = "authz"
	CategoryCrypto          = "crypto"
	CategoryHardcodedSecret = "hardcoded-secret"
	CategoryDeserialization = "deserialization"
	CategorySSRF            = "ssrf"
	CategoryXSS             = "xss"
	CategoryConfig          = "config"
	CategoryOther           = "other"

	// 置信度枚举（契约 v1.3 §2.4 & §7）
	ConfidenceCertain     = "certain"
	ConfidenceLikely      = "likely"
	ConfidenceSpeculative = "speculative"

	// 发现处置状态枚举（契约 v1.3 §2.4 & §7）
	FindingStatusOpen          = "open"
	FindingStatusConfirmed     = "confirmed"
	FindingStatusFalsePositive = "false_positive"
	FindingStatusFixed         = "fixed"

	// 领域不变量上限
	MaxRequirementRunes = 2000
	MaxPlanSteps        = 8
	MaxSnippetLines     = 20
	MaxJobLogs          = 1000
	DefaultLogsTail     = 100
	DefaultPageLimit    = 50
	MaxPageLimit        = 200
	DefaultUploadsCap   = 5
	DefaultUploadTTL    = 2 * time.Hour
)

var (
	ErrEmptyRequirement        = errors.New("审计需求不能为空")
	ErrRequirementTooLong      = errors.New("审计需求长度超出 2000 字符上限")
	ErrInvalidPlan             = errors.New("扫描计划非法")
	ErrInvalidRepoMode         = errors.New("代码来源模式非法（仅支持 upload 或 server_path）")
	ErrInvalidRepoPath         = errors.New("仓库路径不存在或不是有效目录")
	ErrServerPathDisabled      = errors.New("未配置 codeaudit.allowed_roots，server_path 本地目录模式已禁用")
	ErrRepoOutsideAllowedRoots = errors.New("目标目录不在允许的 allowed_roots 白名单根目录内")
	ErrUploadNotFound          = errors.New("代码上传包不存在或归属项目不匹配")
	ErrUploadExpired           = errors.New("代码上传包已过期，请重新上传")
	ErrUploadQuotaExceeded     = errors.New("当前项目未过期代码暂存包已达上限（5 个），请等待过期或清理后再试")

	ErrArchivePathTraversal  = errors.New("压缩包包含非法路径穿越条目（Zip-Slip）")
	ErrArchiveUnsafeEntry    = errors.New("压缩包包含不安全的符号链接、硬链接或特殊设备节点")
	ErrArchiveDisallowedFile = errors.New("压缩包包含非白名单文件类型")
	ErrArchiveBinaryFile     = errors.New("压缩包包含伪装成源码的二进制文件（含 NUL 字节）")
	ErrArchiveBomb           = errors.New("压缩包体积或解压膨胀率触发压缩炸弹熔断（上限 100:1 / 1GiB）")
	ErrArchiveLimitExceeded  = errors.New("压缩包文件数量超出安全上限")
	ErrArchiveEmpty          = errors.New("压缩包内未包含可审计的源码或配置文件")
	ErrArchiveFormat         = errors.New("不支持的压缩包格式（仅支持 .zip / .tar.gz / .tgz / .tar）")

	ErrPlanNotFound            = errors.New("扫描计划不存在")
	ErrJobNotFound             = errors.New("审计作业不存在")
	ErrFindingNotFound         = errors.New("审计发现不存在")
	ErrInvalidFindingStatus    = errors.New("非法的发现复核状态（仅支持 confirmed / false_positive / fixed）")
	ErrInvalidSeverityFloor    = errors.New("非法的最低严重度过滤值")
	ErrJobAlreadyTerminal      = errors.New("审计作业已处于终态，无法取消")
	ErrProjectConcurrencyLimit = errors.New("该项目并发运行的源码审计作业数已达上限")
	ErrGlobalConcurrencyLimit  = errors.New("系统全局源码审计并发槽已满，请稍后重试")
	ErrServiceClosed           = errors.New("源码审计服务已关闭")
)

// IsActiveStatus 判断作业是否处于进行态（占用并发槽与暂存包引用）。
func IsActiveStatus(status string) bool {
	switch status {
	case StatusPending, StatusPlanning, StatusRunning:
		return true
	default:
		return false
	}
}

// IsTerminalStatus 判断作业是否处于终态。
func IsTerminalStatus(status string) bool {
	switch status {
	case StatusCompleted, StatusFailed, StatusCancelled:
		return true
	default:
		return false
	}
}

// SeverityRank 返回严重度排序权重（越大越严重）。
func SeverityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// NormalizeSeverity 校验或归一严重度字符串。
func NormalizeSeverity(sev string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(sev))
	if SeverityRank(s) > 0 {
		return s, true
	}
	return "", false
}

// RepoRef 代码来源引用（契约 v1.3 §2.2）。
type RepoRef struct {
	Mode     string `json:"mode"`
	UploadID string `json:"upload_id,omitempty"`
	Path     string `json:"path,omitempty"`
}

// AuditScope 审计范围（契约 v1.3 §2.3）。
type AuditScope struct {
	Languages []string `json:"languages"`
	Focus     []string `json:"focus"`
}

// AuditStep 扫描计划单步（契约 v1.3 §2.3）。
type AuditStep struct {
	ID         string `json:"id"`
	Action     string `json:"action"`
	TargetPath string `json:"target_path,omitempty"`
	Tool       string `json:"tool,omitempty"`
	Detail     string `json:"detail"`
}

// AuditConstraints 扫描计划约束（契约 v1.3 §2.3）。
type AuditConstraints struct {
	MaxFiles     int      `json:"max_files"`
	MaxDepth     int      `json:"max_depth"`
	ExcludeGlobs []string `json:"exclude_globs"`
}

// AuditPlan 扫描计划（契约 v1.3 §2.3）。
type AuditPlan struct {
	Summary     string           `json:"summary"`
	Scope       AuditScope       `json:"scope"`
	Steps       []AuditStep      `json:"steps"`
	Tools       []string         `json:"tools"`
	Constraints AuditConstraints `json:"constraints"`
}

// AuditStats 作业统计指标（契约 v1.3 §2.1）。
type AuditStats struct {
	FilesScanned     int    `json:"files_scanned"`
	FindingsCount    int    `json:"findings_count"`
	FilteredOutCount int    `json:"filtered_out_count"`
	TokensUsed       int    `json:"tokens_used"`
	StartedAt        string `json:"started_at"`
	FinishedAt       string `json:"finished_at"`
}

// AuditJob 审计作业领域模型（契约 v1.3 §2.1）。
type AuditJob struct {
	ID          string     `json:"id"`
	ProjectID   string     `json:"project_id"`
	CreatedBy   string     `json:"created_by"`
	Status      string     `json:"status"`
	Requirement string     `json:"requirement"`
	PlanID      string     `json:"plan_id"`
	Plan        AuditPlan  `json:"plan"`
	Repo        RepoRef    `json:"repo"`
	Engine      string     `json:"engine"`
	Degraded    bool       `json:"degraded"`
	Stats       AuditStats `json:"stats"`
	Error       string     `json:"error"`
	CreatedAt   string     `json:"created_at"`
	UpdatedAt   string     `json:"updated_at"`
	Logs        []string   `json:"-"` // 持久化内部日志切片；列表响应不透出，详情经 AuditJobDetail 控制输出
}

// AuditJobDetail 作业详情响应（契约 v1.3 §3.4：按 include 控制 findings[] 与 logs[] 输出）。
type AuditJobDetail struct {
	AuditJob
	Findings     []AuditFinding `json:"-"`
	Logs         []string       `json:"-"`
	ShowFindings bool           `json:"-"`
	ShowLogs     bool           `json:"-"`
}

// MarshalJSON 确保当请求 include=findings 或 logs 时，即使为空切片也序列化为 [] 而非省略。
func (d AuditJobDetail) MarshalJSON() ([]byte, error) {
	baseBytes, err := json.Marshal(d.AuditJob)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(baseBytes, &m); err != nil {
		return nil, err
	}
	if d.ShowFindings {
		findings := d.Findings
		if findings == nil {
			findings = []AuditFinding{}
		}
		m["findings"] = findings
	}
	if d.ShowLogs {
		logs := d.Logs
		if logs == nil {
			logs = []string{}
		}
		m["logs"] = logs
	}
	return json.Marshal(m)
}

// StoredPlan 落库的扫描计划快照（契约 v1.3 §3.1 & §6）。
type StoredPlan struct {
	ID          string    `json:"plan_id"`
	ProjectID   string    `json:"project_id"`
	CreatedBy   string    `json:"created_by"`
	Requirement string    `json:"requirement"`
	Repo        RepoRef   `json:"repo"`
	Plan        AuditPlan `json:"plan"`
	Warnings    []string  `json:"warnings"`
	EngineHint  string    `json:"engine_hint"`
	CreatedAt   string    `json:"created_at"`
}

// PlanResponse POST /api/code-audit/plan 响应体（契约 v1.3 §3.1）。
type PlanResponse struct {
	PlanID     string    `json:"plan_id"`
	Plan       AuditPlan `json:"plan"`
	Warnings   []string  `json:"warnings"`
	EngineHint string    `json:"engine_hint"`
}

// AuditFinding 审计发现领域模型（契约 v1.3 §2.4）。
type AuditFinding struct {
	ID            string `json:"id"`
	JobID         string `json:"job_id"`
	StepID        string `json:"step_id"`
	Severity      string `json:"severity"`
	Title         string `json:"title"`
	Description   string `json:"description"`
	File          string `json:"file"`
	LineStart     int    `json:"line_start"`
	LineEnd       int    `json:"line_end"`
	Snippet       string `json:"snippet"`
	Category      string `json:"category"`
	Confidence    string `json:"confidence"`
	Evidence      string `json:"evidence"`
	Suggestion    string `json:"suggestion"`
	Status        string `json:"status"`
	ReviewNote    string `json:"review_note"`
	BlackboardRef string `json:"blackboard_ref"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
}

// UploadMeta 代码压缩包暂存元数据（契约 v1.3.1 §3.5 响应固定 6 字段，新增 skipped_count）。
type UploadMeta struct {
	UploadID       string `json:"upload_id"`
	ProjectID      string `json:"project_id"`
	CreatedBy      string `json:"-"`
	Filename       string `json:"-"`
	DestDir        string `json:"-"`
	FileCount      int    `json:"file_count"`
	ExtractedBytes int64  `json:"extracted_bytes"`
	SkippedCount   int    `json:"skipped_count"` // v1.3.1：控制目录剥离 + 非白名单静默跳过条目总数
	CreatedAt      string `json:"-"`
	ExpiresAt      string `json:"expires_at"`
}

// JobOptions 启动作业附加选项（契约 v1.3 §3.2）。
type JobOptions struct {
	SeverityFloor string `json:"severity_floor,omitempty"`
}

// NewPrefixedID 生成契约规范的纯小写 ASCII ID：<prefix>-<unixms>-<rand4>。
func NewPrefixedID(prefix string, now time.Time) string {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%d-%s", prefix, now.UnixMilli(), hex.EncodeToString(b[:]))
}

// BuildFindingID 生成纯 ASCII [a-z0-9-] 且长度 <= 48 的发现 ID：caf-<job_id>-<seq>。
func BuildFindingID(jobID string, seq int) string {
	clean := sanitizeLowerASCIIID(jobID)
	suffix := fmt.Sprintf("-%03d", seq)
	maxJobLen := 48 - len("caf-") - len(suffix)
	if len(clean) > maxJobLen {
		clean = clean[:maxJobLen]
		clean = strings.TrimRight(clean, "-")
	}
	if clean == "" {
		clean = "job"
	}
	return "caf-" + clean + suffix
}

// FactKeyForFindingID 生成固定纯 ASCII 项目黑板键：finding/<finding.id>（保证通过 ValidateFactKey）。
func FactKeyForFindingID(findingID string) string {
	return "finding/" + sanitizeLowerASCIIID(findingID)
}

func sanitizeLowerASCIIID(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	for strings.Contains(out, "--") {
		out = strings.ReplaceAll(out, "--", "-")
	}
	return out
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes])
}

func capLines(s string, maxLines int) string {
	if maxLines <= 0 || s == "" {
		return ""
	}
	normalized := strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	if len(lines) <= maxLines {
		return normalized
	}
	return strings.Join(lines[:maxLines], "\n")
}
