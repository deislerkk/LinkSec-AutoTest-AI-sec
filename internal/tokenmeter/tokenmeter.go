// Package tokenmeter 拥有 Token 台账明细的形状与写入、用量汇总、价格表、
// 历史未归属，以及读模型与明细下钻的归集。它是分析模块的唯一用量出口：
// 每次成功的模型调用在这里成为一条带项目、用途、发起人、运行标识、标题、
// 模型与六项 token 计数的明细记录（契约见 project-token-usage/api.md）。
//
// 空项目、未知用途与负数用量在这里被拒绝：台账里不允许出现无法归属或
// 自相矛盾的记录。Record 对外不返回错误——拒绝时什么都不写、只留日志；
// 内部的 appendEntry 返回拒绝原因，供模块测试断言「没有写任何记录」。
// HTTP 层不接触任何存储单元；明细的形状与写入只有这一份。
package tokenmeter

import (
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultMaxEntries 是台账明细的保留上限：只留最近的用量样本。
	DefaultMaxEntries = 10000
	// TimeLayout 是台账时间戳的统一格式（本地时间，精确到秒）。
	TimeLayout = "2006-01-02T15:04:05"
	// DateLayout 是汇总行日期与查询参数的日期格式。
	DateLayout = "2006-01-02"
	// maxActorBytes / maxTitleBytes 是发起人与标题的字节上限，超出按 UTF-8 边界截断。
	maxActorBytes  = 64
	maxTitleBytes  = 200
	anonymousActor = "anonymous"
	unknownModel   = "unknown"
)

// 台账条目的拒绝类别。Record 吞掉它们（只留日志）；appendEntry 返回给
// 调用方与模块测试，被拒绝的条目不写任何记录。
var (
	// ErrProjectRequired：条目没有归属项目。用量必须归属项目。
	ErrProjectRequired = errors.New("必须指明用量归属项目")
	// ErrBadKind：用途不在已知枚举之内。
	ErrBadKind = errors.New("未知的用量用途")
	// ErrNegativeUsage：六项 token 计数出现负数。
	ErrNegativeUsage = errors.New("token 计数不能为负")
)

// Kind 是机器可读的用途枚举：对话分析 / 攻击链分析 / 编排 / 源码审计。
type Kind string

const (
	// KindAnalysis：AI 对话分析（eino_single 单代理对话）。
	KindAnalysis Kind = "analysis"
	// KindChainAnalysis：攻击链 AI 分析。
	KindChainAnalysis Kind = "chain_analysis"
	// KindOrchestration：AI 编排与智能体编排（deep/plan-execute/supervisor）。
	KindOrchestration Kind = "orchestration"
	// KindCodeAudit：源码审计（计划生成、内置审查及 OCREngine 回环网关转发调用）。
	KindCodeAudit Kind = "code_audit"
)

// Valid 报告 k 是否在已知枚举之内。
func (k Kind) Valid() bool {
	switch k {
	case KindAnalysis, KindChainAnalysis, KindOrchestration, KindCodeAudit:
		return true
	}
	return false
}

// Usage 是一次成功模型调用的六项 token 计数。
// 口径（api.md · 字段语义）：cached/cache_write 含在 PromptTokens 内，
// reasoning 含在 CompletionTokens 内，Total = Prompt + Completion。
type Usage struct {
	PromptTokens     int
	CachedTokens     int
	CacheWriteTokens int
	CompletionTokens int
	ReasoningTokens  int
	TotalTokens      int
	Estimated        bool
}

// Entry 是一条待记账的用量条目。
type Entry struct {
	ProjectID string
	Kind      Kind
	Actor     string
	RunID     string
	Title     string
	Model     string
	Usage     Usage
}

// ProjectRef 是一个现有项目的 id 与名称。读模型用它给无用量的项目补零、
// 给已删除的项目标注。
type ProjectRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Options 是装配选项，零值可用。
type Options struct {
	// Projects 返回现有项目的 id 与名称；nil 表示暂时没有项目清单。
	Projects func() []ProjectRef
	// Now 是注入时钟；nil 取 time.Now。明细时间戳与汇总 day 都来自它。
	Now func() time.Time
	// MaxEntries 是明细保留上限；0 取 DefaultMaxEntries。
	MaxEntries int
}

// Service 是 Token 台账明细的唯一写入方与读模型的唯一出口。
type Service struct {
	opts Options

	// mu 是模块级写锁：一次记账的明细写入与汇总累加在同一个临界区里完成，
	// 并发记账在这里串行化，汇总行不会丢更新。
	mu sync.Mutex
	// at 是当前一次记账捕获的唯一时刻：明细 created_at 与汇总行 day 都从
	// 它派生，跨夜时刻的记账不会把明细与汇总记到两天。只在 mu 内读写。
	at time.Time

	// st 是持久化接缝：SQLite 生产实现 / 内存测试实现。
	st Store

	// priceMu 守护内存里的价格表快照与它的落盘写入：SetPrices 校验通过后
	// 在写锁内整体替换，读侧（Prices、读模型、明细下钻）拿读锁看快照，
	// 不会看到半新半旧的表。金额不落盘：查询时由当天的适用版本派生。
	priceMu    sync.RWMutex
	priceTable PriceTable

	// legacy 是「历史未归属」合计的内存快照：装配时先装载持久化的合计，
	// 再把升级前的旧记录逐条折进来（legacy.go，Task 6），此后只读——写入
	// 只发生在装配时的迁移里，读模型直接返回快照。
	legacy Legacy

	// seq 是进程内序号：同一时钟值下的多次记账仍保持 id 递增。
	seq atomic.Uint64
}

// validDate 已在 prices.go 实现（parseDay 供 Task 4 复用）。
// New 用给定存储装配台账。生产走 New(store, Options{Projects: …})；
// 测试注入时钟与很小的 MaxEntries 驱动保留与淘汰。装配时装载持久化的
// 价格表（损坏或缺失回落到初始空表，不挡启动）。
func New(st Store, o Options) *Service {
	if o.MaxEntries <= 0 {
		o.MaxEntries = DefaultMaxEntries
	}
	s := &Service{opts: o, st: st}
	s.priceTable = PriceTable{Currency: DefaultCurrency}
	s.loadPrices()
	s.loadLegacy()
	s.migrateLegacy()
	return s
}

// Record 实现 fire-and-forget 记账：每次成功的模型调用写一条台账明细。
// 空项目、未知用途与负数用量被拒绝：什么都不写，只留一条日志。
func (s *Service) Record(e Entry) {
	if _, err := s.appendEntry(e); err != nil {
		log.Printf("[tokenmeter] 用量条目被拒绝，未记账: %v", err)
	}
}

// appendEntry 校验并写入一条台账明细，同时累加对应的汇总行；非法条目返回
// 错误且不写任何记录。Record 用它实现「拒绝即丢弃」，模块测试经它断言拒绝
// 原因。明细与汇总的写入在同一个模块级临界区里：先捕获唯一时刻，再写明细、
// 累加汇总，并发记账不会丢更新。（写入实现由 Task 2 补全。）
func (s *Service) appendEntry(e Entry) (int64, error) {
	if strings.TrimSpace(e.ProjectID) == "" {
		return 0, ErrProjectRequired
	}
	if !e.Kind.Valid() {
		return 0, fmt.Errorf("%w：%q", ErrBadKind, e.Kind)
	}
	u := e.Usage
	if u.PromptTokens < 0 || u.CompletionTokens < 0 || u.TotalTokens < 0 ||
		u.CachedTokens < 0 || u.CacheWriteTokens < 0 || u.ReasoningTokens < 0 {
		return 0, ErrNegativeUsage
	}
	actor := strings.TrimSpace(e.Actor)
	if actor == "" {
		actor = anonymousActor
	}
	model := strings.TrimSpace(e.Model)
	if model == "" {
		model = unknownModel
	}
	stored := StoredEntry{
		Entry: Entry{
			ProjectID: strings.TrimSpace(e.ProjectID),
			Kind:      e.Kind,
			Actor:     truncateUTF8(actor, maxActorBytes),
			RunID:     e.RunID,
			Title:     truncateUTF8(e.Title, maxTitleBytes),
			Model:     model,
			Usage:     u,
		},
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// 唯一时刻：明细时间戳与汇总 day 都从这一个 instant 派生，恰好跨夜的
	// 记账不会把明细与汇总记到两天。
	s.at = s.now()
	stored.CreatedAt = s.at.Local().Format(TimeLayout)
	return s.st.RecordUsage(stored)
}

// now 返回注入时钟或系统时钟。
func (s *Service) now() time.Time {
	if s.opts.Now != nil {
		return s.opts.Now()
	}
	return time.Now()
}

// truncateUTF8 把 s 截断到最多 n 字节，且不切断 UTF-8 字符。
func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}
