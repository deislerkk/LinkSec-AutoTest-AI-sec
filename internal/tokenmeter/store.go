package tokenmeter

// Store 是 tokenmeter 的持久化接缝：模块拥有全部台账逻辑，存储只做
// 读写原语。生产实现是 SQLite（internal/database/tokenmeter_store.go），
// 测试用内存实现（memstore.go）。一次 RecordUsage 在存储实现里必须是
// 原子的：写明细 + 累加汇总行 + 淘汰超限最旧明细同属一个事务。

// StoredEntry 是落账后的明细：Entry 加持久化身份。
// CreatedAt 是 TimeLayout 本地时间字符串；ID 由存储实现生成（SQLite
// AUTOINCREMENT / 内存自增），键序即逻辑时间序。
type StoredEntry struct {
	ID        int64
	CreatedAt string
	Entry
}

// RollupRow 是一行用量汇总：键为「日期/项目/用途/模型/是否估算」，
// 每次记账原子累加，不设保留上限。
type RollupRow struct {
	Day               string
	ProjectID         string
	Kind              Kind
	Model             string
	Estimated         bool
	Calls             int
	PromptTokens      int
	CachedTokens      int
	CacheWriteTokens  int
	CompletionTokens int
	ReasoningTokens   int
	TotalTokens       int
	UpdatedAt         string
}

// Legacy 是「历史未归属」合计：升级前台账的折算结果，无项目、不定价、
// 不受查询区间与项目过滤影响。
type Legacy struct {
	Calls            int `json:"calls"`
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

// LegacyRow 是升级前台账里的一条旧记录（没有项目维度）。
type LegacyRow struct {
	ID               string
	Calls            int
	PromptTokens     int
	CompletionTokens int
	TotalTokens      int
}

// Store 定义存储原语。接口由计划 Interfaces 固定（Task 2/4/5/6 消费）。
type Store interface {
	// RecordUsage 写一条明细并累加对应汇总行，返回生成的 id；
	// 存储实现负责按保留上限淘汰最旧的明细。
	RecordUsage(e StoredEntry) (int64, error)
	// Rollups 返回 day 两端含、可选项目过滤的汇总行。
	Rollups(from, to, projectID string) ([]RollupRow, error)
	// QueryEntries 按 EntryFilter 从新到旧取一页，返回 limit+1 条中的
	// 前 limit 条与 hasMore。
	QueryEntries(f EntryFilter) (page []StoredEntry, hasMore bool, err error)
	// EntryByID 按 id 精确取一条明细（游标校验用）。
	EntryByID(id int64) (StoredEntry, bool, error)
	// Retention 返回当前保留条数与最旧一条的 created_at（空库 0 与空串）。
	Retention() (count int, oldest string, err error)
	// LoadPrices 读价格表原文；从未设置过时返回 !ok。
	LoadPrices() (raw []byte, ok bool, err error)
	// SavePrices 整体替换价格表原文。
	SavePrices(raw []byte) error
	// LoadLegacy 读历史未归属合计；没有记录时返回 !ok。
	LoadLegacy() (Legacy, bool, error)
	// SaveLegacy 落盘历史未归属合计。
	SaveLegacy(l Legacy) error
	// LegacySource 列出升级前台账的旧记录。
	LegacySource() ([]LegacyRow, error)
	// DeleteLegacySourceRow 删除一条旧记录。
	DeleteLegacySourceRow(id string) error
}

// EntryFilter 是明细下钻的存储层过滤（Task 5 由 EntryQuery 派生）。
// 过滤值已是裁剪后的精确匹配值；Before 为 0 表示从最新开始。
type EntryFilter struct {
	From      string
	To        string
	ProjectID string
	Kind      string
	Model     string
	Actor     string
	Before    int64
	Limit     int
}
