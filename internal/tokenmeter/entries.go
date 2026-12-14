package tokenmeter

// 台账明细的读侧：Entries 返回仍保留的明细，最新在前。过滤、游标分页与
// 保留信息都在这一层归集，HTTP 层只解析查询串、调用本方法并映射错误类别
// （httpapi 不接触任何存储单元）。

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultPageSize 是明细每页的默认条数（limit 缺省时取它）。
	DefaultPageSize = 50
	// MaxPageSize 是明细每页的上限（资源边界：明细每页最多 200 条）。
	MaxPageSize = 200
)

// 查询的拒绝类别。Entries 返回包装了它们的错误，HTTP 层用 errors.Is 映射
// 400 与稳定的 error_kind，不解析错误文本。
var (
	// ErrBadQuery：过滤值或 limit 非法。
	ErrBadQuery = errors.New("查询参数非法")
	// ErrBadCursor：before 不是现存明细的 id（从未存在或已被淘汰）。
	ErrBadCursor = errors.New("游标不是现存的台账明细")
)

// EntryQuery 是明细下钻的查询条件，零值可用：不过滤、默认页大小。
type EntryQuery struct {
	From      string // 起始本地日（含），YYYY-MM-DD；空表示不限
	To        string // 结束本地日（含），YYYY-MM-DD；空表示不限
	ProjectID string // 只看一个项目，精确匹配；空表示不过滤
	Kind      string // 用途，精确匹配；空表示不过滤
	Model     string // 模型名，精确匹配；空表示不过滤
	Actor     string // 发起人，精确匹配；空表示不过滤
	Limit     int    // 每页条数；0 取默认 50，有效值必须落在 1..200
	Before    string // 游标：上一页最后一条的 id，返回严格更早的明细
}

// EntryOut 是明细下钻返回的一条台账明细：契约字段原样透出。
// Cost 由价格表按该条发生当天的适用单价派生（同一公式与舍入）；
// 估算或没有适用单价时为 null。
type EntryOut struct {
	ID               string   `json:"id"`
	CreatedAt        string   `json:"created_at"`
	ProjectID        string   `json:"project_id"`
	Kind             string   `json:"kind"`
	Actor            string   `json:"actor"`
	RunID            string   `json:"run_id"`
	Title            string   `json:"title"`
	Model            string   `json:"model"`
	PromptTokens     int      `json:"prompt_tokens"`
	CachedTokens     int      `json:"cached_tokens"`
	CacheWriteTokens int      `json:"cache_write_tokens"`
	CompletionTokens int      `json:"completion_tokens"`
	ReasoningTokens  int      `json:"reasoning_tokens"`
	TotalTokens      int      `json:"total_tokens"`
	Estimated        bool     `json:"estimated"`
	Cost             *float64 `json:"cost"`
}

// EntryPage 是一页明细与台账的保留信息。NextBefore / RetainedSince 为 nil
// 时序列化成 null：前者表示没有下一页，后者表示当前没有任何保留明细。
type EntryPage struct {
	Entries       []EntryOut `json:"entries"`
	NextBefore    *string    `json:"next_before"`
	Retained      int        `json:"retained"`
	RetainedSince *string    `json:"retained_since"`
}

// Entries 返回仍保留的台账明细，最新在前。明细是有界样本：淘汰掉的条目
// 不再出现，保留信息说明下钻覆盖的范围。查询在触碰记录之前先全部校验：
// 非法值按类别拒绝，不做部分匹配。
func (s *Service) Entries(q EntryQuery) (EntryPage, error) {
	limit := DefaultPageSize
	if q.Limit != 0 {
		if q.Limit < 1 || q.Limit > MaxPageSize {
			return EntryPage{}, fmt.Errorf("%w：limit 必须在 1 到 %d 之间，得到 %d", ErrBadQuery, MaxPageSize, q.Limit)
		}
		limit = q.Limit
	}
	// 过滤值先裁剪再校验/匹配：与落账时对字段的裁剪一致，带空白的查询
	// 不会静默变成「全部不命中」。
	q.From, q.To = strings.TrimSpace(q.From), strings.TrimSpace(q.To)
	q.ProjectID, q.Kind = strings.TrimSpace(q.ProjectID), strings.TrimSpace(q.Kind)
	q.Model, q.Actor, q.Before = strings.TrimSpace(q.Model), strings.TrimSpace(q.Actor), strings.TrimSpace(q.Before)
	if q.Kind != "" && !Kind(q.Kind).Valid() {
		return EntryPage{}, fmt.Errorf("%w：未知的用途 %q", ErrBadQuery, q.Kind)
	}
	if err := validateDateRange(q.From, q.To); err != nil {
		return EntryPage{}, err
	}
	before := int64(0)
	if q.Before != "" {
		// 游标必须指向现存明细：已被淘汰或从未存在的 id 都是坏游标，
		// 不能静默当成「第一页」。
		id, err := strconv.ParseInt(q.Before, 10, 64)
		if err != nil {
			return EntryPage{}, fmt.Errorf("%w：%s", ErrBadCursor, q.Before)
		}
		if _, ok, err := s.st.EntryByID(id); err != nil || !ok {
			return EntryPage{}, fmt.Errorf("%w：%s", ErrBadCursor, q.Before)
		}
		before = id
	}
	// 价格快照在触碰记录之前构建一次：每条明细按其发生当天的适用版本算
	// 金额，查询期间一致。
	prices := newPriceView(s.Prices())
	// 多取一条：它是否存在决定了「还有没有下一页」，调用方永远不需要
	// 为判断结束而多发一次空请求。
	// 多取一条：它是否存在决定了「还有没有下一页」，调用方永远不需要
	// 为判断结束而多发一次空请求。存储的 hasMore 在 matched 恰等于
	// limit+1 时不可靠，页判断只看条数（见下）。
	stored, _, err := s.st.QueryEntries(EntryFilter{
		From: q.From, To: q.To, ProjectID: q.ProjectID, Kind: q.Kind,
		Model: q.Model, Actor: q.Actor, Before: before, Limit: limit + 1,
	})
	if err != nil {
		return EntryPage{}, err
	}
	page := EntryPage{Entries: make([]EntryOut, 0, len(stored))}
	for _, se := range stored {
		e := entryOutFromStored(se)
		// 估算明细不定价；实测明细的本地日取自 created_at（与汇总行的 day
		// 同源），没有适用单价时 cost 保持 null。
		if !e.Estimated {
			if day, ok := entryLocalDate(e.CreatedAt); ok {
				if cost, ok := prices.rowCost(e.Model, day,
					e.PromptTokens, e.CachedTokens, e.CompletionTokens); ok {
					e.Cost = &cost
				}
			}
		}
		page.Entries = append(page.Entries, e)
	}
	// 多取的一条决定了「还有没有下一页」：取回的条数超过 limit 即有下一页，
	// 切掉多取的并把游标指向本页最后一条。存储的 hasMore 在 limit+1 命中后
	// 不可靠（matched 恰好等于 limit+1 时它报 false，但下一页仍然存在），
	// 因此只看条数。
	if len(page.Entries) > limit {
		page.Entries = page.Entries[:limit]
		id := page.Entries[limit-1].ID
		page.NextBefore = &id
	}
	// 保留信息是全局的：说明下钻覆盖的范围，不随过滤条件变化。
	retained, oldest, err := s.st.Retention()
	if err != nil {
		return EntryPage{}, err
	}
	page.Retained = retained
	if oldest != "" {
		page.RetainedSince = &oldest
	}
	return page, nil
}

// entryLocalDate 返回 created_at 的本地日期（YYYY-MM-DD）；解析失败返回
// false，调用方把它当作不落在任何查询区间里。
func entryLocalDate(created string) (string, bool) {
	t, err := time.ParseInLocation(TimeLayout, created, time.Local)
	if err != nil {
		return "", false
	}
	return t.Format(DateLayout), true
}

// entryOutFromStored 把存储条目透出成对外的契约形状。
func entryOutFromStored(se StoredEntry) EntryOut {
	return EntryOut{
		ID:               strconv.FormatInt(se.ID, 10),
		CreatedAt:        se.CreatedAt,
		ProjectID:        se.ProjectID,
		Kind:             string(se.Kind),
		Actor:            se.Actor,
		RunID:            se.RunID,
		Title:            se.Title,
		Model:            se.Model,
		PromptTokens:     se.Usage.PromptTokens,
		CachedTokens:     se.Usage.CachedTokens,
		CacheWriteTokens: se.Usage.CacheWriteTokens,
		CompletionTokens: se.Usage.CompletionTokens,
		ReasoningTokens:  se.Usage.ReasoningTokens,
		TotalTokens:      se.Usage.TotalTokens,
		Estimated:        se.Usage.Estimated,
	}
}

// entryOutJSONFields 供测试断言契约字段完备性（jsonKey 的实现基础）。
func entryOutJSONFields() []string {
	b, _ := json.Marshal(EntryOut{})
	var m map[string]interface{}
	_ = json.Unmarshal(b, &m)
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
