package tokenmeter

// 用量读模型（Report）：一次请求返回区间合计、按项目/模型/用途的拆分与
// 时间序列，实测与估算分列。总量只来自用量汇总行——明细被保留上限淘汰
// 不改变任何合计；金额与未定价计数在查询时由价格表派生：每行取其日期的
// 适用单价版本算出行金额（先舍入到 8 位小数），没有适用版本的整行未定价，
// 估算组恒不定价。查询开始时构建一次价格快照，查询期间一致。
// HTTP 层只解析查询串、调用本方法并映射错误类别。

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	// BucketDay / BucketMonth 是分桶取值：day 桶标签 2006-01-02，month 桶
	// 标签 2006-01。
	BucketDay = "day"
	// BucketMonth 是按月分桶。
	BucketMonth = "month"
	// MaxRangeDays 是读模型区间的资源边界：显式指定 from 时区间（两端含）
	// 最多 3,660 天（约十年）。from 省略（不限起点）不做此检查——「累计」
	// 查询不因历史久远被拒绝。
	MaxRangeDays = 3660
)

// 读模型的拒绝类别。Report 返回它们（或包装了它们的错误），HTTP 层用
// errors.Is 映射 400 / 404 与稳定的 error_kind，不解析错误文本。
var (
	// ErrBadRange：日期格式非法或 from 晚于 to（含 to 缺省今天之后）。
	ErrBadRange = errors.New("日期区间非法")
	// ErrBadBucket：bucket 不是 day 或 month。
	ErrBadBucket = errors.New("分桶值非法")
	// ErrRangeTooLarge：显式指定的区间超过 MaxRangeDays。
	ErrRangeTooLarge = errors.New("查询区间过大")
	// ErrUnknownProject：project_id 不存在且区间内没有用量。
	ErrUnknownProject = errors.New("项目不存在")
)

// kindOrder 是用途列表的固定顺序（领域词「用途」，契约 v1.1 枚举固定四项）。
var kindOrder = []Kind{KindAnalysis, KindChainAnalysis, KindOrchestration, KindCodeAudit}

// Query 是读模型的查询条件，零值可用：不限起点、到今天、按天分桶、全部项目。
type Query struct {
	From      string // 起始本地日（含），YYYY-MM-DD；空表示不限起点（响应回填实际起点）
	To        string // 结束本地日（含），YYYY-MM-DD；空取今天
	ProjectID string // 只看一个项目，精确匹配；空表示全部项目
	Bucket    string // day（默认）或 month
}

// Aggregate 是一个聚合组：调用次数、六项 token 计数、金额与未定价计数。
// Cost 为 nil 表示该组没有任何已定价用量（金额未知，不按 0 计）。
type Aggregate struct {
	Calls            int      `json:"calls"`
	PromptTokens     int      `json:"prompt_tokens"`
	CachedTokens     int      `json:"cached_tokens"`
	CacheWriteTokens int      `json:"cache_write_tokens"`
	CompletionTokens int      `json:"completion_tokens"`
	ReasoningTokens  int      `json:"reasoning_tokens"`
	TotalTokens      int      `json:"total_tokens"`
	Cost             *float64 `json:"cost"`
	UnpricedCalls    int      `json:"unpriced_calls"`
	UnpricedTokens   int      `json:"unpriced_tokens"`
}

// Grouped 是一个聚合对象的实测/估算两组（领域词「实测与估算分列」）。
type Grouped struct {
	Measured  Aggregate `json:"measured"`
	Estimated Aggregate `json:"estimated"`
}

// ProjectUsage 是项目维度的一行：现有项目（区间内无用量补零）或区间内有
// 用量但已删除的项目（name 为 null、project_deleted 为 true）。
type ProjectUsage struct {
	ProjectID      string    `json:"project_id"`
	Name           *string   `json:"name"`
	ProjectDeleted bool      `json:"project_deleted"`
	LastUsedAt     *string   `json:"last_used_at"`
	Measured       Aggregate `json:"measured"`
	Estimated      Aggregate `json:"estimated"`
}

// ModelUsage 是模型维度的一行：只列区间内有用量（实测或估算）的模型。
type ModelUsage struct {
	Model     string    `json:"model"`
	Measured  Aggregate `json:"measured"`
	Estimated Aggregate `json:"estimated"`
}

// KindUsage 是用途维度的一行：固定四项，顺序 analysis / chain_analysis /
// orchestration / code_audit，无用量补零。
type KindUsage struct {
	Kind      string    `json:"kind"`
	Measured  Aggregate `json:"measured"`
	Estimated Aggregate `json:"estimated"`
}

// UnpricedModel 是待定价模型：区间内有未定价实测用量的模型及其用量。
type UnpricedModel struct {
	Model       string `json:"model"`
	Calls       int    `json:"calls"`
	TotalTokens int    `json:"total_tokens"`
}

// BucketUsage 是时间序列的一个桶：升序、空桶补零、不缺项。
type BucketUsage struct {
	Bucket    string    `json:"bucket"`
	Measured  Aggregate `json:"measured"`
	Estimated Aggregate `json:"estimated"`
}

// Report 是用量读模型的一次完整响应。From / To 回填实际采用的区间。
type Report struct {
	GeneratedAt    string          `json:"generated_at"`
	Currency       string          `json:"currency"`
	From           string          `json:"from"`
	To             string          `json:"to"`
	Bucket         string          `json:"bucket"`
	Totals         Grouped         `json:"totals"`
	Legacy         Legacy          `json:"legacy"`
	Projects       []ProjectUsage  `json:"projects"`
	Models         []ModelUsage    `json:"models"`
	Kinds          []KindUsage     `json:"kinds"`
	UnpricedModels []UnpricedModel `json:"unpriced_models"`
	Series         []BucketUsage    `json:"series"`
}

// Report 归集一次查询的完整读模型。区间两端含、日期都是本地日期（服务端
// time.Local）；查询在触碰记录之前先全部校验：非法值按类别拒绝。
func (s *Service) Report(q Query) (Report, error) {
	bucket := strings.TrimSpace(q.Bucket)
	if bucket == "" {
		bucket = BucketDay
	}
	if bucket != BucketDay && bucket != BucketMonth {
		return Report{}, fmt.Errorf("%w：%q", ErrBadBucket, q.Bucket)
	}
	from, to := strings.TrimSpace(q.From), strings.TrimSpace(q.To)
	if err := validateDateRange(from, to); err != nil {
		return Report{}, err
	}
	if to == "" {
		// to 默认今天：注入时钟在服务端本地时区的当天。
		to = s.now().In(time.Local).Format(DateLayout)
	}
	// 评审修复（OOM 面）：from 省略时钳掉远期 to。区间上限只约束显式 from
	//（契约语义，「累计」不因历史久远被拒），但 series 要从最早用量日逐桶
	// 枚举到 to——远期 to 会枚举出数百万个恒零桶。未来日期不可能有用量
	//（记账时刻来自服务端时钟），钳到今天不损失任何数据；显式 from 不钳，
	// 其跨度由区间上限约束。
	if from == "" {
		if today := s.now().In(time.Local).Format(DateLayout); to > today {
			to = today
		}
	}
	// to 缺省成今天之后再校验一次区间：validateDateRange 看到的是原始查询，
	// 那时 to 还可能为空，from 晚于缺省 to 的请求在这里按 bad_range 拒绝。
	if from > to {
		return Report{}, fmt.Errorf("%w：from %s 晚于 to %s", ErrBadRange, from, to)
	}
	// 区间上限只约束显式指定的 from：省略时实际起点由最早用量回填，
	// 累计查询不因历史久远被拒绝。
	if from != "" && daysBetween(from, to) >= MaxRangeDays {
		return Report{}, fmt.Errorf("%w：%s 到 %s 超过 %d 天", ErrRangeTooLarge, from, to, MaxRangeDays)
	}
	projectID := strings.TrimSpace(q.ProjectID)

	// 取数：范围内（from 省略时只有上界）且满足项目过滤的汇总行。汇总行
	// 不设上限，但只随实际出现过的「日期×项目×用途×模型×估算」组合增长。
	rows, err := s.st.Rollups(from, to, projectID)
	if err != nil {
		return Report{}, err
	}
	// 项目过滤的目标必须存在，或区间内至少有过用量（已删除的项目有历史
	// 用量仍可见，用 404 挡住的是写错的 id）。
	existing := s.projectIndex()
	if projectID != "" {
		if _, ok := existing[projectID]; !ok && len(rows) == 0 {
			return Report{}, ErrUnknownProject
		}
	}
	// 起点回填：不限起点时，实际起点是范围内最早一条用量的所在日（项目
	// 过滤先行，回填的就是这个项目的最早用量日）；没有任何用量时等于 to。
	if from == "" {
		from = to
		for _, rec := range rows {
			if rec.Day < from {
				from = rec.Day
			}
		}
	}

	// 归集：每个汇总行恰好进一次合计、一个项目、一个模型、一个用途和一个
	// 桶，因此五个视图与合计逐项对账。价格快照在触碰记录之前构建一次：
	// 金额与未定价计数由「该行日期的适用版本」派生，查询期间一致。
	prices := newPriceView(s.Prices())
	totals := Grouped{}
	projAggs := map[string]*projUsage{}
	modelAggs := map[string]*Grouped{}
	kindAggs := map[string]*Grouped{}
	bucketAggs := map[string]*Grouped{}
	for _, rec := range rows {
		addGrouped(&totals, rec, prices)
		pu := projAggs[rec.ProjectID]
		if pu == nil {
			pu = &projUsage{}
			projAggs[rec.ProjectID] = pu
		}
		addGrouped(&pu.Grouped, rec, prices)
		if rec.UpdatedAt > pu.lastUsed {
			// UpdatedAt 是统一宽度的本地时间字符串，字典序即时间序。
			pu.lastUsed = rec.UpdatedAt
		}
		addGrouped(ensureGrouped(modelAggs, rec.Model), rec, prices)
		addGrouped(ensureGrouped(kindAggs, string(rec.Kind)), rec, prices)
		addGrouped(ensureGrouped(bucketAggs, bucketLabel(rec.Day, bucket)), rec, prices)
	}

	// 项目维度：project_id 过滤时恰好一行——「只看一个项目」，给单个项目
	// 出账；被过滤的可以是现有项目（无用量补零），也可以是区间内有用量但
	// 已删除的项目（name 为 null、project_deleted 为 true，404 已挡住写错
	// 的 id）。不过滤时是现有全部项目加已删除行。
	var projects []ProjectUsage
	if projectID != "" {
		if name, ok := existing[projectID]; ok {
			projectName := name
			projects = []ProjectUsage{projectRow(projectID, &projectName, false, projAggs[projectID])}
		} else {
			projects = []ProjectUsage{projectRow(projectID, nil, true, projAggs[projectID])}
		}
	} else {
		projects = s.projectRows(existing, projAggs)
	}

	return Report{
		GeneratedAt:    s.now().In(time.Local).Format(TimeLayout),
		Currency:       prices.currency,
		From:           from,
		To:             to,
		Bucket:         bucket,
		Totals:         totals,
		Legacy:         s.legacyUsage(),
		Projects:       projects,
		Models:          modelRows(modelAggs),
		Kinds:          kindRows(kindAggs),
		UnpricedModels: unpricedRows(modelAggs),
		Series:         seriesRows(bucket, from, to, bucketAggs),
	}, nil
}

// projUsage 是项目维度的归集：两组计数与最后一次记账时间。
type projUsage struct {
	Grouped
	lastUsed string
}

// addGrouped 把一行汇总累加进对应的组。估算行不参与定价（估算是另一类
// 事实，不是「待定价的实测」）：cost 恒为 null、unpriced_* 恒为 0。实测行
// 按该行日期的适用版本计价：有适用单价时行金额（已舍入到 8 位小数）累进
// cost，没有适用版本的整行未定价，calls 与 total_tokens 计入 unpriced_*。
func addGrouped(g *Grouped, rec RollupRow, prices *priceView) {
	a := &g.Measured
	if rec.Estimated {
		a = &g.Estimated
	} else if cost, ok := prices.rowCost(rec.Model, rec.Day,
		rec.PromptTokens, rec.CachedTokens, rec.CompletionTokens); ok {
		addCost(a, cost)
	} else {
		a.UnpricedCalls += rec.Calls
		a.UnpricedTokens += rec.TotalTokens
	}
	a.Calls += rec.Calls
	a.PromptTokens += rec.PromptTokens
	a.CachedTokens += rec.CachedTokens
	a.CacheWriteTokens += rec.CacheWriteTokens
	a.CompletionTokens += rec.CompletionTokens
	a.ReasoningTokens += rec.ReasoningTokens
	a.TotalTokens += rec.TotalTokens
}

// addCost 把一行的已舍入金额累加进聚合组的 cost：组内没有任何已定价用量
// 时 cost 保持 nil（金额未知，不按 0 计），第一次累加才诞生。每次累加后
// 重新舍入到 8 位小数，合计与各维度拆分才能逐项对账。
func addCost(a *Aggregate, rowCost float64) {
	if a.Cost == nil {
		a.Cost = new(float64)
		*a.Cost = rowCost
		return
	}
	*a.Cost = round8(*a.Cost + rowCost)
}

// ensureGrouped 取聚合表里某键的组，缺失时初始化。
func ensureGrouped(m map[string]*Grouped, key string) *Grouped {
	g := m[key]
	if g == nil {
		g = &Grouped{}
		m[key] = g
	}
	return g
}

// legacyUsage 返回「历史未归属」合计：升级前台账在装配时折成的总量
// （legacy.go），没有旧数据时各项为 0。它不受查询区间与项目过滤影响，
// 不参与任何项目、不定价。
func (s *Service) legacyUsage() Legacy { return s.legacy }

// projectIndex 把现有项目清单派生成 id → name 的索引（Options.Projects；
// nil 表示暂时没有项目清单）。
func (s *Service) projectIndex() map[string]string {
	if s.opts.Projects == nil {
		return map[string]string{}
	}
	refs := s.opts.Projects()
	m := make(map[string]string, len(refs))
	for _, ref := range refs {
		m[ref.ID] = ref.Name
	}
	return m
}

// projectRow 装配项目维度的一行：现有项目带名称，已删除项目 name 为 null；
// last_used_at 是区间内最后一次记账的时间，没有用量为 null。
func projectRow(id string, name *string, deleted bool, pu *projUsage) ProjectUsage {
	row := ProjectUsage{ProjectID: id, Name: name, ProjectDeleted: deleted}
	if pu != nil {
		row.Measured, row.Estimated = pu.Measured, pu.Estimated
		if pu.lastUsed != "" {
			lastUsed := pu.lastUsed
			row.LastUsedAt = &lastUsed
		}
	}
	return row
}

// projectRows 组装项目列表：现有全部项目（区间内无用量补零），加上区间内
// 有用量但已删除的项目（name 为 null、project_deleted 为 true）。排序依次
// 是实测合计 token 降序、估算合计 token 降序、项目 ID。
func (s *Service) projectRows(existing map[string]string, aggs map[string]*projUsage) []ProjectUsage {
	rows := make([]ProjectUsage, 0, len(existing)+len(aggs))
	for id, name := range existing {
		projectName := name
		rows = append(rows, projectRow(id, &projectName, false, aggs[id]))
	}
	for id, pu := range aggs {
		if _, ok := existing[id]; ok {
			continue
		}
		rows = append(rows, projectRow(id, nil, true, pu))
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Measured.TotalTokens != b.Measured.TotalTokens {
			return a.Measured.TotalTokens > b.Measured.TotalTokens
		}
		if a.Estimated.TotalTokens != b.Estimated.TotalTokens {
			return a.Estimated.TotalTokens > b.Estimated.TotalTokens
		}
		return a.ProjectID < b.ProjectID
	})
	return rows
}

// modelRows 组装模型列表：只列区间内有用量（实测或估算）的模型。排序规则
// 与项目列表相同，最后按模型名。
func modelRows(aggs map[string]*Grouped) []ModelUsage {
	rows := make([]ModelUsage, 0, len(aggs))
	for model, g := range aggs {
		rows = append(rows, ModelUsage{Model: model, Measured: g.Measured, Estimated: g.Estimated})
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Measured.TotalTokens != b.Measured.TotalTokens {
			return a.Measured.TotalTokens > b.Measured.TotalTokens
		}
		if a.Estimated.TotalTokens != b.Estimated.TotalTokens {
			return a.Estimated.TotalTokens > b.Estimated.TotalTokens
		}
		return a.Model < b.Model
	})
	return rows
}

// kindRows 组装用途列表：固定四项、固定顺序，无用量补零。
func kindRows(aggs map[string]*Grouped) []KindUsage {
	rows := make([]KindUsage, 0, len(kindOrder))
	for _, k := range kindOrder {
		var g Grouped
		if agg := aggs[string(k)]; agg != nil {
			g = *agg
		}
		rows = append(rows, KindUsage{Kind: string(k), Measured: g.Measured, Estimated: g.Estimated})
	}
	return rows
}

// unpricedRows 组装待定价模型列表：区间内有未定价实测用量的模型，按
// unpriced total_tokens 降序，平手按模型名（输出确定性）。
func unpricedRows(aggs map[string]*Grouped) []UnpricedModel {
	rows := []UnpricedModel{}
	for model, g := range aggs {
		if g.Measured.UnpricedCalls == 0 && g.Measured.UnpricedTokens == 0 {
			continue
		}
		rows = append(rows, UnpricedModel{
			Model: model, Calls: g.Measured.UnpricedCalls, TotalTokens: g.Measured.UnpricedTokens,
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.TotalTokens != b.TotalTokens {
			return a.TotalTokens > b.TotalTokens
		}
		return a.Model < b.Model
	})
	return rows
}

// seriesRows 组装时间序列：from 到 to 每个桶一项，升序，空桶补零，不缺项。
func seriesRows(bucket, from, to string, aggs map[string]*Grouped) []BucketUsage {
	rows := make([]BucketUsage, 0, len(aggs))
	for _, label := range seriesBuckets(from, to, bucket) {
		var g Grouped
		if agg := aggs[label]; agg != nil {
			g = *agg
		}
		rows = append(rows, BucketUsage{Bucket: label, Measured: g.Measured, Estimated: g.Estimated})
	}
	return rows
}

// bucketLabel 返回某本地日所属的桶标签：day 桶原样，month 桶取年月。
func bucketLabel(day, bucket string) string {
	if bucket == BucketMonth {
		return day[:7]
	}
	return day
}

// seriesBuckets 枚举 from..to 的全部桶标签，升序、不缺项。day 桶按本地日历
// 逐天推进（AddDate(0,0,1)），month 桶锚定每月 1 日逐月推进（AddDate(0,1,0)）：
// 都是 time.Local 的日历算术，跨月、跨年与夏令时切换不依赖 24 小时时长。
func seriesBuckets(from, to, bucket string) []string {
	f, ok := parseDay(from)
	if !ok {
		return nil
	}
	if _, ok := parseDay(to); !ok {
		return nil
	}
	labels := []string{}
	if bucket == BucketMonth {
		cur := time.Date(f.Year(), f.Month(), 1, 0, 0, 0, 0, time.Local)
		end := to[:7]
		for label := cur.Format("2006-01"); label <= end; label = cur.Format("2006-01") {
			labels = append(labels, label)
			cur = cur.AddDate(0, 1, 0)
		}
		return labels
	}
	for cur := f; ; cur = cur.AddDate(0, 0, 1) {
		label := cur.Format(DateLayout)
		if label > to {
			return labels
		}
		labels = append(labels, label)
	}
}

// daysBetween 返回两个本地日相差的日历天数（to − from）。锚定正午做差：
// 夏令时切换日的零点相差 23 或 25 小时，正午相差永远接近 24 小时的整数倍，
// 四舍五入后得到精确天数。
func daysBetween(fromDay, toDay string) int {
	f, ok := parseDay(fromDay)
	td, ok2 := parseDay(toDay)
	if !ok || !ok2 {
		return 0
	}
	fn := time.Date(f.Year(), f.Month(), f.Day(), 12, 0, 0, 0, time.Local)
	tn := time.Date(td.Year(), td.Month(), td.Day(), 12, 0, 0, 0, time.Local)
	return int(tn.Sub(fn).Hours()/24 + 0.5)
}

// validateDateRange 校验显式给出的两端：任一端非空且格式非法、或两端都
// 显式且 from 晚于 to，都按 ErrBadRange 拒绝。to 缺省今天之后再查一次
// （调用方做），这里不补缺省值。
func validateDateRange(from, to string) error {
	if from != "" && !validDate(from) {
		return fmt.Errorf("%w：%q 不是合法日期", ErrBadRange, from)
	}
	if to != "" && !validDate(to) {
		return fmt.Errorf("%w：%q 不是合法日期", ErrBadRange, to)
	}
	if from != "" && to != "" && from > to {
		return fmt.Errorf("%w：from %s 晚于 to %s", ErrBadRange, from, to)
	}
	return nil
}
