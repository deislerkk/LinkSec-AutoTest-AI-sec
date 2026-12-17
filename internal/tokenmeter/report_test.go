package tokenmeter

import (
	"errors"
	"testing"
	"time"
)

// Task 4（读模型 Report）：合计与各维度逐项对账、排序、补零、区间校验、
// 金额派生（实测分列、估算恒不定价）。

func reportEnv(t *testing.T) (*Service, *memStore) {
	t.Helper()
	st := newMemStore(0)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.Local)
	s := New(st, Options{
		Now: fixedClock(now),
		Projects: func() []ProjectRef {
			return []ProjectRef{{ID: "p1", Name: "项目一"}, {ID: "p2", Name: "项目二（无用量）"}}
		},
	})
	return s, st
}

func seedUsage(s *Service, day time.Time, pid string, kind Kind, model string, u Usage) {
	orig := s.opts.Now
	s.opts.Now = fixedClock(day)
	s.Record(Entry{ProjectID: pid, Kind: kind, Actor: "admin", Model: model, Usage: u})
	s.opts.Now = orig
}

func TestReportTotalsReconcileAcrossDimensions(t *testing.T) {
	s, _ := reportEnv(t)
	d1 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.Local)
	d2 := time.Date(2026, 12, 10, 11, 0, 0, 0, time.Local)
	seedUsage(s, d1, "p1", KindAnalysis, "glm-4.6", Usage{PromptTokens: 9000, CachedTokens: 3000, CompletionTokens: 1500, TotalTokens: 10500})
	seedUsage(s, d2, "p1", KindOrchestration, "glm-4.6", Usage{PromptTokens: 35000, CachedTokens: 8000, CacheWriteTokens: 1500, CompletionTokens: 3400, TotalTokens: 38400})
	seedUsage(s, d2, "p1", KindAnalysis, "deepseek-chat", Usage{PromptTokens: 6000, CompletionTokens: 800, TotalTokens: 6800})
	seedUsage(s, d2, "p2", KindChainAnalysis, "glm-4.6", Usage{PromptTokens: 4000, CompletionTokens: 500, TotalTokens: 4500})

	rep, err := s.Report(Query{From: "2026-12-09", To: "2026-12-10"})
	if err != nil {
		t.Fatalf("合法查询不应报错: %v", err)
	}
	if rep.From != "2026-12-09" || rep.To != "2026-12-10" || rep.Bucket != BucketDay {
		t.Errorf("区间回填错误: %+v", rep)
	}
	if rep.Currency != "CNY" {
		t.Errorf("未配价时币种应为 CNY，got %q", rep.Currency)
	}
	m := rep.Totals.Measured
	if m.Calls != 4 || m.PromptTokens != 54000 || m.CachedTokens != 11000 ||
		m.CacheWriteTokens != 1500 || m.CompletionTokens != 6200 || m.TotalTokens != 60200 {
		t.Errorf("合计错误: %+v", m)
	}
	if m.Cost != nil {
		t.Errorf("没有任何配价模型时合计 cost 应为 null，got %v", *m.Cost)
	}
	if m.UnpricedCalls != 4 || m.UnpricedTokens != 60200 {
		t.Errorf("全部未定价：unpriced 应等于全部用量，got %+v", m)
	}
	// 各维度求和与合计对账。
	var projTok, modelTok, kindTok, seriesTok int
	for _, p := range rep.Projects {
		projTok += p.Measured.TotalTokens
	}
	for _, m2 := range rep.Models {
		modelTok += m2.Measured.TotalTokens
	}
	for _, k := range rep.Kinds {
		kindTok += k.Measured.TotalTokens
	}
	for _, b := range rep.Series {
		seriesTok += b.Measured.TotalTokens
	}
	if projTok != m.TotalTokens || modelTok != m.TotalTokens || kindTok != m.TotalTokens || seriesTok != m.TotalTokens {
		t.Errorf("维度对账失败: proj=%d model=%d kind=%d series=%d want=%d",
			projTok, modelTok, kindTok, seriesTok, m.TotalTokens)
	}
	// 空桶补零：两天的序列各一项。
	if len(rep.Series) != 2 || rep.Series[0].Bucket != "2026-12-09" || rep.Series[1].Bucket != "2026-12-10" {
		t.Errorf("series 应恰两项且升序，got %+v", rep.Series)
	}
	// 用途固定四项。
	if len(rep.Kinds) != 4 || rep.Kinds[0].Kind != "analysis" || rep.Kinds[1].Kind != "chain_analysis" ||
		rep.Kinds[2].Kind != "orchestration" || rep.Kinds[3].Kind != "code_audit" {
		t.Errorf("kinds 固定四项且有序，got %+v", rep.Kinds)
	}
}

func TestReportTotalsReconcileWithCodeAuditKind(t *testing.T) {
	s, _ := reportEnv(t)
	d := time.Date(2026, 12, 10, 11, 0, 0, 0, time.Local)
	seedUsage(s, d, "p1", KindAnalysis, "glm-4.6", Usage{PromptTokens: 1000, CompletionTokens: 200, TotalTokens: 1200})
	seedUsage(s, d, "p1", KindCodeAudit, "glm-4.6", Usage{PromptTokens: 4000, CompletionTokens: 800, TotalTokens: 4800})

	rep, err := s.Report(Query{From: "2026-12-10", To: "2026-12-10"})
	if err != nil {
		t.Fatalf("Report 失败: %v", err)
	}
	if len(rep.Kinds) != 4 || rep.Kinds[3].Kind != "code_audit" || rep.Kinds[3].Measured.TotalTokens != 4800 {
		t.Fatalf("code_audit 用途行错误: %+v", rep.Kinds)
	}
	var sumKinds int
	for _, k := range rep.Kinds {
		sumKinds += k.Measured.TotalTokens
	}
	if sumKinds != rep.Totals.Measured.TotalTokens || rep.Totals.Measured.TotalTokens != 6000 {
		t.Errorf("四项 kinds 对账失败: sum(kinds)=%d totals=%d", sumKinds, rep.Totals.Measured.TotalTokens)
	}
	page, err := s.Entries(EntryQuery{Kind: "code_audit"})
	if err != nil || len(page.Entries) != 1 || page.Entries[0].TotalTokens != 4800 {
		t.Errorf("Entries 按 kind=code_audit 过滤失败: len=%d err=%v", len(page.Entries), err)
	}
}

func TestReportZeroUsageProjectsIncluded(t *testing.T) {
	s, _ := reportEnv(t)
	seedUsage(s, time.Date(2026, 12, 10, 10, 0, 0, 0, time.Local), "p1", KindAnalysis, "m", Usage{PromptTokens: 10, TotalTokens: 10})
	rep, _ := s.Report(Query{From: "2026-12-10", To: "2026-12-10"})
	if len(rep.Projects) != 2 {
		t.Fatalf("无用量项目也应出现在列表（补零），got %d", len(rep.Projects))
	}
	var zero *ProjectUsage
	for i := range rep.Projects {
		if rep.Projects[i].ProjectID == "p2" {
			zero = &rep.Projects[i]
		}
	}
	if zero == nil {
		t.Fatal("p2 缺失")
	}
	if zero.Measured.TotalTokens != 0 || zero.LastUsedAt != nil || zero.Name == nil || *zero.Name != "项目二（无用量）" {
		t.Errorf("补零行形状错误: %+v", zero)
	}
	// 排序：p1（有用量）在前，p2 补零在后。
	if rep.Projects[0].ProjectID != "p1" {
		t.Errorf("按实测 token 降序，p1 应第一，got %s", rep.Projects[0].ProjectID)
	}
}

func TestReportDeletedProjectAnnotated(t *testing.T) {
	s, _ := reportEnv(t)
	seedUsage(s, time.Date(2026, 12, 10, 10, 0, 0, 0, time.Local), "ghost", KindAnalysis, "m", Usage{PromptTokens: 5, TotalTokens: 5})
	// Projects 闭包不含 ghost（模拟项目已删除），但区间内有用量 → 仍可见。
	rep, _ := s.Report(Query{From: "2026-12-10", To: "2026-12-10"})
	var ghost *ProjectUsage
	for i := range rep.Projects {
		if rep.Projects[i].ProjectID == "ghost" {
			ghost = &rep.Projects[i]
		}
	}
	if ghost == nil {
		t.Fatal("已删除但有历史用量的项目应出现在列表")
	}
	if ghost.Name != nil || !ghost.ProjectDeleted {
		t.Errorf("已删除项目 name=null 且 project_deleted=true，got %+v", ghost)
	}
	if ghost.Measured.TotalTokens != 5 {
		t.Errorf("历史用量应可见，got %d", ghost.Measured.TotalTokens)
	}
}

func TestReportProjectFilterSingleRow(t *testing.T) {
	s, _ := reportEnv(t)
	seedUsage(s, time.Date(2026, 12, 10, 10, 0, 0, 0, time.Local), "p1", KindAnalysis, "m", Usage{PromptTokens: 10, TotalTokens: 10})
	rep, err := s.Report(Query{From: "2026-12-10", To: "2026-12-10", ProjectID: "p2"})
	if err != nil {
		t.Fatalf("现有项目过滤不应报错: %v", err)
	}
	if len(rep.Projects) != 1 || rep.Projects[0].ProjectID != "p2" {
		t.Fatalf("过滤时 projects 应恰含该项目的补零行，got %+v", rep.Projects)
	}
	if rep.Projects[0].Measured.TotalTokens != 0 {
		t.Error("p2 区间内无用量应补零")
	}
}

func TestReportUnknownProject404(t *testing.T) {
	s, _ := reportEnv(t)
	_, err := s.Report(Query{ProjectID: "no-such"})
	if !errors.Is(err, ErrUnknownProject) {
		t.Errorf("不存在且无用量的项目应 ErrUnknownProject，got %v", err)
	}
	// 已删除但有用量 → 不 404。
	seedUsage(s, time.Date(2026, 12, 10, 10, 0, 0, 0, time.Local), "ghost", KindAnalysis, "m", Usage{PromptTokens: 5, TotalTokens: 5})
	if _, err := s.Report(Query{ProjectID: "ghost"}); err != nil {
		t.Errorf("已删除但有历史用量的项目应可见，got %v", err)
	}
}

func TestReportFromOmittedBackfills(t *testing.T) {
	s, _ := reportEnv(t)
	seedUsage(s, time.Date(2026, 11, 20, 10, 0, 0, 0, time.Local), "p1", KindAnalysis, "m", Usage{PromptTokens: 10, TotalTokens: 10})
	rep, err := s.Report(Query{To: "2026-12-10"})
	if err != nil {
		t.Fatalf("省略 from 应合法: %v", err)
	}
	if rep.From != "2026-11-20" {
		t.Errorf("from 应回填最早用量日 2026-11-20，got %s", rep.From)
	}
	if len(rep.Series) != 21 { // 11-20..12-10 每天一项
		t.Errorf("series 从回填起点到 to 每天一项，got %d", len(rep.Series))
	}
	// 没有任何用量时 from = to。
	s2, _ := reportEnv(t)
	rep2, err := s2.Report(Query{})
	if err != nil {
		t.Fatalf("空库查询应合法: %v", err)
	}
	if rep2.From != rep2.To || rep2.To != "2026-12-10" {
		t.Errorf("无用量时 from=to=今天（注入时钟 12-10），got from=%s to=%s", rep2.From, rep2.To)
	}
	if len(rep2.Series) != 1 {
		t.Errorf("无用量时 series 应恰一项（补零），got %d", len(rep2.Series))
	}
}

func TestReportBadRange(t *testing.T) {
	s, _ := reportEnv(t)
	cases := []Query{
		{From: "2026/12/01", To: "2026-12-10"},
		{From: "2026-12-11", To: "2026-12-10"},
		{From: "2026-12-11"},            // to 缺省今天 12-10 → from 晚于 to
		{From: "2026-13-01", To: "x"},    // 日期非法
	}
	for i, q := range cases {
		if _, err := s.Report(q); !errors.Is(err, ErrBadRange) {
			t.Errorf("case %d 应 ErrBadRange，got %v", i, err)
		}
	}
}

func TestReportRangeTooLarge(t *testing.T) {
	s, _ := reportEnv(t)
	// from+3659 天允许（相差 3659 < 3660）。
	if _, err := s.Report(Query{From: "2016-12-03", To: "2026-12-10"}); err != nil {
		t.Errorf("相差 3659 天应允许，got %v", err)
	}
	// from+3660 天拒绝。
	if _, err := s.Report(Query{From: "2016-12-02", To: "2026-12-10"}); !errors.Is(err, ErrRangeTooLarge) {
		t.Error("相差 3660 天应 ErrRangeTooLarge")
	}
	// from 省略不做此检查。
	seedUsage(s, time.Date(2010, 1, 1, 0, 0, 0, 0, time.Local), "p1", KindAnalysis, "m", Usage{PromptTokens: 1, TotalTokens: 1})
	if _, err := s.Report(Query{To: "2026-12-10"}); err != nil {
		t.Errorf("省略 from 的累计查询不因历史久远被拒绝，got %v", err)
	}
}

func TestReportBadBucket(t *testing.T) {
	s, _ := reportEnv(t)
	if _, err := s.Report(Query{Bucket: "week"}); !errors.Is(err, ErrBadBucket) {
		t.Errorf("非法分桶应 ErrBadBucket，got %v", err)
	}
	if _, err := s.Report(Query{Bucket: "month"}); err != nil {
		t.Errorf("month 桶应合法，got %v", err)
	}
}

func TestReportMonthBuckets(t *testing.T) {
	s, _ := reportEnv(t)
	seedUsage(s, time.Date(2026, 10, 5, 10, 0, 0, 0, time.Local), "p1", KindAnalysis, "m", Usage{PromptTokens: 10, TotalTokens: 10})
	seedUsage(s, time.Date(2026, 12, 10, 10, 0, 0, 0, time.Local), "p1", KindAnalysis, "m", Usage{PromptTokens: 20, TotalTokens: 20})
	rep, err := s.Report(Query{From: "2026-10-01", To: "2026-12-10", Bucket: "month"})
	if err != nil {
		t.Fatalf("month 桶查询失败: %v", err)
	}
	if len(rep.Series) != 3 {
		t.Fatalf("10/11/12 三个月桶不缺项，got %d", len(rep.Series))
	}
	if rep.Series[0].Bucket != "2026-10" || rep.Series[1].Bucket != "2026-11" || rep.Series[2].Bucket != "2026-12" {
		t.Errorf("month 标签应为 YYYY-MM 升序，got %+v", rep.Series)
	}
	if rep.Series[1].Measured.TotalTokens != 0 {
		t.Errorf("11 月空桶应补零，got %d", rep.Series[1].Measured.TotalTokens)
	}
	if rep.Series[0].Measured.TotalTokens != 10 || rep.Series[2].Measured.TotalTokens != 20 {
		t.Errorf("月桶计数错误: %+v", rep.Series)
	}
}

func TestReportCostPricedUnpricedSplit(t *testing.T) {
	s, _ := reportEnv(t)
	if _, err := s.SetPrices(PriceTable{Currency: "CNY", Prices: []PriceVersion{
		{Model: "glm-4.6", EffectiveFrom: "2026-12-01", Input: rawNum("2"), CachedInput: rawNum("0.4"), Output: rawNum("8")},
	}}); err != nil {
		t.Fatalf("配价失败: %v", err)
	}
	seedUsage(s, time.Date(2026, 12, 10, 10, 0, 0, 0, time.Local), "p1", KindAnalysis, "glm-4.6", Usage{PromptTokens: 40000, CachedTokens: 11000, CompletionTokens: 4400, TotalTokens: 44400})
	seedUsage(s, time.Date(2026, 12, 10, 11, 0, 0, 0, time.Local), "p1", KindAnalysis, "deepseek-chat", Usage{PromptTokens: 6000, CompletionTokens: 800, TotalTokens: 6800})
	seedUsage(s, time.Date(2026, 12, 10, 12, 0, 0, 0, time.Local), "p1", KindAnalysis, "glm-4.6", Usage{PromptTokens: 700, CompletionTokens: 300, TotalTokens: 1000, Estimated: true})

	rep, _ := s.Report(Query{From: "2026-12-10", To: "2026-12-10"})
	m := rep.Totals.Measured
	// glm-4.6 行已定价：(40000−11000)×2 + 11000×0.4 + 4400×8 = 29000×2+11000×0.4+4400×8
	// = 58000+4400+35200 = 97600 → 0.0976
	if m.Cost == nil || *m.Cost != 0.0976 {
		t.Errorf("实测已定价部分 cost=0.0976，got %v", m.Cost)
	}
	if m.UnpricedCalls != 1 || m.UnpricedTokens != 6800 {
		t.Errorf("deepseek-chat 整行未定价计入 unpriced，got %+v", m)
	}
	// 估算组恒不定价、不进 unpriced。
	e := rep.Totals.Estimated
	if e.Cost != nil || e.UnpricedCalls != 0 || e.UnpricedTokens != 0 {
		t.Errorf("估算组 cost 恒 null、unpriced 恒 0，got %+v", e)
	}
	if e.Calls != 1 || e.TotalTokens != 1000 {
		t.Errorf("估算组计数错误: %+v", e)
	}
	// unpriced_models 恰含 deepseek-chat。
	if len(rep.UnpricedModels) != 1 || rep.UnpricedModels[0].Model != "deepseek-chat" || rep.UnpricedModels[0].TotalTokens != 6800 {
		t.Errorf("unpriced_models 应恰含 deepseek-chat，got %+v", rep.UnpricedModels)
	}
	// 价格版本跨日适用：版本 12-01 生效，12-09 用量同价。
	seedUsage(s, time.Date(2026, 12, 9, 9, 0, 0, 0, time.Local), "p1", KindAnalysis, "glm-4.6", Usage{PromptTokens: 1000, TotalTokens: 1000, CompletionTokens: 0})
	rep2, _ := s.Report(Query{From: "2026-12-09", To: "2026-12-09"})
	if rep2.Totals.Measured.Cost == nil || *rep2.Totals.Measured.Cost != 0.002 {
		t.Errorf("12-09 的 1000 prompt 全按 input=2 计价 → 0.002，got %v", rep2.Totals.Measured.Cost)
	}
}

func TestReportCrossVersionDaysPriced(t *testing.T) {
	s, _ := reportEnv(t)
	if _, err := s.SetPrices(PriceTable{Currency: "CNY", Prices: []PriceVersion{
		{Model: "m", EffectiveFrom: "2026-12-01", Input: rawNum("2"), Output: rawNum("8")},
		{Model: "m", EffectiveFrom: "2026-12-10", Input: rawNum("4"), Output: rawNum("16")},
	}}); err != nil {
		t.Fatalf("配价失败: %v", err)
	}
	seedUsage(s, time.Date(2026, 12, 9, 9, 0, 0, 0, time.Local), "p1", KindAnalysis, "m", Usage{PromptTokens: 1000, TotalTokens: 1000})
	seedUsage(s, time.Date(2026, 12, 10, 9, 0, 0, 0, time.Local), "p1", KindAnalysis, "m", Usage{PromptTokens: 1000, TotalTokens: 1000})
	rep, _ := s.Report(Query{From: "2026-12-09", To: "2026-12-10"})
	if len(rep.Series) != 2 {
		t.Fatalf("series 应两项，got %d", len(rep.Series))
	}
	// 12-09 按第一版 2/1e6，12-10 按第二版 4/1e6。
	if c1 := rep.Series[0].Measured.Cost; c1 == nil || *c1 != 0.002 {
		t.Errorf("12-09 应按第一版计价 0.002，got %v", c1)
	}
	if c2 := rep.Series[1].Measured.Cost; c2 == nil || *c2 != 0.004 {
		t.Errorf("12-10 应按第二版计价 0.004，got %v", c2)
	}
}

func TestReportLastUsedAt(t *testing.T) {
	s, _ := reportEnv(t)
	seedUsage(s, time.Date(2026, 12, 9, 10, 0, 0, 0, time.Local), "p1", KindAnalysis, "m", Usage{PromptTokens: 1, TotalTokens: 1})
	seedUsage(s, time.Date(2026, 12, 10, 11, 30, 0, 0, time.Local), "p1", KindAnalysis, "m", Usage{PromptTokens: 1, TotalTokens: 1})
	rep, _ := s.Report(Query{From: "2026-12-09", To: "2026-12-10"})
	if rep.Projects[0].LastUsedAt == nil || *rep.Projects[0].LastUsedAt != "2026-12-10T11:30:00" {
		t.Errorf("last_used_at 应为区间内最后一次记账时刻，got %v", rep.Projects[0].LastUsedAt)
	}
}

func TestReportModelListOnlyWithUsage(t *testing.T) {
	s, _ := reportEnv(t)
	seedUsage(s, time.Date(2026, 12, 10, 10, 0, 0, 0, time.Local), "p1", KindAnalysis, "glm-4.6", Usage{PromptTokens: 10, TotalTokens: 10})
	seedUsage(s, time.Date(2026, 12, 10, 11, 0, 0, 0, time.Local), "p1", KindAnalysis, "deepseek-chat", Usage{PromptTokens: 5, TotalTokens: 5})
	rep, _ := s.Report(Query{From: "2026-12-10", To: "2026-12-10"})
	if len(rep.Models) != 2 {
		t.Fatalf("只列区间内有用量的模型，got %d", len(rep.Models))
	}
	// 排序：实测 token 降序。
	if rep.Models[0].Model != "glm-4.6" {
		t.Errorf("token 降序 glm-4.6 应第一，got %s", rep.Models[0].Model)
	}
}

func TestReportClampsFutureToWhenFromOmitted(t *testing.T) {
	// v1.7.21 评审修复：from 省略 + 远期 to 时，series 会从最早用量日枚举
	// 到 to——未来日期没有用量，枚举全是零桶，构成 OOM 面。from 省略时把
	// to 钳到今天（未来无用量，钳制不损失任何数据）。
	s, _ := reportEnv(t)
	seedUsage(s, time.Date(2026, 12, 8, 10, 0, 0, 0, time.Local), "p1", KindAnalysis, "m", Usage{PromptTokens: 1, TotalTokens: 1})
	rep, err := s.Report(Query{To: "2027-12-31"}) // 注入时钟的今天是 2026-12-10
	if err != nil {
		t.Fatalf("合法查询不应报错: %v", err)
	}
	if rep.To != "2026-12-10" {
		t.Errorf("from 省略时远期 to 应钳到今天，got %s", rep.To)
	}
	if len(rep.Series) != 3 { // 12-08..12-10
		t.Errorf("series 应从最早用量日到今天恰 3 桶，got %d", len(rep.Series))
	}
	// 显式 from 不钳（区间上限校验已约束跨度）。
	rep2, err := s.Report(Query{From: "2026-12-08", To: "2026-12-12"})
	if err != nil {
		t.Fatalf("显式区间不应报错: %v", err)
	}
	if rep2.To != "2026-12-12" || len(rep2.Series) != 5 {
		t.Errorf("显式 from 的 to 不应被钳制，got to=%s series=%d", rep2.To, len(rep2.Series))
	}
}
