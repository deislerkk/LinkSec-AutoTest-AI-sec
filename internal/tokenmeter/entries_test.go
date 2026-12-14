package tokenmeter

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// Task 5（明细下钻 Entries）：过滤精确匹配、limit 边界、游标翻页、
// bad_cursor（含已淘汰 id）、保留信息全局性、按当天单价派生 cost。

func entriesEnv(t *testing.T) (*Service, *memStore) {
	t.Helper()
	st := newMemStore(0)
	s := New(st, Options{Now: fixedClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.Local))})
	return s, st
}

func seedEntries(t *testing.T, s *Service) {
	t.Helper()
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.Local)
	for i := 0; i < 5; i++ {
		day := base.Add(time.Duration(i) * time.Hour)
		s.Record(Entry{ProjectID: "p1", Kind: KindAnalysis, Actor: "admin", RunID: "r1",
			Model: "glm-4.6", Title: "对话分析", Usage: Usage{PromptTokens: 100 + i, TotalTokens: 100 + i}})
		_ = day
		s.opts.Now = fixedClock(day)
	}
}

func TestEntriesDefaultsNewestFirst(t *testing.T) {
	s, _ := entriesEnv(t)
	seedEntries(t, s)
	page, err := s.Entries(EntryQuery{})
	if err != nil {
		t.Fatalf("零值查询应合法: %v", err)
	}
	if len(page.Entries) != 5 {
		t.Fatalf("应 5 条，got %d", len(page.Entries))
	}
	for i := 1; i < len(page.Entries); i++ {
		if page.Entries[i-1].ID < page.Entries[i].ID {
			t.Error("明细应最新在前（id 降序）")
		}
	}
	if page.NextBefore != nil {
		t.Error("没有更多页时 next_before 应为 null")
	}
	if page.Retained != 5 {
		t.Errorf("retained 应为 5，got %d", page.Retained)
	}
	if page.RetainedSince == nil {
		t.Error("有明细时 retained_since 应非 null")
	}
	// 契约字段名：序列化后的键集合与契约一致。
	e := page.Entries[0]
	b, _ := json.Marshal(e)
	var m map[string]interface{}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("明细应可序列化: %v", err)
	}
	for _, key := range []string{"id", "created_at", "project_id", "kind", "actor", "run_id", "title", "model",
		"prompt_tokens", "cached_tokens", "cache_write_tokens", "completion_tokens", "reasoning_tokens",
		"total_tokens", "estimated", "cost"} {
		if _, ok := m[key]; !ok {
			t.Errorf("输出条目应含契约字段 %s", key)
		}
	}
	if e.Estimated != false || e.Cost != nil {
		// 未配价 → cost null（形状检查在 jsonKey 已做，这里验证值语义）。
		t.Errorf("未配价明细 cost 应为 null，got %v", e.Cost)
	}
}

func TestEntriesFilterExactMatchAfterTrim(t *testing.T) {
	s, _ := entriesEnv(t)
	seedEntries(t, s)
	page, err := s.Entries(EntryQuery{ProjectID: " p1 "}) // 带空白裁剪后匹配
	if err != nil {
		t.Fatalf("带空白过滤应合法: %v", err)
	}
	if len(page.Entries) != 5 {
		t.Errorf("裁剪后 p1 应命中 5 条，got %d", len(page.Entries))
	}
	if _, err := s.Entries(EntryQuery{Model: " glm"}); err != nil {
		t.Fatalf("模型过滤应合法: %v", err)
	}
	// 精确匹配：不存在的前缀不命中（空页而非报错）。
	page2, _ := s.Entries(EntryQuery{Model: "glm"})
	if len(page2.Entries) != 0 {
		t.Errorf("精确匹配：glm ≠ glm-4.6 应零命中，got %d", len(page2.Entries))
	}
	// kind 过滤命中。
	page3, _ := s.Entries(EntryQuery{Kind: "analysis"})
	if len(page3.Entries) != 5 {
		t.Errorf("kind=analysis 应命中 5 条，got %d", len(page3.Entries))
	}
	// actor 过滤命中。
	page4, _ := s.Entries(EntryQuery{Actor: "admin"})
	if len(page4.Entries) != 5 {
		t.Errorf("actor=admin 应命中 5 条，got %d", len(page4.Entries))
	}
}

func TestEntriesBadQuery(t *testing.T) {
	s, _ := entriesEnv(t)
	seedEntries(t, s)
	// 未知 kind。
	if _, err := s.Entries(EntryQuery{Kind: "chat"}); !errors.Is(err, ErrBadQuery) {
		t.Errorf("未知 kind 应 ErrBadQuery，got %v", err)
	}
	// 显式 limit 0：EntryQuery.Limit=0 表示「未指定」——HTTP 层用负数表达
	// 显式 0 的场景不可达（handler 在解析时直接拒），模块语义只覆盖 1..200。
	if _, err := s.Entries(EntryQuery{Limit: -1}); !errors.Is(err, ErrBadQuery) {
		t.Errorf("负 limit 应 ErrBadQuery，got %v", err)
	}
	if _, err := s.Entries(EntryQuery{Limit: MaxPageSize + 1}); !errors.Is(err, ErrBadQuery) {
		t.Errorf("limit>200 应 ErrBadQuery，got %v", err)
	}
	// 日期非法。
	if _, err := s.Entries(EntryQuery{From: "2026/12/01"}); !errors.Is(err, ErrBadRange) {
		t.Errorf("非法日期应 ErrBadRange，got %v", err)
	}
	if _, err := s.Entries(EntryQuery{From: "2026-12-10", To: "2026-12-09"}); !errors.Is(err, ErrBadRange) {
		t.Errorf("from>to 应 ErrBadRange，got %v", err)
	}
}

func TestEntriesCursorPaging(t *testing.T) {
	s, _ := entriesEnv(t)
	seedEntries(t, s)
	page1, err := s.Entries(EntryQuery{Limit: 2})
	if err != nil {
		t.Fatalf("翻页失败: %v", err)
	}
	if len(page1.Entries) != 2 || page1.NextBefore == nil {
		t.Fatalf("第一页应 2 条且带游标，got len=%d next=%v", len(page1.Entries), page1.NextBefore)
	}
	page2, err := s.Entries(EntryQuery{Limit: 2, Before: *page1.NextBefore})
	if err != nil {
		t.Fatalf("第二页失败: %v", err)
	}
	if len(page2.Entries) != 2 {
		t.Fatalf("第二页应 2 条，got %d", len(page2.Entries))
	}
	// 页间不重叠、连续递减。
	if page2.Entries[0].ID >= page1.Entries[1].ID {
		t.Error("第二页应严格早于第一页末条")
	}
	page3, err := s.Entries(EntryQuery{Limit: 2, Before: *page2.NextBefore})
	if err != nil {
		t.Fatalf("第三页失败: %v", err)
	}
	if len(page3.Entries) != 1 || page3.NextBefore != nil {
		t.Fatalf("第三页应 1 条且无下一页，got len=%d next=%v", len(page3.Entries), page3.NextBefore)
	}
	// before 传数值字符串。
	if _, err := s.Entries(EntryQuery{Before: page1.Entries[0].ID, Limit: 1}); err != nil {
		t.Errorf("以最新条 id 作游标应合法: %v", err)
	}
}

func TestEntriesBadCursor(t *testing.T) {
	s, _ := entriesEnv(t)
	seedEntries(t, s)
	// 从未存在。
	if _, err := s.Entries(EntryQuery{Before: "999999"}); !errors.Is(err, ErrBadCursor) {
		t.Errorf("不存在的游标应 ErrBadCursor，got %v", err)
	}
	// 非数字游标。
	if _, err := s.Entries(EntryQuery{Before: "abc"}); !errors.Is(err, ErrBadCursor) {
		t.Errorf("非数字游标应 ErrBadCursor，got %v", err)
	}
	// 已淘汰的 id 也是坏游标。
	st := newMemStore(2) // 只留 2 条
	s2 := New(st, Options{Now: fixedClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.Local))})
	for i := 0; i < 3; i++ {
		s2.Record(Entry{ProjectID: "p1", Kind: KindAnalysis, Actor: "admin", Model: "m",
			Usage: Usage{PromptTokens: i + 1, TotalTokens: i + 1}})
	}
	all, _, _ := st.QueryEntries(EntryFilter{Limit: 10})
	var evictedID string
	for _, e := range all {
		if e.Usage.PromptTokens == 1 { // 最早一条已被淘汰
			t.Fatal("断言前提失败：最早条仍保留")
		}
	}
	// 直接查库里是否还有 id=1。
	if _, ok, _ := st.EntryByID(1); ok {
		t.Fatal("前提失败：id=1 应已淘汰")
	}
	evictedID = "1"
	if _, err := s2.Entries(EntryQuery{Before: evictedID}); !errors.Is(err, ErrBadCursor) {
		t.Errorf("已淘汰游标 %s 应 ErrBadCursor，got %v", evictedID, err)
	}
	// retained 反映淘汰后的全局数（不随过滤变化）。
	page, _ := s2.Entries(EntryQuery{})
	if page.Retained != 2 {
		t.Errorf("retained 应为淘汰后的 2，got %d", page.Retained)
	}
	if page.RetainedSince == nil {
		t.Error("retained_since 应非 null")
	}
}

func TestEntriesEmptyStore(t *testing.T) {
	s, _ := entriesEnv(t)
	page, err := s.Entries(EntryQuery{})
	if err != nil {
		t.Fatalf("空库应合法: %v", err)
	}
	if len(page.Entries) != 0 || page.Retained != 0 || page.RetainedSince != nil || page.NextBefore != nil {
		t.Errorf("空库形状错误: %+v", page)
	}
}

func TestEntriesCostPerDayPricing(t *testing.T) {
	s, _ := entriesEnv(t)
	if _, err := s.SetPrices(PriceTable{Currency: "CNY", Prices: []PriceVersion{
		{Model: "m", EffectiveFrom: "2026-12-10", Input: rawNum("2"), Output: rawNum("8")},
	}}); err != nil {
		t.Fatalf("配价失败: %v", err)
	}
	s.Record(Entry{ProjectID: "p1", Kind: KindAnalysis, Actor: "admin", Model: "m",
		Usage: Usage{PromptTokens: 1000, TotalTokens: 1000}})
	s.Record(Entry{ProjectID: "p1", Kind: KindAnalysis, Actor: "admin", Model: "other",
		Usage: Usage{PromptTokens: 500, TotalTokens: 500}})
	s.Record(Entry{ProjectID: "p1", Kind: KindAnalysis, Actor: "admin", Model: "m",
		Usage: Usage{PromptTokens: 100, TotalTokens: 100, Estimated: true}})
	page, _ := s.Entries(EntryQuery{})
	if len(page.Entries) != 3 {
		t.Fatalf("应 3 条，got %d", len(page.Entries))
	}
	for _, e := range page.Entries {
		switch {
		case e.Model == "m" && !e.Estimated:
			if e.Cost == nil || *e.Cost != 0.002 {
				t.Errorf("m 实测 1000×2/1e6=0.002，got %v", e.Cost)
			}
		case e.Model == "other":
			if e.Cost != nil {
				t.Errorf("未配价 cost 应 null，got %v", e.Cost)
			}
		default: // m 估算
			if e.Estimated && e.Cost != nil {
				t.Errorf("估算明细不定价，got %v", e.Cost)
			}
		}
	}
}

func TestEntriesDateFilter(t *testing.T) {
	s, _ := entriesEnv(t)
	day1 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.Local)
	day2 := time.Date(2026, 12, 10, 10, 0, 0, 0, time.Local)
	s.opts.Now = fixedClock(day1)
	s.Record(Entry{ProjectID: "p1", Kind: KindAnalysis, Actor: "a", Model: "m", Usage: Usage{PromptTokens: 1, TotalTokens: 1}})
	s.opts.Now = fixedClock(day2)
	s.Record(Entry{ProjectID: "p1", Kind: KindAnalysis, Actor: "a", Model: "m", Usage: Usage{PromptTokens: 2, TotalTokens: 2}})
	page, _ := s.Entries(EntryQuery{From: "2026-12-10", To: "2026-12-10"})
	if len(page.Entries) != 1 || page.Entries[0].PromptTokens != 2 {
		t.Fatalf("日期过滤应恰命中 12-10 的 1 条，got %d", len(page.Entries))
	}
	page2, _ := s.Entries(EntryQuery{To: "2026-12-09"})
	if len(page2.Entries) != 1 || page2.Entries[0].PromptTokens != 1 {
		t.Fatalf("单端过滤应命中 12-09 的 1 条，got %d", len(page2.Entries))
	}
}
