package tokenmeter

import (
	"errors"
	"testing"
	"time"
)

// Task 2（Store 接缝 + 记账与保留淘汰）：经注入时钟断言外部可观察行为——
// 明细条数、汇总行形状与保留淘汰。memStore 是真实被测实现（非 mock）。

// newMemService 注入时钟与内存 Store 的最小装配。
func newMemService(now func() time.Time, maxEntries int) (*Service, *memStore) {
	st := newMemStore(maxEntries)
	return New(st, Options{Now: now, MaxEntries: maxEntries}), st
}

func fixedClock(t time.Time) func() time.Time {
	return func() time.Time { return t }
}

func TestRecordAccumulatesRollupSameDay(t *testing.T) {
	day1 := time.Date(2026, 12, 10, 11, 0, 0, 0, time.Local)
	s, st := newMemService(fixedClock(day1), 0)
	s.Record(Entry{ProjectID: "p1", Kind: KindAnalysis, Actor: "admin", Model: "glm-4.6",
		Usage: Usage{PromptTokens: 100, CachedTokens: 20, CompletionTokens: 50, TotalTokens: 150}})
	s.Record(Entry{ProjectID: "p1", Kind: KindAnalysis, Actor: "admin", Model: "glm-4.6",
		Usage: Usage{PromptTokens: 30, CompletionTokens: 10, TotalTokens: 40}})

	rows, err := st.Rollups("2026-12-10", "2026-12-10", "")
	if err != nil || len(rows) != 1 {
		t.Fatalf("同日同维度两次记账应恰 1 行汇总，got %d rows, err=%v", len(rows), err)
	}
	r := rows[0]
	if r.Calls != 2 {
		t.Errorf("calls 应累加为 2，got %d", r.Calls)
	}
	if r.PromptTokens != 130 || r.CachedTokens != 20 || r.CompletionTokens != 60 || r.TotalTokens != 190 {
		t.Errorf("六项计数应逐项累加: %+v", r)
	}
	if r.Day != "2026-12-10" || r.ProjectID != "p1" || r.Kind != KindAnalysis || r.Model != "glm-4.6" || r.Estimated {
		t.Errorf("汇总行维度错误: %+v", r)
	}
	if n, _, _ := st.Retention(); n != 2 {
		t.Errorf("应保留 2 条明细，got %d", n)
	}
}

func TestRecordSeparatesMeasuredAndEstimatedRows(t *testing.T) {
	day := time.Date(2026, 12, 10, 11, 0, 0, 0, time.Local)
	s, st := newMemService(fixedClock(day), 0)
	s.Record(Entry{ProjectID: "p1", Kind: KindAnalysis, Model: "m",
		Usage: Usage{PromptTokens: 10, TotalTokens: 10, Estimated: true}})
	s.Record(Entry{ProjectID: "p1", Kind: KindAnalysis, Model: "m",
		Usage: Usage{PromptTokens: 5, TotalTokens: 5}})

	rows, _ := st.Rollups("2026-12-10", "2026-12-10", "")
	if len(rows) != 2 {
		t.Fatalf("实测与估算应落不同汇总行，got %d", len(rows))
	}
	var measured, estimated int
	for _, r := range rows {
		if r.Estimated {
			estimated = r.Calls
		} else {
			measured = r.Calls
		}
	}
	if measured != 1 || estimated != 1 {
		t.Errorf("两行应各 calls=1，got measured=%d estimated=%d", measured, estimated)
	}
}

func TestRecordSplitsDaysAcrossMidnight(t *testing.T) {
	beforeMid := time.Date(2026, 12, 10, 23, 59, 0, 0, time.Local)
	afterMid := time.Date(2026, 12, 11, 0, 1, 0, 0, time.Local)
	current := beforeMid
	s, st := newMemService(func() time.Time { return current }, 0)

	s.Record(Entry{ProjectID: "p1", Kind: KindAnalysis, Model: "m", Usage: Usage{PromptTokens: 1, TotalTokens: 1}})
	current = afterMid
	s.Record(Entry{ProjectID: "p1", Kind: KindAnalysis, Model: "m", Usage: Usage{PromptTokens: 2, TotalTokens: 2}})

	rows, _ := st.Rollups("2026-12-10", "2026-12-11", "")
	if len(rows) != 2 {
		t.Fatalf("跨夜两次记账应落 2 行（两个 day），got %d", len(rows))
	}
	for _, r := range rows {
		switch r.Day {
		case "2026-12-10":
			if r.PromptTokens != 1 {
				t.Errorf("12-10 行 token 错误: %+v", r)
			}
		case "2026-12-11":
			if r.PromptTokens != 2 {
				t.Errorf("12-11 行 token 错误: %+v", r)
			}
		default:
			t.Errorf("意外的 day: %q", r.Day)
		}
	}
}

func TestRetentionEvictsOldestKeepsRollups(t *testing.T) {
	current := time.Date(2026, 12, 10, 10, 0, 0, 0, time.Local)
	s, st := newMemService(func() time.Time { return current }, 3)
	for i, tok := range []int{1, 2, 3, 4} {
		current = current.Add(time.Duration(i) * time.Minute)
		s.Record(Entry{ProjectID: "p1", Kind: KindAnalysis, Model: "m",
			Usage: Usage{PromptTokens: tok, TotalTokens: tok}})
	}
	if n, _, _ := st.Retention(); n != 3 {
		t.Errorf("MaxEntries=3 注 4 条后应保留 3 条，got %d", n)
	}
	rows, _ := st.Rollups("2026-12-10", "2026-12-10", "")
	var total int
	for _, r := range rows {
		total += r.PromptTokens
	}
	if total != 10 {
		t.Errorf("明细被淘汰后汇总总量应不变（1+2+3+4=10），got %d", total)
	}
	// 被淘汰的最早一条（token=1）从明细里消失。
	page, _, _ := st.QueryEntries(EntryFilter{Limit: 10})
	if len(page) != 3 || page[0].Usage.PromptTokens != 4 {
		t.Fatalf("明细应从新到旧且最早被淘汰，got %d 条", len(page))
	}
	for _, e := range page {
		if e.Usage.PromptTokens == 1 {
			t.Error("最早一条（token=1）应已被淘汰")
		}
	}
}

func TestRecordRejectsInvalidWithoutWrite(t *testing.T) {
	day := time.Date(2026, 12, 10, 11, 0, 0, 0, time.Local)
	s, st := newMemService(fixedClock(day), 0)
	s.Record(Entry{ProjectID: "  ", Kind: KindAnalysis})              // project_required
	s.Record(Entry{ProjectID: "p1", Kind: "bogus"})                  // bad_kind
	s.Record(Entry{ProjectID: "p1", Kind: KindAnalysis,
		Usage: Usage{PromptTokens: -1}}) // negative
	if n, _, _ := st.Retention(); n != 0 {
		t.Errorf("被拒条目不应写任何明细，got %d", n)
	}
	if rows, _ := st.Rollups("2026-12-01", "2026-12-31", ""); len(rows) != 0 {
		t.Errorf("被拒条目不应累加任何汇总，got %d 行", len(rows))
	}
}

func TestAppendEntryReturnsGeneratedID(t *testing.T) {
	day := time.Date(2026, 12, 10, 11, 0, 0, 0, time.Local)
	s, st := newMemService(fixedClock(day), 0)
	id1, err := s.appendEntry(Entry{ProjectID: "p1", Kind: KindAnalysis, Model: "m"})
	id2, err2 := s.appendEntry(Entry{ProjectID: "p1", Kind: KindAnalysis, Model: "m"})
	if err != nil || err2 != nil {
		t.Fatalf("合法条目不应报错: %v / %v", err, err2)
	}
	if id1 == 0 || id2 <= id1 {
		t.Errorf("id 应递增：id1=%d id2=%d", id1, id2)
	}
	got, ok, _ := st.EntryByID(id2)
	if !ok || got.ID != id2 {
		t.Errorf("EntryByID(%d) 应命中刚写入的明细", id2)
	}
}

func TestMemStoreEntryFilterProject(t *testing.T) {
	// QueryEntries 的项目过滤（为 Task 5 的游标分页打底）。
	day := time.Date(2026, 12, 10, 11, 0, 0, 0, time.Local)
	s, st := newMemService(fixedClock(day), 0)
	s.Record(Entry{ProjectID: "p1", Kind: KindAnalysis, Model: "m", Usage: Usage{TotalTokens: 1}})
	s.Record(Entry{ProjectID: "p2", Kind: KindAnalysis, Model: "m", Usage: Usage{TotalTokens: 2}})
	page, _, _ := st.QueryEntries(EntryFilter{ProjectID: "p1", Limit: 10})
	if len(page) != 1 || page[0].ProjectID != "p1" {
		t.Fatalf("项目过滤应恰返回 p1 的 1 条，got %d", len(page))
	}
	if !errors.Is(nil, nil) {
		t.Fatal("unreachable")
	}
}
