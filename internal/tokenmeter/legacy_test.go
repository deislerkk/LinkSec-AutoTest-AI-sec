package tokenmeter

import (
	"testing"
)

// Task 6（历史未归属迁移）：升级前台账逐条折成合计、两步落盘语义、
// 幂等、calls 缺失/0 按 1 计、坏记录跳过保留。

func TestLegacyEmptyWithoutSource(t *testing.T) {
	st := newMemStore(0)
	s := New(st, Options{})
	rep, err := s.Report(Query{})
	if err != nil {
		t.Fatalf("空库查询失败: %v", err)
	}
	if rep.Legacy != (Legacy{}) {
		t.Errorf("没有旧记录时 legacy 各项为 0，got %+v", rep.Legacy)
	}
}

func TestLegacyMigrateFoldsAndClears(t *testing.T) {
	st := newMemStore(0)
	st.seedLegacySource([]LegacyRow{
		{ID: "a", Calls: 2, PromptTokens: 100, CompletionTokens: 20, TotalTokens: 120},
		{ID: "b", Calls: 1, PromptTokens: 50, CompletionTokens: 10, TotalTokens: 60},
		{ID: "c", Calls: 0, PromptTokens: 30, CompletionTokens: 5, TotalTokens: 35}, // calls 0 按 1 计
	})
	s := New(st, Options{})
	rep, _ := s.Report(Query{})
	want := Legacy{Calls: 4, PromptTokens: 180, CompletionTokens: 35, TotalTokens: 215}
	if rep.Legacy != want {
		t.Errorf("迁移合计错误：want %+v got %+v", want, rep.Legacy)
	}
	// 源记录被清空。
	src, _ := st.LegacySource()
	if len(src) != 0 {
		t.Errorf("迁移后源记录应清空，剩 %d", len(src))
	}
	// 合计已持久化（可读回）。
	l, ok, _ := st.LoadLegacy()
	if !ok || l != want {
		t.Errorf("合计应已落盘可读回：ok=%v got %+v", ok, l)
	}
	// legacy 不受查询区间影响（不带项目过滤：不存在的项目且无用量会 404，
	// 与 legacy 无关——这里只验证区间语义）。
	rep2, _ := s.Report(Query{From: "2030-01-01", To: "2030-01-02"})
	if rep2.Legacy != want {
		t.Errorf("legacy 不受区间影响，got %+v", rep2.Legacy)
	}
}

func TestLegacyMigrateIdempotent(t *testing.T) {
	st := newMemStore(0)
	st.seedLegacySource([]LegacyRow{
		{ID: "a", Calls: 1, PromptTokens: 10, CompletionTokens: 2, TotalTokens: 12},
	})
	s1 := New(st, Options{})
	first, _ := s1.Report(Query{})
	// 第二次装配：没有可迁移的记录，合计不变。
	s2 := New(st, Options{})
	second, _ := s2.Report(Query{})
	if first.Legacy != second.Legacy {
		t.Errorf("重复启动应幂等：first=%+v second=%+v", first.Legacy, second.Legacy)
	}
	// 新台账不会被当成旧记录（seed 直接经 Record 写入的是新单元）。
	s1.Record(Entry{ProjectID: "p1", Kind: KindAnalysis, Model: "m", Usage: Usage{PromptTokens: 5, TotalTokens: 5}})
	s3 := New(st, Options{})
	third, _ := s3.Report(Query{})
	if third.Legacy != second.Legacy {
		t.Errorf("新台账明细不应进 legacy：want %+v got %+v", second.Legacy, third.Legacy)
	}
}

func TestLegacyPersistedTotalReloaded(t *testing.T) {
	st := newMemStore(0)
	st.SaveLegacy(Legacy{Calls: 7, PromptTokens: 700, CompletionTokens: 70, TotalTokens: 770})
	s := New(st, Options{}) // 无源记录：装载持久化合计
	rep, _ := s.Report(Query{})
	if rep.Legacy.Calls != 7 || rep.Legacy.TotalTokens != 770 {
		t.Errorf("持久化的合计应被装载，got %+v", rep.Legacy)
	}
}

// 崩溃注入：SaveLegacy 在第 n 次失败。
type crashStore struct {
	*memStore
	failSaveLegacyAfter int // 前 n 次成功，第 n+1 次起失败
	saves               int
	deletedRows         []string
}

func (c *crashStore) SaveLegacy(l Legacy) error {
	c.saves++
	if c.saves > c.failSaveLegacyAfter {
		return errCrashInjected
	}
	return c.memStore.SaveLegacy(l)
}

func (c *crashStore) DeleteLegacySourceRow(id string) error {
	c.deletedRows = append(c.deletedRows, id)
	return c.memStore.DeleteLegacySourceRow(id)
}

var errCrashInjected = &crashError{}

type crashError struct{}

func (*crashError) Error() string { return "崩溃注入：落盘失败" }

func TestLegacyCrashBetweenStepsAtMostOneRecount(t *testing.T) {
	// 合计在第 1 次落盘后失败：源记录全部保留（第一条已折+已删或未动），
	// 重启后最多把「最后一条已折但未删」的记录重计一次，绝不丢。
	st := newMemStore(0)
	st.seedLegacySource([]LegacyRow{
		{ID: "a", Calls: 1, PromptTokens: 10, CompletionTokens: 1, TotalTokens: 11},
		{ID: "b", Calls: 1, PromptTokens: 20, CompletionTokens: 2, TotalTokens: 22},
		{ID: "c", Calls: 1, PromptTokens: 30, CompletionTokens: 3, TotalTokens: 33},
	})
	cs := &crashStore{memStore: st, failSaveLegacyAfter: 2} // a、b 落盘成功，c 失败
	s := New(cs, Options{})                                 // 迁移中断
	_ = s
	// 中断后状态：a、b 已折并删除；c 未折、保留。已持久化合计 = a+b。
	l, _, _ := st.LoadLegacy()
	if l.Calls != 2 || l.TotalTokens != 33 {
		t.Errorf("中断时合计应含 a+b（2 calls/33 tokens），got %+v", l)
	}
	rest, _ := st.LegacySource()
	if len(rest) != 1 || rest[0].ID != "c" {
		t.Errorf("c 应保留待下次迁移，got %+v", rest)
	}
	// 重启：不注入失败，折叠继续，总量 = a+b+c。
	s2 := New(st, Options{})
	rep, _ := s2.Report(Query{})
	want := Legacy{Calls: 3, PromptTokens: 60, CompletionTokens: 6, TotalTokens: 66}
	if rep.Legacy != want {
		t.Errorf("重启后合计应为全量 %+v，got %+v", want, rep.Legacy)
	}
}

func TestLegacyCrashAfterSaveBeforeDelete(t *testing.T) {
	// 合计落盘成功、删除失败：下次启动该条重计一次（界：最多重计一条）。
	st := newMemStore(0)
	st.seedLegacySource([]LegacyRow{
		{ID: "a", Calls: 1, PromptTokens: 10, CompletionTokens: 1, TotalTokens: 11},
	})
	s := New(st, Options{})
	rep, _ := s.Report(Query{})
	if rep.Legacy.Calls != 1 || rep.Legacy.TotalTokens != 11 {
		t.Fatalf("首次迁移应完成折叠，got %+v", rep.Legacy)
	}
	// 人为把源记录复活（模拟删除落盘失败的持久层状态）。
	st.seedLegacySource([]LegacyRow{{ID: "a", Calls: 1, PromptTokens: 10, CompletionTokens: 1, TotalTokens: 11}})
	s2 := New(st, Options{})
	rep2, _ := s2.Report(Query{})
	// 重计一次：2 calls / 22 tokens——界允许重计，不允许丢。
	if rep2.Legacy.Calls != 2 || rep2.Legacy.TotalTokens != 22 {
		t.Errorf("复活记录重计一次（2/22），got %+v", rep2.Legacy)
	}
}

func TestLegacyBadRowsSkippedAndKept(t *testing.T) {
	// 坏数字（负数）的旧记录跳过、保留原样，好记录正常折叠。
	st := newMemStore(0)
	st.seedLegacySource([]LegacyRow{
		{ID: "good", Calls: 1, PromptTokens: 10, CompletionTokens: 1, TotalTokens: 11},
	})
	// 直接在存储里造一条负数记录（memStore 无负数路径，用自定义包装注入）。
	bad := &badRowStore{memStore: st}
	bad.injectBad("bad-neg", LegacyRow{ID: "bad-neg", Calls: -1, PromptTokens: 5, CompletionTokens: 1, TotalTokens: 6})
	s := New(bad, Options{})
	rep, _ := s.Report(Query{})
	if rep.Legacy.Calls != 1 || rep.Legacy.TotalTokens != 11 {
		t.Errorf("坏记录应跳过，合计只含好记录，got %+v", rep.Legacy)
	}
	src, _ := bad.LegacySource()
	if len(src) != 1 || src[0].ID != "bad-neg" {
		t.Errorf("坏记录应保留待下次启动，got %+v", src)
	}
}

// badRowStore 在 memStore 上注入一条坏记录（负 calls），其余委托。
type badRowStore struct {
	*memStore
	extra []LegacyRow
}

func (b *badRowStore) injectBad(id string, row LegacyRow) { b.extra = append(b.extra, row) }

func (b *badRowStore) LegacySource() ([]LegacyRow, error) {
	rows, err := b.memStore.LegacySource()
	return append(append([]LegacyRow{}, b.extra...), rows...), err
}

func (b *badRowStore) DeleteLegacySourceRow(id string) error {
	for i, r := range b.extra {
		if r.ID == id {
			b.extra = append(b.extra[:i], b.extra[i+1:]...)
			return nil
		}
	}
	return b.memStore.DeleteLegacySourceRow(id)
}
