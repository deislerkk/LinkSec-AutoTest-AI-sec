package tokenmeter

import (
	"errors"
	"strings"
	"testing"
)

// Task 1（模块骨架）：appendEntry 的校验与拒绝规则。
// 断言的是外部可观察行为：被拒条目不产生任何写入（Record 返回错误且 count 为 0）。

func TestAppendEntryRejectsMissingProject(t *testing.T) {
	s := newTestService()
	for _, pid := range []string{"", "   ", "\t\n"} {
		_, err := s.appendEntry(entryFor(Entry{ProjectID: pid}))
		if !errors.Is(err, ErrProjectRequired) {
			t.Errorf("appendEntry(projectID=%q) err = %v, want ErrProjectRequired", pid, err)
		}
	}
	if n := s.recordedCount(); n != 0 {
		t.Errorf("被拒条目不应写入任何记录，got %d", n)
	}
}

func TestAppendEntryTrimsProjectBeforeCheck(t *testing.T) {
	s := newTestService()
	id, err := s.appendEntry(entryFor(Entry{ProjectID: " p1 ", Kind: KindAnalysis}))
	if err != nil {
		t.Fatalf("裁剪后合法的项目应通过校验: %v", err)
	}
	if id == 0 {
		t.Error("校验通过应返回非零 id")
	}
	if s.lastEntry().ProjectID != "p1" {
		t.Errorf("项目 ID 应裁剪周围空白后落账，got %q", s.lastEntry().ProjectID)
	}
}

func TestAppendEntryRejectsBadKind(t *testing.T) {
	s := newTestService()
	for _, k := range []string{"", "chat", "analysis ", "ANALYSIS"} {
		_, err := s.appendEntry(entryFor(Entry{ProjectID: "p1", Kind: Kind(k)}))
		if !errors.Is(err, ErrBadKind) {
			t.Errorf("appendEntry(kind=%q) err = %v, want ErrBadKind", k, err)
		}
	}
	if n := s.recordedCount(); n != 0 {
		t.Errorf("未知用途不应写入任何记录，got %d", n)
	}
}

func TestKindValid(t *testing.T) {
	for _, k := range []Kind{KindAnalysis, KindChainAnalysis, KindOrchestration, KindCodeAudit} {
		if !k.Valid() {
			t.Errorf("Kind(%q).Valid() = false, want true", k)
		}
	}
	for _, k := range []Kind{"", "chat", "Analysis", "code-audit"} {
		if k.Valid() {
			t.Errorf("Kind(%q).Valid() = true, want false", k)
		}
	}
}

func TestAppendEntryRejectsNegativeUsage(t *testing.T) {
	s := newTestService()
	base := Usage{PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15}
	for i, u := range []Usage{
		{PromptTokens: -1},
		{CachedTokens: -2},
		{CacheWriteTokens: -3},
		{CompletionTokens: -4},
		{ReasoningTokens: -5},
		{TotalTokens: -6},
		base, // 对照：全非负通过
	} {
		_, err := s.appendEntry(entryFor(Entry{ProjectID: "p1", Kind: KindAnalysis, Usage: u}))
		if i < 6 {
			if !errors.Is(err, ErrNegativeUsage) {
				t.Errorf("负计数 %v 应拒绝（ErrNegativeUsage），got %v", u, err)
			}
		} else if err != nil {
			t.Errorf("全非负计数不应拒绝: %v", err)
		}
	}
	if n := s.recordedCount(); n != 1 {
		t.Errorf("六次拒绝+一次通过应恰留 1 条记录，got %d", n)
	}
}

func TestAppendEntryNormalizesActorAndModel(t *testing.T) {
	s := newTestService()
	if _, err := s.appendEntry(entryFor(Entry{ProjectID: "p1", Kind: KindAnalysis, Actor: "  ", Model: "  "})); err != nil {
		t.Fatalf("空白 actor/model 应规范化而非拒绝: %v", err)
	}
	e := s.lastEntry()
	if e.Actor != "anonymous" {
		t.Errorf("空白 actor 应落账为 anonymous，got %q", e.Actor)
	}
	if e.Model != "unknown" {
		t.Errorf("空白 model 应落账为 unknown，got %q", e.Model)
	}
}

func TestAppendEntryTruncatesTitleAtUTFTail(t *testing.T) {
	s := newTestService()
	// 100 个汉字 = 300 字节 > 200：截断必须落在合法 UTF-8 边界上。
	long := strings.Repeat("渗", 100)
	if _, err := s.appendEntry(entryFor(Entry{ProjectID: "p1", Kind: KindAnalysis, Title: long})); err != nil {
		t.Fatalf("长标题应截断而非拒绝: %v", err)
	}
	got := s.lastEntry().Title
	if len(got) > maxTitleBytes {
		t.Errorf("标题截断后应 ≤%d 字节，got %d", maxTitleBytes, len(got))
	}
	for _, r := range got {
		if r == 0xFFFD {
			t.Fatal("截断产生了烂字节（U+FFFD）")
		}
	}
}

func TestTruncateUTF8Boundary(t *testing.T) {
	if got := truncateUTF8("abc", 2); got != "ab" {
		t.Errorf("truncateUTF8(ascii) = %q", got)
	}
	// 5 字节放不下两个 3 字节汉字：退到合法边界，保留第一个。
	if got := truncateUTF8("渗透测试", 5); got != "渗" {
		t.Errorf("truncateUTF8(中文,5) = %q, want 渗", got)
	}
	if got := truncateUTF8("渗透测试", 6); got != "渗透" {
		t.Errorf("truncateUTF8(中文,6) = %q, want 渗透", got)
	}
	if got := truncateUTF8("渗透", 100); got != "渗透" {
		t.Errorf("truncateUTF8(短串) = %q", got)
	}
}

// --- 测试基建（Task 2 会替换为内存 Store；本任务用最小桩证明「拒绝=零写入」） ---

type testServiceEnv struct {
	svc     *Service
	entries []Entry
}

func newTestService() *testServiceEnv {
	env := &testServiceEnv{}
	env.svc = New(env, Options{})
	return env
}

// appendEntry 转发到被测 Service，测试统一经 env 调用。
func (e *testServiceEnv) appendEntry(en Entry) (int64, error) {
	return e.svc.appendEntry(en)
}

func (e *testServiceEnv) recordedCount() int { return len(e.entries) }
func (e *testServiceEnv) lastEntry() Entry {
	return e.entries[len(e.entries)-1]
}

func (e *testServiceEnv) RecordUsage(st StoredEntry) (int64, error) {
	e.entries = append(e.entries, st.Entry)
	return int64(len(e.entries)), nil
}

func (e *testServiceEnv) Rollups(from, to, projectID string) ([]RollupRow, error) {
	return nil, nil
}

func (e *testServiceEnv) QueryEntries(f EntryFilter) ([]StoredEntry, bool, error) {
	return nil, false, nil
}

func (e *testServiceEnv) EntryByID(id int64) (StoredEntry, bool, error) {
	return StoredEntry{}, false, nil
}

func (e *testServiceEnv) Retention() (int, string, error) {
	return len(e.entries), "", nil
}

func (e *testServiceEnv) LoadPrices() ([]byte, bool, error)  { return nil, false, nil }
func (e *testServiceEnv) SavePrices(raw []byte) error         { return nil }
func (e *testServiceEnv) LoadLegacy() (Legacy, bool, error)  { return Legacy{}, false, nil }
func (e *testServiceEnv) SaveLegacy(l Legacy) error           { return nil }
func (e *testServiceEnv) LegacySource() ([]LegacyRow, error)  { return nil, nil }
func (e *testServiceEnv) DeleteLegacySourceRow(id string) error { return nil }

func entryFor(e Entry) Entry {
	e.Usage.Estimated = false
	return e
}
