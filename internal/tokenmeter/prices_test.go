package tokenmeter

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// Task 3（价格表）：整体校验的原子性、字面量校验、版本适用与金额公式。
// 价格表持久化经 Store 的 raw JSON 接缝；SetPrices 成功后 Prices() 可读回。

func newPriceService() (*Service, *memStore) {
	st := newMemStore(0)
	return New(st, Options{Now: fixedClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.Local))}), st
}

func rawNum(v string) json.RawMessage { return json.RawMessage(v) }

func validTable() PriceTable {
	return PriceTable{Currency: "CNY", Prices: []PriceVersion{
		{Model: "glm-4.6", EffectiveFrom: "2026-12-01", Input: rawNum("2"), CachedInput: rawNum("0.4"), Output: rawNum("8")},
	}}
}

func TestInitialPricesAreEmptyCNY(t *testing.T) {
	s, _ := newPriceService()
	got := s.Prices()
	if got.Currency != DefaultCurrency || len(got.Prices) != 0 || got.UpdatedAt != nil {
		t.Errorf("从未设置过的价格表应为 CNY/空列表/updated_at null，got %+v", got)
	}
	// 空表序列化成确定的形状（prices 为 [] 而非 null）。
	b, _ := json.Marshal(got)
	if string(b) != `{"currency":"CNY","prices":[],"updated_at":null}` {
		t.Errorf("空表 JSON 形状错误: %s", b)
	}
}

func TestSetPricesValidatesAndSaves(t *testing.T) {
	s, _ := newPriceService()
	saved, err := s.SetPrices(validTable())
	if err != nil {
		t.Fatalf("合法价格表不应报错: %v", err)
	}
	if saved.UpdatedAt == nil || *saved.UpdatedAt != "2026-12-10T12:00:00" {
		t.Errorf("updated_at 应由注入时钟盖章，got %v", saved.UpdatedAt)
	}
	if len(saved.Prices) != 1 || saved.Prices[0].Model != "glm-4.6" {
		t.Errorf("保存后的表形状错误: %+v", saved)
	}
	// 持久化后可读回。
	if raw, ok, _ := newPriceServiceStoreReadback(t); !ok || len(raw) == 0 {
		t.Error("SetPrices 应落盘 raw JSON")
	}
}

// 从同一 Store 重新装配的服务应能装载持久化的价格表。
func newPriceServiceStoreReadback(t *testing.T) ([]byte, bool, error) {
	s, st := newPriceService()
	if _, err := s.SetPrices(validTable()); err != nil {
		t.Fatalf("保存失败: %v", err)
	}
	raw, ok, err := st.LoadPrices()
	return raw, ok, err
}

func TestSetPricesAtomicRejection(t *testing.T) {
	s, _ := newPriceService()
	// 第二项非法：整份不生效。
	bad := validTable()
	bad.Prices = append(bad.Prices, PriceVersion{Model: "m2", EffectiveFrom: "2026-12-02",
		Input: rawNum(`"2"`), Output: rawNum("8")}) // 字符串字面量
	if _, err := s.SetPrices(bad); !errors.Is(err, ErrInvalidPrices) {
		t.Fatalf("含字符串单价的表应整份拒绝，got %v", err)
	}
	if got := s.Prices(); len(got.Prices) != 0 {
		t.Errorf("被拒的替换不应生效，got %+v", got)
	}
}

func TestSetPricesValidationMatrix(t *testing.T) {
	cases := []struct {
		name string
		tbl  func() PriceTable
	}{
		{"币种小写", func() PriceTable { x := validTable(); x.Currency = "cny"; return x }},
		{"币种两位", func() PriceTable { x := validTable(); x.Currency = "CN"; return x }},
		{"币种含数字", func() PriceTable { x := validTable(); x.Currency = "C4Y"; return x }},
		{"模型名空", func() PriceTable {
			x := validTable(); x.Prices[0].Model = ""; return x
		}},
		{"模型名超200字节", func() PriceTable {
			x := validTable()
			x.Prices[0].Model = strings.Repeat("m", 201)
			return x
		}},
		{"日期非法", func() PriceTable {
			x := validTable(); x.Prices[0].EffectiveFrom = "2026/12/01"; return x
		}},
		{"键重复", func() PriceTable {
			x := validTable()
			x.Prices = append(x.Prices, x.Prices[0])
			return x
		}},
		{"字符串单价", func() PriceTable {
			x := validTable(); x.Prices[0].Input = rawNum(`"2"`); return x
		}},
		{"布尔单价", func() PriceTable {
			x := validTable(); x.Prices[0].Output = rawNum(`true`); return x
		}},
		{"null单价", func() PriceTable {
			x := validTable(); x.Prices[0].Input = rawNum(`null`); return x
		}},
		{"显式 cached_input null", func() PriceTable {
			x := validTable(); x.Prices[0].CachedInput = rawNum(`null`); return x
		}},
		{"7位小数", func() PriceTable {
			x := validTable(); x.Prices[0].Input = rawNum(`0.0000001`); return x
		}},
		{"负单价", func() PriceTable {
			x := validTable(); x.Prices[0].Input = rawNum(`-0.1`); return x
		}},
		{"超上限单价", func() PriceTable {
			x := validTable(); x.Prices[0].Input = rawNum(`1000001`); return x
		}},
	}
	for _, tc := range cases {
		s, _ := newPriceService()
		if _, err := s.SetPrices(tc.tbl()); !errors.Is(err, ErrInvalidPrices) {
			t.Errorf("%s: 应拒绝 ErrInvalidPrices，got %v", tc.name, err)
		}
	}
	// 带空白模型名是「合法但保留原样」的对照：单独验证。
	s, _ := newPriceService()
	keepWS := validTable()
	keepWS.Prices[0].Model = " glm-4.6"
	if saved, err := s.SetPrices(keepWS); err != nil || saved.Prices[0].Model != " glm-4.6" {
		t.Errorf("带空白模型名应原样保留（精确匹配）：err=%v model=%q", err, saved.Prices[0].Model)
	}
}

func TestSetPricesMaxVersionsBoundary(t *testing.T) {
	s, _ := newPriceService()
	mk := func(n int) PriceTable {
		x := PriceTable{Currency: "CNY", Prices: make([]PriceVersion, 0, n)}
		for i := 0; i < n; i++ {
			x.Prices = append(x.Prices, PriceVersion{Model: "m", EffectiveFrom: dateN(i),
				Input: rawNum("2"), Output: rawNum("8")})
		}
		return x
	}
	if _, err := s.SetPrices(mk(MaxPriceVersions)); err != nil {
		t.Errorf("恰 2,000 项应通过：%v", err)
	}
	s2, _ := newPriceService()
	if _, err := s2.SetPrices(mk(MaxPriceVersions + 1)); !errors.Is(err, ErrInvalidPrices) {
		t.Errorf("2,001 项应拒绝，got %v", err)
	}
}

func dateN(i int) string {
	// 生成互不相同的生效日期（2020-01-01 起 +i 天），保证键不重复。
	base := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	return base.AddDate(0, 0, i).Format("2006-01-02")
}

func TestValidPriceNumber(t *testing.T) {
	for _, lit := range []string{"2", "2.5", "0.000001", "1000000", "1e-1", "0"} {
		if _, ok := validPriceNumber(lit); !ok {
			t.Errorf("validPriceNumber(%q) 应接受", lit)
		}
	}
	for _, lit := range []string{`"2"`, "true", "null", "", "0.0000001", "2.0000001", "1000000.01", "1000001", "-0.1", "1e-7", "0x10", "01", ".5", "2.", "1,5"} {
		if _, ok := validPriceNumber(lit); ok {
			t.Errorf("validPriceNumber(%q) 应拒绝", lit)
		}
	}
}

func TestSetPricesFillsCachedInputAndSorts(t *testing.T) {
	s, _ := newPriceService()
	tbl := PriceTable{Currency: "CNY", Prices: []PriceVersion{
		{Model: "zzz", EffectiveFrom: "2026-12-02", Input: rawNum("3"), Output: rawNum("9")}, // cached_input 缺席
		{Model: "aaa", EffectiveFrom: "2026-12-05", Input: rawNum("1"), Output: rawNum("4")},
		{Model: "aaa", EffectiveFrom: "2026-12-01", Input: rawNum("2"), CachedInput: rawNum("1"), Output: rawNum("8")},
	}}
	saved, err := s.SetPrices(tbl)
	if err != nil {
		t.Fatalf("合法表不应拒绝: %v", err)
	}
	if len(saved.Prices) != 3 {
		t.Fatalf("应 3 项，got %d", len(saved.Prices))
	}
	if saved.Prices[0].Model != "aaa" || saved.Prices[0].EffectiveFrom != "2026-12-01" {
		t.Errorf("排序应按 model 升序再 effective_from 升序，got [0]=%+v", saved.Prices[0])
	}
	if saved.Prices[2].Model != "zzz" {
		t.Errorf("zzz 应排最后，got %+v", saved.Prices[2])
	}
	if string(saved.Prices[2].CachedInput) != "3" {
		t.Errorf("cached_input 缺席应补齐为 input（3），got %s", saved.Prices[2].CachedInput)
	}
}

func TestPriceViewVersionFor(t *testing.T) {
	v := newPriceView(PriceTable{Currency: "CNY", Prices: []PriceVersion{
		{Model: "m", EffectiveFrom: "2026-12-01", Input: rawNum("2"), CachedInput: rawNum("0.4"), Output: rawNum("8")},
		{Model: "m", EffectiveFrom: "2026-12-05", Input: rawNum("3"), Output: rawNum("12")},
	}})
	// 首个版本之前：未定价。
	if _, ok := v.versionFor("m", "2026-11-30"); ok {
		t.Error("首个版本之前应未定价")
	}
	// 12-01..12-04 适用第一版；12-05 起适用第二版。
	ver, ok := v.versionFor("m", "2026-12-04")
	if !ok || ver.input != 2 {
		t.Errorf("12-04 应适用第一版 input=2，got %+v ok=%v", ver, ok)
	}
	ver, ok = v.versionFor("m", "2026-12-31")
	if !ok || ver.input != 3 {
		t.Errorf("12-05 起应适用第二版 input=3，got %+v ok=%v", ver, ok)
	}
	// 未知模型：未定价。
	if _, ok := v.versionFor("other", "2026-12-10"); ok {
		t.Error("未配价模型应未定价")
	}
}

func TestPriceViewRowCost(t *testing.T) {
	v := newPriceView(PriceTable{Currency: "CNY", Prices: []PriceVersion{
		{Model: "glm-4.6", EffectiveFrom: "2026-12-01", Input: rawNum("2"), CachedInput: rawNum("0.4"), Output: rawNum("8")},
	}})
	// api.md 示例：prompt=5321 cached=2048 completion=412 → cost=0.0106612
	cost, ok := v.rowCost("glm-4.6", "2026-12-10", 5321, 2048, 412)
	if !ok {
		t.Fatal("应已定价")
	}
	if cost != 0.0106612 {
		t.Errorf("rowCost = %v, want 0.0106612", cost)
	}
	// cached_input 缺省时等于 input。
	v2 := newPriceView(PriceTable{Currency: "CNY", Prices: []PriceVersion{
		{Model: "m", EffectiveFrom: "2026-12-01", Input: rawNum("2"), Output: rawNum("8")},
	}})
	cost2, ok := v2.rowCost("m", "2026-12-10", 100, 100, 0)
	if !ok || cost2 != 0.0002 {
		t.Errorf("cached 缺省按 input 计价：100×2/1e6=0.0002，got %v ok=%v", cost2, ok)
	}
	// 未定价行。
	if _, ok := v.rowCost("deepseek-chat", "2026-12-10", 100, 0, 100); ok {
		t.Error("未配价模型应未定价")
	}
}

func TestRound8(t *testing.T) {
	if got := round8(0.0106612000000001); got != 0.0106612 {
		t.Errorf("round8 = %v", got)
	}
	if got := round8(1.000000005); got != 1.00000001 { // 远离零舍入（math.Round）
		t.Errorf("round8 半值应远离零：%v", got)
	}
}
