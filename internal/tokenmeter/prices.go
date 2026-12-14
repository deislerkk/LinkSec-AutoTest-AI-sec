package tokenmeter

// 价格表：单价按生效日期版本化，金额在查询时派生。全局一张表，按模型名
// 精确匹配；每个模型可以有多个版本，某天的适用版本是生效日期不晚于该日
// 的最后一个。三档单价以每百万 token 的金额计；缓存命中输入省略时等于
// 输入（写入时补齐），推理 token 按输出计价，缓存写入含在输入内。
//
// SetPrices 整体替换：先校验全部条目再在同一把锁内整体生效，任何一处非法
// 都不生效——半新半旧的价格表不会出现。三档单价在解码时保留原始 JSON
// 字面量（json.RawMessage），校验看的是字面量本身，不是解析后的浮点：
// 字符串 "2"、布尔、null、0.0000001、1e-7 这类值都在模块里被拒绝。
// 金额不落盘：台账与汇总都不存金额，改价不回溯，补录历史价格用过去日期
// 生效的版本表达。审计事件由 HTTP 层在成功替换后记录（本模块不持审计）。

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"time"
)

const (
	// MaxPriceVersions 是价格表的条目上限（资源边界：价格表最多 2,000 项）。
	MaxPriceVersions = 2000
	// MaxPriceModelBytes 是模型名的字节上限（资源边界：模型名最长 200 字节）。
	MaxPriceModelBytes = 200
	// DefaultCurrency 是初始（从未设置过）价格表的币种，契约固定 CNY。
	DefaultCurrency = "CNY"
	// priceScale 是单价的分母：单价按每百万 token 的金额录入。
	priceScale = 1000000
	// maxScaledPrice 是单价上限换算后的整数：1,000,000 × 1,000,000。
	maxScaledPrice = 1000000000000
)

// AuditPriceUpdate 是价格表变更的审计事件名：每次成功的整体替换，
// HTTP 层用它记一条审计。
const AuditPriceUpdate = "usage_price_update"

// ErrInvalidPrices：价格表任一项校验失败。SetPrices 返回它（或包装了它的
// 错误），HTTP 层用 errors.Is 映射 400 与稳定的 error_kind invalid_prices，
// 不解析错误文本。
var ErrInvalidPrices = errors.New("价格表非法")

// priceLiteralRe 是 JSON 数字字面量的语法：整数、小数与指数形式都接受，
// 语义（值 × 1,000,000 是范围内的整数）由 big.Rat 精确判定。
var priceLiteralRe = regexp.MustCompile(`^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$`)

// PriceVersion 是一个单价版本：某模型自 EffectiveFrom 起适用的三档单价。
// 三档保留原始 JSON 字面量（json.RawMessage）：模块按字面量校验（必须是
// JSON 数字、0..1,000,000、最多 6 位小数），字符串 "2"、布尔、null 与
// 空缺都在 SetPrices 里被拒绝，读取时原样回显，不做浮点往返。
// CachedInput 省略时等于 Input，写入时补齐，读出时恒已存在。
type PriceVersion struct {
	Model         string          `json:"model"`
	EffectiveFrom string          `json:"effective_from"`
	Input         json.RawMessage `json:"input"`
	CachedInput   json.RawMessage `json:"cached_input,omitempty"`
	Output        json.RawMessage `json:"output"`
}

// PriceTable 是价格表文档：全局币种 + 单价版本列表 + 最后变更时刻。
// Prices 按 model 升序、再按 effective_from 升序；UpdatedAt 由 SetPrices
// 用注入时钟盖章。初始（从未设置过）的表币种为 CNY、列表为空、UpdatedAt
// 为 null——空表序列化成确定的形状，契约样例不含时间。
type PriceTable struct {
	Currency  string         `json:"currency"`
	Prices    []PriceVersion `json:"prices"`
	UpdatedAt *string        `json:"updated_at"`
}

// SetPrices 整体替换价格表：先校验全部条目（任何一处非法返回
// ErrInvalidPrices 且整份不生效），全部通过才在同一把锁内整体替换并落盘。
// 输入里的 updated_at 被忽略：最后变更时刻由模块用注入时钟盖章。返回
// 保存后的文档：版本已按 model、effective_from 升序，cached_input 已补齐。
func (s *Service) SetPrices(p PriceTable) (PriceTable, error) {
	saved, err := validatePriceTable(p)
	if err != nil {
		return PriceTable{}, err
	}
	stamp := s.now().Local().Format(TimeLayout)
	saved.UpdatedAt = &stamp
	raw, err := json.Marshal(saved)
	if err != nil {
		return PriceTable{}, err
	}
	if err := s.st.SavePrices(raw); err != nil {
		return PriceTable{}, err
	}
	s.priceMu.Lock()
	s.priceTable = saved
	s.priceMu.Unlock()
	return clonePriceTable(saved), nil
}

// Prices 返回当前价格表的副本。从未设置过时是初始空表：币种 CNY、空列表
// （[] 而不是 null）、updated_at 为 null。
func (s *Service) Prices() PriceTable {
	s.priceMu.RLock()
	defer s.priceMu.RUnlock()
	return clonePriceTable(s.priceTable)
}

// validatePriceTable 校验整份价格表并返回保存形状：币种 3 位大写字母；
// 模型名非空且不超过 MaxPriceModelBytes 字节（按字符串精确匹配，不裁剪
// 空白——裁剪会把输入悄悄改掉）；生效日期是严格的 YYYY-MM-DD；
// (model, effective_from) 不重复；三档单价是 0..1,000,000、最多 6 位小数
// 的 JSON 数字字面量（输入与输出必填，缓存命中输入可省略）；版本最多
// MaxPriceVersions 项。全部通过后补齐 cached_input 并排序。
func validatePriceTable(p PriceTable) (PriceTable, error) {
	if !validCurrency(p.Currency) {
		return PriceTable{}, fmt.Errorf("%w：币种必须是 3 位大写字母，得到 %q", ErrInvalidPrices, p.Currency)
	}
	if len(p.Prices) > MaxPriceVersions {
		return PriceTable{}, fmt.Errorf("%w：单价版本最多 %d 项，得到 %d 项",
			ErrInvalidPrices, MaxPriceVersions, len(p.Prices))
	}
	seen := make(map[string]bool, len(p.Prices))
	out := make([]PriceVersion, 0, len(p.Prices))
	for i, v := range p.Prices {
		if v.Model == "" {
			return PriceTable{}, fmt.Errorf("%w：第 %d 项模型名为空", ErrInvalidPrices, i+1)
		}
		if len(v.Model) > MaxPriceModelBytes {
			return PriceTable{}, fmt.Errorf("%w：第 %d 项模型名超过 %d 字节", ErrInvalidPrices, i+1, MaxPriceModelBytes)
		}
		if !validDate(v.EffectiveFrom) {
			return PriceTable{}, fmt.Errorf("%w：第 %d 项生效日期不是合法的 YYYY-MM-DD：%q",
				ErrInvalidPrices, i+1, v.EffectiveFrom)
		}
		key := v.Model + "\x00" + v.EffectiveFrom
		if seen[key] {
			return PriceTable{}, fmt.Errorf("%w：第 %d 项 (%s, %s) 重复", ErrInvalidPrices, i+1, v.Model, v.EffectiveFrom)
		}
		seen[key] = true
		if _, ok := validPriceNumber(string(v.Input)); !ok {
			return PriceTable{}, fmt.Errorf("%w：第 %d 项 (%s) 输入单价必须是 0 到 1,000,000 之间、最多 6 位小数的数字，得到 %q",
				ErrInvalidPrices, i+1, v.Model, string(v.Input))
		}
		if _, ok := validPriceNumber(string(v.Output)); !ok {
			return PriceTable{}, fmt.Errorf("%w：第 %d 项 (%s) 输出单价必须是 0 到 1,000,000 之间、最多 6 位小数的数字，得到 %q",
				ErrInvalidPrices, i+1, v.Model, string(v.Output))
		}
		cached := v.CachedInput
		if len(cached) == 0 {
			// 字段缺席（null 不算缺席）时等于输入单价：写入时补齐，读出时
			// 恒已存在。显式的 cached_input: null 是非法值，由下面的分支拒绝。
			cached = v.Input
		} else if _, ok := validPriceNumber(string(cached)); !ok {
			return PriceTable{}, fmt.Errorf("%w：第 %d 项 (%s) 缓存命中输入单价必须是 0 到 1,000,000 之间、最多 6 位小数的数字，得到 %q",
				ErrInvalidPrices, i+1, v.Model, string(cached))
		}
		out = append(out, PriceVersion{
			Model: v.Model, EffectiveFrom: v.EffectiveFrom,
			Input: v.Input, CachedInput: cached, Output: v.Output,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Model != out[j].Model {
			return out[i].Model < out[j].Model
		}
		return out[i].EffectiveFrom < out[j].EffectiveFrom
	})
	return PriceTable{Currency: p.Currency, Prices: out}, nil
}

// validCurrency 报告 s 是否为 3 位大写 ASCII 字母（A–Z）。
func validCurrency(s string) bool {
	if len(s) != 3 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return true
}

// validPriceNumber 校验单价字面量并返回解析后的值：必须是 JSON 数字字面量
// （语法由 priceLiteralRe 判定，字符串、布尔、null、空缺都在这里被判
// 拒绝），且值 × 1,000,000 是 0..1,000,000,000,000 内的整数——即值落在
// 0..1,000,000、最多 6 位小数。语义用 big.Rat 精确判定：0.0000001（7 位
// 小数）、2.0000001、1000000.01、1000001、-0.1、1e-7 都被拒绝；2、2.5、
// 0.000001、1000000、1e-1（= 0.1）都被接受。
func validPriceNumber(lit string) (float64, bool) {
	if !priceLiteralRe.MatchString(lit) {
		return 0, false
	}
	r, ok := new(big.Rat).SetString(lit)
	if !ok {
		return 0, false
	}
	scaled := new(big.Rat).Mul(r, big.NewRat(priceScale, 1))
	if !scaled.IsInt() || scaled.Sign() < 0 || scaled.Cmp(big.NewRat(maxScaledPrice, 1)) > 0 {
		return 0, false
	}
	f, _ := r.Float64()
	return f, true
}

// clonePriceTable 复制价格表（UpdatedAt 与切片都复制），调用方改副本不
// 影响当前生效的表。
func clonePriceTable(p PriceTable) PriceTable {
	out := PriceTable{Currency: p.Currency}
	if p.UpdatedAt != nil {
		stamp := *p.UpdatedAt
		out.UpdatedAt = &stamp
	}
	out.Prices = make([]PriceVersion, len(p.Prices))
	copy(out.Prices, p.Prices)
	return out
}

// loadPrices 启动时装载持久化的价格表。记录经 SetPrices 写入、写入前已
// 全量校验；装载时仍按同一份校验器过一遍，损坏或被外部改坏的记录整体
// 回落到初始空表并留日志，不让一条坏记录挡住启动。
func (s *Service) loadPrices() {
	raw, ok, err := s.st.LoadPrices()
	if err != nil {
		log.Printf("[tokenmeter] 价格表读取失败，回落到空表: %v", err)
		return
	}
	if !ok {
		return
	}
	var t PriceTable
	if err := json.Unmarshal(raw, &t); err != nil {
		log.Printf("[tokenmeter] 持久化的价格表不可解码，回落到空表: %v", err)
		return
	}
	saved, err := validatePriceTable(t)
	if err != nil {
		log.Printf("[tokenmeter] 持久化的价格表校验失败，回落到空表: %v", err)
		return
	}
	// validatePriceTable 归一化的是版本列表（保存时的 updated_at 由
	// SetPrices 盖章）；装载时最后变更时刻来自持久化记录本身。
	saved.UpdatedAt = t.UpdatedAt
	s.priceMu.Lock()
	s.priceTable = saved
	s.priceMu.Unlock()
}

// costDecimals 是金额精度：行金额与聚合金额都舍入到 8 位小数（契约 · 金额）。
const costDecimals = 8

// round8 把金额舍入到 8 位小数。行金额先舍入再逐级求和，输出时再舍入：
// 合计与 projects / models / kinds / series 各维度因此可以逐项对账。
func round8(v float64) float64 {
	shift := math.Pow10(costDecimals)
	return math.Round(v*shift) / shift
}

// priceView 是一次查询用的价格快照：版本按模型分组、生效日期升序，单价
// 已解析成 float64。查询开始时构建一次，查询期间一致——并发改价不会让
// 同一次查询的前后行按不同的表计价。
type priceView struct {
	currency string
	byModel  map[string][]pricedVersion
}

// pricedVersion 是解析后的一个单价版本：from 是统一宽度的本地日期，
// 字典序即时间序。
type pricedVersion struct {
	from   string
	input  float64
	cached float64
	output float64
}

// newPriceView 从价格表文档构建查询快照。Prices 已按 model、effective_from
// 升序：分组保持有序，版本查找从后往前取第一个生效日期不晚于当天的。
func newPriceView(p PriceTable) *priceView {
	v := &priceView{currency: p.Currency, byModel: make(map[string][]pricedVersion, len(p.Prices))}
	if v.currency == "" {
		v.currency = DefaultCurrency
	}
	for _, ver := range p.Prices {
		// 单价字面量在写入与装载时都过了校验，这里的解析不会失败；
		// 万一失败按 0 计价并留待校验器把整份表拒之门外。
		input, _ := strconv.ParseFloat(string(ver.Input), 64)
		cachedLit := string(ver.CachedInput)
		if cachedLit == "" {
			// 字段缺席时等于输入单价（SetPrices 已补齐，这里兜底直接构建的快照，
			// 例如测试构造的未经 SetPrices 的表）。
			cachedLit = string(ver.Input)
		}
		cached, _ := strconv.ParseFloat(cachedLit, 64)
		output, _ := strconv.ParseFloat(string(ver.Output), 64)
		v.byModel[ver.Model] = append(v.byModel[ver.Model], pricedVersion{
			from: ver.EffectiveFrom, input: input, cached: cached, output: output,
		})
	}
	return v
}

// versionFor 返回模型在 day 的适用版本：生效日期不晚于该日的最后一个；
// 首个版本之前的日期没有适用版本（该日用量未定价）。
func (v *priceView) versionFor(model, day string) (pricedVersion, bool) {
	versions := v.byModel[model]
	for i := len(versions) - 1; i >= 0; i-- {
		if versions[i].from <= day {
			return versions[i], true
		}
	}
	return pricedVersion{}, false
}

// rowCost 按契约公式计算一行（汇总行或明细）的金额：((prompt − cached) ×
// input + cached × cached_input + completion × output) / 1,000,000，先舍入
// 到 8 位小数。没有适用版本的行返回 false（整行未定价，金额未知）。
func (v *priceView) rowCost(model, day string, prompt, cached, completion int) (float64, bool) {
	ver, ok := v.versionFor(model, day)
	if !ok {
		return 0, false
	}
	cost := (float64(prompt-cached)*ver.input +
		float64(cached)*ver.cached +
		float64(completion)*ver.output) / priceScale
	return round8(cost), true
}

// validDate 报告 s 是否为严格的本地日期 YYYY-MM-DD（形状 + 语义双重校验：
// "2026-02-30" 这类形状合法但语义非法的日期被拒绝）。
func validDate(s string) bool {
	if t, err := time.ParseInLocation(DateLayout, s, time.Local); err != nil {
		return false
	} else if t.Format(DateLayout) != s {
		return false
	}
	return true
}

// parseDay 把 YYYY-MM-DD 解析为本地日期（供读模型复用，Task 4）。
func parseDay(s string) (time.Time, bool) {
	if !validDate(s) {
		return time.Time{}, false
	}
	t, err := time.ParseInLocation(DateLayout, s, time.Local)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}
