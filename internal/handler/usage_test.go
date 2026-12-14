package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"linksec-ai/internal/tokenmeter"

	"github.com/gin-gonic/gin"
)

// Task 10（HTTP 层）：4 端点的解析/错误映射/审计，fake meter 无 DB。

// fakeUsageMeter 实现 TokenMeter 接口（测试替身：可控错误注入）。
type fakeUsageMeter struct {
	report   tokenmeter.Report
	reportErr error
	entries  tokenmeter.EntryPage
	entriesErr error
	prices  tokenmeter.PriceTable
	setErr  error
	lastSet *tokenmeter.PriceTable
}

func (f *fakeUsageMeter) Report(q tokenmeter.Query) (tokenmeter.Report, error) {
	return f.report, f.reportErr
}

func (f *fakeUsageMeter) Entries(q tokenmeter.EntryQuery) (tokenmeter.EntryPage, error) {
	return f.entries, f.entriesErr
}

func (f *fakeUsageMeter) Prices() tokenmeter.PriceTable { return f.prices }

func (f *fakeUsageMeter) SetPrices(p tokenmeter.PriceTable) (tokenmeter.PriceTable, error) {
	f.lastSet = &p
	if f.setErr != nil {
		return tokenmeter.PriceTable{}, f.setErr
	}
	return p, nil
}

// fakeAuditor 记录审计调用。
type fakeAuditor struct {
	calls []struct{ action, msg, resType string }
}

func (a *fakeAuditor) RecordOK(c *gin.Context, category, action, message, resourceType, resourceID string, detail map[string]interface{}) {
	a.calls = append(a.calls, struct{ action, msg, resType string }{action, message, resourceType})
}

func newUsageTestRouter(meter TokenMeter, auditor *fakeAuditor) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	h := NewUsageHandler(meter, nil)
	h.auditor = auditor
	r.GET("/api/usage", h.UsageReport)
	r.GET("/api/usage/entries", h.UsageEntries)
	r.GET("/api/usage/prices", h.UsageGetPrices)
	r.PUT("/api/usage/prices", h.UsagePutPrices)
	return r
}

func doGet(r *gin.Engine, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	r.ServeHTTP(w, req)
	return w
}

func TestUsageReportHandlerOK(t *testing.T) {
	m := &fakeUsageMeter{report: tokenmeter.Report{From: "2026-12-09", To: "2026-12-10"}}
	w := doGet(newUsageTestRouter(m, nil), "/api/usage?from=2026-12-09&to=2026-12-10")
	if w.Code != http.StatusOK {
		t.Fatalf("应 200，got %d: %s", w.Code, w.Body.String())
	}
	var rep tokenmeter.Report
	if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
		t.Fatalf("响应应为 Report 形状: %v", err)
	}
	if rep.From != "2026-12-09" {
		t.Errorf("From 透传错误: %s", rep.From)
	}
}

func TestUsageReportHandlerErrorKinds(t *testing.T) {
	cases := []struct {
		err  error
		code int
		kind string
	}{
		{tokenmeter.ErrBadRange, 400, "bad_range"},
		{tokenmeter.ErrRangeTooLarge, 400, "range_too_large"},
		{tokenmeter.ErrBadBucket, 400, "bad_bucket"},
		{tokenmeter.ErrUnknownProject, 404, ""},
		{errors.New("x"), 500, "internal"},
	}
	for _, tc := range cases {
		m := &fakeUsageMeter{reportErr: tc.err}
		w := doGet(newUsageTestRouter(m, nil), "/api/usage")
		if w.Code != tc.code {
			t.Errorf("err=%v 应 %d，got %d", tc.err, tc.code, w.Code)
		}
		if tc.kind != "" {
			var body map[string]interface{}
			_ = json.Unmarshal(w.Body.Bytes(), &body)
			if body["error_kind"] != tc.kind {
				t.Errorf("err=%v error_kind 应 %q，got %v", tc.err, tc.kind, body["error_kind"])
			}
		}
	}
}

func TestUsageEntriesHandlerErrorKinds(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code int
		kind string
	}{
		{tokenmeter.ErrBadQuery, 400, "bad_query"},
		{tokenmeter.ErrBadCursor, 400, "bad_cursor"},
		{tokenmeter.ErrBadRange, 400, "bad_range"},
	} {
		m := &fakeUsageMeter{entriesErr: tc.err}
		w := doGet(newUsageTestRouter(m, nil), "/api/usage/entries")
		if w.Code != tc.code {
			t.Errorf("err=%v 应 %d，got %d", tc.err, tc.code, w.Code)
		}
		var body map[string]interface{}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		if body["error_kind"] != tc.kind {
			t.Errorf("err=%v error_kind 应 %q，got %v", tc.err, tc.kind, body["error_kind"])
		}
	}
}

func TestUsageEntriesHandlerLimitParsing(t *testing.T) {
	// limit 显式非法 → 400 bad_query（handler 层先拒，模块不到达）。
	m := &fakeUsageMeter{}
	for _, q := range []string{"limit=0", "limit=abc", "limit=201"} {
		w := doGet(newUsageTestRouter(m, nil), "/api/usage/entries?"+q)
		if w.Code != 400 {
			t.Errorf("%s 应 400，got %d", q, w.Code)
		}
		if !strings.Contains(w.Body.String(), "bad_query") {
			t.Errorf("%s 应 bad_query: %s", q, w.Body.String())
		}
	}
	if m.entriesErr != nil {
		t.Fatal("unreachable")
	}
}

func TestUsageGetPricesHandler(t *testing.T) {
	m := &fakeUsageMeter{prices: tokenmeter.PriceTable{Currency: "CNY"}}
	w := doGet(newUsageTestRouter(m, nil), "/api/usage/prices")
	if w.Code != 200 {
		t.Fatalf("应 200，got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"currency":"CNY"`) {
		t.Errorf("价格表形状错误: %s", w.Body.String())
	}
}

func TestUsagePutPricesHandlerOKAndAudit(t *testing.T) {
	auditor := &fakeAuditor{}
	m := &fakeUsageMeter{}
	r := newUsageTestRouter(m, auditor)
	body := `{"currency":"CNY","prices":[{"model":"m","effective_from":"2026-12-01","input":2,"output":8}]}`
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/api/usage/prices", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("合法价格表应 200，got %d: %s", w.Code, w.Body.String())
	}
	if m.lastSet == nil {
		t.Fatal("SetPrices 应被调用")
	}
	if len(auditor.calls) != 1 {
		t.Fatalf("应恰记一次审计，got %d", len(auditor.calls))
	}
	if auditor.calls[0].action != tokenmeter.AuditPriceUpdate {
		t.Errorf("审计 action 应 usage_price_update，got %s", auditor.calls[0].action)
	}
}

func TestUsagePutPricesHandlerInvalid(t *testing.T) {
	// 任一项非法 → 400 invalid_prices，且不发审计。
	for _, body := range []string{
		`{"currency":"cny","prices":[]}`,                                   // 币种非法
		`{"currency":"CNY","prices":[{"model":"m","effective_from":"2026-12-01","input":"2","output":8}]}`, // 字符串单价
		`not json`,                                                          // 不可解析
	} {
		auditor := &fakeAuditor{}
		m := &fakeUsageMeter{setErr: tokenmeter.ErrInvalidPrices}
		r := newUsageTestRouter(m, auditor)
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, "/api/usage/prices", bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		if w.Code != 400 {
			t.Errorf("非法价格表应 400，got %d: %s", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "invalid_prices") {
			t.Errorf("error_kind 应 invalid_prices: %s", w.Body.String())
		}
		if len(auditor.calls) != 0 {
			t.Errorf("被拒的替换不应发审计，got %d", len(auditor.calls))
		}
	}
}
