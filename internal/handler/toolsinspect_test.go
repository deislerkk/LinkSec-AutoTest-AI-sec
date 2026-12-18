package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"linksec-ai/internal/toolsinspect"
)

type fakeToolProbe struct {
	available bool
	path      string
	version   string
}

type fakeToolProber struct {
	results map[string]fakeToolProbe
}

func (f *fakeToolProber) Probe(_ context.Context, name string) (bool, string, string) {
	if o, ok := f.results[name]; ok {
		return o.available, o.path, o.version
	}
	return false, "", ""
}

type fakeToolsAuditor struct {
	called   bool
	category string
	action   string
	detail   map[string]interface{}
}

func (f *fakeToolsAuditor) RecordOK(_ *gin.Context, category, action, message, resourceType, resourceID string, detail map[string]interface{}) {
	f.called = true
	f.category = category
	f.action = action
	f.detail = detail
}

func newToolsTestRouter(h *ToolsInspectHandler) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/tools/status", h.Status)
	r.POST("/api/tools/repair-all", h.RepairAll)
	return r
}

func TestToolsStatusHandler(t *testing.T) {
	inv := toolsinspect.New([]toolsinspect.Tool{
		{Name: "curl", Title: "Curl", Apt: "curl", Desc: "HTTP"},
		{Name: "nmap", Title: "Nmap", Apt: "nmap", Desc: "扫描"},
	})
	fp := &fakeToolProber{results: map[string]fakeToolProbe{
		"curl": {available: true, path: "/usr/bin/curl", version: "curl 7.68.0"},
	}}
	h := NewToolsInspectHandler(toolsinspect.NewService(inv, fp), nil)
	r := newToolsTestRouter(h)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/tools/status", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d want 200", w.Code)
	}
	var report toolsinspect.StatusReport
	if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if report.Total != 2 || report.AvailableCount != 1 {
		t.Fatalf("total=%d available=%d want 2/1", report.Total, report.AvailableCount)
	}
	if len(report.Missing) != 1 || report.Missing[0] != "nmap" {
		t.Fatalf("missing=%v want [nmap]", report.Missing)
	}
	if len(report.Tools) != 2 || report.Tools[0].InstallCmd == "" {
		t.Fatalf("tools 或 install_cmd 缺失：%+v", report.Tools)
	}
}

func TestToolsRepairAllHandler(t *testing.T) {
	inv := toolsinspect.New([]toolsinspect.Tool{{Name: "nmap", Title: "Nmap", Apt: "nmap", Desc: "扫描"}})
	fp := &fakeToolProber{results: map[string]fakeToolProbe{}}
	h := NewToolsInspectHandler(toolsinspect.NewService(inv, fp), nil)
	aud := &fakeToolsAuditor{}
	h.SetAudit(aud)
	r := newToolsTestRouter(h)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/tools/repair-all", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d want 200", w.Code)
	}
	var report toolsinspect.RepairReport
	if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(report.Repaired) != 0 {
		t.Fatalf("v1.0 诚实语义：repaired 必须恒空，got %v", report.Repaired)
	}
	if report.Total != 1 || len(report.Failed) != 1 {
		t.Fatalf("total=%d failed=%d want 1/1", report.Total, len(report.Failed))
	}
	if report.Failed[0].Name != "nmap" || report.Failed[0].Reason == "" {
		t.Fatalf("failed[0]=%+v", report.Failed[0])
	}
	// 审计落盘
	if !aud.called || aud.category != "tools" || aud.action != "tools_repair_all" {
		t.Fatalf("audit 未正确落盘：%+v", aud)
	}
	if aud.detail["missing"] != 1 {
		t.Fatalf("audit detail missing=%v want 1", aud.detail["missing"])
	}
}

func TestToolsRepairAllRateLimit(t *testing.T) {
	inv := toolsinspect.New([]toolsinspect.Tool{{Name: "nmap", Title: "Nmap", Apt: "nmap", Desc: "扫描"}})
	fp := &fakeToolProber{results: map[string]fakeToolProbe{}}
	h := NewToolsInspectHandler(toolsinspect.NewService(inv, fp), nil)
	r := newToolsTestRouter(h)

	w1 := httptest.NewRecorder()
	r.ServeHTTP(w1, httptest.NewRequest(http.MethodPost, "/api/tools/repair-all", nil))
	if w1.Code != http.StatusOK {
		t.Fatalf("第 1 次 status=%d want 200", w1.Code)
	}
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, httptest.NewRequest(http.MethodPost, "/api/tools/repair-all", nil))
	if w2.Code != http.StatusTooManyRequests {
		t.Fatalf("第 2 次 status=%d want 429", w2.Code)
	}
}
