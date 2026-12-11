package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

// TestReservedStubReturns501 预留端点处理器：统一 501 + 能力标签诚实的响应体。
func TestReservedStubReturns501(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	h := NewReservedHandler()
	r.GET("/api/usage", h.Stub("token-metering", "用量读模型"))

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/usage", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusNotImplemented {
		t.Fatalf("status = %d, want 501", w.Code)
	}
	var body ReservedFeatureResponse
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("响应体不是合法 JSON: %v", err)
	}
	if body.Feature != "token-metering" {
		t.Errorf("feature = %q, want token-metering", body.Feature)
	}
	if body.Status != "reserved" {
		t.Errorf("status = %q, want reserved", body.Status)
	}
	if body.Message == "" || body.Detail == "" {
		t.Errorf("message/detail 不应为空: %+v", body)
	}
}

// TestReservedRoutePathsAreValidGinSyntax 与 app.go 相同的方法+路径注册全部 18 条
// 预留路由：验证路径语法合法（:id 等参数写法错误会在注册时 panic），且各自返回 501。
func TestReservedRoutePathsAreValidGinSyntax(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	h := NewReservedHandler()
	stub := h.Stub("reserved", "")

	routes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/usage"},
		{http.MethodGet, "/api/usage/entries"},
		{http.MethodGet, "/api/usage/prices"},
		{http.MethodPut, "/api/usage/prices"},
		{http.MethodPost, "/api/code-audit/plan"},
		{http.MethodPost, "/api/code-audit/jobs"},
		{http.MethodGet, "/api/code-audit/jobs"},
		{http.MethodGet, "/api/code-audit/jobs/:id"},
		{http.MethodGet, "/api/tools/status"},
		{http.MethodPost, "/api/tools/repair-all"},
		{http.MethodGet, "/api/components"},
		{http.MethodGet, "/api/components/stats"},
		{http.MethodGet, "/api/approvals"},
		{http.MethodPost, "/api/approvals/:id/approve"},
		{http.MethodPost, "/api/approvals/:id/deny"},
		{http.MethodGet, "/api/bots/types"},
		{http.MethodGet, "/api/bots/channels"},
		{http.MethodPost, "/api/bots/channels"},
	}
	// 注册阶段 panic 即测试失败（gin 对非法路径参数立即 panic）。
	for _, rt := range routes {
		r.Handle(rt.method, rt.path, stub)
	}
	for _, rt := range routes {
		// 参数路径换成样例值；静态路径原样请求。
		p := rt.path
		if rt.path == "/api/code-audit/jobs/:id" {
			p = "/api/code-audit/jobs/job1"
		}
		if rt.path == "/api/approvals/:id/approve" || rt.path == "/api/approvals/:id/deny" {
			p = "/api/approvals/abc" + rt.path[len("/api/approvals/:id"):]
		}
		w := httptest.NewRecorder()
		req := httptest.NewRequest(rt.method, p, nil)
		r.ServeHTTP(w, req)
		if w.Code != http.StatusNotImplemented {
			t.Errorf("%s %s = %d, want 501", rt.method, rt.path, w.Code)
		}
	}
}
