package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"linksec-ai/internal/approvals"
	"linksec-ai/internal/security"
)

type fakeApprovalsAuditor struct {
	called   bool
	category string
	action   string
	detail   map[string]interface{}
}

func (f *fakeApprovalsAuditor) RecordOK(_ *gin.Context, category, action, message, resourceType, resourceID string, detail map[string]interface{}) {
	f.called = true
	f.category = category
	f.action = action
	f.detail = detail
}

func newApprovalsTestRouter(h *ApprovalsHandler) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		if uname := c.Request.Header.Get("X-Test-Username"); uname != "" {
			c.Set(security.ContextSessionKey, security.Session{UserID: uname, Username: uname})
			c.Set(security.ContextUsernameKey, uname)
		}
		c.Next()
	})
	r.GET("/api/approvals", h.List)
	r.POST("/api/approvals/:id/approve", h.Approve)
	r.POST("/api/approvals/:id/deny", h.Deny)
	return r
}

func seedApproval(t *testing.T, m *approvals.MemStore, requester string) approvals.ApprovalTicket {
	t.Helper()
	ticket, err := m.CreateApprovalTicket(approvals.TicketRequest{
		ActionType: approvals.ActionC2Command,
		Display:    "C2 指令下发",
		Requester:  requester,
		Body:       []byte("SECRET_BODY_PAYLOAD"),
	})
	if err != nil {
		t.Fatal(err)
	}
	return ticket
}

func TestApprovalsNotFound404(t *testing.T) {
	m := approvals.NewMemStore()
	h := NewApprovalsHandler(m, nil, nil)
	r := newApprovalsTestRouter(h)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/approvals/apr-ghost/approve", nil)
	req.Header.Set("X-Test-Username", "bob")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("不存在应 404，got %d", w.Code)
	}
}

func TestApprovalsSoD403(t *testing.T) {
	m := approvals.NewMemStore()
	ticket := seedApproval(t, m, "alice")
	h := NewApprovalsHandler(m, nil, nil)
	r := newApprovalsTestRouter(h)
	for _, path := range []string{"approve", "deny"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/approvals/"+ticket.ID+"/"+path, nil)
		req.Header.Set("X-Test-Username", "alice") // requester == 当前用户
		r.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s 自批应 403，got %d", path, w.Code)
		}
	}
}

func TestApprovalsSoD403Anonymous(t *testing.T) {
	m := approvals.NewMemStore()
	ticket := seedApproval(t, m, "") // requester 空 → anonymous
	h := NewApprovalsHandler(m, nil, nil)
	r := newApprovalsTestRouter(h)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/approvals/"+ticket.ID+"/approve", nil)) // 无会话 → anonymous
	if w.Code != http.StatusForbidden {
		t.Fatalf("匿名回退口径应 403，got %d", w.Code)
	}
}

// 错误顺序：SoD 判定先于终态判定——已决策单 + requester==当前用户 仍 403（非 409）。
func TestApprovalsOrderSoDBeforeStatus(t *testing.T) {
	m := approvals.NewMemStore()
	ticket := seedApproval(t, m, "alice")
	if _, err := m.Decide(ticket.ID, approvals.StatusApproved, "bob", ""); err != nil {
		t.Fatal(err)
	}
	h := NewApprovalsHandler(m, nil, nil)
	r := newApprovalsTestRouter(h)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/approvals/"+ticket.ID+"/approve", nil)
	req.Header.Set("X-Test-Username", "alice")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("SoD 应先于 409，应 403，got %d", w.Code)
	}
}

func TestApprovals409CarriesStatus(t *testing.T) {
	m := approvals.NewMemStore()
	ticket := seedApproval(t, m, "alice")
	if _, err := m.Decide(ticket.ID, approvals.StatusApproved, "bob", ""); err != nil {
		t.Fatal(err)
	}
	h := NewApprovalsHandler(m, nil, nil)
	r := newApprovalsTestRouter(h)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/approvals/"+ticket.ID+"/deny", nil)
	req.Header.Set("X-Test-Username", "carol") // ≠ requester，非 SoD
	r.ServeHTTP(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("已决策应 409，got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "approved") {
		t.Fatalf("409 应携带当前状态 approved，body=%s", w.Body.String())
	}
}

func TestApprovalsApproveAudit(t *testing.T) {
	m := approvals.NewMemStore()
	ticket := seedApproval(t, m, "alice")
	h := NewApprovalsHandler(m, nil, nil)
	aud := &fakeApprovalsAuditor{}
	h.SetAudit(aud)
	r := newApprovalsTestRouter(h)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/approvals/"+ticket.ID+"/approve", nil)
	req.Header.Set("X-Test-Username", "bob")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("应 200，got %d", w.Code)
	}
	if !aud.called || aud.category != "approvals" || aud.action != "approval_approve" {
		t.Fatalf("审计未正确落盘：%+v", aud)
	}
	if aud.detail["to"] != "approved" || aud.detail["from"] != "pending" {
		t.Fatalf("审计前后状态错：%v", aud.detail)
	}
}

func TestApprovalsBodyRetainedNeverSerialized(t *testing.T) {
	m := approvals.NewMemStore()
	ticket := seedApproval(t, m, "alice")
	h := NewApprovalsHandler(m, nil, nil)
	r := newApprovalsTestRouter(h)

	// 列表响应
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/approvals", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("list 应 200，got %d", w.Code)
	}
	if strings.Contains(w.Body.String(), "body_retained") {
		t.Fatal("列表响应严禁含 body_retained")
	}
	if !strings.Contains(w.Body.String(), "body_preview") || !strings.Contains(w.Body.String(), "SECRET_BODY_PAYLOAD") {
		t.Fatalf("列表应含 body_preview，body=%s", w.Body.String())
	}

	// 决策响应
	w2 := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/approvals/"+ticket.ID+"/approve", nil)
	req.Header.Set("X-Test-Username", "bob")
	r.ServeHTTP(w2, req)
	if strings.Contains(w2.Body.String(), "body_retained") {
		t.Fatal("决策响应严禁含 body_retained")
	}
}

func TestApprovalsStatusFilterInvalid(t *testing.T) {
	m := approvals.NewMemStore()
	h := NewApprovalsHandler(m, nil, nil)
	r := newApprovalsTestRouter(h)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/approvals?status=bogus", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("非法 status 应 400，got %d", w.Code)
	}
}

func TestApprovalsListPagination(t *testing.T) {
	m := approvals.NewMemStore()
	for i := 0; i < 3; i++ {
		seedApproval(t, m, "alice")
	}
	h := NewApprovalsHandler(m, nil, nil)
	r := newApprovalsTestRouter(h)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/approvals?limit=1&offset=1", nil))
	var resp struct {
		Approvals []approvals.ApprovalTicket `json:"approvals"`
		Total     int                        `json:"total"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Total != 3 || len(resp.Approvals) != 1 {
		t.Fatalf("分页 total=%d len=%d want 3/1", resp.Total, len(resp.Approvals))
	}

	// limit 非法 400
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, httptest.NewRequest(http.MethodGet, "/api/approvals?limit=9999", nil))
	if w2.Code != http.StatusBadRequest {
		t.Fatalf("limit 超限应 400，got %d", w2.Code)
	}
}
