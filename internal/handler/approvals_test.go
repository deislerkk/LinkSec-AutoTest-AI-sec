package handler

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"

	"linksec-ai/internal/approvals"
	"linksec-ai/internal/authctx"
	"linksec-ai/internal/security"
)

func replayHTTPFixture(t *testing.T, business gin.HandlerFunc, c2Enabled func() bool) (*gin.Engine, *approvals.MemStore, http.Handler) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	s := approvals.NewMemStore()
	gate, err := approvals.NewDefaultGateRouter()
	if err != nil {
		t.Fatal(err)
	}
	source := gin.New()
	for _, route := range gate.Entries() {
		source.Handle(route.Method, route.PathPrefix, business)
	}
	target, err := NewApprovalReplayTarget(source.Routes(), s, c2Enabled)
	if err != nil {
		t.Fatal(err)
	}
	h := NewApprovalsHandler(s, nil, nil)
	h.SetReplayExecutor(approvals.NewReplayExecutor(s, gate, target, nil))
	r := gin.New()
	r.Use(func(c *gin.Context) {
		user := c.GetHeader("X-Test-Username")
		if user == "" {
			c.AbortWithStatus(401)
			return
		}
		permissions := map[string]bool{"approval:read": true, "approval:write": true, "terminal:execute": true, "c2:write": true, "webshell:write": true}
		if user == "no-permission" {
			permissions = map[string]bool{}
		}
		c.Set(security.ContextSessionKey, security.Session{UserID: user, Username: user, Scope: "all", Permissions: permissions})
		c.Set(security.ContextUsernameKey, user)
		c.Next()
	})
	r.Use(security.RBACMiddleware(nil))
	r.Use(gate.GateMiddleware(s, security.ContextUsernameKey))
	r.GET("/api/approvals", h.List)
	r.POST("/api/approvals/:id/replay", h.Replay)
	for _, route := range gate.Entries() {
		r.Handle(route.Method, route.PathPrefix, business)
	}
	return r, s, target
}

func TestApprovalsReplayHTTPIdentityGateBypassAndNoBodyLeak(t *testing.T) {
	var calls atomic.Int32
	r, s, target := replayHTTPFixture(t, func(c *gin.Context) {
		calls.Add(1)
		sess, ok := security.CurrentSession(c)
		principal, pok := authctx.PrincipalFromContext(c.Request.Context())
		if !ok || !pok || sess.Username != "system:replay" || sess.UserID != "system:replay" || principal.Username != "system:replay" || sess.Token != "" || len(sess.Permissions) != 1 || !sess.Permissions["terminal:execute"] {
			t.Errorf("identity: %+v %+v", sess, principal)
		}
		c.JSON(201, gin.H{"secret": "RESPONSE_SECRET"})
	}, nil)
	// Even the private dispatcher rejects a network-shaped request and forged headers.
	forged := httptest.NewRequest("POST", "/api/terminal/run", nil)
	forged.Header.Set("X-Approval-Replay", "true")
	forged.Header.Set("X-Replay-Actor", "system:replay")
	w := httptest.NewRecorder()
	target.ServeHTTP(w, forged)
	if w.Code != 403 || calls.Load() != 0 {
		t.Fatalf("forged private dispatch: %d", w.Code)
	}
	for _, user := range []string{"", "no-permission"} {
		w = httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/api/terminal/run", nil)
		req.Header.Set("X-Test-Username", user)
		r.ServeHTTP(w, req)
		want := 401
		if user != "" {
			want = 403
		}
		if w.Code != want {
			t.Fatalf("auth precedence: %d want %d", w.Code, want)
		}
	}
	_, total, _ := s.ListApprovals("", 10, 0)
	if total != 0 {
		t.Fatal("unauthorized request created tickets")
	}
	w = httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/terminal/run", strings.NewReader(strings.Repeat("p", 201)+"REQUEST_SECRET_TAIL"))
	req.Header.Set("X-Test-Username", "alice")
	req.Header.Set("X-Approval-Replay", "true")
	r.ServeHTTP(w, req)
	if w.Code != 202 || calls.Load() != 0 {
		t.Fatalf("external bypass: %d %s", w.Code, w.Body.String())
	}
	items, _, _ := s.ListApprovals("", 10, 0)
	a := items[0]
	if a.Requester != "alice" {
		t.Fatalf("requester %q", a.Requester)
	}
	_, _ = s.Decide(a.ID, approvals.StatusApproved, "bob", "")
	w = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/api/approvals/"+a.ID+"/replay", strings.NewReader(`{"path":"/api/other","attempts":0}`))
	req.Header.Set("X-Test-Username", "carol")
	r.ServeHTTP(w, req)
	if w.Code != 200 || calls.Load() != 1 || !strings.Contains(w.Body.String(), `"status":"executed"`) || !strings.Contains(w.Body.String(), `"http_status":201`) {
		t.Fatalf("replay: %d %s calls=%d", w.Code, w.Body.String(), calls.Load())
	}
	if strings.Contains(w.Body.String(), "body_retained") || strings.Contains(w.Body.String(), "REQUEST_SECRET_TAIL") || strings.Contains(w.Body.String(), "RESPONSE_SECRET") {
		t.Fatalf("replay leaked snapshot/output: %s", w.Body.String())
	}
	_, total, _ = s.ListApprovals("", 10, 0)
	if total != 1 {
		t.Fatalf("replay created %d tickets", total)
	}
}

func TestApprovalsReplayHTTPErrorOrder(t *testing.T) {
	r, s, _ := replayHTTPFixture(t, func(c *gin.Context) { t.Error("rejected request executed") }, nil)
	a := seedApproval(t, s, "alice")
	for _, tc := range []struct {
		id, user string
		code     int
		state    string
	}{
		{"missing", "alice", 404, ""}, {a.ID, "alice", 403, ""}, {a.ID, "carol", 409, "pending"},
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/api/approvals/"+tc.id+"/replay", nil)
		req.Header.Set("X-Test-Username", tc.user)
		r.ServeHTTP(w, req)
		if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.state) {
			t.Errorf("%+v: %d %s", tc, w.Code, w.Body.String())
		}
	}
	_, _ = s.Decide(a.ID, approvals.StatusDenied, "bob", "")
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/approvals/"+a.ID+"/replay", nil)
	req.Header.Set("X-Test-Username", "alice")
	r.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatalf("SoD before terminal status: %d", w.Code)
	}
}

func TestApprovalsReplayMultipartRoundTrip(t *testing.T) {
	r, s, _ := replayHTTPFixture(t, func(c *gin.Context) {
		if c.PostForm("session_id") != "session-fixture" || c.PostForm("remote_path") != "fixture.txt" {
			t.Error("multipart fields lost")
		}
		f, _, err := c.Request.FormFile("file")
		if err != nil {
			t.Error(err)
			c.Status(400)
			return
		}
		defer f.Close()
		body, _ := io.ReadAll(f)
		if string(body) != "binary\x00fixture" {
			t.Errorf("multipart body %q", body)
		}
		c.Status(204)
	}, nil)
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	_ = mw.WriteField("session_id", "session-fixture")
	_ = mw.WriteField("remote_path", "fixture.txt")
	f, _ := mw.CreateFormFile("file", "fixture.txt")
	_, _ = io.WriteString(f, "binary\x00fixture")
	_ = mw.Close()
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/c2/files/upload", &b)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-Test-Username", "alice")
	r.ServeHTTP(w, req)
	if w.Code != 202 {
		t.Fatalf("intake %d", w.Code)
	}
	items, _, _ := s.ListApprovals("", 10, 0)
	a := items[0]
	_, _ = s.Decide(a.ID, approvals.StatusApproved, "bob", "")
	w = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/api/approvals/"+a.ID+"/replay", nil)
	req.Header.Set("X-Test-Username", "carol")
	r.ServeHTTP(w, req)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"http_status":204`) {
		t.Fatalf("multipart replay %d %s", w.Code, w.Body.String())
	}
}

func TestApprovalsReplayC2DisabledAndMissingRoutes(t *testing.T) {
	r, s, _ := replayHTTPFixture(t, func(c *gin.Context) { t.Error("disabled c2 executed") }, func() bool { return false })
	a, _ := s.CreateApprovalTicket(approvals.TicketRequest{ActionType: approvals.ActionC2Command, Method: "POST", Path: "/api/c2/tasks", Requester: "alice"})
	_, _ = s.Decide(a.ID, approvals.StatusApproved, "bob", "")
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/approvals/"+a.ID+"/replay", nil)
	req.Header.Set("X-Test-Username", "carol")
	r.ServeHTTP(w, req)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"http_status":503`) {
		t.Fatalf("c2 disabled %d %s", w.Code, w.Body.String())
	}
	if _, err := NewApprovalReplayTarget(nil, s, nil); err == nil {
		t.Fatal("incomplete frozen target list accepted")
	}
}

func TestApprovalsListReplayTerminalResults(t *testing.T) {
	s := approvals.NewMemStore()
	for _, success := range []bool{true, false} {
		a := seedApproval(t, s, "alice")
		_, _ = s.Decide(a.ID, approvals.StatusApproved, "bob", "")
		n := 1
		if !success {
			n = 4
		}
		var claimed approvals.ApprovalTicket
		for i := 0; i < n; i++ {
			claimed, _ = s.BeginReplay(a.ID)
		}
		_, _ = s.FinishReplay(a.ID, claimed.Attempts, approvals.ReplayOutcome{HTTPStatus: 207, Success: success, Summary: `{"kind":"fixture"}`})
	}
	r := newApprovalsTestRouter(NewApprovalsHandler(s, nil, nil))
	for _, status := range []string{"executed", "failed"} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("GET", "/api/approvals?status="+status, nil))
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"total":1`) || !strings.Contains(w.Body.String(), `"status":"`+status+`"`) || !strings.Contains(w.Body.String(), `"http_status":207`) || strings.Contains(w.Body.String(), "body_retained") {
			t.Errorf("%s: %d %s", status, w.Code, w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/api/approvals?status=invalid", nil))
	if w.Code != 400 {
		t.Fatalf("invalid status: %d", w.Code)
	}
}

func TestApprovalsReplayActualBusinessEnvelopes(t *testing.T) {
	for _, tc := range []struct {
		path, action string
		reply        interface{}
	}{
		{"/api/terminal/run", approvals.ActionTerminalCommand, RunCommandResponse{ExitCode: 1, Error: "PRIVATE_ERROR"}},
		{"/api/webshell/exec", approvals.ActionWebshellExec, ExecResponse{OK: false, Error: "PRIVATE_ERROR"}},
		{"/api/webshell/file", approvals.ActionWebshellExec, FileOpResponse{OK: false, Error: "PRIVATE_ERROR"}},
	} {
		t.Run(tc.path, func(t *testing.T) {
			r, s, _ := replayHTTPFixture(t, func(c *gin.Context) { c.JSON(200, tc.reply) }, nil)
			a, _ := s.CreateApprovalTicket(approvals.TicketRequest{ActionType: tc.action, Method: "POST", Path: tc.path, Requester: "alice"})
			_, _ = s.Decide(a.ID, approvals.StatusApproved, "bob", "")
			for n := 1; n <= 4; n++ {
				w := httptest.NewRecorder()
				req := httptest.NewRequest("POST", "/api/approvals/"+a.ID+"/replay", nil)
				req.Header.Set("X-Test-Username", "carol")
				r.ServeHTTP(w, req)
				want := "approved"
				if n == 4 {
					want = "failed"
				}
				if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"`+want+`"`) || !strings.Contains(w.Body.String(), `"http_status":200`) || strings.Contains(w.Body.String(), "PRIVATE_ERROR") {
					t.Fatalf("try %d: %d %s", n, w.Code, w.Body.String())
				}
			}
		})
	}
}

func TestApprovalsReplayActualSSECompletion(t *testing.T) {
	r, s, _ := replayHTTPFixture(t, func(c *gin.Context) {
		for _, event := range []streamEvent{{T: "out", D: `{"t":"exit","c":0}`, C: 0}, {T: "exit", C: 9}} {
			raw, _ := json.Marshal(event)
			c.SSEvent("", string(raw))
			c.Writer.Flush()
		}
	}, nil)
	a, _ := s.CreateApprovalTicket(approvals.TicketRequest{ActionType: approvals.ActionTerminalCommand, Method: "POST", Path: "/api/terminal/run/stream", Requester: "alice"})
	_, _ = s.Decide(a.ID, approvals.StatusApproved, "bob", "")
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/approvals/"+a.ID+"/replay", nil)
	req.Header.Set("X-Test-Username", "carol")
	r.ServeHTTP(w, req)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"approved"`) || !strings.Contains(w.Body.String(), `\"exit_code\":9`) {
		t.Fatalf("SSE outcome %d %s", w.Code, w.Body.String())
	}
}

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
