package approvals

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestGateRouterRegisterConflict(t *testing.T) {
	r := NewGateRouter()
	if err := r.Register(GateRoute{Method: "POST", PathPrefix: "/api/c2/tasks", Domain: "c2", ActionType: ActionC2Command, RiskLevel: RiskCritical, Display: "下发"}); err != nil {
		t.Fatalf("首次注册应成功: %v", err)
	}
	if err := r.Register(GateRoute{Method: "POST", PathPrefix: "/api/c2/tasks", Domain: "c2", ActionType: ActionC2Command, RiskLevel: RiskCritical, Display: "dup"}); err == nil {
		t.Fatal("同 method+prefix 重复注册应报冲突")
	}
	if err := r.Register(GateRoute{Method: "POST", PathPrefix: "/x", Domain: "x", ActionType: "bad", RiskLevel: RiskHigh, Display: "x"}); err != ErrInvalidActionType {
		t.Fatalf("非法 action_type 应 ErrInvalidActionType, got %v", err)
	}
	if err := r.Register(GateRoute{Method: "POST", PathPrefix: "/y", Domain: "y", ActionType: ActionTerminalCommand, RiskLevel: "medium", Display: "y"}); err == nil {
		t.Fatal("非法 risk_level 应报错")
	}
}

func TestGateRouterMatch(t *testing.T) {
	r := NewGateRouter()
	_ = r.Register(GateRoute{Method: "POST", PathPrefix: "/api/c2/tasks", Domain: "c2", ActionType: ActionC2Command, RiskLevel: RiskCritical, Display: "下发"})
	_ = r.Register(GateRoute{Method: "GET", PathPrefix: "/api/c2/tasks", Domain: "c2", ActionType: ActionC2Command, RiskLevel: RiskCritical, Display: "只读"})

	if _, ok := r.Match("POST", "/api/c2/tasks/abc"); !ok {
		t.Fatal("POST /api/c2/tasks/abc 应命中")
	}
	if _, ok := r.Match("DELETE", "/api/c2/tasks/abc"); ok {
		t.Fatal("DELETE 不应命中（method 精确）")
	}
	if _, ok := r.Match("GET", "/api/c2/tasks"); !ok {
		t.Fatal("GET 应命中（前缀）")
	}
	if _, ok := r.Match("POST", "/api/other"); ok {
		t.Fatal("未登记路由应放行")
	}
}

// countingStore 是 Store 间谍：统计 CreateApprovalTicket 调用次数（验收 §5.4 无第二创建路径）。
type countingStore struct {
	*MemStore
	creates int
}

func (s *countingStore) CreateApprovalTicket(req TicketRequest) (ApprovalTicket, error) {
	s.creates++
	return s.MemStore.CreateApprovalTicket(req)
}

func newGateTestRouter(store Store) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	gate := NewGateRouter()
	_ = gate.Register(GateRoute{Method: "POST", PathPrefix: "/api/gate-test/demo", Domain: "test", ActionType: ActionTerminalCommand, RiskLevel: RiskHigh, Display: "测试治理操作"})
	r.Use(gate.GateMiddleware(store, "authUsername"))
	r.POST("/api/gate-test/demo", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"reached": true}) })
	r.POST("/api/plain", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"reached": true}) })
	return r
}

func TestGateMiddlewareIntercepts(t *testing.T) {
	s := &countingStore{MemStore: NewMemStore()}
	r := newGateTestRouter(s)

	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/gate-test/demo", strings.NewReader(`{"cmd":"whoami"}`))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)

	if w.Code != http.StatusAccepted {
		t.Fatalf("命中路由应 202, got %d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"status":"pending"`) || !strings.Contains(w.Body.String(), `"approval_id"`) {
		t.Fatalf("Intake 响应缺失字段: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "body_retained") {
		t.Fatal("响应泄漏 body_retained")
	}
	if s.creates != 1 {
		t.Fatalf("产单应恰好一次（无第二路径）, got %d", s.creates)
	}
}

func TestGateMiddlewarePassThrough(t *testing.T) {
	s := &countingStore{MemStore: NewMemStore()}
	r := newGateTestRouter(s)

	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/plain", strings.NewReader(`{}`))
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("未登记路由应放行到 handler, got %d", w.Code)
	}
	if s.creates != 0 {
		t.Fatalf("未登记路由零产单, got %d", s.creates)
	}
}

func TestGateMiddlewareBodyTooLarge(t *testing.T) {
	s := &countingStore{MemStore: NewMemStore()}
	r := newGateTestRouter(s)

	big := strings.Repeat("a", MaxBodyBytes+1)
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/gate-test/demo", strings.NewReader(big))
	r.ServeHTTP(w, req)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("body>1MiB 应 413, got %d", w.Code)
	}
	if s.creates != 0 {
		t.Fatalf("body 超限零产单, got %d", s.creates)
	}
}

func TestGateMiddlewareAnonymousRequester(t *testing.T) {
	s := &countingStore{MemStore: NewMemStore()}
	r := newGateTestRouter(s)

	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/gate-test/demo", strings.NewReader(`{}`))
	r.ServeHTTP(w, req)

	if w.Code != http.StatusAccepted {
		t.Fatalf("应 202, got %d", w.Code)
	}
	tickets, _, _ := s.ListApprovals("", 10, 0)
	if len(tickets) != 1 || tickets[0].Requester != "anonymous" {
		t.Fatalf("无会话 requester 应回退 anonymous, got %+v", tickets)
	}
}
