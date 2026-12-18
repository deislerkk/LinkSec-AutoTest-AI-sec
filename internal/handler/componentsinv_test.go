package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"linksec-ai/internal/componentsinv"
	"linksec-ai/internal/database"
	"linksec-ai/internal/security"
)

type fakeCompProjectAccess struct {
	projects map[string]bool
	grants   map[string]map[string]bool // userID -> projectID -> allowed
}

func (f *fakeCompProjectAccess) ProjectExists(projectID string) bool {
	return f.projects[projectID]
}

func (f *fakeCompProjectAccess) CanAccessProject(userID, scope, projectID string) bool {
	if scope == "" || scope == database.RBACScopeAll {
		return true
	}
	if f.grants == nil || f.grants[userID] == nil {
		return false
	}
	return f.grants[userID][projectID]
}

func newComponentsTestRouter(h *ComponentsHandler, projects componentsProjectAccess) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		if c.Request.Header.Get("X-Test-Anonymous") == "1" {
			c.Next()
			return
		}
		uid := c.Request.Header.Get("X-Test-UserID")
		if uid == "" {
			uid = "u-admin"
		}
		uname := c.Request.Header.Get("X-Test-Username")
		if uname == "" {
			uname = "admin"
		}
		scope := c.Request.Header.Get("X-Test-Scope")
		if scope == "" {
			scope = database.RBACScopeAll
		}
		c.Set(security.ContextSessionKey, security.Session{UserID: uid, Username: uname, Scope: scope})
		c.Set(security.ContextUsernameKey, uname)
		c.Set(security.ContextUserScopeKey, scope)
		c.Next()
	})
	r.GET("/api/components", h.List)
	r.GET("/api/components/stats", h.Stats)
	return r
}

func seedComponents(t *testing.T, m *componentsinv.MemStore, projectID string) {
	t.Helper()
	seeds := []componentsinv.Fingerprint{
		{Host: "10.0.0.3", Port: 80, Name: "apache"},
		{Host: "10.0.0.1", Port: 80, Name: "nginx", Version: "1.18.0", VulnIDs: []string{"CVE-1"}},
		{Host: "10.0.0.1", Port: 22, Name: "openssh"},
	}
	for _, s := range seeds {
		if _, err := m.UpsertComponent(projectID, s); err != nil {
			t.Fatal(err)
		}
	}
}

func TestComponentsListMissingProject(t *testing.T) {
	m := componentsinv.NewMemStore()
	h := NewComponentsHandler(m, nil, &fakeCompProjectAccess{projects: map[string]bool{}})
	r := newComponentsTestRouter(h, nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/components", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("缺 project_id 应 400，got %d", w.Code)
	}
	var body map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if body["error_kind"] != "project_required" {
		t.Fatalf("error_kind=%v want project_required", body["error_kind"])
	}
}

func TestComponentsListProjectNotFound(t *testing.T) {
	m := componentsinv.NewMemStore()
	h := NewComponentsHandler(m, nil, &fakeCompProjectAccess{projects: map[string]bool{"proj-1": true}})
	r := newComponentsTestRouter(h, nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/components?project_id=ghost", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("项目不存在应 400，got %d", w.Code)
	}
}

func TestComponentsListForbidden(t *testing.T) {
	m := componentsinv.NewMemStore()
	seedComponents(t, m, "proj-1")
	access := &fakeCompProjectAccess{projects: map[string]bool{"proj-1": true}}
	h := NewComponentsHandler(m, nil, access)
	r := newComponentsTestRouter(h, access)
	req := httptest.NewRequest(http.MethodGet, "/api/components?project_id=proj-1", nil)
	req.Header.Set("X-Test-Scope", database.RBACScopeOwn) // own 但无 grant
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("越权应 403，got %d", w.Code)
	}
}

func TestComponentsListOK(t *testing.T) {
	m := componentsinv.NewMemStore()
	seedComponents(t, m, "proj-1")
	access := &fakeCompProjectAccess{projects: map[string]bool{"proj-1": true}}
	h := NewComponentsHandler(m, nil, access)
	r := newComponentsTestRouter(h, access)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/components?project_id=proj-1", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d want 200", w.Code)
	}
	var resp struct {
		Components []componentsinv.Component `json:"components"`
		Total      int                       `json:"total"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Total != 3 || len(resp.Components) != 3 {
		t.Fatalf("total=%d len=%d want 3/3", resp.Total, len(resp.Components))
	}
	// 排序：host 升序, name 升序
	wantOrder := []string{"10.0.0.1:nginx", "10.0.0.1:openssh", "10.0.0.3:apache"}
	for i, c := range resp.Components {
		if c.Host+":"+c.Name != wantOrder[i] {
			t.Fatalf("排序错 idx=%d got=%s:%s want=%s", i, c.Host, c.Name, wantOrder[i])
		}
	}
}

func TestComponentsListHostFilterAndPagination(t *testing.T) {
	m := componentsinv.NewMemStore()
	seedComponents(t, m, "proj-1")
	access := &fakeCompProjectAccess{projects: map[string]bool{"proj-1": true}}
	h := NewComponentsHandler(m, nil, access)
	r := newComponentsTestRouter(h, access)

	// host 过滤
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/components?project_id=proj-1&host=10.0.0.1", nil))
	var resp struct {
		Total int `json:"total"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp.Total != 2 {
		t.Fatalf("host 过滤 total=%d want 2", resp.Total)
	}

	// 分页 limit=1 offset=1
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, httptest.NewRequest(http.MethodGet, "/api/components?project_id=proj-1&limit=1&offset=1", nil))
	var resp2 struct {
		Components []componentsinv.Component `json:"components"`
		Total      int                       `json:"total"`
	}
	_ = json.Unmarshal(w2.Body.Bytes(), &resp2)
	if resp2.Total != 3 || len(resp2.Components) != 1 {
		t.Fatalf("分页 total=%d len=%d want 3/1", resp2.Total, len(resp2.Components))
	}
	if resp2.Components[0].Host+":"+resp2.Components[0].Name != "10.0.0.1:openssh" {
		t.Fatalf("offset=1 应返回第 2 条，got %s:%s", resp2.Components[0].Host, resp2.Components[0].Name)
	}

	// host 非法字符 400
	w3 := httptest.NewRecorder()
	r.ServeHTTP(w3, httptest.NewRequest(http.MethodGet, "/api/components?project_id=proj-1&host=a+b", nil))
	if w3.Code != http.StatusBadRequest {
		t.Fatalf("host 非法字符应 400，got %d", w3.Code)
	}
	// limit 非法 400
	w4 := httptest.NewRecorder()
	r.ServeHTTP(w4, httptest.NewRequest(http.MethodGet, "/api/components?project_id=proj-1&limit=9999", nil))
	if w4.Code != http.StatusBadRequest {
		t.Fatalf("limit 超限应 400，got %d", w4.Code)
	}
}

func TestComponentsStats(t *testing.T) {
	m := componentsinv.NewMemStore()
	seedComponents(t, m, "proj-1")
	access := &fakeCompProjectAccess{projects: map[string]bool{"proj-1": true}}
	h := NewComponentsHandler(m, nil, access)
	r := newComponentsTestRouter(h, access)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/components/stats?project_id=proj-1", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d want 200", w.Code)
	}
	var st componentsinv.ComponentsStats
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Total != 3 || st.WithVulns != 1 {
		t.Fatalf("total=%d with_vulns=%d want 3/1", st.Total, st.WithVulns)
	}
	if st.ByHost["10.0.0.1"] != 2 || st.ByHost["10.0.0.3"] != 1 {
		t.Fatalf("by_host=%v", st.ByHost)
	}
}
