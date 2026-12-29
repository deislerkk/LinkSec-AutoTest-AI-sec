package approvals

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGateRetainsExactContentType(t *testing.T) {
	s := NewMemStore()
	r := newGateTestRouter(s)
	req := httptest.NewRequest(http.MethodPost, "/api/gate-test/demo", strings.NewReader("raw multipart fixture"))
	req.Header.Set("Content-Type", `multipart/form-data; boundary="original-boundary"`)
	r.ServeHTTP(httptest.NewRecorder(), req)
	items, _, _ := s.ListApprovals("", 10, 0)
	if len(items) != 1 || items[0].ContentType != `multipart/form-data; boundary="original-boundary"` {
		t.Fatalf("media type not retained: %+v", items)
	}
}

// Removing a registration, changing its metadata, or treating :id literally
// must prevent the corresponding real request from receiving the frozen entry.
func TestDefaultGateRoutesFrozen(t *testing.T) {
	r, err := NewDefaultGateRouter()
	if err != nil {
		t.Fatal(err)
	}
	want := []GateRoute{
		{"POST", "/api/c2/tasks", "c2", "c2_command", "critical", "下发 C2 任务"},
		{"POST", "/api/c2/sessions/:id/tasks", "c2", "c2_command", "critical", "对会话下发 C2 任务"},
		{"POST", "/api/c2/listeners", "c2", "c2_command", "critical", "创建 C2 监听器"},
		{"POST", "/api/c2/listeners/:id/start", "c2", "c2_command", "critical", "启动 C2 监听器"},
		{"POST", "/api/c2/payloads/oneliner", "c2", "payload_generate", "high", "生成一句话载荷"},
		{"POST", "/api/c2/payloads/build", "c2", "payload_generate", "high", "构建载荷"},
		{"POST", "/api/c2/files/upload", "c2", "c2_command", "high", "向植入体上传文件"},
		{"POST", "/api/webshell/exec", "webshell", "webshell_exec", "critical", "WebShell 命令执行"},
		{"POST", "/api/webshell/file", "webshell", "webshell_exec", "high", "WebShell 文件操作"},
		{"POST", "/api/terminal/run", "terminal", "terminal_command", "high", "终端命令执行"},
		{"POST", "/api/terminal/run/stream", "terminal", "terminal_command", "high", "终端流式命令执行"},
		{"POST", "/api/gate-test/demo", "test", "terminal_command", "high", "测试治理操作"},
	}
	if len(r.routes) != len(want) {
		t.Fatalf("registrations = %d, want %d", len(r.routes), len(want))
	}
	for _, entry := range want {
		path := strings.ReplaceAll(entry.PathPrefix, ":id", "session-42")
		got, ok := r.Match(entry.Method, path)
		if !ok || got != entry {
			t.Errorf("%s: got %+v, %v; want %+v", path, got, ok, entry)
		}
		if err := r.Register(entry); err == nil {
			t.Errorf("duplicate accepted: %s", path)
		}
	}
}

func TestDefaultGateExclusions(t *testing.T) {
	r, err := NewDefaultGateRouter()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/api/c2/listeners/listener-1/stop", "/api/c2/tasks/task-1/cancel",
		"/api/c2/profiles", "/api/c2/sessions/s1/sleep", "/api/robot/test",
		"/api/approvals/a1/replay", "/api/c2/sessions//tasks",
	} {
		if got, ok := r.Match("POST", path); ok {
			t.Errorf("excluded %s matched %+v", path, got)
		}
	}
	for _, method := range []string{"GET", "PUT", "DELETE"} {
		if _, ok := r.Match(method, "/api/c2/listeners/one/start"); ok {
			t.Errorf("%s must not match POST", method)
		}
	}
}
