package app

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"linksec-ai/internal/approvals"
	"linksec-ai/internal/audit"
	"linksec-ai/internal/handler"
	"linksec-ai/internal/security"
)

type approvalsAuditCollector struct{ entries []audit.Entry }

func (a *approvalsAuditCollector) RecordSystem(e audit.Entry) { a.entries = append(a.entries, e) }

func TestApprovalsReplayAssemblyAndEachAttemptAudit(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, code := range []int{201, 503, 200} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			s := approvals.NewMemStore()
			gate, err := approvals.NewDefaultGateRouter()
			if err != nil {
				t.Fatal(err)
			}
			h := handler.NewApprovalsHandler(s, nil, nil)
			r := gin.New()
			r.Use(func(c *gin.Context) {
				c.Set(security.ContextSessionKey, security.Session{UserID: "operator", Username: "operator", Scope: "all", Permissions: map[string]bool{"approval:write": true, "terminal:execute": true}})
				c.Set(security.ContextUsernameKey, "operator")
				c.Next()
			})
			r.Use(security.RBACMiddleware(nil))
			r.Use(gate.GateMiddleware(s, security.ContextUsernameKey))
			r.POST("/api/approvals/:id/replay", h.Replay)
			calls := 0
			for _, entry := range gate.Entries() {
				r.Handle(entry.Method, entry.PathPrefix, func(c *gin.Context) {
					calls++
					session, _ := security.CurrentSession(c)
					if session.Username != "system:replay" {
						t.Error("wrong execution principal")
					}
					if code == 200 {
						c.JSON(code, handler.RunCommandResponse{ExitCode: 5, Error: "PRIVATE_RESPONSE"})
					} else {
						c.JSON(code, gin.H{"secret": "PRIVATE_RESPONSE"})
					}
				})
			}
			collector := &approvalsAuditCollector{}
			if err := wireApprovalsReplay(r, h, s, gate, collector, nil); err != nil {
				t.Fatal(err)
			}
			a, err := s.CreateApprovalTicket(approvals.TicketRequest{ActionType: approvals.ActionTerminalCommand, Method: "POST", Path: "/api/terminal/run", Requester: "alice"})
			if err != nil {
				t.Fatal(err)
			}
			_, _ = s.Decide(a.ID, approvals.StatusApproved, "bob", "")
			attempts := 1
			if code != 201 {
				attempts = 4
			}
			for n := 1; n <= attempts; n++ {
				w := httptest.NewRecorder()
				r.ServeHTTP(w, httptest.NewRequest("POST", "/api/approvals/"+a.ID+"/replay", nil))
				if w.Code != 200 || len(collector.entries) != n || calls != n {
					t.Fatalf("try %d: code %d events %d calls %d", n, w.Code, len(collector.entries), calls)
				}
				ev := collector.entries[n-1]
				result := "success"
				if code != 201 {
					result = "failure"
				}
				if ev.Actor != "system:replay" || ev.Action != "approval_exec" || ev.Category != "approvals" || ev.Result != result || ev.ResourceID != a.ID || ev.Detail["on_behalf_of"] != "bob" || ev.Detail["attempts"] != n || ev.Detail["Actor"] != "system:replay" || ev.Detail["http_status"] != code {
					t.Fatalf("audit: %+v", ev)
				}
				if strings.Contains(ev.Detail["result"].(string), "PRIVATE_RESPONSE") {
					t.Fatal("raw response in audit")
				}
			}
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest("POST", "/api/approvals/"+a.ID+"/replay", nil))
			if w.Code != 409 || len(collector.entries) != attempts || calls != attempts {
				t.Fatal("terminal replay executed/audited again")
			}
			_, total, _ := s.ListApprovals("", 50, 0)
			if total != 1 {
				t.Fatal("replay created another ticket")
			}
		})
	}
}

func TestApprovalsReplayProductionBinding(t *testing.T) {
	raw, err := os.ReadFile("app.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	ensure := strings.Index(src, "approvalsStore.EnsureReplaySchema()")
	construct := strings.Index(src, "handler.NewApprovalsHandler(approvalsStore")
	if ensure < 0 || construct < 0 || ensure > construct {
		t.Fatal("replay schema must precede approval store use")
	}
	for _, want := range []string{
		`protected.POST("/approvals/:id/replay", approvalsHandler.Replay)`,
		`approvalsHandler.SetAudit(auditSvc)`,
		`approvals.NewDefaultGateRouter()`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("missing production binding %s", want)
		}
	}
	wire := strings.Index(src, "wireApprovalsReplay(router, approvalsHandler, approvalsStore, approvalsGateRouter, auditSvc,")
	lastTarget := strings.Index(src, `c2Routes.POST("/files/upload"`)
	if wire < 0 || wire < lastTarget {
		t.Fatal("replay must bind after all target routes are registered")
	}
}

// TestApprovalsCreateAuditBinding 静态断言：装配层已绑定 approval_create 审计
// （SetCreateAudit → auditSvc.RecordSystem，Actor=requester）。
// 进程内接缝无 gin ctx，严禁 RecordOK(nil,...)（Actor 默认 admin，归属失真）。
func TestApprovalsCreateAuditBinding(t *testing.T) {
	src, err := os.ReadFile("app.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	for _, want := range []string{
		"SetCreateAudit",
		"RecordSystem",
		"Actor:",
		`"approval_create"`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("app.go 缺 approval_create 装配绑定 %q", want)
		}
	}
	if strings.Contains(s, "RecordOK(nil") {
		t.Fatal("严禁 RecordOK(nil,...) 默认 admin，须用 RecordSystem + Actor=requester")
	}
}
