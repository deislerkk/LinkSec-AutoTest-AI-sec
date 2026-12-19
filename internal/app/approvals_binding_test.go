package app

import (
	"os"
	"strings"
	"testing"
)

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
