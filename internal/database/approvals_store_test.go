package database

import (
	"os"
	"strings"
	"testing"
)

// TestApprovalsStoreCreateAuditHook 静态断言：生产 SQLite store 已装配 approval_create 审计钩子
// （onCreate 字段 + SetCreateAudit + 成功创建后调用 approvals.FireCreateAudit），
// 防止与 MemStore 双实现漂移（契约 §1.4「approval_create（创建接缝触发）」生产链路落地）。
func TestApprovalsStoreCreateAuditHook(t *testing.T) {
	src, err := os.ReadFile("approvals_store.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	for _, want := range []string{
		"onCreate",
		"SetCreateAudit",
		"approvals.CreateAuditFunc",
		"approvals.FireCreateAudit",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("approvals_store.go 缺审批创建审计钩子 %q", want)
		}
	}
}
