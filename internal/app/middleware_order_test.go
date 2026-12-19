package app

import (
	"os"
	"strings"
	"testing"
)

// TestGateMiddlewareOrdering 锁定治理 Gate 装配序 Auth→RBAC→Gate（契约 §5.2：401/403 优先于拦截，未授权零产单）。
// 静态断言：app.go 中三个 protected.Use 装配标记的相对次序必须严格为 auth < rbac < gate。
func TestGateMiddlewareOrdering(t *testing.T) {
	raw, err := os.ReadFile("app.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	authIdx := strings.Index(src, "protected.Use(security.AuthMiddleware(")
	rbacIdx := strings.Index(src, "protected.Use(security.RBACMiddlewareWithDenyHook(")
	gateIdx := strings.Index(src, "protected.Use(approvalsGateRouter.GateMiddleware(")
	if authIdx < 0 || rbacIdx < 0 || gateIdx < 0 {
		t.Fatalf("缺少装配标记: auth=%d rbac=%d gate=%d", authIdx, rbacIdx, gateIdx)
	}
	if !(authIdx < rbacIdx && rbacIdx < gateIdx) {
		t.Fatalf("装配序错误: auth=%d rbac=%d gate=%d（应 Auth→RBAC→Gate）", authIdx, rbacIdx, gateIdx)
	}
}
