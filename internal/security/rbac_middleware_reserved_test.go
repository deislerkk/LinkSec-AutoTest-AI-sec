package security

import (
	"net/http"
	"testing"
)

// TestReservedFeaturePermissions P1 预留功能域的路由 → 权限映射。
// 覆盖六个新前缀（usage / code-audit / tools / components / approvals / bots）
// 的读写分权，以及关键的顺序回归：/usage/tokens 必须仍然映射 dashboard:read，
// 不能被新加的 /usage 前缀分支吃掉（switch 顺序匹配）。
func TestReservedFeaturePermissions(t *testing.T) {
	cases := []struct {
		method string
		path   string
		want   string
	}{
		// 新预留域：读 → :read，写/删 → :write / :delete
		{http.MethodGet, "/api/usage", "usage:read"},
		{http.MethodGet, "/api/usage/entries", "usage:read"},
		{http.MethodGet, "/api/usage/prices", "usage:read"},
		{http.MethodPut, "/api/usage/prices", "usage:write"},
		{http.MethodGet, "/api/code-audit/jobs", "codeaudit:read"},
		{http.MethodPost, "/api/code-audit/plan", "codeaudit:write"},
		{http.MethodGet, "/api/tools/status", "tools:read"},
		{http.MethodPost, "/api/tools/repair-all", "tools:write"},
		{http.MethodGet, "/api/components", "component:read"},
		{http.MethodPost, "/api/components", "component:write"},
		{http.MethodGet, "/api/approvals", "approval:read"},
		{http.MethodPost, "/api/approvals/abc/approve", "approval:write"},
		{http.MethodPost, "/api/approvals/abc/deny", "approval:write"},
		{http.MethodGet, "/api/bots/types", "bot:read"},
		{http.MethodPost, "/api/bots/channels", "bot:write"},

		// 顺序回归：既有端点不受新前缀影响
		{http.MethodGet, "/api/usage/tokens", "dashboard:read"},
		{http.MethodGet, "/api/conversations/c1/token-usage", "chat:read"},

		// 既有域不受影响（抽样）
		{http.MethodGet, "/api/c2/listeners", "c2:read"},
		{http.MethodPost, "/api/c2/listeners", "c2:write"},
		{http.MethodGet, "/api/webshell/connections", "webshell:read"},
		{http.MethodGet, "/api/projects", "project:read"},
	}
	for _, tc := range cases {
		if got := permissionForRequest(tc.method, tc.path); got != tc.want {
			t.Errorf("permissionForRequest(%s %s) = %q, want %q", tc.method, tc.path, got, tc.want)
		}
	}
}

// TestReservedPermissionsInCatalog 预留域权限必须已登记在权限目录（RBAC 元数据可见）。
func TestReservedPermissionsInCatalog(t *testing.T) {
	for _, perm := range []string{
		"usage:read", "usage:write",
		"codeaudit:read", "codeaudit:write",
		"tools:read", "tools:write",
		"component:read", "component:write",
		"approval:read", "approval:write",
		"bot:read", "bot:write",
	} {
		if _, ok := PermissionCatalog[perm]; !ok {
			t.Errorf("permission %q missing from PermissionCatalog", perm)
		}
	}
}
