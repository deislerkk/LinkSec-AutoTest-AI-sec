package app

import (
	"html/template"
	"os"
	"strings"
	"testing"
)

// TestIndexTemplateParsesAndContainsP1Markers P1 前端冒烟（无 CGO 依赖的替代验证）：
// index.html 仍是合法 Go 模板（我方插入了大段 HTML，若模板语法被破坏，生产 GET / 将渲染失败），
// 渲染输出同时包含 P1 新增标记与被替换但保留的 C2/WebShell 页面区块（功能零丢失）。
func TestIndexTemplateParsesAndContainsP1Markers(t *testing.T) {
	tpl, err := template.ParseFiles("../../web/templates/index.html")
	if err != nil {
		t.Fatalf("index.html 模板解析失败: %v", err)
	}
	var sb strings.Builder
	if err := tpl.Execute(&sb, map[string]any{"Version": "v1.7.19-test"}); err != nil {
		t.Fatalf("模板执行失败: %v", err)
	}
	out := sb.String()
	if !strings.Contains(out, "v1.7.19-test") {
		t.Error("渲染输出缺少 {{.Version}} 注入结果")
	}

	mustContain := []string{
		// P1 新增：皮肤 + 6 个占位页 + 6 个导航入口
		`heroui-skin.css`,
		`id="page-token-usage"`,
		`id="page-code-audit"`,
		`id="page-tools-inspect"`,
		`id="page-components"`,
		`id="page-approvals"`,
		`id="page-bots"`,
		`data-page="token-usage"`,
		`data-page="code-audit"`,
		`data-page="tools-inspect"`,
		`data-page="components"`,
		`data-page="approvals"`,
		`data-page="bots"`,
		// 功能零丢失：被替换入口的原页面区块仍在 DOM
		`id="page-c2-listeners"`,
		`id="page-c2-sessions"`,
		`id="page-webshell"`,
		// 原有导航不受影响
		`id="page-dashboard"`,
		`id="page-chat"`,
		`id="page-hitl"`,
	}
	for _, marker := range mustContain {
		if !strings.Contains(out, marker) {
			t.Errorf("渲染输出缺少标记 %q", marker)
		}
	}
}

// TestApiDocsTemplateParses api-docs.html 模板完整性（本轮未改，防意外破坏）。
func TestApiDocsTemplateParses(t *testing.T) {
	if _, err := os.Stat("../../web/templates/api-docs.html"); err != nil {
		t.Fatalf("api-docs.html 不存在: %v", err)
	}
	if _, err := template.ParseFiles("../../web/templates/api-docs.html"); err != nil {
		t.Fatalf("api-docs.html 模板解析失败: %v", err)
	}
}
