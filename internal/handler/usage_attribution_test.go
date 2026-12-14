package handler

import (
	"errors"
	"testing"

	"linksec-ai/internal/tokenmeter"

)

// Task 8（归属强制）：kind 映射、错误构造与 payload 形状——纯函数，
// 不依赖 DB（本机无 CGO）。

func TestKindFromOrchMode(t *testing.T) {
	cases := []struct {
		orchMode string
		want     tokenmeter.Kind
	}{
		{"eino_single", tokenmeter.KindAnalysis},
		{"", tokenmeter.KindOrchestration},
		{"deep", tokenmeter.KindOrchestration},
		{"plan_execute", tokenmeter.KindOrchestration},
		{"supervisor", tokenmeter.KindOrchestration},
		{"anything-else", tokenmeter.KindOrchestration},
	}
	for _, tc := range cases {
		if got := kindFromOrchMode(tc.orchMode); got != tc.want {
			t.Errorf("kindFromOrchMode(%q) = %q, want %q", tc.orchMode, got, tc.want)
		}
	}
}

func TestUsageAttributionErrorConstructors(t *testing.T) {
	missing := usageAttributionMissing()
	if missing.Kind != "project_required" {
		t.Errorf("missing.Kind = %q", missing.Kind)
	}
	if missing.Error() == "" {
		t.Error("missing 错误文案应非空且含绑定指引")
	}
	notFound := usageAttributionNotFound("p99")
	if notFound.Kind != "project_not_found" {
		t.Errorf("notFound.Kind = %q", notFound.Kind)
	}
}

func TestUsageErrorPayload(t *testing.T) {
	// UsageAttributionError → 400 payload {error, error_kind}。
	err := usageAttributionMissing()
	status, h := usageErrorResponse(err)
	if status != 400 {
		t.Errorf("状态码应 400，got %d", status)
	}
	if h["error_kind"] != "project_required" || h["error"] == nil {
		t.Errorf("payload 形状错误: %+v", h)
	}
	// 非归属错误 → 500 内部错误 payload。
	status2, h2 := usageErrorResponse(errors.New("其他错误"))
	if status2 != 500 {
		t.Errorf("非归属错误应 500，got %d", status2)
	}
	if h2["error_kind"] != "internal" {
		t.Errorf("非归属错误 error_kind 应 internal，got %v", h2["error_kind"])
	}
}

func TestUsageAttributionErrorIsDetection(t *testing.T) {
	// errors.As 识别（prep 返回包装错误时仍可判别）。
	err := usageAttributionNotFound("x")
	var attrErr *UsageAttributionError
	if !errors.As(err, &attrErr) || attrErr.Kind != "project_not_found" {
		t.Errorf("errors.As 应识别归属错误，got %v", err)
	}
}
