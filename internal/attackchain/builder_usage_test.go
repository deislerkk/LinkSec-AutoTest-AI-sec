package attackchain

import (
	"testing"

	"linksec-ai/internal/tokenmeter"
)

// Task 9（攻击链记账）：OpenAI 兼容 usage 解析 → tokenmeter 记账条目，
// kind=chain_analysis。纯函数，不依赖 DB/网络。

func TestParseChatCompletionUsageFull(t *testing.T) {
	body := []byte(`{"choices":[],"usage":{
		"prompt_tokens": 5321,
		"prompt_tokens_details": {"cached_tokens": 2048},
		"completion_tokens": 412,
		"completion_tokens_details": {"reasoning_tokens": 90},
		"total_tokens": 5733
	}}`)
	got, ok := parseChatCompletionUsage(body)
	if !ok {
		t.Fatal("完整 usage 应解析成功")
	}
	if got.PromptTokens != 5321 || got.CachedTokens != 2048 ||
		got.CompletionTokens != 412 || got.ReasoningTokens != 90 || got.TotalTokens != 5733 {
		t.Errorf("解析错误: %+v", got)
	}
	if got.Estimated {
		t.Error("供应商计量应为实测")
	}
}

func TestParseChatCompletionUsageNoDetails(t *testing.T) {
	// 缺 details 对象：明细计数为 0，总数保留。
	body := []byte(`{"usage":{"prompt_tokens":100,"completion_tokens":20,"total_tokens":120}}`)
	got, ok := parseChatCompletionUsage(body)
	if !ok {
		t.Fatal("无 details 的 usage 应解析成功")
	}
	if got.PromptTokens != 100 || got.CachedTokens != 0 || got.ReasoningTokens != 0 {
		t.Errorf("明细缺省应为 0: %+v", got)
	}
}

func TestParseChatCompletionUsageTopLevelCacheFallback(t *testing.T) {
	// 部分网关（DeepSeek）把缓存命中放在顶层 prompt_cache_hit_tokens。
	body := []byte(`{"usage":{"prompt_tokens":100,"completion_tokens":10,"total_tokens":110,"prompt_cache_hit_tokens":60}}`)
	got, ok := parseChatCompletionUsage(body)
	if !ok {
		t.Fatal("顶层缓存命中回退应解析成功")
	}
	if got.CachedTokens != 60 {
		t.Errorf("顶层缓存命中应作回退: got CachedTokens=%d, want 60", got.CachedTokens)
	}
}

func TestParseChatCompletionUsageMissing(t *testing.T) {
	if _, ok := parseChatCompletionUsage([]byte(`{"choices":[]}`)); ok {
		t.Error("缺 usage 应返回 !ok")
	}
	if _, ok := parseChatCompletionUsage([]byte(`not json`)); ok {
		t.Error("非法 JSON 应返回 !ok")
	}
}

func TestParseChatCompletionUsageTotalFallback(t *testing.T) {
	// total 缺失时由 prompt+completion 补齐（契约归一化语义）。
	body := []byte(`{"usage":{"prompt_tokens":7,"completion_tokens":3}}`)
	got, ok := parseChatCompletionUsage(body)
	if !ok || got.TotalTokens != 10 {
		t.Errorf("total 缺失应补齐为 10，got %+v ok=%v", got, ok)
	}
}

func TestChainUsageEntryShape(t *testing.T) {
	// 记账条目形状：kind=chain_analysis、title 固定、模型取配置。
	var recorded []tokenmeter.Entry
	rec := func(e tokenmeter.Entry) { recorded = append(recorded, e) }
	RecordChainUsage(rec, "p1", "admin", "run-1", "glm-4.6", tokenmeter.Usage{PromptTokens: 10, TotalTokens: 10})
	if len(recorded) != 1 {
		t.Fatalf("应恰记一条，got %d", len(recorded))
	}
	e := recorded[0]
	if e.ProjectID != "p1" || e.Kind != tokenmeter.KindChainAnalysis || e.Actor != "admin" ||
		e.RunID != "run-1" || e.Model != "glm-4.6" {
		t.Errorf("条目形状错误: %+v", e)
	}
	if e.Usage.PromptTokens != 10 {
		t.Errorf("usage 透传错误: %+v", e.Usage)
	}
}
