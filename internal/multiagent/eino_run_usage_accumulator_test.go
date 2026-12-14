package multiagent

import (
	"testing"

	"github.com/cloudwego/eino/schema"
)

func TestEinoRunUsageAccumulatorSumsModelCalls(t *testing.T) {
	acc := newEinoRunUsageAccumulator()
	acc.AddUsage(&schema.TokenUsage{
		PromptTokens:     10,
		CompletionTokens: 4,
		TotalTokens:      14,
		PromptTokenDetails: schema.PromptTokenDetails{
			CachedTokens: 3,
		},
		CompletionTokensDetails: schema.CompletionTokensDetails{
			ReasoningTokens: 2,
		},
	})
	msg := schema.AssistantMessage("ok", nil)
	msg.ResponseMeta = &schema.ResponseMeta{Usage: &schema.TokenUsage{
		PromptTokens:     7,
		CompletionTokens: 5,
		TotalTokens:      12,
		CompletionTokensDetails: schema.CompletionTokensDetails{
			ReasoningTokens: 1,
		},
	}}
	acc.AddMessage(msg)

	got := acc.Summary()
	if got.ModelCalls != 2 || got.PromptTokens != 17 || got.CompletionTokens != 9 || got.TotalTokens != 26 || got.CachedTokens != 3 || got.ReasoningTokens != 3 {
		t.Fatalf("summary = %#v", got)
	}
}

func TestEinoRunUsageAccumulatorEmitOnce(t *testing.T) {
	acc := newEinoRunUsageAccumulator()
	acc.AddUsage(&schema.TokenUsage{PromptTokens: 1, CompletionTokens: 2, TotalTokens: 3})
	var events []map[string]interface{}
	progress := func(eventType, _ string, data interface{}) {
		if eventType != "eino_usage_summary" {
			return
		}
		if m, ok := data.(map[string]interface{}); ok {
			events = append(events, m)
		}
	}

	if !acc.EmitOnce("conv-1", "deep", "final", "gpt-test", progress, nil) {
		t.Fatal("first emit should return true")
	}
	if acc.EmitOnce("conv-1", "deep", "partial", "gpt-test", progress, nil) {
		t.Fatal("second emit should return false")
	}
	if len(events) != 1 {
		t.Fatalf("events = %#v, want one usage summary", events)
	}
	if events[0]["conversationId"] != "conv-1" || events[0]["orchestration"] != "deep" || events[0]["reason"] != "final" || events[0]["model"] != "gpt-test" || events[0]["totalTokens"] != 3 {
		t.Fatalf("event = %#v", events[0])
	}
}

func TestMaxEinoTokenUsageUsesLargestStreamChunkValues(t *testing.T) {
	var got *schema.TokenUsage
	got = maxEinoTokenUsage(got, &schema.TokenUsage{PromptTokens: 10, CompletionTokens: 2, TotalTokens: 12})
	got = maxEinoTokenUsage(got, &schema.TokenUsage{
		PromptTokens:     9,
		CompletionTokens: 5,
		TotalTokens:      14,
		CompletionTokensDetails: schema.CompletionTokensDetails{
			ReasoningTokens: 3,
		},
	})

	if got.PromptTokens != 10 || got.CompletionTokens != 5 || got.TotalTokens != 14 || got.CompletionTokensDetails.ReasoningTokens != 3 {
		t.Fatalf("usage = %#v", got)
	}
}

// Task 8（逐调用记账）：accumulator 的 recorder 回调——每次有效 usage 恰调
// 一次，空/无效不调，与 EmitOnce 汇总互不影响。

func TestEinoRunUsageAccumulatorRecordsEachUsage(t *testing.T) {
	var recorded []*schema.TokenUsage
	acc := newEinoRunUsageAccumulator()
	acc.SetUsageRecorder(func(u *schema.TokenUsage) { recorded = append(recorded, u) })

	acc.AddUsage(&schema.TokenUsage{PromptTokens: 10, CompletionTokens: 2, TotalTokens: 12})
	acc.AddUsage(&schema.TokenUsage{PromptTokens: 5, CompletionTokens: 1, TotalTokens: 6})
	// 空 usage 不记。
	acc.AddUsage(nil)
	acc.AddUsage(&schema.TokenUsage{})
	// 消息路径同样过 recorder。
	msg := schema.AssistantMessage("ok", nil)
	msg.ResponseMeta = &schema.ResponseMeta{Usage: &schema.TokenUsage{PromptTokens: 3, TotalTokens: 3}}
	acc.AddMessage(msg)

	if len(recorded) != 3 {
		t.Fatalf("应恰记 3 次有效调用，got %d", len(recorded))
	}
	if recorded[0].PromptTokens != 10 || recorded[2].PromptTokens != 3 {
		t.Errorf("记录的 usage 顺序/数值错误: %+v %+v", recorded[0], recorded[2])
	}
	// 汇总不受 recorder 影响（仍是 3 calls）。
	if got := acc.Summary(); got.ModelCalls != 3 || got.PromptTokens != 18 {
		t.Errorf("汇总应不受 recorder 影响: %+v", got)
	}
	// EmitOnce 不重复触发 recorder。
	before := len(recorded)
	acc.EmitOnce("c", "deep", "final", "m", nil, nil)
	if len(recorded) != before {
		t.Error("EmitOnce 不应触发 recorder")
	}
}

func TestEinoRunUsageAccumulatorWithoutRecorder(t *testing.T) {
	// recorder 未设置时行为与旧版完全一致。
	acc := newEinoRunUsageAccumulator()
	acc.AddUsage(&schema.TokenUsage{PromptTokens: 1, TotalTokens: 1})
	if got := acc.Summary(); got.ModelCalls != 1 {
		t.Fatalf("无 recorder 时汇总应正常，got %+v", got)
	}
}
