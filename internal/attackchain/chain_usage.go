package attackchain

// 攻击链 AI 分析的用量记账（v1.7.21 决策③：裸调用中仅攻击链 builder 补
// chain_analysis 入账）。归属只取本次请求的对话绑定项目（契约原则：请求体
// 是归属的唯一来源，不回退、不推导）；其余裸调用（摘要子模型、plan_execute
// planner、fofa、HITL 代审、vision、工作流草稿、知识库改写）不入账，见
// internal/handler/usage_attribution.go 的盲区清单。

import (
	"encoding/json"

	"linksec-ai/internal/tokenmeter"
)

// chatCompletionUsageBody 是 OpenAI 兼容响应里记账需要的部分。
type chatCompletionUsageBody struct {
	Usage *struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
		TotalTokens      int `json:"total_tokens"`
		// DeepSeek 等网关把缓存命中放在顶层。
		PromptCacheHitTokens int `json:"prompt_cache_hit_tokens"`
		PromptDetails        *struct {
			CachedTokens int `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
		CompletionDetails *struct {
			ReasoningTokens int `json:"reasoning_tokens"`
		} `json:"completion_tokens_details"`
	} `json:"usage"`
}

// parseChatCompletionUsage 从 OpenAI 兼容响应体解析一次调用的用量。
// usage 缺失/不可解码返回 !ok（失败调用不记账）；缓存命中优先取
// prompt_tokens_details.cached_tokens，缺省回退顶层 prompt_cache_hit_tokens；
// total 缺失时由 prompt+completion 补齐。estimated 恒 false（实测）。
func parseChatCompletionUsage(body []byte) (tokenmeter.Usage, bool) {
	var out chatCompletionUsageBody
	if err := json.Unmarshal(body, &out); err != nil || out.Usage == nil {
		return tokenmeter.Usage{}, false
	}
	u := out.Usage
	usage := tokenmeter.Usage{
		PromptTokens:     u.PromptTokens,
		CompletionTokens: u.CompletionTokens,
		TotalTokens:      u.TotalTokens,
		CachedTokens:     u.PromptCacheHitTokens, // 顶层回退
	}
	if u.PromptDetails != nil {
		usage.CachedTokens = u.PromptDetails.CachedTokens // details 优先
	}
	if u.CompletionDetails != nil {
		usage.ReasoningTokens = u.CompletionDetails.ReasoningTokens
	}
	if usage.TotalTokens == 0 {
		usage.TotalTokens = usage.PromptTokens + usage.CompletionTokens
	}
	return usage, true
}

// RecordChainUsage 把一次攻击链 AI 分析的用量记账。rec 为 nil 时丢弃
// （计量未装配）；projectID 为空时丢弃（入口已强制绑定，这里防御）。
func RecordChainUsage(rec func(tokenmeter.Entry), projectID, actor, runID, model string, u tokenmeter.Usage) {
	if rec == nil || projectID == "" {
		return
	}
	rec(tokenmeter.Entry{
		ProjectID: projectID,
		Kind:      tokenmeter.KindChainAnalysis,
		Actor:     actor,
		RunID:     runID,
		Title:     "攻击链 AI 分析",
		Model:     model,
		Usage:     u,
	})
}
