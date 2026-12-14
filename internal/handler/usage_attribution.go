package handler

// 归属强制（v1.7.21 决策①）：任何会产生模型调用的入口都必须绑定现有项目，
// 在调用供应商之前拒绝。错误带稳定的 error_kind（project_required /
// project_not_found），HTTP 层按它映射 400；流式入口在写 SSE 之前用同一份
// payload 直接 JSON 返回（此时响应头还没写过）。
//
// 强制分两层：prepareMultiAgentSession（4 个对话入口 + 批任务 + 机器人）
// 校验对话已绑定现有项目；运行侧的记账闭包在项目为空时跳过记账并告警
// （用户故事 9：即使将来有人新增入口忘了校验，也不会产生无归属用量）。

import (
	"errors"
	"net/http"

	"linksec-ai/internal/tokenmeter"

	"github.com/cloudwego/eino/schema"
	"github.com/gin-gonic/gin"
)

// UsageAttributionError 是归属强制的错误类别：Kind 是对外稳定的 error_kind。
type UsageAttributionError struct {
	Kind    string
	Message string
}

func (e *UsageAttributionError) Error() string { return e.Message }

// usageAttributionMissing 构造「对话未绑定项目」错误（project_required）。
// 文案给操作员可执行的指引：绑定项目或配置默认项目。
func usageAttributionMissing() *UsageAttributionError {
	return &UsageAttributionError{
		Kind:    "project_required",
		Message: "必须指明用量归属项目：请先为对话绑定项目，或设置 config.project.default_project_id",
	}
}

// usageAttributionNotFound 构造「绑定的项目不存在」错误（project_not_found）。
func usageAttributionNotFound(projectID string) *UsageAttributionError {
	return &UsageAttributionError{
		Kind:    "project_not_found",
		Message: "项目不存在：" + projectID,
	}
}

// usageErrorResponse 把错误映射为 HTTP 状态码与统一 payload：
// 归属错误 → 400 {"error", "error_kind"}；其余 → 500 internal。
func usageErrorResponse(err error) (int, gin.H) {
	var attrErr *UsageAttributionError
	if errors.As(err, &attrErr) {
		return http.StatusBadRequest, gin.H{"error": attrErr.Message, "error_kind": attrErr.Kind}
	}
	return http.StatusInternalServerError, gin.H{"error": "内部错误：" + err.Error(), "error_kind": "internal"}
}

// kindFromOrchMode 把运行模式映射为记账用途：eino_single 单代理对话是
// analysis；deep / plan_execute / supervisor 等多代理编排是 orchestration。
func kindFromOrchMode(orchMode string) tokenmeter.Kind {
	if orchMode == "eino_single" {
		return tokenmeter.KindAnalysis
	}
	return tokenmeter.KindOrchestration
}

// buildUsageRecorder 构造逐调用记账闭包：项目/发起人/运行标识在 prep 层
// 已定，运行期间不可变。Eino ResponseMeta 不带模型名，Model 取该次运行
// 配置的 ModelName（空则 tokenmeter 落账为 unknown）。
// 口径（本仓库原生约束，与契约 api.md 对齐）：
//   - estimated 恒 false：本仓库无 mock 模式，全部是供应商实测；
//   - cache_write_tokens 恒 0：Eino schema.TokenUsage 没有该字段
//     （契约语义「供应商没有报告时为 0」）；
//   - reasoning_tokens 含在 CompletionTokens 内、cached 含在 PromptTokens 内。
//
// 已知盲区（决策③，不入账）：摘要子模型（Eino summarization 库内 Generate，
// 事件无 Output 被跳过）、plan_execute planner/replanner（Eino 预置重建消息
// 丢 ResponseMeta）、fofa/hitl 审计代审/vision/工作流草稿/知识库改写等
// 裸调用（无对话上下文）。
func buildUsageRecorder(meter *tokenmeter.Service, projectID, actor, runID, title, modelName, orchMode string) func(*schema.TokenUsage) {
	return func(u *schema.TokenUsage) {
		if meter == nil || projectID == "" || u == nil {
			// 第二层强制（用户故事 9）：闭包内无归属项目时跳过记账。
			// 理论不应发生（prep 已校验），防御新增入口绕过。
			return
		}
		meter.Record(tokenmeter.Entry{
			ProjectID: projectID,
			Kind:      kindFromOrchMode(orchMode),
			Actor:     actor,
			RunID:     runID,
			Title:     title,
			Model:     modelName,
			Usage: tokenmeter.Usage{
				PromptTokens:     u.PromptTokens,
				CachedTokens:     u.PromptTokenDetails.CachedTokens,
				CacheWriteTokens: 0, // Eino schema 无此字段，契约语义=0
				CompletionTokens: u.CompletionTokens,
				ReasoningTokens:  u.CompletionTokensDetails.ReasoningTokens,
				TotalTokens:      u.TotalTokens,
				Estimated:        false, // 本仓库无 mock 模式，恒实测
			},
		})
	}
}

// robotUsageRecorder 构造机器人入口的记账闭包：归属项目取对话绑定，
// 发起人记机器人平台标识（robot 或 robot:<platform> 语义上已是本函数
// 外由调用方决定的 assistantMessageID/runID）。项目为空时闭包跳过
// （入口已强制，这里防御）。
func (h *AgentHandler) robotUsageRecorder(conversationID, runID, message, orchMode string) func(*schema.TokenUsage) {
	return buildUsageRecorder(h.tokenMeter, h.conversationProjectID(conversationID), "anonymous", runID, safeTruncateString(message, 50), h.modelNameForRun(), orchMode)
}

// modelNameForRun 返回当前配置的主模型名（记账明细用；空则 tokenmeter
// 落账为 unknown）。
func (h *AgentHandler) modelNameForRun() string {
	if h.config != nil && h.config.OpenAI.Model != "" {
		return h.config.OpenAI.Model
	}
	return ""
}
