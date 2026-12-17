package codeaudit

import (
	"context"

	"linksec-ai/internal/tokenmeter"
)

// JobFilter 作业列表查询条件。CreatedBy 非空时仅返回该用户创建的作业（own Scope）。
type JobFilter struct {
	ProjectID string
	CreatedBy string
	Status    string
	Limit     int
	Offset    int
}

// Store 是源码审计模块的持久化接缝：SQLite 生产实现（internal/database/codeaudit_store.go）
// 与内存测试实现（MemStore）共享同一份契约。四张表均无阻塞外键。
type Store interface {
	SavePlan(p StoredPlan) error
	GetPlan(id string) (StoredPlan, error)

	CreateJob(j AuditJob) error
	UpdateJob(j AuditJob) error
	GetJob(id string) (AuditJob, error)
	ListJobs(f JobFilter) ([]AuditJob, int, error)
	ListActiveJobs() ([]AuditJob, error)

	InsertFindings(fs []AuditFinding) error
	ListFindings(jobID string) ([]AuditFinding, error)
	GetFinding(id string) (AuditFinding, error)
	UpdateFinding(f AuditFinding) error

	SaveUpload(u UploadMeta) error
	GetUpload(id string) (UploadMeta, error)
	ListUploads(projectID string) ([]UploadMeta, error)
	DeleteUpload(id string) error
}

// ChatMessage 是 OpenAI 兼容对话消息。
type ChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// ChatUsage 是一次成功模型调用的实测用量。
type ChatUsage struct {
	PromptTokens     int
	CompletionTokens int
	TotalTokens      int
	CachedTokens     int
	ReasoningTokens  int
}

// Valid 报告该用量是否为有效实测值（total>0 或 prompt+completion>0）。
func (u ChatUsage) Valid() bool {
	return u.TotalTokens > 0 || u.PromptTokens+u.CompletionTokens > 0
}

// Normalized 补齐 TotalTokens。
func (u ChatUsage) Normalized() ChatUsage {
	if u.TotalTokens <= 0 {
		u.TotalTokens = u.PromptTokens + u.CompletionTokens
	}
	return u
}

// ChatResult 是一次成功模型调用的结果。
type ChatResult struct {
	Content string
	Model   string
	Usage   ChatUsage
}

// ChatCompleter 是主进程直接调用模型的接缝（LLMPlanner / LLMEngine 使用）。
// 生产实现见 llm_client.go，测试使用替身。
type ChatCompleter interface {
	Available() bool
	Complete(ctx context.Context, messages []ChatMessage) (ChatResult, error)
}

// UsageRecorder 接收一条待记账的 tokenmeter 条目（生产为 tokenmeter.Service.Record）。
type UsageRecorder func(e tokenmeter.Entry)

// usageEntry 构造 kind=code_audit 的记账条目。
func usageEntry(projectID, actor, runID, title, model string, u ChatUsage) tokenmeter.Entry {
	u = u.Normalized()
	return tokenmeter.Entry{
		ProjectID: projectID,
		Kind:      tokenmeter.KindCodeAudit,
		Actor:     actor,
		RunID:     runID,
		Title:     title,
		Model:     model,
		Usage: tokenmeter.Usage{
			PromptTokens:     u.PromptTokens,
			CachedTokens:     u.CachedTokens,
			CompletionTokens: u.CompletionTokens,
			ReasoningTokens:  u.ReasoningTokens,
			TotalTokens:      u.TotalTokens,
		},
	}
}

// JobRunID 返回作业级记账 run_id。
func JobRunID(jobID string) string { return "codeaudit:" + jobID }

// PlanRunID 返回计划级记账 run_id。
func PlanRunID(planID string) string { return "codeaudit:plan:" + planID }
