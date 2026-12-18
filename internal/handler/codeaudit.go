package handler

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"linksec-ai/internal/audit"
	"linksec-ai/internal/codeaudit"
	"linksec-ai/internal/config"
	"linksec-ai/internal/database"
	"linksec-ai/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

const (
	auditCategoryCodeAudit        = "code-audit"
	auditActionCodeAuditUpload    = "codeaudit_upload"
	auditActionCodeAuditJobStart  = "codeaudit_job_start"
	auditActionCodeAuditJobCancel = "codeaudit_job_cancel"
	auditActionCodeAuditJobFinish = "codeaudit_job_finish"
	auditActionCodeAuditFinding   = "codeaudit_finding_status"
)

// CodeAuditProjectAccess 解耦 Handler 对 *database.DB 的直接依赖，使 Windows 无 CGO 环境可 100% 单测。
type CodeAuditProjectAccess interface {
	ProjectExists(projectID string) bool
	CanAccessProject(userID, scope, projectID string) bool
}

type dbCodeAuditProjectAccess struct {
	db *database.DB
}

// NewDBCodeAuditProjectAccess 构造基于 *database.DB 的项目存在性与 RBAC Scope 校验器。
func NewDBCodeAuditProjectAccess(db *database.DB) CodeAuditProjectAccess {
	return &dbCodeAuditProjectAccess{db: db}
}

func (a *dbCodeAuditProjectAccess) ProjectExists(projectID string) bool {
	if a == nil || a.db == nil || strings.TrimSpace(projectID) == "" {
		return false
	}
	p, err := a.db.GetProject(strings.TrimSpace(projectID))
	return err == nil && p != nil
}

func (a *dbCodeAuditProjectAccess) CanAccessProject(userID, scope, projectID string) bool {
	if scope == "" || scope == database.RBACScopeAll {
		return true
	}
	if a == nil || a.db == nil {
		return false
	}
	return a.db.UserCanAccessResource(userID, scope, "project", projectID)
}

type codeAuditAuditor interface {
	RecordOK(c *gin.Context, category, action, message, resourceType, resourceID string, detail map[string]interface{})
	RecordSystem(e audit.Entry)
}

// CodeAuditHandler 承载 /api/code-audit/* 全部 7 条 HTTP 端点（契约 code-audit/api.md v1.3）。
type CodeAuditHandler struct {
	svc         *codeaudit.Service
	cfg         *config.Config
	projects    CodeAuditProjectAccess
	planLimiter *security.RateLimiter
	auditor     codeAuditAuditor
	logger      *zap.Logger
}

// NewCodeAuditHandler 构造源码审计 HTTP 处理器（内置每用户 5 次/分钟 Plan 限流器）。
func NewCodeAuditHandler(svc *codeaudit.Service, cfg *config.Config, projects CodeAuditProjectAccess, logger *zap.Logger) *CodeAuditHandler {
	return &CodeAuditHandler{
		svc:         svc,
		cfg:         cfg,
		projects:    projects,
		planLimiter: security.NewRateLimiter(5, time.Minute),
		logger:      logger,
	}
}

// SetAudit 装配平台审计日志服务。
func (h *CodeAuditHandler) SetAudit(a *audit.Service) {
	if a != nil {
		h.auditor = a
	}
}

// RecordJobFinish 供后台异步作业完成/失败回调触发 codeaudit_job_finish 审计落盘。
// v1.3.1：异步回调无 HTTP 上下文，actor 必须显式取作业创建者（走 RecordSystem，
// 否则空 Actor 会被审计层默认成 admin，导致归属失真）。
func (h *CodeAuditHandler) RecordJobFinish(job codeaudit.AuditJob) {
	if h == nil || h.auditor == nil {
		return
	}
	if job.Status == codeaudit.StatusCancelled {
		return
	}
	h.auditor.RecordSystem(audit.Entry{
		Category:     auditCategoryCodeAudit,
		Action:       auditActionCodeAuditJobFinish,
		Result:       "success",
		Actor:        job.CreatedBy,
		Message:      "源码审计作业执行结束",
		ResourceType: "code_audit_job",
		ResourceID:   job.ID,
		Detail: map[string]interface{}{
			"project_id":     job.ProjectID,
			"status":         job.Status,
			"engine":         job.Engine,
			"degraded":       job.Degraded,
			"findings_count": job.Stats.FindingsCount,
			"tokens_used":    job.Stats.TokensUsed,
		},
	})
}

type planHTTPRequest struct {
	ProjectID   string            `json:"project_id"`
	Requirement string            `json:"requirement"`
	Repo        codeaudit.RepoRef `json:"repo"`
}

// Plan POST /api/code-audit/plan — 需求 → 扫描计划（200 OK，单用户 <= 5 次/分钟限频）。
func (h *CodeAuditHandler) Plan(c *gin.Context) {
	if !h.allowPlanRate(c) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "请求过于频繁，请稍后再试"})
		return
	}

	var req planHTTPRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的请求体: " + err.Error()})
		return
	}

	projectID, actor, _, ok := h.authorizeProjectRequest(c, req.ProjectID, "codeaudit:write")
	if !ok {
		return
	}

	resp, err := h.svc.Plan(c.Request.Context(), codeaudit.ServicePlanInput{
		ProjectID:   projectID,
		Actor:       actor,
		Requirement: req.Requirement,
		Repo:        req.Repo,
	})
	if err != nil {
		writeCodeAuditError(c, err)
		return
	}
	c.JSON(http.StatusOK, resp)
}

type createJobHTTPRequest struct {
	ProjectID    string               `json:"project_id"`
	PlanID       string               `json:"plan_id"`
	Requirement  string               `json:"requirement"`
	PlanOverride *codeaudit.AuditPlan `json:"plan_override"`
	Repo         codeaudit.RepoRef    `json:"repo"`
	Options      codeaudit.JobOptions `json:"options"`
}

// CreateJob POST /api/code-audit/jobs — 启动异步源码审计作业（202 Accepted）。
func (h *CodeAuditHandler) CreateJob(c *gin.Context) {
	var req createJobHTTPRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的请求体: " + err.Error()})
		return
	}

	projectID, actor, _, ok := h.authorizeProjectRequest(c, req.ProjectID, "codeaudit:write")
	if !ok {
		return
	}

	job, err := h.svc.CreateJob(c.Request.Context(), codeaudit.CreateJobInput{
		ProjectID:    projectID,
		CreatedBy:    actor,
		PlanID:       req.PlanID,
		Requirement:  req.Requirement,
		PlanOverride: req.PlanOverride,
		Repo:         req.Repo,
		Options:      req.Options,
	})
	if err != nil {
		writeCodeAuditError(c, err)
		return
	}

	if h.auditor != nil {
		h.auditor.RecordOK(c, auditCategoryCodeAudit, auditActionCodeAuditJobStart,
			"启动源码审计作业", "code_audit_job", job.ID, map[string]interface{}{
				"project_id": job.ProjectID,
				"engine":     job.Engine,
				"degraded":   job.Degraded,
				"repo_mode":  job.Repo.Mode,
			})
	}
	c.JSON(http.StatusAccepted, job)
}

// ListJobs GET /api/code-audit/jobs — 审计作业列表（200 OK，own Scope 仅返回本人创建作业）。
func (h *CodeAuditHandler) ListJobs(c *gin.Context) {
	q := c.Request.URL.Query()
	projectID, actor, scope, ok := h.authorizeProjectRequest(c, q.Get("project_id"), "codeaudit:read")
	if !ok {
		return
	}

	limit := codeaudit.DefaultPageLimit
	if v := strings.TrimSpace(q.Get("limit")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > codeaudit.MaxPageLimit {
			c.JSON(http.StatusBadRequest, gin.H{"error": "limit 必须为 1..200 的整数"})
			return
		}
		limit = n
	}
	offset := 0
	if v := strings.TrimSpace(q.Get("offset")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "offset 必须为非负整数"})
			return
		}
		offset = n
	}

	filter := codeaudit.JobFilter{
		ProjectID: projectID,
		Status:    strings.TrimSpace(q.Get("status")),
		Limit:     limit,
		Offset:    offset,
	}
	if scope == database.RBACScopeOwn {
		filter.CreatedBy = actor
	}

	jobs, total, err := h.svc.ListJobs(filter)
	if err != nil {
		writeCodeAuditError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"jobs":  jobs,
		"total": total,
	})
}

// GetJob GET /api/code-audit/jobs/:id — 审计作业详情（200 OK，默认 include=findings）。
func (h *CodeAuditHandler) GetJob(c *gin.Context) {
	jobID := strings.TrimSpace(c.Param("id"))
	q := c.Request.URL.Query()
	includeFindings, includeLogs := parseIncludeParam(q.Get("include"))

	logsTail := codeaudit.DefaultLogsTail
	if v := strings.TrimSpace(q.Get("logs_tail")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "logs_tail 必须为正整数"})
			return
		}
		if n > codeaudit.MaxJobLogs {
			n = codeaudit.MaxJobLogs
		}
		logsTail = n
	}

	detail, err := h.svc.GetJob(jobID, includeFindings, includeLogs, logsTail)
	if err != nil {
		writeCodeAuditError(c, err)
		return
	}
	if !h.authorizeExistingJobAccess(c, detail.AuditJob, "codeaudit:read") {
		return
	}
	c.JSON(http.StatusOK, detail)
}

// CancelJob POST /api/code-audit/jobs/:id/cancel — 取消进行态作业（200 OK，终态返 409）。
func (h *CodeAuditHandler) CancelJob(c *gin.Context) {
	jobID := strings.TrimSpace(c.Param("id"))
	existing, err := h.svc.GetJob(jobID, false, false, 0)
	if err != nil {
		writeCodeAuditError(c, err)
		return
	}
	if !h.authorizeExistingJobAccess(c, existing.AuditJob, "codeaudit:write") {
		return
	}

	cancelled, err := h.svc.CancelJob(jobID)
	if err != nil {
		writeCodeAuditError(c, err)
		return
	}
	if h.auditor != nil {
		h.auditor.RecordOK(c, auditCategoryCodeAudit, auditActionCodeAuditJobCancel,
			"取消源码审计作业", "code_audit_job", cancelled.ID, map[string]interface{}{
				"project_id": cancelled.ProjectID,
			})
	}
	c.JSON(http.StatusOK, cancelled)
}

type updateFindingStatusHTTPRequest struct {
	Status string `json:"status"`
	Note   string `json:"note"`
}

// UpdateFindingStatus POST /api/code-audit/findings/:id/status — 人工复核发现状态（200 OK，联动项目黑板）。
func (h *CodeAuditHandler) UpdateFindingStatus(c *gin.Context) {
	findingID := strings.TrimSpace(c.Param("id"))
	var req updateFindingStatusHTTPRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的请求体: " + err.Error()})
		return
	}

	_, job, err := h.svc.GetFindingWithJob(findingID)
	if err != nil {
		writeCodeAuditError(c, err)
		return
	}
	if !h.authorizeExistingJobAccess(c, job, "codeaudit:write") {
		return
	}

	updated, _, err := h.svc.UpdateFindingStatus(findingID, req.Status, req.Note)
	if err != nil {
		writeCodeAuditError(c, err)
		return
	}
	if h.auditor != nil {
		h.auditor.RecordOK(c, auditCategoryCodeAudit, auditActionCodeAuditFinding,
			"复核源码审计发现状态", "code_audit_finding", updated.ID, map[string]interface{}{
				"project_id":     job.ProjectID,
				"job_id":         job.ID,
				"status":         updated.Status,
				"blackboard_ref": updated.BlackboardRef,
			})
	}
	c.JSON(http.StatusOK, updated)
}

// Upload POST /api/code-audit/uploads — 上传并安全解压代码包（201 Created）。
func (h *CodeAuditHandler) Upload(c *gin.Context) {
	// 请求体体积门禁（服务层的 200MiB 校验发生在解压前，但 multipart 解析会先把
	// 整个请求体落入临时目录——必须在此处先行熔断，防已认证用户灌爆磁盘）。
	maxBytes := int64(201 << 20)
	if h.cfg != nil {
		maxBytes = h.cfg.CodeAudit.UploadMaxBytesEffective() + 1<<20
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBytes)
	if cl := c.Request.ContentLength; cl > maxBytes {
		c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "上传的代码包超出大小上限"})
		return
	}
	if err := c.Request.ParseMultipartForm(32 << 20); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "上传的代码包超出大小上限"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的 multipart 表单: " + err.Error()})
		return
	}

	rawProjectID := strings.TrimSpace(c.PostForm("project_id"))
	if rawProjectID == "" {
		rawProjectID = strings.TrimSpace(c.Query("project_id"))
	}
	projectID, actor, _, ok := h.authorizeProjectRequest(c, rawProjectID, "codeaudit:write")
	if !ok {
		return
	}

	fh, err := c.FormFile("file")
	if err != nil || fh == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "必须通过 multipart 字段 file 上传代码压缩包"})
		return
	}
	f, err := fh.Open()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "打开上传文件失败: " + err.Error()})
		return
	}
	defer f.Close()

	meta, err := h.svc.UploadArchive(c.Request.Context(), projectID, actor, fh.Filename, f, fh.Size)
	if err != nil {
		writeCodeAuditError(c, err)
		return
	}
	if h.auditor != nil {
		h.auditor.RecordOK(c, auditCategoryCodeAudit, auditActionCodeAuditUpload,
			"上传源码审计代码包", "code_audit_upload", meta.UploadID, map[string]interface{}{
				"project_id":      meta.ProjectID,
				"file_count":      meta.FileCount,
				"extracted_bytes": meta.ExtractedBytes,
				"skipped_count":   meta.SkippedCount,
			})
	}
	c.JSON(http.StatusCreated, meta)
}

func (h *CodeAuditHandler) allowPlanRate(c *gin.Context) bool {
	if h.planLimiter == nil {
		return true
	}
	sess, ok := security.CurrentSession(c)
	key := ""
	if ok && strings.TrimSpace(sess.UserID) != "" {
		key = "user:" + strings.TrimSpace(sess.UserID)
	} else {
		key = "ip:" + c.ClientIP()
	}
	return h.planLimiter.AllowKey(key)
}

func (h *CodeAuditHandler) authorizeProjectRequest(c *gin.Context, rawProjectID, permission string) (projectID, actor, scope string, ok bool) {
	sess, hasSess := security.CurrentSession(c)
	projectID = strings.TrimSpace(rawProjectID)
	isRobotOrAnon := !hasSess || (strings.TrimSpace(sess.UserID) == "" && strings.TrimSpace(sess.Username) == "")

	if projectID == "" && isRobotOrAnon && h.cfg != nil {
		projectID = strings.TrimSpace(h.cfg.Project.DefaultProjectID)
	}
	if projectID == "" {
		code, payload := usageErrorResponse(usageAttributionMissing())
		c.JSON(code, payload)
		return "", "", "", false
	}
	if h.projects != nil && !h.projects.ProjectExists(projectID) {
		code, payload := usageErrorResponse(usageAttributionNotFound(projectID))
		c.JSON(code, payload)
		return "", "", "", false
	}

	if isRobotOrAnon {
		return projectID, "anonymous", database.RBACScopeAll, true
	}

	actor = strings.TrimSpace(sess.Username)
	if actor == "" {
		actor = "anonymous"
	}
	scope = resolveSessionScope(sess, permission)
	if h.projects != nil && !h.projects.CanAccessProject(sess.UserID, scope, projectID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权访问该项目"})
		return "", "", "", false
	}
	return projectID, actor, scope, true
}

func (h *CodeAuditHandler) authorizeExistingJobAccess(c *gin.Context, job codeaudit.AuditJob, permission string) bool {
	if h.projects != nil && !h.projects.ProjectExists(job.ProjectID) {
		code, payload := usageErrorResponse(usageAttributionNotFound(job.ProjectID))
		c.JSON(code, payload)
		return false
	}
	sess, hasSess := security.CurrentSession(c)
	if !hasSess || (strings.TrimSpace(sess.UserID) == "" && strings.TrimSpace(sess.Username) == "") {
		return true
	}
	scope := resolveSessionScope(sess, permission)
	if h.projects != nil && !h.projects.CanAccessProject(sess.UserID, scope, job.ProjectID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权访问该作业所属项目"})
		return false
	}
	if scope == database.RBACScopeOwn {
		actor := strings.TrimSpace(sess.Username)
		if job.CreatedBy != actor {
			c.JSON(http.StatusForbidden, gin.H{"error": "无权访问或修改他人创建的审计作业"})
			return false
		}
	}
	return true
}

func resolveSessionScope(sess security.Session, permission string) string {
	if s := strings.TrimSpace(sess.Scope); s != "" {
		return s
	}
	if s := strings.TrimSpace(sess.ScopeFor(permission)); s != "" {
		return s
	}
	return database.RBACScopeAll
}

func parseIncludeParam(raw string) (includeFindings, includeLogs bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return true, false
	}
	for _, part := range strings.Split(trimmed, ",") {
		switch strings.ToLower(strings.TrimSpace(part)) {
		case "findings":
			includeFindings = true
		case "logs":
			includeLogs = true
		}
	}
	return includeFindings, includeLogs
}

func writeCodeAuditError(c *gin.Context, err error) {
	switch {
	case err == nil:
		return
	case errors.Is(err, codeaudit.ErrJobNotFound),
		errors.Is(err, codeaudit.ErrFindingNotFound),
		errors.Is(err, codeaudit.ErrPlanNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, codeaudit.ErrProjectConcurrencyLimit),
		errors.Is(err, codeaudit.ErrGlobalConcurrencyLimit),
		errors.Is(err, codeaudit.ErrJobAlreadyTerminal),
		errors.Is(err, codeaudit.ErrUploadQuotaExceeded):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, codeaudit.ErrServiceClosed):
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
	case errors.Is(err, codeaudit.ErrEmptyRequirement),
		errors.Is(err, codeaudit.ErrRequirementTooLong),
		errors.Is(err, codeaudit.ErrInvalidPlan),
		errors.Is(err, codeaudit.ErrInvalidRepoMode),
		errors.Is(err, codeaudit.ErrInvalidRepoPath),
		errors.Is(err, codeaudit.ErrServerPathDisabled),
		errors.Is(err, codeaudit.ErrRepoOutsideAllowedRoots),
		errors.Is(err, codeaudit.ErrUploadNotFound),
		errors.Is(err, codeaudit.ErrUploadExpired),
		errors.Is(err, codeaudit.ErrInvalidFindingStatus),
		errors.Is(err, codeaudit.ErrInvalidSeverityFloor),
		errors.Is(err, codeaudit.ErrArchivePathTraversal),
		errors.Is(err, codeaudit.ErrArchiveUnsafeEntry),
		errors.Is(err, codeaudit.ErrArchiveDisallowedFile),
		errors.Is(err, codeaudit.ErrArchiveBinaryFile),
		errors.Is(err, codeaudit.ErrArchiveBomb),
		errors.Is(err, codeaudit.ErrArchiveLimitExceeded),
		errors.Is(err, codeaudit.ErrArchiveEmpty),
		errors.Is(err, codeaudit.ErrArchiveFormat):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "源码审计操作失败: " + err.Error()})
	}
}
