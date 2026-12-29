package handler

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"linksec-ai/internal/approvals"
	"linksec-ai/internal/authctx"
	"linksec-ai/internal/config"
	"linksec-ai/internal/security"
)

const (
	auditCategoryApprovals     = "approvals"
	auditActionApprovalApprove = "approval_approve"
	auditActionApprovalDeny    = "approval_deny"
)

// approvalsAuditor 解耦 Handler 对 *audit.Service 的直接依赖，便于单测。
type approvalsAuditor interface {
	RecordOK(c *gin.Context, category, action, message, resourceType, resourceID string, detail map[string]interface{})
}

// ApprovalsHandler 承载 /api/approvals* 三条 HTTP 端点（契约 approvals/api.md v1.0）。
type ApprovalsHandler struct {
	store   approvals.Store
	cfg     *config.Config
	auditor approvalsAuditor
	logger  *zap.Logger
	replay  *approvals.ReplayExecutor
}

// SetReplayExecutor injects the internal executor; approve remains independent.
func (h *ApprovalsHandler) SetReplayExecutor(e *approvals.ReplayExecutor) { h.replay = e }

// Replay POST /api/approvals/:id/replay uses the existing approval:write mapping.
func (h *ApprovalsHandler) Replay(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	ticket, ok := h.store.GetApproval(id)
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "审批单不存在"})
		return
	}
	user := h.currentUsername(c)
	if user == ticket.Requester {
		c.JSON(http.StatusForbidden, gin.H{"error": approvals.ErrReplayForbidden.Error()})
		return
	}
	if ticket.Status != approvals.StatusApproved {
		c.JSON(http.StatusConflict, gin.H{"error": approvals.ReplayConflictError{Status: ticket.Status}.Error(), "status": ticket.Status})
		return
	}
	if h.replay == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "回放执行器未装配"})
		return
	}
	updated, err := h.replay.Replay(c.Request.Context(), id, user)
	if err != nil {
		var conflict approvals.ReplayConflictError
		switch {
		case errors.Is(err, approvals.ErrNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": "审批单不存在"})
		case errors.Is(err, approvals.ErrReplayForbidden):
			c.JSON(http.StatusForbidden, gin.H{"error": approvals.ErrReplayForbidden.Error()})
		case errors.As(err, &conflict):
			c.JSON(http.StatusConflict, gin.H{"error": conflict.Error(), "status": conflict.Status})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "回放结果保存失败"})
		}
		return
	}
	c.JSON(http.StatusOK, updated)
}

// NewApprovalReplayTarget copies only frozen target handlers into a PRIVATE
// engine. No listener exposes it. A persisted approval is an exact-operation
// grant under v1.0's platform-wide approval:write boundary, not an impersonated
// approver session or a live lookup of the approver's later role assignments.
func NewApprovalReplayTarget(source gin.RoutesInfo, store approvals.Store, c2Enabled func() bool) (http.Handler, error) {
	gate, err := approvals.NewDefaultGateRouter()
	if err != nil {
		return nil, err
	}
	engine := gin.New()
	engine.Use(func(c *gin.Context) {
		grant, ok := approvals.ReplayGrantForRequest(c.Request)
		if !ok || c.FullPath() != grant.Route.PathPrefix {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "无效回放凭证"})
			return
		}
		permission := grant.Route.Domain + ":write"
		if grant.Route.Domain == "terminal" || grant.Route.Domain == "test" {
			permission = "terminal:execute"
		}
		// Scope is global ONLY inside this exact approved request; permission is
		// restricted to this one route's operation. No token or caller headers.
		session := security.Session{UserID: approvals.ReplayActor, Username: approvals.ReplayActor,
			Scope: "all", Permissions: map[string]bool{permission: true}}
		c.Set(security.ContextSessionKey, session)
		c.Set(security.ContextUserIDKey, session.UserID)
		c.Set(security.ContextUsernameKey, session.Username)
		c.Set(security.ContextUserScopeKey, session.Scope)
		principal := authctx.NewPrincipal(session.UserID, session.Username, session.Scope, session.Permissions)
		c.Request = c.Request.WithContext(authctx.WithPrincipal(c.Request.Context(), principal))
		c.Next()
	})
	engine.Use(security.RBACMiddleware(nil))
	engine.Use(gate.GateMiddleware(store, security.ContextUsernameKey))
	engine.Use(func(c *gin.Context) {
		grant, _ := approvals.ReplayGrantForRequest(c.Request)
		// Preserve the production C2 group's enablement guard when dispatching
		// its final handlers without the original transport middleware chain.
		if grant.Route.Domain == "c2" && c2Enabled != nil && !c2Enabled() {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "c2_disabled"})
			return
		}
		c.Next()
	})
	for _, frozen := range gate.Entries() {
		var target gin.HandlerFunc
		for _, route := range source {
			if route.Method == frozen.Method && route.Path == frozen.PathPrefix {
				target = route.HandlerFunc
				break
			}
		}
		if target == nil {
			return nil, fmt.Errorf("missing frozen replay handler: %s %s", frozen.Method, frozen.PathPrefix)
		}
		engine.Handle(frozen.Method, frozen.PathPrefix, target)
	}
	return engine, nil
}

// NewApprovalsHandler 构造审批中心 HTTP 处理器。
func NewApprovalsHandler(store approvals.Store, cfg *config.Config, logger *zap.Logger) *ApprovalsHandler {
	return &ApprovalsHandler{store: store, cfg: cfg, logger: logger}
}

// SetAudit 装配平台审计日志服务（接受窄接口，便于单测注入假实现）。
func (h *ApprovalsHandler) SetAudit(a approvalsAuditor) {
	if a != nil {
		h.auditor = a
	}
}

// List GET /api/approvals — 审批单列表（status 过滤白名单 + 分页 + created_at 降序）。
func (h *ApprovalsHandler) List(c *gin.Context) {
	status := strings.TrimSpace(c.Query("status"))
	if status != "" && !approvals.ValidStatus(status) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "status 参数非法"})
		return
	}
	limit := 50
	if v := strings.TrimSpace(c.Query("limit")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "limit 必须为 1..200 的整数"})
			return
		}
		limit = n
	}
	offset := 0
	if v := strings.TrimSpace(c.Query("offset")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "offset 必须为非负整数"})
			return
		}
		offset = n
	}
	items, total, err := h.store.ListApprovals(status, limit, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "审批单列表查询失败: " + err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"approvals": items, "total": total})
}

// Approve POST /api/approvals/:id/approve — 审批通过（职责分离）。
func (h *ApprovalsHandler) Approve(c *gin.Context) {
	h.decide(c, approvals.StatusApproved, auditActionApprovalApprove, "审批通过")
}

// Deny POST /api/approvals/:id/deny — 审批驳回。
func (h *ApprovalsHandler) Deny(c *gin.Context) {
	h.decide(c, approvals.StatusDenied, auditActionApprovalDeny, "审批驳回")
}

// decide 统一决策路径。判定顺序冻结为 404 → SoD 403 → 409（G1 备忘②：先身份后状态）。
func (h *ApprovalsHandler) decide(c *gin.Context, decision, action, message string) {
	id := strings.TrimSpace(c.Param("id"))

	// 1. 404：不存在（不泄露 SoD/状态信息）。
	ticket, ok := h.store.GetApproval(id)
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "审批单不存在"})
		return
	}

	// 2. SoD 403：审批人不得决策自己发起的审批单（requester==当前用户，含匿名回退口径）。
	currentUser := h.currentUsername(c)
	if ticket.Requester == currentUser {
		c.JSON(http.StatusForbidden, gin.H{"error": "职责分离：审批人不得决策自己发起的审批单"})
		return
	}

	// 3. 409：已决策（携带当前状态）。
	var body struct {
		Note string `json:"note"`
	}
	_ = c.ShouldBindJSON(&body)
	updated, err := h.store.Decide(id, decision, currentUser, body.Note)
	if err != nil {
		var ad approvals.AlreadyDecidedError
		if errors.As(err, &ad) {
			c.JSON(http.StatusConflict, gin.H{"error": ad.Error()})
			return
		}
		if errors.Is(err, approvals.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "审批单不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "决策失败: " + err.Error()})
		return
	}

	if h.auditor != nil {
		h.auditor.RecordOK(c, auditCategoryApprovals, action, message, "approval", id, map[string]interface{}{
			"id":          id,
			"action_type": ticket.ActionType,
			"decided_by":  currentUser,
			"from":        approvals.StatusPending,
			"to":          updated.Status,
		})
	}
	c.JSON(http.StatusOK, updated)
}

func (h *ApprovalsHandler) currentUsername(c *gin.Context) string {
	sess, ok := security.CurrentSession(c)
	if ok {
		if u := strings.TrimSpace(sess.Username); u != "" {
			return u
		}
	}
	return "anonymous"
}
