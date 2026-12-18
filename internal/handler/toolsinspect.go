package handler

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"linksec-ai/internal/security"
	"linksec-ai/internal/toolsinspect"
)

const (
	auditCategoryTools        = "tools"
	auditActionToolsRepairAll = "tools_repair_all"
)

// toolsInspectAuditor 解耦 Handler 对 *audit.Service 的直接依赖，便于单测。
type toolsInspectAuditor interface {
	RecordOK(c *gin.Context, category, action, message, resourceType, resourceID string, detail map[string]interface{})
}

// ToolsInspectHandler 承载 /api/tools/* 两条 HTTP 端点（契约 tools/api.md v1.0）。
type ToolsInspectHandler struct {
	svc           *toolsinspect.Service
	repairLimiter *security.RateLimiter
	auditor       toolsInspectAuditor
	logger        *zap.Logger
}

// NewToolsInspectHandler 构造工具巡检 HTTP 处理器（内置每用户 1 次/分钟 repair-all 限频器）。
func NewToolsInspectHandler(svc *toolsinspect.Service, logger *zap.Logger) *ToolsInspectHandler {
	return &ToolsInspectHandler{
		svc:           svc,
		repairLimiter: security.NewRateLimiter(1, time.Minute),
		logger:        logger,
	}
}

// SetAudit 装配平台审计日志服务（接受窄接口，便于单测注入假实现）。
func (h *ToolsInspectHandler) SetAudit(a toolsInspectAuditor) {
	if a != nil {
		h.auditor = a
	}
}

// Status GET /api/tools/status — 工具链健康度巡检（只读巡检，不落审计）。
func (h *ToolsInspectHandler) Status(c *gin.Context) {
	c.JSON(http.StatusOK, h.svc.Status(c.Request.Context()))
}

// RepairAll POST /api/tools/repair-all — 批量修复缺失工具（诚实报告，repaired 恒空）。
func (h *ToolsInspectHandler) RepairAll(c *gin.Context) {
	if !h.allowRepairRate(c) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "请求过于频繁，请稍后再试"})
		return
	}
	report := h.svc.RepairAll(c.Request.Context())
	if h.auditor != nil {
		h.auditor.RecordOK(c, auditCategoryTools, auditActionToolsRepairAll,
			"批量修复缺失工具", "", "", map[string]interface{}{
				"missing": report.Total,
				"summary": report.Summary,
			})
	}
	c.JSON(http.StatusOK, report)
}

func (h *ToolsInspectHandler) allowRepairRate(c *gin.Context) bool {
	if h.repairLimiter == nil {
		return true
	}
	sess, ok := security.CurrentSession(c)
	key := ""
	if ok && strings.TrimSpace(sess.UserID) != "" {
		key = "user:" + strings.TrimSpace(sess.UserID)
	} else {
		key = "ip:" + c.ClientIP()
	}
	return h.repairLimiter.AllowKey(key)
}
