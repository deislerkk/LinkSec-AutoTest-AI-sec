package handler

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"linksec-ai/internal/componentsinv"
	"linksec-ai/internal/config"
	"linksec-ai/internal/database"
	"linksec-ai/internal/security"
)

// componentsProjectAccess 解耦 Handler 对 *database.DB 的直接依赖，便于单测。
type componentsProjectAccess interface {
	ProjectExists(projectID string) bool
	CanAccessProject(userID, scope, projectID string) bool
}

type dbComponentsProjectAccess struct {
	db *database.DB
}

// NewDBComponentsProjectAccess 构造基于 *database.DB 的项目存在性与 RBAC Scope 校验器。
func NewDBComponentsProjectAccess(db *database.DB) componentsProjectAccess {
	return &dbComponentsProjectAccess{db: db}
}

func (a *dbComponentsProjectAccess) ProjectExists(projectID string) bool {
	if a == nil || a.db == nil || strings.TrimSpace(projectID) == "" {
		return false
	}
	p, err := a.db.GetProject(strings.TrimSpace(projectID))
	return err == nil && p != nil
}

func (a *dbComponentsProjectAccess) CanAccessProject(userID, scope, projectID string) bool {
	if scope == "" || scope == database.RBACScopeAll {
		return true
	}
	if a == nil || a.db == nil {
		return false
	}
	return a.db.UserCanAccessResource(userID, scope, "project", projectID)
}

// ComponentsHandler 承载 /api/components* 两条 HTTP 端点（契约 components/api.md v1.0）。
type ComponentsHandler struct {
	store    componentsinv.Store
	cfg      *config.Config
	projects componentsProjectAccess
}

// NewComponentsHandler 构造组件台账 HTTP 处理器。
func NewComponentsHandler(store componentsinv.Store, cfg *config.Config, projects componentsProjectAccess) *ComponentsHandler {
	return &ComponentsHandler{store: store, cfg: cfg, projects: projects}
}

// List GET /api/components — 组件台账列表（project_id 必填 + host 过滤 + 分页 + 稳定排序）。
func (h *ComponentsHandler) List(c *gin.Context) {
	projectID, ok := h.authorizeProject(c)
	if !ok {
		return
	}
	host := strings.TrimSpace(c.Query("host"))
	if !componentsinv.SanitizeHost(host) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "host 参数含非法字符或超出 200 字符上限"})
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
	comps, total, err := h.store.ListComponents(projectID, host, limit, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "组件台账查询失败: " + err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"components": comps, "total": total})
}

// Stats GET /api/components/stats — 组件统计。
func (h *ComponentsHandler) Stats(c *gin.Context) {
	projectID, ok := h.authorizeProject(c)
	if !ok {
		return
	}
	st, err := h.store.Stats(projectID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "组件统计失败: " + err.Error()})
		return
	}
	c.JSON(http.StatusOK, st)
}

func (h *ComponentsHandler) authorizeProject(c *gin.Context) (projectID string, ok bool) {
	projectID = strings.TrimSpace(c.Query("project_id"))
	sess, hasSess := security.CurrentSession(c)
	isRobotOrAnon := !hasSess || (strings.TrimSpace(sess.UserID) == "" && strings.TrimSpace(sess.Username) == "")
	if projectID == "" && isRobotOrAnon && h.cfg != nil {
		projectID = strings.TrimSpace(h.cfg.Project.DefaultProjectID)
	}
	if projectID == "" {
		code, payload := usageErrorResponse(usageAttributionMissing())
		c.JSON(code, payload)
		return "", false
	}
	if h.projects != nil && !h.projects.ProjectExists(projectID) {
		code, payload := usageErrorResponse(usageAttributionNotFound(projectID))
		c.JSON(code, payload)
		return "", false
	}
	if !isRobotOrAnon {
		scope := resolveSessionScope(sess, "component:read")
		if h.projects != nil && !h.projects.CanAccessProject(sess.UserID, scope, projectID) {
			c.JSON(http.StatusForbidden, gin.H{"error": "无权访问该项目"})
			return "", false
		}
	}
	return projectID, true
}
