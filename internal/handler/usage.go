package handler

// 用量接口的 HTTP 适配层（v1.7.21，契约 project-token-usage/api.md）：
// GET /api/usage 读模型、GET /api/usage/entries 明细下钻、GET/PUT
// /api/usage/prices 价格表。handler 只解析请求、调用 tokenmeter、映射
// 错误类别，不接触任何存储单元。读接口对所有登录角色开放（观察员可看，
// 由 RBAC 鉴权门的 GET 分支放行）；价格表写仅管理员：usage 前缀的非 GET
// 路由经 rbac 映射为 usage:write，且 usage:write 只授予 admin
// （grantSystemRolePermissions 的排除名单）。

import (
	"errors"
	"net/http"
	"strconv"

	"linksec-ai/internal/audit"
	"linksec-ai/internal/tokenmeter"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// TokenMeter 是 UsageHandler 依赖的计量接口：tokenmeter.Service 天然实现，
// 测试用 fake（无 DB）。
type TokenMeter interface {
	Report(q tokenmeter.Query) (tokenmeter.Report, error)
	Entries(q tokenmeter.EntryQuery) (tokenmeter.EntryPage, error)
	Prices() tokenmeter.PriceTable
	SetPrices(p tokenmeter.PriceTable) (tokenmeter.PriceTable, error)
}

// usageAuditor 是价格表变更审计的最小接口（audit.Service 满足）。
type usageAuditor interface {
	RecordOK(c *gin.Context, category, action, message, resourceType, resourceID string, detail map[string]interface{})
}

// UsageHandler 用量接口处理器。
type UsageHandler struct {
	meter   TokenMeter
	logger  *zap.Logger
	auditor usageAuditor
}

// NewUsageHandler 构造用量接口处理器。审计服务经 SetAudit 注入（app 装配）。
func NewUsageHandler(meter TokenMeter, logger *zap.Logger) *UsageHandler {
	return &UsageHandler{meter: meter, logger: logger}
}

// SetAudit 装配审计服务（价格表变更留痕）。
func (h *UsageHandler) SetAudit(a *audit.Service) {
	if a != nil {
		h.auditor = a
	}
}

// UsageReport GET /api/usage：查询串解析成 Query，其余都是模块的事——
// 合计、按项目/模型/用途的拆分与时间序列在一次请求里归集。
func (h *UsageHandler) UsageReport(c *gin.Context) {
	q := c.Request.URL.Query()
	rep, err := h.meter.Report(tokenmeter.Query{
		From:      q.Get("from"),
		To:        q.Get("to"),
		ProjectID: q.Get("project_id"),
		Bucket:    q.Get("bucket"),
	})
	if err != nil {
		writeUsageError(c, err)
		return
	}
	c.JSON(http.StatusOK, rep)
}

// UsageEntries GET /api/usage/entries：查询串解析成 EntryQuery。显式给出的
// limit 必须是 1..200 的整数（EntryQuery 的 0 表示「未指定」，不能表达
// 显式 0），非法值在 handler 层直接拒 bad_query。
func (h *UsageHandler) UsageEntries(c *gin.Context) {
	q := c.Request.URL.Query()
	query := tokenmeter.EntryQuery{
		From:      q.Get("from"),
		To:        q.Get("to"),
		ProjectID: q.Get("project_id"),
		Kind:      q.Get("kind"),
		Model:     q.Get("model"),
		Actor:     q.Get("actor"),
		Before:    q.Get("before"),
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > tokenmeter.MaxPageSize {
			writeUsageError(c, errors.Join(tokenmeter.ErrBadQuery, err))
			return
		}
		query.Limit = n
	}
	page, err := h.meter.Entries(query)
	if err != nil {
		writeUsageError(c, err)
		return
	}
	c.JSON(http.StatusOK, page)
}

// UsageGetPrices GET /api/usage/prices：返回整份价格表文档。
func (h *UsageHandler) UsageGetPrices(c *gin.Context) {
	c.JSON(http.StatusOK, h.meter.Prices())
}

// UsagePutPrices PUT /api/usage/prices：整体替换价格表。请求体不可解析与
// 某一项非法是同一个错误类别 invalid_prices（契约）；成功发一条
// usage_price_update 审计（被拒绝的替换不发）。
func (h *UsageHandler) UsagePutPrices(c *gin.Context) {
	var table tokenmeter.PriceTable
	if err := c.ShouldBindJSON(&table); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      "请求体不是合法的价格表: " + err.Error(),
			"error_kind": "invalid_prices",
		})
		return
	}
	saved, err := h.meter.SetPrices(table)
	if err != nil {
		writeUsageError(c, err)
		return
	}
	if h.auditor != nil {
		h.auditor.RecordOK(c, "usage", tokenmeter.AuditPriceUpdate, "更新模型单价表",
			"prices", "", map[string]interface{}{
				"currency": saved.Currency,
				"versions": len(saved.Prices),
			})
	}
	c.JSON(http.StatusOK, saved)
}

// writeUsageError 把模块错误映射成状态码与稳定的 error_kind：
// project_id 不存在且无用量 → 404（只有可读原因）；bad_query、bad_cursor、
// bad_range、bad_bucket、range_too_large、invalid_prices → 400。
func writeUsageError(c *gin.Context, err error) {
	switch {
	case err == nil:
		return
	case errors.Is(err, tokenmeter.ErrUnknownProject):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, tokenmeter.ErrInvalidPrices):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "error_kind": "invalid_prices"})
	case errors.Is(err, tokenmeter.ErrBadQuery):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "error_kind": "bad_query"})
	case errors.Is(err, tokenmeter.ErrBadCursor):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "error_kind": "bad_cursor"})
	case errors.Is(err, tokenmeter.ErrBadRange):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "error_kind": "bad_range"})
	case errors.Is(err, tokenmeter.ErrBadBucket):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "error_kind": "bad_bucket"})
	case errors.Is(err, tokenmeter.ErrRangeTooLarge):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "error_kind": "range_too_large"})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "用量查询失败: " + err.Error(), "error_kind": "internal"})
	}
}
