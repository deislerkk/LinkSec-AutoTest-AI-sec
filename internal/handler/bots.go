package handler

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"linksec-ai/internal/bots"
	"linksec-ai/internal/config"
)

// BotsHandler 承载 /api/bots/* 两条只读端点（契约 bots/api.md v1.0）。
// POST /bots/channels 保留 reserved.Stub 恒 501（§3.3，写路径留 settings 域）。
type BotsHandler struct {
	snapshotter bots.Snapshotter
	cfg         *config.Config
	logger      *zap.Logger
}

// NewBotsHandler 构造机器人接入只读观测面 HTTP 处理器。
func NewBotsHandler(s bots.Snapshotter, cfg *config.Config, logger *zap.Logger) *BotsHandler {
	return &BotsHandler{snapshotter: s, cfg: cfg, logger: logger}
}

// ListTypes GET /api/bots/types — 平台支持类型清单（代码冻结静态清单，零查询参数）。
func (h *BotsHandler) ListTypes(c *gin.Context) {
	types := bots.Types()
	c.JSON(http.StatusOK, gin.H{"types": types, "total": len(types)})
}

// ListChannels GET /api/bots/channels — 通道运行态只读投影（快照失败整体 503）。
func (h *BotsHandler) ListChannels(c *gin.Context) {
	if h.snapshotter == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "机器人通道快照不可用"})
		return
	}
	channels, degraded, err := h.snapshotter.Snapshot()
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "机器人通道快照失败: " + err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"channels": channels, "total": len(channels), "degraded": degraded})
}
