package handler

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// ReservedHandler 预留功能端点处理器（P1）。
//
// Token 计量 / 源码审计 / 工具巡检 / 组件管理 / 审批中心 / 机器人接入 六个功能域的
// 后端契约先行占位：路由、RBAC 权限与本处理器先落地，统一返回 501 Not Implemented。
// 能力标签诚实：预留端点不冒充真实能力，前端占位页据实展示「建设中」。
//
// 实现时端点路径保持不变（对齐 LinkSec·AutoTest AI 契约：/api/usage* 见
// project-token-usage/api.md；其余见 LinkSec goserver 路由），仅替换处理器实现。
type ReservedHandler struct{}

// NewReservedHandler 构造预留端点处理器。
func NewReservedHandler() *ReservedHandler { return &ReservedHandler{} }

// ReservedFeatureResponse 预留端点统一响应。
type ReservedFeatureResponse struct {
	Feature string `json:"feature"`
	Status  string `json:"status"`
	Message string `json:"message"`
	Detail  string `json:"detail,omitempty"`
}

// Stub 返回指定功能域的预留端点处理器（统一 501）。
//
// feature 为机器可读的功能标识；detail 为该端点实现后的能力摘要（供前端与调用方理解契约）。
func (h *ReservedHandler) Stub(feature, detail string) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.JSON(http.StatusNotImplemented, ReservedFeatureResponse{
			Feature: feature,
			Status:  "reserved",
			Message: "该端点已预留，功能建设中",
			Detail:  detail,
		})
	}
}
