// Gate 治理框架（契约 approvals/api.md v1.1 §1）：高危路由表（装配期构建、运行期只读）
// + 拦截产单中间件（鉴权/RBAC 之后、域 handler 之前）。产单唯一路径 = Store.CreateApprovalTicket。
package approvals

import (
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// risk_level 一期枚举（契约 §1.1）。
const (
	RiskCritical = "critical"
	RiskHigh     = "high"
)

// GateRoute 是治理路由表条目（契约 §1.1 五字段）。
type GateRoute struct {
	Method     string // HTTP method 大写（精确匹配）
	PathPrefix string // 路径前缀（前缀匹配）
	Domain     string
	ActionType string
	RiskLevel  string
	Display    string
}

// ApprovalIntake 是被拦截请求的 202 响应体（契约 §1.3，不含 body_retained）。
type ApprovalIntake struct {
	ApprovalID string `json:"approval_id"`
	ActionType string `json:"action_type"`
	Status     string `json:"status"`
	Message    string `json:"message"`
}

// GateRouter 是高危路由表（装配期构建、运行期只读）。
type GateRouter struct {
	routes []GateRoute
}

// NewGateRouter 构造空路由表。
func NewGateRouter() *GateRouter { return &GateRouter{} }

// Register 注册条目：校验字段合法 + 重名/冲突校验（同 method+prefix 拒绝，装配期中心表）。
func (r *GateRouter) Register(route GateRoute) error {
	route.Method = strings.ToUpper(strings.TrimSpace(route.Method))
	route.PathPrefix = strings.TrimSpace(route.PathPrefix)
	if route.Method == "" || route.PathPrefix == "" {
		return fmt.Errorf("治理路由 method/path_prefix 不能为空")
	}
	if !ValidActionType(route.ActionType) {
		return ErrInvalidActionType
	}
	if route.RiskLevel != RiskCritical && route.RiskLevel != RiskHigh {
		return fmt.Errorf("非法 risk_level: %q", route.RiskLevel)
	}
	for _, existing := range r.routes {
		if existing.Method == route.Method && existing.PathPrefix == route.PathPrefix {
			return fmt.Errorf("治理路由冲突: %s %s", route.Method, route.PathPrefix)
		}
	}
	r.routes = append(r.routes, route)
	return nil
}

// Match 返回命中的条目（method 精确 + path 前缀，最长前缀优先），未命中 ok=false。
func (r *GateRouter) Match(method, path string) (GateRoute, bool) {
	m := strings.ToUpper(method)
	var best GateRoute
	found := false
	for _, route := range r.routes {
		if route.Method == m && strings.HasPrefix(path, route.PathPrefix) {
			if !found || len(route.PathPrefix) > len(best.PathPrefix) {
				best = route
				found = true
			}
		}
	}
	return best, found
}

// GateMiddleware 是高危操作拦截产单中间件。
// 未命中 = 放行零影响；命中后读 body（>1MiB → 413 零产单）并走 store.CreateApprovalTicket 产单。
// requester 从上下文捕获 username（usernameKey），空值经 BuildTicket 回退 anonymous。
func (r *GateRouter) GateMiddleware(store Store, usernameKey string) gin.HandlerFunc {
	return func(c *gin.Context) {
		route, ok := r.Match(c.Request.Method, c.Request.URL.Path)
		if !ok {
			c.Next()
			return
		}
		body, err := io.ReadAll(io.LimitReader(c.Request.Body, MaxBodyBytes+1))
		if err != nil {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "读取请求体失败"})
			return
		}
		if len(body) > MaxBodyBytes {
			c.AbortWithStatusJSON(http.StatusRequestEntityTooLarge, gin.H{"error": ErrBodyTooLarge.Error()})
			return
		}
		requester := c.GetString(usernameKey)
		ticket, err := store.CreateApprovalTicket(TicketRequest{
			ActionType: route.ActionType,
			Display:    route.Display,
			Method:     c.Request.Method,
			Path:       c.Request.URL.Path,
			Query:      c.Request.URL.RawQuery,
			Body:       body,
			Requester:  requester,
		})
		if err != nil {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "创建审批单失败"})
			return
		}
		c.AbortWithStatusJSON(http.StatusAccepted, ApprovalIntake{
			ApprovalID: ticket.ID,
			ActionType: ticket.ActionType,
			Status:     StatusPending,
			Message:    "请求已受理，待人工审批",
		})
	}
}
