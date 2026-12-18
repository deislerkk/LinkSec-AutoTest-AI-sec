package codeaudit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const maxProxyRequestBodyBytes = 16 * 1024 * 1024 // 16 MiB

// UpstreamConfigResolver 动态解析主进程当前生效的真实 AI 供应商通道配置。
// 真实 apiKey 仅在主进程回环网关转发瞬间使用，严禁出主进程。
type UpstreamConfigResolver func() (baseURL, apiKey, model string, ok bool)

// ProxySessionMeta 记录单个审计作业签发的短期回环会话归属元数据。
type ProxySessionMeta struct {
	ProjectID string
	Actor     string
	RunID     string
	Title     string
}

type proxySession struct {
	meta   ProxySessionMeta
	tokens atomic.Int64
}

// LoopbackMeteringGateway 是进程内回环 LLM 计量网关（绑定 127.0.0.1:0）：
// 1. 每次作业签发短期随机令牌 ca-tok-<32hex>，作业结束 defer 立即吊销；
// 2. 兼容非流式 JSON 与 SSE "stream": true（自动补 stream_options.include_usage=true）；
// 3. 仅在上游 2xx 返回有效 usage 时逐笔写入 tokenmeter（kind="code_audit"），失败调用零记账。
type LoopbackMeteringGateway struct {
	resolver UpstreamConfigResolver
	recorder UsageRecorder
	client   *http.Client

	ln   net.Listener
	srv  *http.Server
	addr string

	mu       sync.RWMutex
	closed   bool
	sessions map[string]*proxySession
}

// NewLoopbackMeteringGateway 启动绑定 127.0.0.1:0 的回环计量网关。
func NewLoopbackMeteringGateway(resolver UpstreamConfigResolver, recorder UsageRecorder) (*LoopbackMeteringGateway, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	g := &LoopbackMeteringGateway{
		resolver: resolver,
		recorder: recorder,
		client: &http.Client{
			Timeout: 10 * time.Minute,
		},
		ln:       ln,
		addr:     ln.Addr().String(),
		sessions: make(map[string]*proxySession),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/chat/completions", g.handleChatCompletions)
	mux.HandleFunc("/chat/completions", g.handleChatCompletions)
	g.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 15 * time.Second,
	}
	go func() {
		_ = g.srv.Serve(ln)
	}()
	return g, nil
}

// BaseURL 返回回环网关根地址（形如 http://127.0.0.1:<port>）。
func (g *LoopbackMeteringGateway) BaseURL() string {
	if g == nil {
		return ""
	}
	return "http://" + g.addr
}

// IssueSession 为单个审计作业签发一次性回环访问令牌 ca-tok-<32hex>。
func (g *LoopbackMeteringGateway) IssueSession(meta ProxySessionMeta) (token string, tokensUsed func() int, revoke func()) {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	tok := "ca-tok-" + hex.EncodeToString(raw[:])
	sess := &proxySession{meta: meta}

	g.mu.Lock()
	if !g.closed {
		g.sessions[tok] = sess
	}
	g.mu.Unlock()

	var once sync.Once
	revokeFn := func() {
		once.Do(func() {
			g.mu.Lock()
			delete(g.sessions, tok)
			g.mu.Unlock()
		})
	}
	usedFn := func() int {
		return int(sess.tokens.Load())
	}
	return tok, usedFn, revokeFn
}

// Close 关闭回环网关监听并清空全部活跃短期令牌。
func (g *LoopbackMeteringGateway) Close() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil
	}
	g.closed = true
	g.sessions = make(map[string]*proxySession)
	g.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := g.srv.Shutdown(ctx)
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		_ = g.ln.Close()
		return err
	}
	return nil
}

func (g *LoopbackMeteringGateway) lookupSession(r *http.Request) (*proxySession, bool) {
	tok := extractBearerToken(r.Header.Get("Authorization"))
	if tok == "" {
		tok = strings.TrimSpace(r.Header.Get("api-key"))
	}
	if !strings.HasPrefix(tok, "ca-tok-") {
		return nil, false
	}
	g.mu.RLock()
	sess, ok := g.sessions[tok]
	closed := g.closed
	g.mu.RUnlock()
	if closed || !ok || sess == nil {
		return nil, false
	}
	return sess, true
}

func extractBearerToken(header string) string {
	h := strings.TrimSpace(header)
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func (g *LoopbackMeteringGateway) handleChatCompletions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	sess, ok := g.lookupSession(r)
	if !ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid or revoked code-audit job token"}`))
		return
	}

	if g.resolver == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"upstream AI channel resolver not configured"}`))
		return
	}
	baseURL, apiKey, cfgModel, avail := g.resolver()
	if !avail || strings.TrimSpace(baseURL) == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"no active upstream AI channel configured"}`))
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxProxyRequestBodyBytes+1))
	if err != nil || int64(len(rawBody)) > maxProxyRequestBodyBytes {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid or oversized request body"}`))
		return
	}

	rewrittenBody, actualModel := rewriteCompletionRequest(rawBody, cfgModel)
	targetURL := buildChatCompletionsURL(baseURL)

	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, targetURL, bytes.NewReader(rewrittenBody))
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"invalid upstream endpoint"}`))
		return
	}
	upReq.Header.Set("Content-Type", "application/json")
	if accept := r.Header.Get("Accept"); accept != "" {
		upReq.Header.Set("Accept", accept)
	}
	if strings.TrimSpace(apiKey) != "" {
		upReq.Header.Set("Authorization", "Bearer "+strings.TrimSpace(apiKey))
	}

	resp, err := g.client.Do(upReq)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"upstream AI request failed"}`))
		return
	}
	defer resp.Body.Close()

	contentType := resp.Header.Get("Content-Type")
	if contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}

	// 非 2xx：原样透传状态码与响应体，严格零记账
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
		return
	}

	// SSE 流式响应：边 Flush 边嗅探最后一个有效 usage 块
	if strings.Contains(strings.ToLower(contentType), "text/event-stream") {
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(resp.StatusCode)
		flusher, _ := w.(http.Flusher)

		reader := bufio.NewReader(resp.Body)
		var lastUsage ChatUsage
		var hasUsage bool
		respModel := actualModel

		for {
			line, readErr := reader.ReadBytes('\n')
			if len(line) > 0 {
				_, _ = w.Write(line)
				if flusher != nil {
					flusher.Flush()
				}
				if u, m, ok := parseSSELineUsage(line); ok {
					lastUsage = u
					hasUsage = true
					if m != "" {
						respModel = m
					}
				}
			}
			if readErr != nil {
				break
			}
		}
		if hasUsage && lastUsage.Valid() {
			g.recordSessionUsage(sess, respModel, lastUsage)
		}
		return
	}

	// 常规 JSON 响应：读取转发并提取顶层 usage
	respBytes, _ := io.ReadAll(resp.Body)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBytes)

	if u, m, ok := ParseOpenAIResponseUsage(respBytes); ok && u.Valid() {
		if m == "" {
			m = actualModel
		}
		g.recordSessionUsage(sess, m, u)
	}
}

func (g *LoopbackMeteringGateway) recordSessionUsage(sess *proxySession, model string, u ChatUsage) {
	norm := u.Normalized()
	sess.tokens.Add(int64(norm.TotalTokens))
	if g.recorder != nil {
		title := sess.meta.Title
		if title == "" {
			title = "源码审计 OCR 引擎调用"
		}
		g.recorder(usageEntry(sess.meta.ProjectID, sess.meta.Actor, sess.meta.RunID, title, model, norm))
	}
}

func rewriteCompletionRequest(rawBody []byte, cfgModel string) ([]byte, string) {
	var payload map[string]any
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		return rawBody, cfgModel
	}
	reqModel, _ := payload["model"].(string)
	reqModel = strings.TrimSpace(reqModel)
	actualModel := reqModel
	if actualModel == "" || actualModel == "auto" || actualModel == "default" {
		if cfgModel != "" {
			payload["model"] = cfgModel
			actualModel = cfgModel
		}
	}
	if actualModel == "" {
		actualModel = cfgModel
	}

	if isStream, _ := payload["stream"].(bool); isStream {
		so, ok := payload["stream_options"].(map[string]any)
		if !ok || so == nil {
			so = make(map[string]any)
		}
		so["include_usage"] = true
		payload["stream_options"] = so
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return rawBody, actualModel
	}
	return encoded, actualModel
}

// buildChatCompletionsURL 兼容带 /v1、/v4（智谱）、完整 /chat/completions 或仅主机根的 base_url。
func buildChatCompletionsURL(baseURL string) string {
	b := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if strings.HasSuffix(b, "/chat/completions") {
		return b
	}
	if strings.HasSuffix(b, "/v1") || strings.HasSuffix(b, "/v4") {
		return b + "/chat/completions"
	}
	return b + "/v1/chat/completions"
}

type openAIUsageWire struct {
	PromptTokens          int `json:"prompt_tokens"`
	CompletionTokens      int `json:"completion_tokens"`
	TotalTokens           int `json:"total_tokens"`
	PromptCacheHitTokens  int `json:"prompt_cache_hit_tokens"`
	PromptTokensDetails   struct {
		CachedTokens int `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
	CompletionTokensDetails struct {
		ReasoningTokens int `json:"reasoning_tokens"`
	} `json:"completion_tokens_details"`
}

type openAIEnvelopeWire struct {
	Model string           `json:"model"`
	Usage *openAIUsageWire `json:"usage"`
}

// ParseOpenAIResponseUsage 从 OpenAI 兼容响应体提取实测 ChatUsage 与模型名。
func ParseOpenAIResponseUsage(raw []byte) (ChatUsage, string, bool) {
	var env openAIEnvelopeWire
	if err := json.Unmarshal(raw, &env); err != nil || env.Usage == nil {
		return ChatUsage{}, "", false
	}
	cached := env.Usage.PromptTokensDetails.CachedTokens
	if cached == 0 && env.Usage.PromptCacheHitTokens > 0 {
		cached = env.Usage.PromptCacheHitTokens
	}
	u := ChatUsage{
		PromptTokens:     env.Usage.PromptTokens,
		CompletionTokens: env.Usage.CompletionTokens,
		TotalTokens:      env.Usage.TotalTokens,
		CachedTokens:     cached,
		ReasoningTokens:  env.Usage.CompletionTokensDetails.ReasoningTokens,
	}
	if !u.Valid() {
		return ChatUsage{}, env.Model, false
	}
	return u.Normalized(), strings.TrimSpace(env.Model), true
}

func parseSSELineUsage(line []byte) (ChatUsage, string, bool) {
	s := strings.TrimSpace(string(line))
	if !strings.HasPrefix(s, "data:") {
		return ChatUsage{}, "", false
	}
	data := strings.TrimSpace(strings.TrimPrefix(s, "data:"))
	if data == "" || data == "[DONE]" {
		return ChatUsage{}, "", false
	}
	return ParseOpenAIResponseUsage([]byte(data))
}
