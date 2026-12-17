package codeaudit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"linksec-ai/internal/config"
)

const defaultOpenAIBaseURL = "https://api.openai.com/v1"

// NewConfigUpstreamResolver 从平台动态配置解析当前有效的 AI 供应商通道（优先 ai.default_channel → ai.channels 首个可用通道 → openai）。
func NewConfigUpstreamResolver(cfgGetter func() *config.Config) UpstreamConfigResolver {
	return func() (baseURL, apiKey, model string, ok bool) {
		if cfgGetter == nil {
			return "", "", "", false
		}
		cfg := cfgGetter()
		if cfg == nil {
			return "", "", "", false
		}

		// 1. 优先检查 DefaultChannel
		if oa, _, found := cfg.AI.ResolveChannel(""); found {
			if b, k, m, valid := normalizeOpenAIChannel(oa); valid {
				return b, k, m, true
			}
		}

		// 2. 按字典序扫描 ai.channels 中首个有效通道
		if len(cfg.AI.Channels) > 0 {
			ids := make([]string, 0, len(cfg.AI.Channels))
			for id := range cfg.AI.Channels {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, id := range ids {
				if b, k, m, valid := normalizeOpenAIChannel(cfg.AI.Channels[id].ToOpenAIConfig()); valid {
					return b, k, m, true
				}
			}
		}

		// 3. 回退顶层 cfg.OpenAI
		return normalizeOpenAIChannel(cfg.OpenAI)
	}
}

func normalizeOpenAIChannel(oa config.OpenAIConfig) (baseURL, apiKey, model string, ok bool) {
	key := strings.TrimSpace(oa.APIKey)
	if key == "" {
		return "", "", "", false
	}
	base := strings.TrimSpace(oa.BaseURL)
	if base == "" {
		base = defaultOpenAIBaseURL
	}
	m := strings.TrimSpace(oa.Model)
	return base, key, m, true
}

// HTTPChatCompleter 是主进程直接发起 OpenAI 兼容 JSON 请求的 ChatCompleter 实现（供 LLMPlanner 与内置降级 LLMEngine 使用）。
type HTTPChatCompleter struct {
	resolver UpstreamConfigResolver
	client   *http.Client
}

// NewHTTPChatCompleter 构造基于 UpstreamConfigResolver 的 HTTP 模型客户端。
func NewHTTPChatCompleter(resolver UpstreamConfigResolver) *HTTPChatCompleter {
	return &HTTPChatCompleter{
		resolver: resolver,
		client: &http.Client{
			Timeout: 3 * time.Minute,
		},
	}
}

// Available 报告当前是否已配置可用 AI 通道。
func (c *HTTPChatCompleter) Available() bool {
	if c == nil || c.resolver == nil {
		return false
	}
	_, _, _, ok := c.resolver()
	return ok
}

type chatCompletionWireResp struct {
	Model   string `json:"model"`
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
}

// Complete 发送非流式 Chat Completions 请求并解析文本内容与实测 Token 用量。
func (c *HTTPChatCompleter) Complete(ctx context.Context, messages []ChatMessage) (ChatResult, error) {
	if c == nil || c.resolver == nil {
		return ChatResult{}, fmt.Errorf("未配置 AI 通道解析器")
	}
	baseURL, apiKey, cfgModel, ok := c.resolver()
	if !ok {
		return ChatResult{}, fmt.Errorf("当前未配置可用 AI 模型通道")
	}

	reqPayload := map[string]any{
		"model":       cfgModel,
		"messages":    messages,
		"temperature": 0.1,
		"stream":      false,
	}
	bodyBytes, err := json.Marshal(reqPayload)
	if err != nil {
		return ChatResult{}, err
	}

	targetURL := buildChatCompletionsURL(baseURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return ChatResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)

	resp, err := c.client.Do(req)
	if err != nil {
		return ChatResult{}, err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxProxyRequestBodyBytes))
	if err != nil {
		return ChatResult{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ChatResult{}, fmt.Errorf("上游模型返回 HTTP %d: %s", resp.StatusCode, truncateRunes(strings.TrimSpace(string(respBytes)), 240))
	}

	var parsed chatCompletionWireResp
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return ChatResult{}, fmt.Errorf("解析模型响应失败: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return ChatResult{}, fmt.Errorf("模型响应 choices 为空")
	}

	usage, usageModel, _ := ParseOpenAIResponseUsage(respBytes)
	actualModel := strings.TrimSpace(parsed.Model)
	if actualModel == "" {
		actualModel = usageModel
	}
	if actualModel == "" {
		actualModel = cfgModel
	}
	return ChatResult{
		Content: parsed.Choices[0].Message.Content,
		Model:   actualModel,
		Usage:   usage,
	}, nil
}
