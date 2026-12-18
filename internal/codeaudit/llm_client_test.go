package codeaudit

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"linksec-ai/internal/config"
)

func TestConfigUpstreamResolverAndHTTPChatCompleter(t *testing.T) {
	// 1. 空配置时 Available() == false（触发 Tier 3 DemoEngine 降级）
	emptyCfg := &config.Config{}
	emptyResolver := NewConfigUpstreamResolver(func() *config.Config { return emptyCfg })
	emptyClient := NewHTTPChatCompleter(emptyResolver)
	if emptyClient.Available() {
		t.Fatal("empty config must report Available() == false")
	}

	// 2. 启动本地模拟 OpenAI 兼容端点，验证动态通道切换与 JSON 对话调用
	var gotAuth, gotModel string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(raw, &req)
		gotModel, _ = req["model"].(string)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{
			"id":"chatcmpl-1",
			"model":"glm-4.6-actual",
			"choices":[{"message":{"role":"assistant","content":"{\"findings\":[]}"}}],
			"usage":{
				"prompt_tokens":150,
				"completion_tokens":30,
				"total_tokens":180,
				"prompt_tokens_details":{"cached_tokens":40},
				"completion_tokens_details":{"reasoning_tokens":10}
			}
		}`)
	}))
	defer srv.Close()

	liveCfg := &config.Config{}
	liveCfg.AI.DefaultChannel = "primary"
	liveCfg.AI.Channels = map[string]config.AIChannelConfig{
		"primary": {
			APIKey:  "sk-test-channel-token",
			BaseURL: srv.URL + "/v1",
			Model:   "glm-4.6",
		},
	}

	resolver := NewConfigUpstreamResolver(func() *config.Config { return liveCfg })
	client := NewHTTPChatCompleter(resolver)
	if !client.Available() {
		t.Fatal("configured AI channel must report Available() == true")
	}

	res, err := client.Complete(context.Background(), []ChatMessage{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: "hello"},
	})
	if err != nil {
		t.Fatalf("Complete failed: %v", err)
	}
	if gotAuth != "Bearer sk-test-channel-token" || gotModel != "glm-4.6" {
		t.Errorf("request headers/model mismatch: auth=%q model=%q", gotAuth, gotModel)
	}
	if res.Content != `{"findings":[]}` || res.Model != "glm-4.6-actual" {
		t.Errorf("response content/model mismatch: %+v", res)
	}
	if res.Usage.PromptTokens != 150 || res.Usage.CachedTokens != 40 || res.Usage.CompletionTokens != 30 || res.Usage.ReasoningTokens != 10 || res.Usage.TotalTokens != 180 {
		t.Errorf("usage mismatch: %+v", res.Usage)
	}

	// 3. 回退 cfg.OpenAI 兼容旧配置路径
	legacyCfg := &config.Config{
		OpenAI: config.OpenAIConfig{
			APIKey:  "sk-legacy-openai",
			BaseURL: srv.URL,
			Model:   "deepseek-chat",
		},
	}
	legacyResolver := NewConfigUpstreamResolver(func() *config.Config { return legacyCfg })
	base, key, model, ok := legacyResolver()
	if !ok || base != srv.URL || key != "sk-legacy-openai" || model != "deepseek-chat" {
		t.Errorf("legacy OpenAI fallback mismatch: base=%q key=%q model=%q ok=%v", base, key, model, ok)
	}
}
