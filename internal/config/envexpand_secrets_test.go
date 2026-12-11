package config

// M2（两报告复检）：敏感凭证字段支持 ${VAR} / ${VAR:-default} 环境变量注入，
// 让部署不必把真实 key 落盘到 config.yaml。
// 红基线来自部署密钥排查报告：ai.channels 的 api_key 写 ${LLM_API_KEY} 时
// 加载后原样保留字符串、不展开（此前仅 ExternalMCP 有 ExpandConfigEnv）。
import (
	"os"
	"path/filepath"
	"testing"
)

func writeCfg(t *testing.T, yaml string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadExpandsEnvInSensitiveKeys(t *testing.T) {
	t.Setenv("TEST_LLM_KEY", "sk-real-key-from-env")
	t.Setenv("TEST_TG_TOKEN", "111222333:AAH-real-token")

	p := writeCfg(t, `
ai:
  channels:
    ds:
      api_key: ${TEST_LLM_KEY}
      base_url: https://api.deepseek.com/v1
      model: deepseek-chat
  default_channel: ds
openai:
  api_key: ${TEST_LLM_KEY:-sk-fallback}
  base_url: https://api.openai.com/v1
  model: gpt-4o
fofa:
  api_key: ${TEST_FOFA_MISSING:-}
vision:
  api_key: ${TEST_LLM_KEY}
robots:
  telegram:
    enabled: true
    bot_token: ${TEST_TG_TOKEN}
knowledge:
  embedding:
    api_key: ${TEST_EMB_KEY}
`)
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.AI.Channels["ds"].APIKey; got != "sk-real-key-from-env" {
		t.Errorf("ai.channels.ds.api_key = %q, want 展开后的环境变量值", got)
	}
	if got := cfg.OpenAI.APIKey; got != "sk-real-key-from-env" {
		t.Errorf("openai.api_key = %q, want 展开值（VAR 命中时不取默认）", got)
	}
	if got := cfg.FOFA.APIKey; got != "" {
		t.Errorf("fofa.api_key = %q, want 空默认展开为空串", got)
	}
	if got := cfg.Vision.APIKey; got != "sk-real-key-from-env" {
		t.Errorf("vision.api_key = %q, want 展开值", got)
	}
	if got := cfg.Robots.Telegram.BotToken; got != "111222333:AAH-real-token" {
		t.Errorf("robots.telegram.bot_token = %q, want 展开值", got)
	}
	if got := cfg.Knowledge.Embedding.APIKey; got != "" {
		t.Errorf("knowledge.embedding.api_key = %q, want 未设变量展开为空串（而非保留 ${...}）", got)
	}
}

// TestLoadDefaultFallbackExpandsKey 未命中变量时 ${VAR:-default} 取默认值。
func TestLoadDefaultFallbackExpandsKey(t *testing.T) {
	os.Unsetenv("TEST_LLM_KEY")
	p := writeCfg(t, `
ai:
  channels:
    ds:
      api_key: ${TEST_LLM_KEY:-sk-default-fallback-key}
      base_url: https://api.deepseek.com/v1
      model: deepseek-chat
  default_channel: ds
`)
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.AI.Channels["ds"].APIKey; got != "sk-default-fallback-key" {
		t.Errorf("api_key = %q, want 默认值 sk-default-fallback-key", got)
	}
}

// TestLoadPlainKeyUntouched 不含 ${ 的普通 key 原样保留（兼容现状）。
func TestLoadPlainKeyUntouched(t *testing.T) {
	p := writeCfg(t, `
ai:
  channels:
    ds:
      api_key: sk-plain-literal-key
      base_url: https://api.deepseek.com/v1
      model: deepseek-chat
  default_channel: ds
`)
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.AI.Channels["ds"].APIKey; got != "sk-plain-literal-key" {
		t.Errorf("api_key = %q, want 原样保留", got)
	}
}
