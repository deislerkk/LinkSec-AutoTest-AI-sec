package handler

// M1 回归测试（两报告复检 M1）：GET /api/config 敏感字段脱敏回显 +
// UpdateConfig 「留空 / 回传掩码 = 保持原值」。红基线来自部署密钥排查报告
// （任何登录用户可从 GET /api/config 提取明文 api_key）。
import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"linksec-ai/internal/config"
)

const (
	maskTestAIKey      = "sk-live-secret-1234567890abcdef"
	maskTestOpenAIKey  = "sk-openai-secret-12345678"
	maskTestFOFAKey    = "fofa-live-secret-1234567890"
	maskTestRerankKey  = "sk-rerank-live-1234567890"
	maskTestAuditKey   = "sk-audit-live-1234567890"
	maskTestVisionKey  = "sk-vision-live-1234567890ab"
	maskTgBotToken     = "123456789:AAEtf-live-telegram-token-abcdef"
	maskTestQQSecret   = "qq-live-client-secret-abcdef123456"
)

// newMaskTestHandler 构造带真实敏感字段与临时 config.yaml 的 ConfigHandler。
func newMaskTestHandler(t *testing.T) (*ConfigHandler, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("version: \"mask-test\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{}
	cfg.AI.DefaultChannel = "ds"
	cfg.AI.Channels = map[string]config.AIChannelConfig{
		"ds": {APIKey: maskTestAIKey, BaseURL: "https://api.deepseek.com/v1", Model: "deepseek-chat"},
	}
	cfg.OpenAI = config.OpenAIConfig{APIKey: maskTestOpenAIKey, BaseURL: "https://api.openai.com/v1", Model: "gpt-4o"}
	cfg.FOFA = config.FofaConfig{APIKey: maskTestFOFAKey}
	cfg.Knowledge.Retrieval.Rerank = config.RerankConfig{Model: "gte-rerank", APIKey: maskTestRerankKey}
	cfg.Hitl.AuditModel = config.OpenAIConfig{APIKey: maskTestAuditKey, BaseURL: "https://api.deepseek.com/v1", Model: "deepseek-chat"}
	cfg.Vision = config.VisionConfig{Enabled: false, APIKey: maskTestVisionKey, Model: "qwen-vl-max"}
	cfg.Robots.Telegram = config.RobotTelegramConfig{Enabled: true, BotToken: maskTgBotToken}
	cfg.Robots.Lark = config.RobotLarkConfig{AppID: "cli_x", AppSecret: "app-secret-live-12345678"}
	cfg.Robots.QQ = config.RobotQQConfig{Enabled: false, ClientSecret: maskTestQQSecret}

	h := NewConfigHandler(cfgPath, cfg, nil, nil, nil, nil, nil, zap.NewNop())
	return h, cfgPath
}

// TestGetConfigMasksSecretFields 红基线：GET /api/config 响应不得包含任何明文密钥。
func TestGetConfigMasksSecretFields(t *testing.T) {
	h, _ := newMaskTestHandler(t)
	r := gin.New()
	r.GET("/api/config", h.GetConfig)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/config", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/config = %d: %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	for _, secret := range []string{maskTestAIKey, maskTestOpenAIKey, maskTestFOFAKey, maskTestRerankKey, maskTestAuditKey, maskTestVisionKey, maskTgBotToken, maskTestQQSecret} {
		if strings.Contains(body, secret) {
			t.Errorf("GET /api/config 明文回显敏感值 %q —— 未脱敏", secret)
		}
	}
	// 掩码形态必须出现（AI 通道主 key）：sk-l****cdef
	if !strings.Contains(body, "sk-l****cdef") {
		t.Errorf("响应缺少掩码形态 sk-l****cdef，body 片段: %.200s", body)
	}
	// 掩码不得破坏字段存在性（前端依赖字段名回填）
	for _, field := range []string{"api_key", "bot_token", "client_secret"} {
		if !strings.Contains(body, field) {
			t.Errorf("响应缺少字段名 %q（脱敏不应破坏契约形状）", field)
		}
	}
}

// TestUpdateConfigPreservesSecretOnEmptyOrMasked 留空 / 回传掩码 = 保持原值；新值 = 更新。
func TestUpdateConfigPreservesSecretOnEmptyOrMasked(t *testing.T) {
	h, _ := newMaskTestHandler(t)
	r := gin.New()
	r.PUT("/api/config", h.UpdateConfig)

	put := func(t *testing.T, body string) int {
		t.Helper()
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, "/api/config", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Logf("PUT body: %s", body)
			t.Logf("PUT %d resp: %s", w.Code, w.Body.String())
		}
		return w.Code
	}

	// ① AI 通道：提交 api_key 为空 → 保持
	if code := put(t, `{"ai":{"default_channel":"ds","channels":{"ds":{"api_key":"","base_url":"https://api.deepseek.com/v1","model":"deepseek-chat"}}}}`); code != http.StatusOK {
		t.Fatalf("PUT(ai empty key) = %d", code)
	}
	if got := h.config.AI.Channels["ds"].APIKey; got != maskTestAIKey {
		t.Errorf("ai.channels.ds.api_key 空值提交后被清成 %q，应保持原值", got)
	}

	// ② AI 通道：提交回显的掩码 → 保持
	if code := put(t, `{"ai":{"default_channel":"ds","channels":{"ds":{"api_key":"`+MaskSecret(maskTestAIKey)+`","base_url":"https://api.deepseek.com/v1","model":"deepseek-chat"}}}}`); code != http.StatusOK {
		t.Fatalf("PUT(ai masked key) = %d", code)
	}
	if got := h.config.AI.Channels["ds"].APIKey; got != maskTestAIKey {
		t.Errorf("ai.channels.ds.api_key 掩码提交后被改成 %q，应保持原值", got)
	}

	// ③ AI 通道：提交新值 → 更新
	if code := put(t, `{"ai":{"default_channel":"ds","channels":{"ds":{"api_key":"sk-brand-new-key-9999","base_url":"https://api.deepseek.com/v1","model":"deepseek-chat"}}}}`); code != http.StatusOK {
		t.Fatalf("PUT(ai new key) = %d", code)
	}
	if got := h.config.AI.Channels["ds"].APIKey; got != "sk-brand-new-key-9999" {
		t.Errorf("ai.channels.ds.api_key 新值未生效: %q", got)
	}
	// 恢复真值供后续用例（ApplyDefaultAIChannel 会把默认通道镜像进 OpenAI 段——config.go:950-952
	// 既有设计，故 OpenAI 段需一并恢复）
	h.config.AI.Channels["ds"] = config.AIChannelConfig{APIKey: maskTestAIKey, BaseURL: "https://api.deepseek.com/v1", Model: "deepseek-chat"}
	h.config.OpenAI = config.OpenAIConfig{APIKey: maskTestOpenAIKey, BaseURL: "https://api.openai.com/v1", Model: "gpt-4o"}

	// ④ OpenAI 段：空 → 保持
	if code := put(t, `{"openai":{"api_key":"","base_url":"https://api.openai.com/v1","model":"gpt-4o"}}`); code != http.StatusOK {
		t.Fatalf("PUT(openai) = %d", code)
	}
	if got := h.config.OpenAI.APIKey; got != maskTestOpenAIKey {
		t.Errorf("openai.api_key 空值提交后被清成 %q", got)
	}

	// ⑤ FOFA：空 → 保持
	if code := put(t, `{"fofa":{"api_key":"","base_url":"https://fofa.info/api/v1/search/all"}}`); code != http.StatusOK {
		t.Fatalf("PUT(fofa) = %d", code)
	}
	if got := h.config.FOFA.APIKey; got != maskTestFOFAKey {
		t.Errorf("fofa.api_key 空值提交后被清成 %q", got)
	}

	// ⑥ Knowledge rerank：空 → 保持
	if code := put(t, `{"knowledge":{"enabled":false,"base_path":"kb","embedding":{"provider":"dashscope","model":"text-embedding-v3","base_url":"","api_key":""},"retrieval":{"top_k":5,"rerank":{"provider":"dashscope","model":"gte-rerank","base_url":"","api_key":""}}}}`); code != http.StatusOK {
		t.Fatalf("PUT(knowledge) = %d", code)
	}
	if got := h.config.Knowledge.Retrieval.Rerank.APIKey; got != maskTestRerankKey {
		t.Errorf("knowledge.rerank.api_key 空值提交后被清成 %q", got)
	}

	// ⑦ Hitl audit model：空 → 保持
	if code := put(t, `{"hitl":{"default_reviewer":"human","audit_model":{"api_key":"","base_url":"https://api.deepseek.com/v1","model":"deepseek-chat"}}}`); code != http.StatusOK {
		t.Fatalf("PUT(hitl) = %d", code)
	}
	if got := h.config.Hitl.AuditModel.APIKey; got != maskTestAuditKey {
		t.Errorf("hitl.audit_model.api_key 空值提交后被清成 %q", got)
	}

	// ⑦b Vision 段：空 → 保持
	if code := put(t, `{"vision":{"enabled":false,"api_key":"","base_url":"","model":"qwen-vl-max"}}`); code != http.StatusOK {
		t.Fatalf("PUT(vision) = %d", code)
	}
	if got := h.config.Vision.APIKey; got != maskTestVisionKey {
		t.Errorf("vision.api_key 空值提交后被清成 %q", got)
	}

	// ⑧ Robots：telegram bot_token / qq client_secret 空 → 保持。
	// HTTP 层 PUT robots 需要 RBAC DB（validateRobotServiceAccounts 无条件校验，本机无 CGO），
	// 故对 preserveMaskedSecrets 做单元级直测；响应侧掩码已由 TestGetConfigMasksSecretFields 覆盖。
	req := &UpdateConfigRequest{
		Robots: &config.RobotsConfig{
			Telegram: config.RobotTelegramConfig{Enabled: true, BotToken: ""},
			Lark:     config.RobotLarkConfig{AppID: "cli_x", AppSecret: MaskSecret("app-secret-live-12345678")},
			QQ:       config.RobotQQConfig{Enabled: false, ClientSecret: ""},
		},
	}
	h.preserveMaskedSecrets(req)
	if got := req.Robots.Telegram.BotToken; got != maskTgBotToken {
		t.Errorf("robots.telegram.bot_token 空值未保持: %q", got)
	}
	if got := req.Robots.QQ.ClientSecret; got != maskTestQQSecret {
		t.Errorf("robots.qq.client_secret 空值未保持: %q", got)
	}
	if got := req.Robots.Lark.AppSecret; got != "app-secret-live-12345678" {
		t.Errorf("robots.lark.app_secret 掩码回传未保持: %q", got)
	}
}

// TestUpdateConfigWritesRealKeyToDisk 守护：保存后磁盘上的 api_key 必须是真值（掩码不落盘）。
func TestUpdateConfigWritesRealKeyToDisk(t *testing.T) {
	h, cfgPath := newMaskTestHandler(t)
	r := gin.New()
	r.PUT("/api/config", h.UpdateConfig)

	body := `{"ai":{"default_channel":"ds","channels":{"ds":{"api_key":"","base_url":"https://api.deepseek.com/v1","model":"deepseek-chat"}}}}`
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/api/config", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("PUT = %d: %s", w.Code, w.Body.String())
	}

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "****") {
		t.Errorf("配置文件写入掩码值:\n%s", raw)
	}
	if !strings.Contains(string(raw), maskTestAIKey) {
		t.Errorf("配置文件缺少真实 api_key（保存不应丢 key）:\n%s", raw)
	}
	_ = json.Marshal
}
