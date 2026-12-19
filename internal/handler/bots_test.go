package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"linksec-ai/internal/bots"
)

func newBotsTestRouter(h *BotsHandler) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/bots/types", h.ListTypes)
	r.GET("/api/bots/channels", h.ListChannels)
	return r
}

func TestBotsListTypes(t *testing.T) {
	h := NewBotsHandler(nil, nil, nil)
	r := newBotsTestRouter(h)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/bots/types", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d want 200", w.Code)
	}
	var resp struct {
		Types []bots.BotType `json:"types"`
		Total int            `json:"total"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Total != 7 || len(resp.Types) != 7 {
		t.Fatalf("total=%d len=%d want 7", resp.Total, len(resp.Types))
	}
}

func TestBotsListChannels(t *testing.T) {
	fake := bots.SnapshotFunc(func() ([]bots.BotChannel, bool, error) {
		return []bots.BotChannel{{Type: bots.TypeLark, Identifier: "lark", Configured: true, Status: bots.StatusConnected}}, false, nil
	})
	h := NewBotsHandler(fake, nil, nil)
	r := newBotsTestRouter(h)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/bots/channels", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d want 200", w.Code)
	}
	var resp struct {
		Channels []bots.BotChannel `json:"channels"`
		Total    int               `json:"total"`
		Degraded bool              `json:"degraded"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Total != 1 || len(resp.Channels) != 1 || resp.Degraded {
		t.Fatalf("resp=%+v", resp)
	}
}

func TestBotsListChannelsDegraded(t *testing.T) {
	fake := bots.SnapshotFunc(func() ([]bots.BotChannel, bool, error) {
		return []bots.BotChannel{{Type: bots.TypeSlack, Status: bots.StatusUnknown, StatusDetail: "状态获取失败"}}, true, nil
	})
	h := NewBotsHandler(fake, nil, nil)
	r := newBotsTestRouter(h)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/bots/channels", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("degraded 仍应 200，got %d", w.Code)
	}
	var resp struct {
		Degraded bool `json:"degraded"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if !resp.Degraded {
		t.Fatal("degraded 应透出 true")
	}
}

func TestBotsListChannels503(t *testing.T) {
	fake := bots.SnapshotFunc(func() ([]bots.BotChannel, bool, error) {
		return nil, false, errors.New("快照失败")
	})
	h := NewBotsHandler(fake, nil, nil)
	r := newBotsTestRouter(h)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/bots/channels", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("快照失败应 503，got %d", w.Code)
	}
}

// TestBotsChannelsCredentialWhitelist 凭据零透出：响应 JSON 键集合白名单（§2.2 字段，无凭据/掩码字段名）。
func TestBotsChannelsCredentialWhitelist(t *testing.T) {
	fake := bots.SnapshotFunc(func() ([]bots.BotChannel, bool, error) {
		return []bots.BotChannel{{Type: bots.TypeTelegram, Identifier: "telegram", Configured: true, Status: bots.StatusConnected}}, false, nil
	})
	h := NewBotsHandler(fake, nil, nil)
	r := newBotsTestRouter(h)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/bots/channels", nil))
	var body map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	chans, _ := body["channels"].([]interface{})
	if len(chans) != 1 {
		t.Fatalf("channels=%v", body["channels"])
	}
	keys := map[string]bool{}
	for k := range chans[0].(map[string]interface{}) {
		keys[k] = true
	}
	allow := map[string]bool{"type": true, "identifier": true, "configured": true, "status": true, "status_detail": true}
	for k := range keys {
		if !allow[k] {
			t.Fatalf("通道 JSON 含白名单外键 %q（凭据零透出违反）", k)
		}
	}
	for k := range allow {
		if !keys[k] {
			t.Fatalf("通道 JSON 缺字段 %q", k)
		}
	}
}
