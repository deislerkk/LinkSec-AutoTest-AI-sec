package bots

import (
	"testing"

	"linksec-ai/internal/config"
)

func TestTypes(t *testing.T) {
	ts := Types()
	if len(ts) != 7 {
		t.Fatalf("应 7 平台，got %d", len(ts))
	}
	wantOrder := []string{TypeDingtalk, TypeLark, TypeWechat, TypeTelegram, TypeSlack, TypeDiscord, TypeQQ}
	for i, pt := range ts {
		if pt.Type != wantOrder[i] {
			t.Fatalf("枚举序错 idx=%d got=%s want=%s", i, pt.Type, wantOrder[i])
		}
		if !pt.WritableViaSettings {
			t.Fatalf("%s writable_via_settings 应恒 true", pt.Type)
		}
		if pt.Title == "" || pt.Desc == "" {
			t.Fatalf("%s title/desc 空", pt.Type)
		}
	}
}

func TestBuildChannelsFiveStates(t *testing.T) {
	cfg := config.RobotsConfig{
		Dingtalk: config.RobotDingtalkConfig{Enabled: false},                                              // disabled
		Lark:     config.RobotLarkConfig{Enabled: true, AppID: "id", AppSecret: "s"},                      // connected
		Wechat:   config.RobotWechatConfig{Enabled: true, BotToken: "t"},                                  // connecting
		Telegram: config.RobotTelegramConfig{Enabled: true, BotToken: "t"},                                // offline
		Slack:    config.RobotSlackConfig{Enabled: true, BotToken: "t", AppToken: "a"},                    // unknown
		Discord:  config.RobotDiscordConfig{Enabled: false},                                               // disabled
		QQ:       config.RobotQQConfig{Enabled: true},                                                     // offline (no creds)
	}
	handles := map[string]HandleStatus{
		TypeLark:     HandleRunning,
		TypeWechat:   HandleStarting,
		TypeTelegram: HandleAbsent,
		TypeSlack:    HandleFailed,
		TypeQQ:       HandleAbsent,
	}
	chs, degraded, err := BuildChannels(cfg, handles)
	if err != nil {
		t.Fatal(err)
	}
	if !degraded {
		t.Fatal("含 unknown 应 degraded=true")
	}
	status := map[string]string{}
	for _, ch := range chs {
		status[ch.Type] = ch.Status
	}
	want := map[string]string{
		TypeDingtalk: StatusDisabled,
		TypeLark:     StatusConnected,
		TypeWechat:   StatusConnecting,
		TypeTelegram: StatusOffline,
		TypeSlack:    StatusUnknown,
		TypeDiscord:  StatusDisabled,
		TypeQQ:       StatusOffline,
	}
	for typ, ws := range want {
		if status[typ] != ws {
			t.Fatalf("%s 状态错：got=%q want=%q", typ, status[typ], ws)
		}
	}
	// unknown 通道 status_detail 标注
	for _, ch := range chs {
		if ch.Type == TypeSlack && ch.StatusDetail != "状态获取失败" {
			t.Fatalf("unknown 应标注 status_detail，got %q", ch.StatusDetail)
		}
	}
}

func TestBuildChannelsConfiguredAndDisabled(t *testing.T) {
	// 凭据存在但禁用 → configured=true, status=disabled（configured 是凭据存在性，独立于 Enabled）
	cfg := config.RobotsConfig{
		Telegram: config.RobotTelegramConfig{Enabled: false, BotToken: "secret-token"},
	}
	chs, degraded, err := BuildChannels(cfg, map[string]HandleStatus{})
	if err != nil || degraded {
		t.Fatalf("err=%v degraded=%v", err, degraded)
	}
	var tg BotChannel
	for _, ch := range chs {
		if ch.Type == TypeTelegram {
			tg = ch
		}
	}
	if tg.Status != StatusDisabled || !tg.Configured {
		t.Fatalf("禁用但已配置：status=%q configured=%v", tg.Status, tg.Configured)
	}
}

func TestBuildChannelsCredentialZeroLeak(t *testing.T) {
	// 凭据零透出：BotChannel JSON 键集合白名单（§3.2）
	cfg := config.RobotsConfig{
		Telegram: config.RobotTelegramConfig{Enabled: true, BotToken: "111:SUPERSECRET"},
	}
	chs, _, _ := BuildChannels(cfg, map[string]HandleStatus{TypeTelegram: HandleRunning})
	var tg BotChannel
	for _, ch := range chs {
		if ch.Type == TypeTelegram {
			tg = ch
		}
	}
	if tg.Configured != true || tg.Status != StatusConnected {
		t.Fatalf("telegram 状态错：%+v", tg)
	}
	// 白名单字段（§2.2）：type/identifier/configured/status/status_detail，无凭据字段
	// 该断言在 handler 层以 JSON 键集合再次锁定（TestBotsChannelsCredentialWhitelist）。
	if tg.Identifier != TypeTelegram {
		t.Fatalf("identifier 应为平台键，got %q", tg.Identifier)
	}
}

func TestSnapshotFuncAdapter(t *testing.T) {
	want := []BotChannel{{Type: TypeLark, Status: StatusConnected}}
	var f Snapshotter = SnapshotFunc(func() ([]BotChannel, bool, error) {
		return want, false, nil
	})
	got, degraded, err := f.Snapshot()
	if err != nil || degraded || len(got) != 1 || got[0].Type != TypeLark {
		t.Fatalf("SnapshotFunc 适配器错：%+v %v %v", got, degraded, err)
	}
}
