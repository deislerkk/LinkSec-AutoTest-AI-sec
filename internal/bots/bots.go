// Package bots 是机器人接入域的只读观测面（方案甲）：七平台类型静态清单 + 通道运行态投影。
//
// 凭据零透出（§1.3）：响应模型不含任何凭据/掩码字符串字段，仅 configured 布尔。
// 五态映射（§7 备忘①）：句柄存在且运行→connected；启动中→connecting；cfg 显式禁用→disabled；
// 句柄缺失/未启动→offline；状态获取失败→unknown（unknown 使 degraded=true）。
package bots

import (
	"strings"

	"linksec-ai/internal/config"
)

// type 枚举（§7：七平台，对齐仓内七平台连接生命周期）。
const (
	TypeDingtalk = "dingtalk"
	TypeLark     = "lark"
	TypeWechat   = "wechat"
	TypeTelegram = "telegram"
	TypeSlack    = "slack"
	TypeDiscord  = "discord"
	TypeQQ       = "qq"
)

// status 枚举（§7：五态）。
const (
	StatusConnected  = "connected"
	StatusConnecting = "connecting"
	StatusDisabled   = "disabled"
	StatusOffline    = "offline"
	StatusUnknown    = "unknown"
)

// HandleStatus 是平台连接句柄的可观测状态（生产由 cancel func 推得，测试注入假值覆盖五态）。
type HandleStatus string

const (
	HandleRunning  HandleStatus = "running"  // 句柄存在且运行中 → connected
	HandleStarting HandleStatus = "starting" // 启动中 → connecting
	HandleAbsent   HandleStatus = "absent"   // 句柄缺失/未启动 → offline
	HandleFailed   HandleStatus = "failed"   // 状态获取失败 → unknown
)

// MaxTextLen 是 identifier/status_detail 落库回显裁剪上限（§6 注入围栏）。
const MaxTextLen = 200

// BotType 平台支持类型（§2.1）。
type BotType struct {
	Type                string `json:"type"`
	Title               string `json:"title"`
	Desc                string `json:"desc"`
	WritableViaSettings bool   `json:"writable_via_settings"`
}

// BotChannel 通道运行态投影（§2.2，凭据零透出）。
type BotChannel struct {
	Type         string `json:"type"`
	Identifier   string `json:"identifier"`
	Configured   bool   `json:"configured"`
	Status       string `json:"status"`
	StatusDetail string `json:"status_detail"`
}

// platformTypes 七平台静态清单（§7 枚举序，代码冻结）。
var platformTypes = []BotType{
	{Type: TypeDingtalk, Title: "钉钉", Desc: "钉钉机器人（应用流式回调）", WritableViaSettings: true},
	{Type: TypeLark, Title: "飞书", Desc: "飞书机器人（长连接）", WritableViaSettings: true},
	{Type: TypeWechat, Title: "微信 iLink", Desc: "个人微信 iLink 扫码绑定", WritableViaSettings: true},
	{Type: TypeTelegram, Title: "Telegram", Desc: "Telegram Bot API 长轮询", WritableViaSettings: true},
	{Type: TypeSlack, Title: "Slack", Desc: "Slack Socket Mode", WritableViaSettings: true},
	{Type: TypeDiscord, Title: "Discord", Desc: "Discord Gateway WebSocket", WritableViaSettings: true},
	{Type: TypeQQ, Title: "QQ", Desc: "QQ 开放平台 WebSocket", WritableViaSettings: true},
}

// Types 返回七平台类型静态清单（§7 枚举序，代码冻结）。
func Types() []BotType {
	out := make([]BotType, len(platformTypes))
	copy(out, platformTypes)
	return out
}

// Snapshotter 是通道运行态只读快照接缝（§5；生产由 app 装配层实现，单测用替身）。
type Snapshotter interface {
	Snapshot() ([]BotChannel, bool, error)
}

// SnapshotFunc 是 Snapshotter 的函数适配器。
type SnapshotFunc func() ([]BotChannel, bool, error)

func (f SnapshotFunc) Snapshot() ([]BotChannel, bool, error) { return f() }

func clamp(s string, max int) string {
	if len(s) > max {
		return s[:max]
	}
	return s
}

// platformConfigured 返回平台的 (enabled, configured=凭据存在)。
func platformConfigured(cfg config.RobotsConfig, t string) (enabled, configured bool) {
	switch t {
	case TypeDingtalk:
		return cfg.Dingtalk.Enabled, strings.TrimSpace(cfg.Dingtalk.ClientID) != "" && strings.TrimSpace(cfg.Dingtalk.ClientSecret) != ""
	case TypeLark:
		return cfg.Lark.Enabled, strings.TrimSpace(cfg.Lark.AppID) != "" && strings.TrimSpace(cfg.Lark.AppSecret) != ""
	case TypeWechat:
		return cfg.Wechat.Enabled, strings.TrimSpace(cfg.Wechat.BotToken) != ""
	case TypeTelegram:
		return cfg.Telegram.Enabled, strings.TrimSpace(cfg.Telegram.BotToken) != ""
	case TypeSlack:
		return cfg.Slack.Enabled, strings.TrimSpace(cfg.Slack.BotToken) != "" && strings.TrimSpace(cfg.Slack.AppToken) != ""
	case TypeDiscord:
		return cfg.Discord.Enabled, strings.TrimSpace(cfg.Discord.BotToken) != ""
	case TypeQQ:
		return cfg.QQ.Enabled, strings.TrimSpace(cfg.QQ.AppID) != "" && strings.TrimSpace(cfg.QQ.ClientSecret) != ""
	}
	return false, false
}

// BuildChannels 聚合 cfg 与句柄状态表，产出五态通道投影（§7 备忘① 映射锚点）。
// degraded=true 表示部分平台状态不可得（unknown），非整体失败（整体失败由调用方返回 err）。
func BuildChannels(cfg config.RobotsConfig, handles map[string]HandleStatus) ([]BotChannel, bool, error) {
	out := make([]BotChannel, 0, len(platformTypes))
	degraded := false
	for _, pt := range platformTypes {
		enabled, configured := platformConfigured(cfg, pt.Type)
		ch := BotChannel{
			Type:       pt.Type,
			Identifier: clamp(pt.Type, MaxTextLen),
			Configured: configured,
		}
		if !enabled {
			ch.Status = StatusDisabled
		} else {
			switch handles[pt.Type] {
			case HandleRunning:
				ch.Status = StatusConnected
			case HandleStarting:
				ch.Status = StatusConnecting
			case HandleFailed:
				ch.Status = StatusUnknown
				ch.StatusDetail = "状态获取失败"
				degraded = true
			default:
				ch.Status = StatusOffline
			}
		}
		out = append(out, ch)
	}
	return out, degraded, nil
}
