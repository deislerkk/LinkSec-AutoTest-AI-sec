package config

// M4（两报告复检，源自报告2 附录建议）：启动时对关键配置缺失做显式告警，
// 避免「手写部署配置偏离 config.example.yaml」静默损失能力（本次三例：
// project.enabled 漏配、roles_dir 漏配、机器人/批量任务默认项目缺失）。
import (
	"strings"
	"testing"
)

// TestStartupWarningsProjectDisabled 显式关闭 project 或漏配（M3 后漏配默认开）时告警。
func TestStartupWarningsProjectDisabled(t *testing.T) {
	cfg := &Config{}
	off := false
	cfg.Project.Enabled = &off // 显式关闭
	w := StartupWarnings(cfg)
	found := false
	for _, line := range w {
		if strings.Contains(line, "project") && strings.Contains(line, "项目黑板") {
			found = true
		}
	}
	if !found {
		t.Errorf("显式关闭 project 未产生黑板告警: %v", w)
	}
}

// TestStartupWarningsRolesDirEmpty roles_dir 为空 → 告警内置角色不会加载。
func TestStartupWarningsRolesDirEmpty(t *testing.T) {
	cfg := &Config{}
	w := StartupWarnings(cfg)
	found := false
	for _, line := range w {
		if strings.Contains(line, "roles_dir") {
			found = true
		}
	}
	if !found {
		t.Errorf("roles_dir 为空未产生角色加载告警: %v", w)
	}
}

// TestStartupWarningsAIChannelsEmpty ai.channels 为空（模型调用将全部失败）→ 告警。
func TestStartupWarningsAIChannelsEmpty(t *testing.T) {
	cfg := &Config{}
	w := StartupWarnings(cfg)
	found := false
	for _, line := range w {
		if strings.Contains(line, "ai.channels") {
			found = true
		}
	}
	if !found {
		t.Errorf("ai.channels 为空未产生模型通道告警: %v", w)
	}
}

// TestStartupWarningsDefaultChannelMissing default_channel 指向不存在的通道 → 告警。
func TestStartupWarningsDefaultChannelMissing(t *testing.T) {
	cfg := &Config{}
	cfg.AI.DefaultChannel = "ghost"
	cfg.AI.Channels = map[string]AIChannelConfig{
		"real": {APIKey: "sk-x", BaseURL: "https://x", Model: "m"},
	}
	w := StartupWarnings(cfg)
	found := false
	for _, line := range w {
		if strings.Contains(line, "default_channel") && strings.Contains(line, "ghost") {
			found = true
		}
	}
	if !found {
		t.Errorf("default_channel 指向不存在通道未告警: %v", w)
	}
}

// TestStartupWarningsCleanConfig 健全配置零告警（防误报）。
func TestStartupWarningsCleanConfig(t *testing.T) {
	cfg := &Config{RolesDir: "roles"}
	cfg.AI.DefaultChannel = "real"
	cfg.AI.Channels = map[string]AIChannelConfig{
		"real": {APIKey: "sk-x", BaseURL: "https://x", Model: "m"},
	}
	if w := StartupWarnings(cfg); len(w) != 0 {
		t.Errorf("健全配置不应有告警: %v", w)
	}
}
