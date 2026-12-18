package config

// M4（两报告复检，源自报告2 附录建议）：启动时对关键配置缺失做显式告警，
// 避免「手写部署配置偏离 config.example.yaml」静默损失能力（本次三例：
// project.enabled 漏配、roles_dir 漏配、机器人/批量任务默认项目缺失）。
import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
	fakeOCR := filepath.Join(t.TempDir(), "ocr.exe")
	if err := os.WriteFile(fakeOCR, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{RolesDir: "roles"}
	cfg.AI.DefaultChannel = "real"
	cfg.AI.Channels = map[string]AIChannelConfig{
		"real": {APIKey: "sk-x", BaseURL: "https://x", Model: "m"},
	}
	cfg.CodeAudit.AllowedRoots = []string{t.TempDir()}
	cfg.CodeAudit.OCRBin = fakeOCR
	if w := StartupWarnings(cfg); len(w) != 0 {
		t.Errorf("健全配置不应有告警: %v", w)
	}
}

// TestStartupWarningsCodeAuditAllowedRootsEmpty allowed_roots 为空 → 告警 server_path 已禁用。
func TestStartupWarningsCodeAuditAllowedRootsEmpty(t *testing.T) {
	cfg := &Config{RolesDir: "roles"}
	cfg.AI.DefaultChannel = "real"
	cfg.AI.Channels = map[string]AIChannelConfig{
		"real": {APIKey: "sk-x", BaseURL: "https://x", Model: "m"},
	}
	cfg.CodeAudit.PreferredEngine = "llm"
	w := StartupWarnings(cfg)
	found := false
	for _, line := range w {
		if strings.Contains(line, "allowed_roots") && strings.Contains(line, "server_path") {
			found = true
		}
	}
	if !found {
		t.Errorf("allowed_roots 为空未产生 server_path 禁用告警: %v", w)
	}
}

// TestStartupWarningsCodeAuditOCRMissing ocr_bin 指向不存在路径 → 告警降级 LLMEngine。
func TestStartupWarningsCodeAuditOCRMissing(t *testing.T) {
	cfg := &Config{RolesDir: "roles"}
	cfg.AI.DefaultChannel = "real"
	cfg.AI.Channels = map[string]AIChannelConfig{
		"real": {APIKey: "sk-x", BaseURL: "https://x", Model: "m"},
	}
	cfg.CodeAudit.AllowedRoots = []string{t.TempDir()}
	cfg.CodeAudit.OCRBin = filepath.Join(t.TempDir(), "nonexistent-ocr-binary")
	cfg.CodeAudit.PreferredEngine = "auto"
	w := StartupWarnings(cfg)
	found := false
	for _, line := range w {
		if strings.Contains(line, "ocr") && strings.Contains(line, "LLMEngine") {
			found = true
		}
	}
	if !found {
		t.Errorf("ocr_bin 不存在时未产生降级告警: %v", w)
	}
}

// TestStartupWarningsCodeAuditDefaults 验证 CodeAuditConfig Effective 默认值。
func TestStartupWarningsCodeAuditDefaults(t *testing.T) {
	var c CodeAuditConfig
	if c.PreferredEngineEffective() != "auto" {
		t.Errorf("PreferredEngineEffective = %q, want auto", c.PreferredEngineEffective())
	}
	if c.MaxConcurrentPerProjectEffective() != 3 {
		t.Errorf("MaxConcurrentPerProjectEffective = %d, want 3", c.MaxConcurrentPerProjectEffective())
	}
	if c.MaxGlobalConcurrentEffective() != 6 {
		t.Errorf("MaxGlobalConcurrentEffective = %d, want 6", c.MaxGlobalConcurrentEffective())
	}
	if c.JobTimeoutEffective() != 600*time.Second {
		t.Errorf("JobTimeoutEffective = %v, want 600s", c.JobTimeoutEffective())
	}
	if c.UploadMaxMBEffective() != 200 || c.UploadExtractMaxMBEffective() != 1024 || c.MaxFilesEffective() != 50000 || c.MaxLLMCallsPerJobEffective() != 15 {
		t.Errorf("unexpected upload/files/llm defaults: %+v", c)
	}
}
