package config

// M3（两报告复检，源自《项目黑板未启用问题报告》）：
// ProjectConfig.Enabled 零值语义改为「未配置即默认开启」，防止手写部署配置
// 漏 project: 段时静默砍掉核心能力（PoC/攻击链沉淀、跨会话复用）。
// 显式 false 必须仍然关闭（已部署环境的显式选择不受影响）。
import (
	"os"
	"path/filepath"
	"testing"
)

// TestProjectEnabledDefaultsTrueWhenOmitted 配置无 project 段 → EffectiveEnabled()==true。
func TestProjectEnabledDefaultsTrueWhenOmitted(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte("version: \"t\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Project.EffectiveEnabled() {
		t.Error("project 段缺失时 EffectiveEnabled() = false，应为 true（默认开启）")
	}
}

// TestProjectEnabledExplicitFalseStaysOff 显式 false 保持关闭。
func TestProjectEnabledExplicitFalseStaysOff(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte("version: \"t\"\nproject:\n  enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Project.EffectiveEnabled() {
		t.Error("显式 enabled: false 时应保持关闭")
	}
}

// TestProjectEnabledExplicitTrue 显式 true（config.example.yaml 形态）。
func TestProjectEnabledExplicitTrue(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte("version: \"t\"\nproject:\n  enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Project.EffectiveEnabled() {
		t.Error("显式 enabled: true 应开启")
	}
}
