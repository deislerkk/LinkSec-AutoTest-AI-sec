package config

import "fmt"

// StartupWarnings 检查关键配置缺失并返回人读告警行（M4，报告2 附录建议）。
// 部署侧手写 config.yaml 偏离 config.example.yaml 曾造成三起静默能力损失
// （项目黑板未启用、13 个内置角色未加载、机器人默认项目缺失），此处把
// 这类偏差在启动日志里显式化。返回空切片 = 无告警。
func StartupWarnings(cfg *Config) []string {
	var w []string
	if cfg == nil {
		return w
	}

	// 项目黑板（M3 后漏配默认开启；显式关闭则提醒开启方法）
	if cfg.Project.Enabled != nil && !*cfg.Project.Enabled {
		w = append(w, "project.enabled=false：项目黑板（事实沉淀/跨会话复用）已关闭；如需启用请在 config.yaml 增加 project.enabled: true 并重启")
	}

	// 角色目录（漏配则 13 个内置角色不加载）
	if cfg.RolesDir == "" {
		w = append(w, "roles_dir 为空：内置角色（渗透测试等）不会加载；请在 config.yaml 配置 roles_dir: roles 并重启")
	}

	// 模型通道（空则全部模型调用失败）
	if len(cfg.AI.Channels) == 0 {
		w = append(w, "ai.channels 为空：AI 模型调用将全部失败；请至少配置一个通道（支持 ${VAR} 环境变量注入 api_key）")
	} else if id := NormalizeAIChannelID(cfg.AI.DefaultChannel); id != "" {
		if _, ok := cfg.AI.Channels[id]; !ok {
			w = append(w, fmt.Sprintf("ai.default_channel=%q 不存在于 ai.channels（现有：%d 个通道）：新对话与未显式选通道的任务将无法解析模型", cfg.AI.DefaultChannel, len(cfg.AI.Channels)))
		}
	}
	return w
}
