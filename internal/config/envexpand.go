package config

import (
	"os"
	"reflect"
	"strings"
)

// expandEnvVar 展开字符串中的 ${VAR} 和 ${VAR:-default} 环境变量引用。
// 与官方 MCP 配置格式一致（Claude Desktop / Cursor / VS Code 均支持此语法）。
func expandEnvVar(s string) string {
	var b strings.Builder
	i := 0
	for i < len(s) {
		// 查找 ${
		idx := strings.Index(s[i:], "${")
		if idx < 0 {
			b.WriteString(s[i:])
			break
		}
		b.WriteString(s[i : i+idx])
		i += idx + 2 // skip ${

		// 查找对应的 }
		end := strings.IndexByte(s[i:], '}')
		if end < 0 {
			// 没有 }，原样保留
			b.WriteString("${")
			continue
		}
		expr := s[i : i+end]
		i += end + 1 // skip }

		// 解析 VAR:-default
		varName := expr
		defaultVal := ""
		hasDefault := false
		if colonIdx := strings.Index(expr, ":-"); colonIdx >= 0 {
			varName = expr[:colonIdx]
			defaultVal = expr[colonIdx+2:]
			hasDefault = true
		}

		val := os.Getenv(varName)
		if val == "" && hasDefault {
			val = defaultVal
		}
		b.WriteString(val)
	}
	return b.String()
}

// ExpandConfigEnv 展开 ExternalMCPServerConfig 中所有支持环境变量的字段。
// 展开范围：Command、Args、Env values、URL、Headers values。
func ExpandConfigEnv(cfg *ExternalMCPServerConfig) {
	cfg.Command = expandEnvVar(cfg.Command)
	if len(cfg.Args) > 0 {
		args := make([]string, len(cfg.Args))
		for i, arg := range cfg.Args {
			args[i] = expandEnvVar(arg)
		}
		cfg.Args = args
	}
	if len(cfg.Env) > 0 {
		env := make(map[string]string, len(cfg.Env))
		for k, v := range cfg.Env {
			env[k] = expandEnvVar(v)
		}
		cfg.Env = env
	}
	cfg.URL = expandEnvVar(cfg.URL)
	if len(cfg.Headers) > 0 {
		headers := make(map[string]string, len(cfg.Headers))
		for k, v := range cfg.Headers {
			headers[k] = expandEnvVar(v)
		}
		cfg.Headers = headers
	}
}

// ExpandSecretsEnv 展开主配置中敏感凭证字段的环境变量引用（${VAR} / ${VAR:-default}）。
// 覆盖面与 handler 的脱敏面保持一致（config_mask.go）：ai.channels、openai、fofa、
// zoomeye/quake/shodan、knowledge.embedding / retrieval.rerank、hitl.audit_model、
// vision、robots 各平台 token/secret。目的（部署密钥排查报告）：部署可用环境变量
// 注入 key，避免真实凭证落盘 config.yaml。
func ExpandSecretsEnv(cfg *Config) {
	if cfg == nil {
		return
	}
	for id, ch := range cfg.AI.Channels {
		ch.APIKey = expandEnvVar(ch.APIKey)
		cfg.AI.Channels[id] = ch
	}
	cfg.OpenAI.APIKey = expandEnvVar(cfg.OpenAI.APIKey)
	cfg.FOFA.APIKey = expandEnvVar(cfg.FOFA.APIKey)
	cfg.ZoomEye.APIKey = expandEnvVar(cfg.ZoomEye.APIKey)
	cfg.Quake.APIKey = expandEnvVar(cfg.Quake.APIKey)
	cfg.Shodan.APIKey = expandEnvVar(cfg.Shodan.APIKey)
	cfg.Knowledge.Embedding.APIKey = expandEnvVar(cfg.Knowledge.Embedding.APIKey)
	cfg.Knowledge.Retrieval.Rerank.APIKey = expandEnvVar(cfg.Knowledge.Retrieval.Rerank.APIKey)
	cfg.Hitl.AuditModel.APIKey = expandEnvVar(cfg.Hitl.AuditModel.APIKey)
	cfg.Vision.APIKey = expandEnvVar(cfg.Vision.APIKey)
	expandRobotSecrets(reflect.ValueOf(&cfg.Robots).Elem())
}

// expandRobotSecrets 递归展开 robots 结构中名字含 Token/Secret 的 string 字段
// （Auth 授权子结构无凭证，跳过；与 handler 侧 maskSecretsReflect 字段规则一致）。
func expandRobotSecrets(v reflect.Value) {
	if v.Kind() != reflect.Struct {
		return
	}
	t := v.Type()
	for i := 0; i < v.NumField(); i++ {
		f := t.Field(i)
		if f.Name == "Auth" {
			continue
		}
		fv := v.Field(i)
		switch fv.Kind() {
		case reflect.String:
			if isSecretFieldName(f.Name) && fv.CanSet() {
				fv.SetString(expandEnvVar(fv.String()))
			}
		case reflect.Struct:
			expandRobotSecrets(fv)
		}
	}
}

// isSecretFieldName 与 handler.secretFieldName 同规则：字段名含 APIKey/BotToken/
// AppToken/AppSecret/ClientSecret/VerifyToken/Secret 之一视为凭证。
func isSecretFieldName(name string) bool {
	return strings.Contains(name, "APIKey") ||
		strings.Contains(name, "BotToken") ||
		strings.Contains(name, "AppToken") ||
		strings.Contains(name, "AppSecret") ||
		strings.Contains(name, "ClientSecret") ||
		strings.Contains(name, "VerifyToken") ||
		strings.Contains(name, "Secret")
}
