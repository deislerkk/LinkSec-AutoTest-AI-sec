package handler

// M1（两报告复检）：敏感字段脱敏回显 + 保存「留空 / 回传掩码 = 保持原值」。
//
// 背景（部署密钥排查报告）：GET /api/config 曾把 ai.channels.*.api_key 等
// 凭证明文回显给任何登录用户，前端 password 框遮罩形同虚设。本文件定义
// 统一的掩码规则与「保存保持」规则：
//   - 回显：所有敏感字段返回掩码（头 4 + "****" + 尾 4；过短全遮）。
//   - 保存：请求里的敏感字段为空串、或等于现值的掩码（前端原样回传）时，
//     保持现值不变；仅当提交了不同于掩码的新值时才更新。
//   - 磁盘：saveConfig 写的是 h.config（内存真值），掩码永不落盘。
import (
	"reflect"
	"strings"

	"linksec-ai/internal/config"
)

// MaskSecret 返回敏感值的掩码形态：空值原样；过短（≤8）全遮；否则头 4 + "****" + 尾 4。
func MaskSecret(s string) string {
	if s == "" {
		return ""
	}
	r := []rune(s)
	if len(r) <= 8 {
		return "****"
	}
	return string(r[:4]) + "****" + string(r[len(r)-4:])
}

// sameAsMasked 判断请求值是否表示「保持现值」：空串（留空）或恰好是现值的掩码回传。
func sameAsMasked(req, current string) bool {
	return req == "" || req == MaskSecret(current)
}

// maskGetConfigResponse 就地对 GET 响应做脱敏（AI.Channels 为 map 引用，必须深拷贝）。
func maskGetConfigResponse(resp *GetConfigResponse) {
	// AI 通道
	masked := make(map[string]config.AIChannelConfig, len(resp.AI.Channels))
	for id, ch := range resp.AI.Channels {
		ch.APIKey = MaskSecret(ch.APIKey)
		masked[id] = ch
	}
	resp.AI.Channels = masked
	resp.OpenAI.APIKey = MaskSecret(resp.OpenAI.APIKey)
	resp.FOFA.APIKey = MaskSecret(resp.FOFA.APIKey)
	resp.ZoomEye.APIKey = MaskSecret(resp.ZoomEye.APIKey)
	resp.Quake.APIKey = MaskSecret(resp.Quake.APIKey)
	resp.Shodan.APIKey = MaskSecret(resp.Shodan.APIKey)
	resp.Knowledge.Embedding.APIKey = MaskSecret(resp.Knowledge.Embedding.APIKey)
	resp.Knowledge.Retrieval.Rerank.APIKey = MaskSecret(resp.Knowledge.Retrieval.Rerank.APIKey)
	resp.Hitl.AuditModel.APIKey = MaskSecret(resp.Hitl.AuditModel.APIKey)
	resp.Vision.APIKey = MaskSecret(resp.Vision.APIKey)
	// Robots 各平台 token/secret（结构固定，反射按字段名规则统一处理）
	maskSecretsReflect(reflect.ValueOf(&resp.Robots).Elem())
}

// secretFieldName 判断结构体字段是否属于敏感凭证（按字段名，不按 tag）。
func secretFieldName(name string) bool {
	switch {
	case strings.Contains(name, "APIKey"),
		strings.Contains(name, "BotToken"),
		strings.Contains(name, "AppToken"),
		strings.Contains(name, "AppSecret"),
		strings.Contains(name, "ClientSecret"),
		strings.Contains(name, "VerifyToken"),
		strings.Contains(name, "Secret"):
		return true
	}
	return false
}

// maskSecretsReflect 递归掩码结构体中的敏感 string 字段（跳过 Auth 子结构：授权配置无凭证）。
func maskSecretsReflect(v reflect.Value) {
	if v.Kind() != reflect.Struct {
		return
	}
	t := v.Type()
	for i := 0; i < v.NumField(); i++ {
		f := t.Field(i)
		if f.Name == "Auth" {
			continue // RobotAuthorizationConfig：无凭证字段
		}
		fv := v.Field(i)
		switch fv.Kind() {
		case reflect.String:
			if secretFieldName(f.Name) && fv.CanSet() {
				fv.SetString(MaskSecret(fv.String()))
			}
		case reflect.Struct:
			maskSecretsReflect(fv)
		}
	}
}

// preserveMaskedSecrets 在 UpdateConfig 应用请求前，把「空 / 掩码回传」的敏感字段
// 回填为现值，防止脱敏回显参与保存时把真实凭证清空或写入掩码字符串。
func (h *ConfigHandler) preserveMaskedSecrets(req *UpdateConfigRequest) {
	if req.AI != nil {
		for id, ch := range req.AI.Channels {
			if cur, ok := h.config.AI.Channels[id]; ok && sameAsMasked(ch.APIKey, cur.APIKey) {
				ch.APIKey = cur.APIKey
				req.AI.Channels[id] = ch
			}
		}
	}
	if req.OpenAI != nil && sameAsMasked(req.OpenAI.APIKey, h.config.OpenAI.APIKey) {
		req.OpenAI.APIKey = h.config.OpenAI.APIKey
	}
	if req.FOFA != nil && sameAsMasked(req.FOFA.APIKey, h.config.FOFA.APIKey) {
		req.FOFA.APIKey = h.config.FOFA.APIKey
	}
	if req.ZoomEye != nil && sameAsMasked(req.ZoomEye.APIKey, h.config.ZoomEye.APIKey) {
		req.ZoomEye.APIKey = h.config.ZoomEye.APIKey
	}
	if req.Quake != nil && sameAsMasked(req.Quake.APIKey, h.config.Quake.APIKey) {
		req.Quake.APIKey = h.config.Quake.APIKey
	}
	if req.Shodan != nil && sameAsMasked(req.Shodan.APIKey, h.config.Shodan.APIKey) {
		req.Shodan.APIKey = h.config.Shodan.APIKey
	}
	if req.Knowledge != nil {
		if sameAsMasked(req.Knowledge.Embedding.APIKey, h.config.Knowledge.Embedding.APIKey) {
			req.Knowledge.Embedding.APIKey = h.config.Knowledge.Embedding.APIKey
		}
		if sameAsMasked(req.Knowledge.Retrieval.Rerank.APIKey, h.config.Knowledge.Retrieval.Rerank.APIKey) {
			req.Knowledge.Retrieval.Rerank.APIKey = h.config.Knowledge.Retrieval.Rerank.APIKey
		}
	}
	if req.Hitl != nil && sameAsMasked(req.Hitl.AuditModel.APIKey, h.config.Hitl.AuditModel.APIKey) {
		req.Hitl.AuditModel.APIKey = h.config.Hitl.AuditModel.APIKey
	}
	if req.Vision != nil && sameAsMasked(req.Vision.APIKey, h.config.Vision.APIKey) {
		req.Vision.APIKey = h.config.Vision.APIKey
	}
	if req.Robots != nil {
		preserveSecretsReflect(reflect.ValueOf(req.Robots).Elem(), reflect.ValueOf(&h.config.Robots).Elem())
	}
}

// preserveSecretsReflect 递归执行「空 / 掩码回传 = 保持现值」：req 与 cur 同构，
// 仅处理敏感 string 字段；Auth 子结构跳过。
func preserveSecretsReflect(req, cur reflect.Value) {
	if req.Kind() != reflect.Struct || cur.Kind() != reflect.Struct {
		return
	}
	for i := 0; i < req.NumField(); i++ {
		f := req.Type().Field(i)
		if f.Name == "Auth" || !req.Field(i).CanSet() {
			continue
		}
		switch req.Field(i).Kind() {
		case reflect.String:
			if secretFieldName(f.Name) {
				rr := req.Field(i)
				cr := cur.Field(i)
				if cr.Kind() == reflect.String && sameAsMasked(rr.String(), cr.String()) {
					rr.SetString(cr.String())
				}
			}
		case reflect.Struct:
			preserveSecretsReflect(req.Field(i), cur.Field(i))
		}
	}
}
