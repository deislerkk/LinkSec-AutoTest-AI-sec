// Package componentsinv 是组件台账域：领域模型、提取接缝（UpsertComponent，
// dedup host:port:name upsert）与存储接缝（窄接口 + MemStore 替身）。
//
// v1.0 台账只读（两端点 GET）；数据经提取接缝由资产/扫描域进程内写入，
// 不经 HTTP 写入。空台账属诚实预期（契约备忘①），单测经 UpsertComponent 直灌验证。
package componentsinv

import (
	"fmt"
	"sort"
	"sync"
	"time"
)

const (
	// ProtoTCP / ProtoUDP 是 proto 枚举（契约 §7）。
	ProtoTCP = "tcp"
	ProtoUDP = "udp"
	// SourceScan 是 v1.0 唯一来源标注。
	SourceScan = "scan"
	// maxTextLen 是 name/version/host 落库裁剪上限（契约 §6）。
	maxTextLen = 200
)

// Component 是单条组件记录（契约 §2.1）。
type Component struct {
	ID        string   `json:"id"`
	ProjectID string   `json:"project_id"`
	Host      string   `json:"host"`
	Port      int      `json:"port"`
	Proto     string   `json:"proto"`
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	VulnIDs   []string `json:"vuln_ids"`
	Source    string   `json:"source"`
	CreatedAt string   `json:"created_at"`
	UpdatedAt string   `json:"updated_at"`
}

// Fingerprint 是扫描指纹（提取接缝 UpsertComponent 的入参）。
type Fingerprint struct {
	Host    string
	Port    int
	Proto   string
	Name    string
	Version string
	VulnIDs []string
}

// ComponentsStats 是 GET /components/stats 响应体（契约 §2.2）。
type ComponentsStats struct {
	Total     int            `json:"total"`
	WithVulns int            `json:"with_vulns"`
	ByHost    map[string]int `json:"by_host"`
}

// Store 是组件台账存储接缝（进程内窄接口）。
type Store interface {
	// UpsertComponent 按 dedup key (project_id, host, port, name) upsert：
	// 命中仅更新 version/updated_at（契约 §5，与参考实现 Mutate 语义一致）。
	UpsertComponent(projectID string, f Fingerprint) (Component, error)
	// ListComponents 按项目（可选 host 过滤）返回按 host/name 升序稳定排序的分页结果。
	ListComponents(projectID, host string, limit, offset int) ([]Component, int, error)
	// Stats 返回项目内组件聚合统计。
	Stats(projectID string) (ComponentsStats, error)
}

// truncate 裁剪不可信文本到 ≤maxTextLen 字符。
func truncate(s string) string {
	if len(s) > maxTextLen {
		return s[:maxTextLen]
	}
	return s
}

// ClampText 裁剪不可信文本到 ≤200 字符（供 database 存储适配器落库前复用）。
func ClampText(s string) string { return truncate(s) }

// TimeLayout 是平台统一本地时区时间格式（对齐 tokenmeter.TimeLayout）。
const TimeLayout = timeLayout

// MemStore 是 Store 的内存实现（单测替身 + handler 测试）。
type MemStore struct {
	mu    sync.Mutex
	seq   int
	comps []Component
}

// NewMemStore 构造空内存台账。
func NewMemStore() *MemStore { return &MemStore{} }

func (m *MemStore) newID() string {
	m.seq++
	return fmt.Sprintf("cmp-%d-%04x", time.Now().UnixMilli(), m.seq&0xffff)
}

// UpsertComponent 实现 Store：dedup (project_id, host, port, name) upsert。
func (m *MemStore) UpsertComponent(projectID string, f Fingerprint) (Component, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	host := truncate(f.Host)
	name := truncate(f.Name)
	version := truncate(f.Version)
	proto := f.Proto
	if proto != ProtoUDP {
		proto = ProtoTCP
	}
	for i := range m.comps {
		c := &m.comps[i]
		if c.ProjectID == projectID && c.Host == host && c.Port == f.Port && c.Name == name {
			// 命中：仅更新 version/updated_at（契约 §5）。
			c.Version = version
			c.UpdatedAt = time.Now().Format(timeLayout)
			return *c, nil
		}
	}
	now := time.Now().Format(timeLayout)
	created := Component{
		ID:        m.newID(),
		ProjectID: projectID,
		Host:      host,
		Port:      f.Port,
		Proto:     proto,
		Name:      name,
		Version:   version,
		VulnIDs:   append([]string(nil), f.VulnIDs...),
		Source:    SourceScan,
		CreatedAt: now,
		UpdatedAt: now,
	}
	m.comps = append(m.comps, created)
	return created, nil
}

// ListComponents 实现 Store。
func (m *MemStore) ListComponents(projectID, host string, limit, offset int) ([]Component, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	filtered := []Component{}
	for _, c := range m.comps {
		if c.ProjectID != projectID {
			continue
		}
		if host != "" && c.Host != host {
			continue
		}
		filtered = append(filtered, c)
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		if filtered[i].Host != filtered[j].Host {
			return filtered[i].Host < filtered[j].Host
		}
		return filtered[i].Name < filtered[j].Name
	})
	total := len(filtered)
	if offset >= total {
		return []Component{}, total, nil
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return filtered[offset:end], total, nil
}

// Stats 实现 Store。
func (m *MemStore) Stats(projectID string) (ComponentsStats, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := ComponentsStats{ByHost: map[string]int{}}
	for _, c := range m.comps {
		if c.ProjectID != projectID {
			continue
		}
		st.Total++
		if len(c.VulnIDs) > 0 {
			st.WithVulns++
		}
		st.ByHost[truncate(c.Host)]++
	}
	return st, nil
}

// timeLayout 对齐平台 tokenmeter.TimeLayout（本地时区 "2006-01-02T15:04:05"）。
const timeLayout = "2006-01-02T15:04:05"

// SanitizeHost 校验 host 过滤参数白名单（[A-Za-z0-9.:_-]）并返回是否合法。
// 契约 §6：host 限白名单 ≤200；补 `_` 覆盖内网 NetBIOS 命名。空串合法（不过滤）。
func SanitizeHost(host string) bool {
	if host == "" {
		return true
	}
	if len(host) > maxTextLen {
		return false
	}
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.' || r == ':' || r == '_' || r == '-':
		default:
			return false
		}
	}
	return true
}
