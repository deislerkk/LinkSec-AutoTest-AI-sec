// Package toolsinspect 是工具链健康度巡检：平台内置工具清单 + PATH 探测 +
// 按可执行文件路径失效的进程内缓存。
//
// 清单单调性：清单在装配期构建（Default / New），运行期只读；探测结果
// （available / path / version）为进程内缓存，装完工具无需重启进程（status
// 每次调用先 Refresh，按路径失效）。
//
// 诚实修复语义：RepairAll 不假装修复，repaired 恒空，failed 如实给出
// 服务端冻结 install_cmd 的手工指引。
package toolsinspect

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"
)

// Tool 是冻结清单中的单个外部二进制工具记录。Name 是二进制名（清单唯一键），
// Enables 是该二进制解锁的目录工具名（v1.0 保留字段，不参与巡检 API 输出）。
type Tool struct {
	Name    string
	Title   string
	Apt     string   // apt 包名（优先安装配方）
	Go      string   // go install 路径（回退配方）
	Desc    string
	Enables []string
}

// Inventory 是单调只读工具清单。
type Inventory struct {
	tools  []Tool
	byName map[string]Tool
}

// New 用给定记录建立清单。空名、重名为装配错误，启动期直接 panic。
func New(tools []Tool) *Inventory {
	inv := &Inventory{
		tools:  make([]Tool, 0, len(tools)),
		byName: make(map[string]Tool, len(tools)),
	}
	for _, t := range tools {
		if t.Name == "" {
			panic("toolsinspect: 工具名不能为空")
		}
		if _, dup := inv.byName[t.Name]; dup {
			panic("toolsinspect: 工具重复登记：" + t.Name)
		}
		t.Enables = append([]string(nil), t.Enables...)
		inv.tools = append(inv.tools, t)
		inv.byName[t.Name] = t
	}
	sort.Slice(inv.tools, func(i, j int) bool { return inv.tools[i].Name < inv.tools[j].Name })
	return inv
}

var defaultOnce = sync.OnceValue(func() *Inventory { return New(builtin()) })

// Default 返回平台内置清单（所有装配路径共用同一实例）。
func Default() *Inventory { return defaultOnce() }

// Tools 按 Name 升序返回全部工具记录（副本）。
func (i *Inventory) Tools() []Tool {
	out := make([]Tool, len(i.tools))
	for n, t := range i.tools {
		out[n] = copyTool(t)
	}
	return out
}

// Get 按二进制名取一条工具记录。
func (i *Inventory) Get(name string) (Tool, bool) {
	t, ok := i.byName[name]
	if !ok {
		return Tool{}, false
	}
	return copyTool(t), true
}

// InstallCmd 返回安装配方（静态文本，绝不拼接用户输入）：apt 优先，go 回退，
// 均无则手工提示。
func (i *Inventory) InstallCmd(name string) string {
	t, ok := i.byName[name]
	if !ok {
		return ""
	}
	switch {
	case t.Apt != "":
		return "sudo apt-get update && sudo apt-get install -y " + t.Apt
	case t.Go != "":
		return "go install " + t.Go
	default:
		return "# 请查阅官方文档安装"
	}
}

func copyTool(t Tool) Tool {
	t.Enables = append([]string(nil), t.Enables...)
	return t
}

// builtin 是平台内置工具链清单（移植 autotest1211 toolchain）。
func builtin() []Tool {
	const scanTool = "nmap_scan"
	enablesScan := []string{scanTool}
	return []Tool{
		{Name: "curl", Title: "Curl", Apt: "curl", Desc: "HTTP 请求与基础探测"},
		{Name: "enum4linux", Title: "Enum4linux", Apt: "enum4linux", Desc: "SMB / NetBIOS 服务枚举", Enables: enablesScan},
		{Name: "ffuf", Title: "FFuf", Apt: "ffuf", Desc: "Web 模糊测试与目录爆破", Enables: enablesScan},
		{Name: "gobuster", Title: "Gobuster", Apt: "gobuster", Desc: "目录 / 子域名枚举", Enables: enablesScan},
		{Name: "hydra", Title: "Hydra", Apt: "hydra", Desc: "多协议弱口令爆破（SSH/FTP/RDP…）", Enables: enablesScan},
		{Name: "masscan", Title: "Masscan", Apt: "masscan", Desc: "大规模高速端口扫描（激进模式）", Enables: enablesScan},
		{Name: "nikto", Title: "Nikto", Apt: "nikto", Desc: "Web 服务器漏洞扫描", Enables: enablesScan},
		{Name: "nmap", Title: "Nmap", Apt: "nmap", Desc: "主机发现 / 端口扫描 / 服务识别 / NSE 漏洞脚本", Enables: enablesScan},
		{Name: "nuclei", Title: "Nuclei", Apt: "nuclei", Go: "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", Desc: "基于模板的漏洞扫描", Enables: enablesScan},
		{Name: "smbclient", Title: "SMBClient", Apt: "smbclient", Desc: "SMB 连接测试", Enables: enablesScan},
		{Name: "sqlmap", Title: "SQLMap", Apt: "sqlmap", Desc: "SQL 注入检测与利用", Enables: enablesScan},
		{Name: "subfinder", Title: "Subfinder", Apt: "subfinder", Go: "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest", Desc: "被动子域名枚举", Enables: enablesScan},
		{Name: "whatweb", Title: "WhatWeb", Apt: "whatweb", Desc: "Web 应用指纹识别", Enables: enablesScan},
	}
}

// Prober 探测单个外部二进制（可注入假实现用于测试，解耦真实外部二进制）。
type Prober interface {
	// Probe 探测 name 的可执行文件与版本。available=false 时 path/version 为空。
	Probe(ctx context.Context, name string) (available bool, path, version string)
}

// ExecProber 是真实探测实现：exec.LookPath + `--version` 首行裁剪。
type ExecProber struct {
	VersionArgs []string      // 版本命令参数，默认 ["--version"]
	Timeout     time.Duration // 单次探测超时，默认 5s
}

// Probe 实现 Prober。版本输出仅作文本截断（≤200 字符），不解析执行。
func (p ExecProber) Probe(ctx context.Context, name string) (bool, string, string) {
	path, err := exec.LookPath(name)
	if err != nil {
		return false, "", ""
	}
	args := p.VersionArgs
	if args == nil {
		args = []string{"--version"}
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// 直传 argv，不经 sh -c：无 shell 解释，注入围栏。
	out, err := exec.CommandContext(cctx, path, args...).CombinedOutput()
	if err != nil {
		// 有路径但版本探测失败（超时/非零退出）：available=true, version=""。
		return true, path, ""
	}
	return true, path, clipVersion(string(out))
}

// clipVersion 取首行并截断 ≤200 字符。
func clipVersion(s string) string {
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		s = s[:idx]
	}
	s = strings.TrimSpace(s)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// ToolStatus 是单个工具的探测结果（契约 §2.1）。
type ToolStatus struct {
	Name       string `json:"name"`
	Title      string `json:"title"`
	Desc       string `json:"desc"`
	Available  bool   `json:"available"`
	Path       string `json:"path"`
	Version    string `json:"version"`
	InstallCmd string `json:"install_cmd"`
}

// StatusReport 是 GET /tools/status 响应体（契约 §2.2）。
type StatusReport struct {
	Tools          []ToolStatus `json:"tools"`
	Missing        []string     `json:"missing"`
	Total          int          `json:"total"`
	AvailableCount int          `json:"available_count"`
}

// RepairItem 是 repair-all 响应中的缺失项（契约 §2.3）。
type RepairItem struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// RepairReport 是 POST /tools/repair-all 响应体（契约 §2.3）。v1.0 repaired 恒空。
type RepairReport struct {
	Repaired []ToolStatus `json:"repaired"`
	Failed   []RepairItem `json:"failed"`
	Total    int          `json:"total"`
	Summary  string       `json:"summary"`
}

// Service 组合清单 + 探测 + 进程内缓存。
type Service struct {
	inv    *Inventory
	prober Prober

	mu    sync.RWMutex
	cache map[string]probeResult
}

type probeResult struct {
	available bool
	path      string
	version   string
}

// NewService 构造巡检服务。
func NewService(inv *Inventory, prober Prober) *Service {
	if inv == nil {
		inv = Default()
	}
	if prober == nil {
		prober = ExecProber{}
	}
	return &Service{inv: inv, prober: prober, cache: map[string]probeResult{}}
}

// Refresh 按可执行文件路径失效缓存：先前缺失（可能刚装好）或路径已消失的条目
// 会被清除，下次探测重探。装完工具无需重启进程。
func (s *Service) Refresh() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, r := range s.cache {
		if !r.available {
			delete(s.cache, name)
			continue
		}
		if _, err := os.Stat(r.path); err != nil {
			delete(s.cache, name)
		}
	}
}

// Status 刷新缓存并串行探测全部工具，返回契约 §2.2 报告。
func (s *Service) Status(ctx context.Context) StatusReport {
	s.Refresh()
	defs := s.inv.Tools()
	report := StatusReport{
		Tools:   make([]ToolStatus, 0, len(defs)),
		Missing: []string{},
		Total:   len(defs),
	}
	for _, d := range defs {
		st := s.probe(ctx, d)
		if st.Available {
			report.AvailableCount++
		} else {
			report.Missing = append(report.Missing, d.Name)
		}
		report.Tools = append(report.Tools, st)
	}
	return report
}

// RepairAll 汇总缺失工具（诚实语义：repaired 恒空，见契约 §1.2）。
func (s *Service) RepairAll(ctx context.Context) RepairReport {
	st := s.Status(ctx)
	report := RepairReport{
		Repaired: []ToolStatus{},
		Failed:   []RepairItem{},
		Total:    len(st.Missing),
	}
	for _, name := range st.Missing {
		report.Failed = append(report.Failed, RepairItem{
			Name:   name,
			Reason: "需 root 权限，请手工执行：" + s.inv.InstallCmd(name),
		})
	}
	if report.Total == 0 {
		report.Summary = "全部工具均已就绪，无需修复"
	} else {
		report.Summary = fmt.Sprintf("无可自动修复项：%d 个工具缺失，需按 install_cmd 手工安装", report.Total)
	}
	return report
}

func (s *Service) probe(ctx context.Context, d Tool) ToolStatus {
	s.mu.RLock()
	r, ok := s.cache[d.Name]
	s.mu.RUnlock()
	if !ok {
		avail, path, version := s.prober.Probe(ctx, d.Name)
		r = probeResult{available: avail, path: path, version: version}
		s.mu.Lock()
		s.cache[d.Name] = r
		s.mu.Unlock()
	}
	return ToolStatus{
		Name:       d.Name,
		Title:      d.Title,
		Desc:       d.Desc,
		Available:  r.available,
		Path:       r.path,
		Version:    r.version,
		InstallCmd: s.inv.InstallCmd(d.Name),
	}
}
