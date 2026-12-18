package toolsinspect

import (
	"context"
	"strings"
	"testing"
)

type fakeProbe struct {
	available bool
	path      string
	version   string
}

// fakeProber 是注入测试用的假探测器：不触碰真实外部二进制。
type fakeProber struct {
	results map[string]fakeProbe
}

func (f *fakeProber) Probe(_ context.Context, name string) (bool, string, string) {
	if o, ok := f.results[name]; ok {
		return o.available, o.path, o.version
	}
	return false, "", ""
}

func testInventory() *Inventory {
	return New([]Tool{
		{Name: "curl", Title: "Curl", Apt: "curl", Desc: "HTTP"},
		{Name: "nmap", Title: "Nmap", Apt: "nmap", Desc: "扫描"},
		{Name: "nuclei", Title: "Nuclei", Go: "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", Desc: "模板扫描"},
		{Name: "doconly", Title: "DocOnly", Desc: "仅文档"},
	})
}

func allReadyProber() *fakeProber {
	return &fakeProber{results: map[string]fakeProbe{
		"curl":   {available: true, path: "/usr/bin/curl", version: "curl 7.68.0"},
		"nmap":   {available: true, path: "/usr/bin/nmap", version: "Nmap 7.80"},
		"nuclei": {available: true, path: "/go/bin/nuclei", version: "nuclei v3.0.0"},
		"doconly": {available: true, path: "/usr/bin/doconly", version: "doc 1.0"},
	}}
}

func TestInventorySortedAndMonotonic(t *testing.T) {
	inv := testInventory()
	tools := inv.Tools()
	if len(tools) != 4 {
		t.Fatalf("len=%d want 4", len(tools))
	}
	for i := 1; i < len(tools); i++ {
		if tools[i].Name <= tools[i-1].Name {
			t.Fatalf("清单未按 Name 升序：%q >= %q", tools[i].Name, tools[i-1].Name)
		}
	}
	if _, ok := inv.Get("nmap"); !ok {
		t.Fatal("Get(nmap) 应命中")
	}
	if _, ok := inv.Get("ghost"); ok {
		t.Fatal("Get(ghost) 不应命中")
	}
	// InstallCmd：apt 优先 / go 回退 / 无则手工提示 / 未知为空
	if got := inv.InstallCmd("curl"); got != "sudo apt-get update && sudo apt-get install -y curl" {
		t.Fatalf("InstallCmd(curl)=%q", got)
	}
	if got := inv.InstallCmd("nuclei"); got != "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest" {
		t.Fatalf("InstallCmd(nuclei)=%q", got)
	}
	if got := inv.InstallCmd("doconly"); got != "# 请查阅官方文档安装" {
		t.Fatalf("InstallCmd(doconly)=%q", got)
	}
	if got := inv.InstallCmd("ghost"); got != "" {
		t.Fatalf("InstallCmd(ghost)=%q want empty", got)
	}
	// Tools() 返回副本，改不动清单
	tools[0].Name = "MUTATED"
	if inv.Tools()[0].Name == "MUTATED" {
		t.Fatal("Tools() 应返回副本，清单运行期只读")
	}
}

func TestServiceStatus(t *testing.T) {
	inv := testInventory()
	fp := &fakeProber{results: map[string]fakeProbe{
		"curl":   {available: true, path: "/usr/bin/curl", version: "curl 7.68.0"},
		"nuclei": {available: true, path: "/go/bin/nuclei", version: "nuclei v3.0.0"},
	}}
	svc := NewService(inv, fp)
	r := svc.Status(context.Background())
	if r.Total != 4 || r.AvailableCount != 2 {
		t.Fatalf("total=%d available=%d want 4/2", r.Total, r.AvailableCount)
	}
	if len(r.Missing) != 2 {
		t.Fatalf("missing=%v want 2", r.Missing)
	}
	if r.Missing[0] != "doconly" || r.Missing[1] != "nmap" {
		t.Fatalf("missing=%v want [doconly nmap]（按名升序）", r.Missing)
	}
	// 按名升序：curl, doconly, nmap, nuclei
	if r.Tools[0].Name != "curl" || r.Tools[1].Name != "doconly" || r.Tools[2].Name != "nmap" || r.Tools[3].Name != "nuclei" {
		t.Fatalf("tools 顺序错：%v", []string{r.Tools[0].Name, r.Tools[1].Name, r.Tools[2].Name, r.Tools[3].Name})
	}
	if !r.Tools[0].Available || r.Tools[0].Path != "/usr/bin/curl" || r.Tools[0].Version != "curl 7.68.0" {
		t.Fatalf("curl 状态错：%+v", r.Tools[0])
	}
	if r.Tools[2].Available {
		t.Fatal("nmap 应缺失")
	}
}

func TestServiceRepairAllHonest(t *testing.T) {
	inv := testInventory()
	fp := &fakeProber{results: map[string]fakeProbe{
		"curl":   {available: true, path: "/usr/bin/curl", version: "curl 7.68.0"},
		"nuclei": {available: true, path: "/go/bin/nuclei", version: "nuclei v3.0.0"},
	}}
	svc := NewService(inv, fp)
	r := svc.RepairAll(context.Background())
	if len(r.Repaired) != 0 {
		t.Fatalf("v1.0 诚实语义：repaired 必须恒空，got %v", r.Repaired)
	}
	if r.Total != 2 || len(r.Failed) != 2 {
		t.Fatalf("total=%d failed=%d want 2/2", r.Total, len(r.Failed))
	}
	if r.Summary != "无可自动修复项：2 个工具缺失，需按 install_cmd 手工安装" {
		t.Fatalf("summary=%q", r.Summary)
	}
	// failed 含 install_cmd 指引
	for _, f := range r.Failed {
		if f.Name == "nmap" && !strings.Contains(f.Reason, "install -y nmap") {
			t.Fatalf("nmap reason=%q 应含 install_cmd", f.Reason)
		}
		if f.Name == "doconly" && !strings.Contains(f.Reason, "请查阅官方文档") {
			t.Fatalf("doconly reason=%q 应含手工指引", f.Reason)
		}
	}
}

func TestServiceRepairAllAllReady(t *testing.T) {
	svc := NewService(testInventory(), allReadyProber())
	r := svc.RepairAll(context.Background())
	if r.Total != 0 || len(r.Failed) != 0 || len(r.Repaired) != 0 {
		t.Fatalf("全就绪时 total/failed/repaired 应为 0：%+v", r)
	}
	if r.Summary != "全部工具均已就绪，无需修复" {
		t.Fatalf("summary=%q", r.Summary)
	}
}

func TestRefreshReProbesMissing(t *testing.T) {
	inv := testInventory()
	fp := &fakeProber{results: map[string]fakeProbe{
		"curl":   {available: false},
		"nmap":   {available: false},
		"nuclei": {available: false},
		"doconly": {available: false},
	}}
	svc := NewService(inv, fp)
	if r := svc.Status(context.Background()); r.AvailableCount != 0 {
		t.Fatalf("初始应全缺失，available=%d", r.AvailableCount)
	}
	// 装好 curl：路径出现。Refresh 应重探缺失项，无需重启进程。
	fp.results["curl"] = fakeProbe{available: true, path: "/usr/bin/curl", version: "curl 7.68.0"}
	if r := svc.Status(context.Background()); r.AvailableCount != 1 {
		t.Fatalf("Refresh 后 curl 应就绪，available=%d", r.AvailableCount)
	}
}

func TestClipVersion(t *testing.T) {
	if got := clipVersion("curl 7.68.0\nRelease-Date: 2020-01-08\n"); got != "curl 7.68.0" {
		t.Fatalf("取首行失败：%q", got)
	}
	if got := clipVersion("  v1.2.3  \n"); got != "v1.2.3" {
		t.Fatalf("TrimSpace 失败：%q", got)
	}
	long := strings.Repeat("a", 300)
	if got := clipVersion(long); len(got) != 200 {
		t.Fatalf("应截断 200，len=%d", len(got))
	}
	if got := clipVersion(""); got != "" {
		t.Fatalf("空串应保持空，got=%q", got)
	}
}
