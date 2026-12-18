package componentsinv

import (
	"strings"
	"testing"
)

func TestMemStoreUpsertCreate(t *testing.T) {
	m := NewMemStore()
	c, err := m.UpsertComponent("proj-1", Fingerprint{
		Host: "10.0.0.1", Port: 80, Proto: "tcp", Name: "nginx", Version: "1.18.0", VulnIDs: []string{"CVE-1"},
	})
	if err != nil {
		t.Fatalf("UpsertComponent: %v", err)
	}
	if c.ProjectID != "proj-1" || c.Host != "10.0.0.1" || c.Port != 80 || c.Proto != "tcp" || c.Name != "nginx" {
		t.Fatalf("字段错：%+v", c)
	}
	if c.Version != "1.18.0" || c.Source != SourceScan {
		t.Fatalf("version/source 错：%+v", c)
	}
	if len(c.VulnIDs) != 1 || c.VulnIDs[0] != "CVE-1" {
		t.Fatalf("vuln_ids 错：%v", c.VulnIDs)
	}
	if c.ID == "" || c.CreatedAt == "" || c.UpdatedAt == "" {
		t.Fatalf("id/时间戳缺失：%+v", c)
	}
	if !strings.HasPrefix(c.ID, "cmp-") {
		t.Fatalf("id 前缀错：%q", c.ID)
	}
}

func TestMemStoreUpsertDedup(t *testing.T) {
	m := NewMemStore()
	first, _ := m.UpsertComponent("proj-1", Fingerprint{
		Host: "10.0.0.1", Port: 443, Proto: "tcp", Name: "openssl", Version: "1.1.1", VulnIDs: []string{"CVE-A"},
	})
	second, _ := m.UpsertComponent("proj-1", Fingerprint{
		Host: "10.0.0.1", Port: 443, Proto: "tcp", Name: "openssl", Version: "3.0.0", VulnIDs: []string{"CVE-B"},
	})
	if first.ID != second.ID {
		t.Fatalf("dedup 命中应复用 ID：%q vs %q", first.ID, second.ID)
	}
	if second.Version != "3.0.0" {
		t.Fatalf("version 应更新为 3.0.0：%q", second.Version)
	}
	// 契约 §5：仅更新 version/updated_at，vuln_ids 不覆盖
	if len(second.VulnIDs) != 1 || second.VulnIDs[0] != "CVE-A" {
		t.Fatalf("dedup 不应覆盖 vuln_ids：%v", second.VulnIDs)
	}
	list, total, _ := m.ListComponents("proj-1", "", 50, 0)
	if total != 1 {
		t.Fatalf("去重后应仅 1 条，total=%d", total)
	}
	_ = list
	// 不同 port 不算同一 dedup key
	third, _ := m.UpsertComponent("proj-1", Fingerprint{
		Host: "10.0.0.1", Port: 8443, Proto: "tcp", Name: "openssl", Version: "3.0.0",
	})
	if third.ID == first.ID {
		t.Fatal("不同 port 应为新记录")
	}
}

func TestMemStoreListSortAndPage(t *testing.T) {
	m := NewMemStore()
	// 故意乱序插入
	seeds := []Fingerprint{
		{Host: "10.0.0.3", Port: 80, Name: "apache"},
		{Host: "10.0.0.1", Port: 80, Name: "nginx"},
		{Host: "10.0.0.1", Port: 443, Name: "openssl"},
		{Host: "10.0.0.2", Port: 22, Name: "openssh"},
		{Host: "10.0.0.1", Port: 22, Name: "openssh"},
	}
	for _, s := range seeds {
		if _, err := m.UpsertComponent("proj-1", s); err != nil {
			t.Fatal(err)
		}
	}
	// 另一项目不应混入
	m.UpsertComponent("proj-2", Fingerprint{Host: "10.0.0.9", Port: 80, Name: "zzz"})

	list, total, err := m.ListComponents("proj-1", "", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total != 5 {
		t.Fatalf("total=%d want 5", total)
	}
	// 稳定排序：host 升序, name 升序（nginx < openssh < openssl）
	wantOrder := []string{"10.0.0.1:nginx", "10.0.0.1:openssh", "10.0.0.1:openssl", "10.0.0.2:openssh", "10.0.0.3:apache"}
	for i, c := range list {
		got := c.Host + ":" + c.Name
		if got != wantOrder[i] {
			t.Fatalf("排序错 idx=%d got=%q want=%q", i, got, wantOrder[i])
		}
	}
	// host 过滤
	_, ftotal, _ := m.ListComponents("proj-1", "10.0.0.1", 50, 0)
	if ftotal != 3 {
		t.Fatalf("host 过滤 total=%d want 3", ftotal)
	}
	// 分页 limit=2 offset=2
	plist, ptotal, _ := m.ListComponents("proj-1", "", 2, 2)
	if ptotal != 5 || len(plist) != 2 {
		t.Fatalf("分页 total=%d len=%d want 5/2", ptotal, len(plist))
	}
	if plist[0].Host+":"+plist[0].Name != "10.0.0.1:openssl" {
		t.Fatalf("分页 offset 错：%s:%s", plist[0].Host, plist[0].Name)
	}
}

func TestMemStoreStats(t *testing.T) {
	m := NewMemStore()
	m.UpsertComponent("proj-1", Fingerprint{Host: "10.0.0.1", Port: 80, Name: "nginx", VulnIDs: []string{"CVE-1"}})
	m.UpsertComponent("proj-1", Fingerprint{Host: "10.0.0.1", Port: 22, Name: "openssh"})
	m.UpsertComponent("proj-1", Fingerprint{Host: "10.0.0.2", Port: 80, Name: "nginx", VulnIDs: []string{"CVE-2"}})
	m.UpsertComponent("proj-2", Fingerprint{Host: "10.0.0.9", Port: 80, Name: "other", VulnIDs: []string{"CVE-9"}})

	st, err := m.Stats("proj-1")
	if err != nil {
		t.Fatal(err)
	}
	if st.Total != 3 || st.WithVulns != 2 {
		t.Fatalf("total=%d with_vulns=%d want 3/2", st.Total, st.WithVulns)
	}
	if st.ByHost["10.0.0.1"] != 2 || st.ByHost["10.0.0.2"] != 1 {
		t.Fatalf("by_host=%v", st.ByHost)
	}
	if _, ok := st.ByHost["10.0.0.9"]; ok {
		t.Fatal("by_host 不应含其它项目主机")
	}
}

func TestTruncate(t *testing.T) {
	long := strings.Repeat("a", 300)
	if got := truncate(long); len(got) != 200 {
		t.Fatalf("truncate len=%d want 200", len(got))
	}
	if got := truncate("short"); got != "short" {
		t.Fatalf("truncate(short)=%q", got)
	}
}

func TestSanitizeHost(t *testing.T) {
	valid := []string{"", "10.0.0.1", "host.example.com", "2001:db8::1", "SRV-01_netbios", "a-b_c.d"}
	for _, h := range valid {
		if !SanitizeHost(h) {
			t.Fatalf("SanitizeHost(%q) 应合法", h)
		}
	}
	invalid := []string{"a b", "a/b", "a;b", "a&b", "a|b", strings.Repeat("a", 201), "中文"}
	for _, h := range invalid {
		if SanitizeHost(h) {
			t.Fatalf("SanitizeHost(%q) 应非法", h)
		}
	}
}
