package database

import "testing"

func TestComponentFingerprint(t *testing.T) {
	// IP 优先
	a := &Asset{IP: "10.0.0.1", Host: "http://example.com", Port: 443, Protocol: "https", Server: "nginx"}
	fp, ok := componentFingerprint(a)
	if !ok || fp.Host != "10.0.0.1" || fp.Port != 443 || fp.Name != "nginx" || fp.Proto != "https" {
		t.Fatalf("IP 优先指纹不符: %+v ok=%v", fp, ok)
	}
	// Host 回退（IP 空）
	b := &Asset{Host: "example.com", Port: 80, Server: "apache"}
	fp, ok = componentFingerprint(b)
	if !ok || fp.Host != "example.com" || fp.Port != 80 || fp.Name != "apache" {
		t.Fatalf("Host 回退指纹不符: %+v ok=%v", fp, ok)
	}
	// 无 host → 无指纹（ok=false，如实不入台账）
	c := &Asset{Port: 80, Server: "nginx"}
	if _, ok = componentFingerprint(c); ok {
		t.Fatal("无 host 应返回 ok=false")
	}
}
