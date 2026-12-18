package security

import (
	"testing"
	"time"
)

func TestRateLimiterAllowKeyPerUserIsolation(t *testing.T) {
	rl := NewRateLimiter(5, time.Minute)
	for i := 1; i <= 5; i++ {
		if !rl.AllowKey("user:u1") {
			t.Fatalf("user:u1 第 %d 次请求应放行", i)
		}
	}
	if rl.AllowKey("user:u1") {
		t.Fatal("user:u1 第 6 次请求应被限频拒绝")
	}
	if !rl.AllowKey("user:u2") {
		t.Fatal("user:u1 触发限频不应影响 user:u2")
	}
}

func TestRateLimiterAllowKeyWindowExpiry(t *testing.T) {
	rl := NewRateLimiter(1, 25*time.Millisecond)
	if !rl.AllowKey("user:u1") {
		t.Fatal("首次请求应放行")
	}
	if rl.AllowKey("user:u1") {
		t.Fatal("窗口内第 2 次请求应拒绝")
	}
	time.Sleep(35 * time.Millisecond)
	if !rl.AllowKey("user:u1") {
		t.Fatal("窗口过期后请求应重新放行")
	}
}
