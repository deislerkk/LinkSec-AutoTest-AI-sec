package app

import (
	"os"
	"strings"
	"testing"
)

// TestBotsSnapshotShortCriticalSection 静态断言（阻塞①修复锚点）：
// botsSnapshot 在 robotMu 短临界区内仅复制七平台布尔态、释放锁后再聚合——
// 消除裸读 cancel 接口值的数据竞争（备忘录②语义：禁聚合期间持锁，非禁任何持锁）。
func TestBotsSnapshotShortCriticalSection(t *testing.T) {
	src, err := os.ReadFile("app.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	start := strings.Index(s, "func (a *App) botsSnapshot")
	if start == -1 {
		t.Fatal("未找到 botsSnapshot")
	}
	end := strings.Index(s[start:], "func robotHandleStatus")
	if end == -1 {
		t.Fatal("未找到 robotHandleStatus 函数边界")
	}
	body := s[start : start+end]

	lock := strings.Index(body, "a.robotMu.Lock()")
	unlock := strings.Index(body, "a.robotMu.Unlock()")
	build := strings.Index(body, "bots.BuildChannels")
	if lock == -1 || unlock == -1 || build == -1 {
		t.Fatal("botsSnapshot 应含 robotMu.Lock/Unlock 与 BuildChannels")
	}
	if lock > unlock {
		t.Fatal("Lock 应在 Unlock 之前")
	}
	if build < unlock {
		t.Fatal("聚合（BuildChannels）应在 Unlock 之后（锁外）")
	}
}
