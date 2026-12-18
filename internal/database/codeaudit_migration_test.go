package database

import (
	"os"
	"strings"
	"testing"
)

// TestCodeAuditUploadsSkippedCountMigrationDeclared 复核 review-codeaudit-01 阻塞 3：
// v1.3.1 新增列 skipped_count 除 CREATE TABLE 外必须带 addColumnIfMissing 迁移，
// 否则任何由 15693f3..479e3e7 初始化过的旧库在 SaveUpload/GetUpload/ListUploads 上
// 将因 "no such column: skipped_count" 100% 返回 500。
// 本机 CGO_ENABLED=0 无法打开真实 SQLite，故做源码结构断言（RED→GREEN 可跑）；
// 迁移的实际执行语义由 Linux/CGO 部署机冒烟覆盖。
func TestCodeAuditUploadsSkippedCountMigrationDeclared(t *testing.T) {
	src, err := os.ReadFile("database.go")
	if err != nil {
		t.Fatalf("读取 database.go 失败: %v", err)
	}
	text := string(src)
	for _, want := range []string{
		`addColumnIfMissing("code_audit_uploads", "skipped_count"`,
		`ALTER TABLE code_audit_uploads ADD COLUMN skipped_count INTEGER NOT NULL DEFAULT 0`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("database.go 缺少迁移片段 %q（review-codeaudit-01 阻塞 3）", want)
		}
	}
}
