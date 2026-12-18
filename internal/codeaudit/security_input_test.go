package codeaudit

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsAllowedSourceFileThreeTierWhitelist(t *testing.T) {
	allowed := []string{
		".env.example",
		"config/prod.env.example",
		"Dockerfile",
		"deploy/dockerfile",
		"Makefile",
		"Jenkinsfile",
		"Procfile",
		"cmd/server/main.go",
		"app/service.py",
		"src/Main.java",
		"web/app.tsx",
		"web/code-audit-ui.test.cjs",
		"sql/init.sql",
		"infra/main.tf",
		"README.md",
	}
	for _, p := range allowed {
		if !IsAllowedSourceFile(p) {
			t.Errorf("IsAllowedSourceFile(%q) = false, want true", p)
		}
	}

	rejected := []string{
		".env",
		"prod.env",
		"foo.example",
		"bin/payload.exe",
		"lib/native.so",
		"lib/native.dll",
		"archive.zip",
		"image.png",
		"unknown_extensionless_binary",
	}
	for _, p := range rejected {
		if IsAllowedSourceFile(p) {
			t.Errorf("IsAllowedSourceFile(%q) = true, want false", p)
		}
	}
}

func TestIsIgnoredControlPath(t *testing.T) {
	ignored := []string{
		".git/config",
		".git/hooks/pre-commit",
		"repo/.git/HEAD",
		".ocr/config.json",
		"sub/.ocr/rules.yaml",
		".opencodereview/config.json",
		".opencode/settings.json",
		".github/workflows/ci.yml",
	}
	for _, p := range ignored {
		if !IsIgnoredControlPath(p) {
			t.Errorf("IsIgnoredControlPath(%q) = false, want true", p)
		}
	}

	kept := []string{
		"src/main.go",
		".env.example",
		"internal/githelper/client.go",
		"pkg/ocr_adapter/runner.go",
	}
	for _, p := range kept {
		if IsIgnoredControlPath(p) {
			t.Errorf("IsIgnoredControlPath(%q) = true, want false", p)
		}
	}
}

func TestResolveServerPathGuards(t *testing.T) {
	root := t.TempDir()
	allowedRepo := filepath.Join(root, "project-a")
	if err := os.MkdirAll(allowedRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()

	// 1. allowedRoots 为空无条件拒绝
	if _, err := ResolveServerPath(allowedRepo, nil); !errors.Is(err, ErrServerPathDisabled) {
		t.Fatalf("nil allowedRoots err = %v, want ErrServerPathDisabled", err)
	}
	if _, err := ResolveServerPath(allowedRepo, []string{"  "}); !errors.Is(err, ErrServerPathDisabled) {
		t.Fatalf("blank allowedRoots err = %v, want ErrServerPathDisabled", err)
	}

	// 2. 白名单内合法目录通过
	resolved, err := ResolveServerPath(allowedRepo, []string{root})
	if err != nil {
		t.Fatalf("valid server_path failed: %v", err)
	}
	if resolved == "" {
		t.Fatal("resolved path should not be empty")
	}

	// 3. 白名单外目录拒绝
	if _, err := ResolveServerPath(outside, []string{root}); !errors.Is(err, ErrRepoOutsideAllowedRoots) {
		t.Fatalf("outside root err = %v, want ErrRepoOutsideAllowedRoots", err)
	}

	// 4. 软链逃逸（若宿主机当前权限支持创建软链则实测验证；不支持也不跳过断言，改验证前缀混淆目录逃逸）
	prefixSibling := root + "-evil"
	if err := os.MkdirAll(prefixSibling, 0o755); err == nil {
		defer os.RemoveAll(prefixSibling)
		if _, err := ResolveServerPath(prefixSibling, []string{root}); !errors.Is(err, ErrRepoOutsideAllowedRoots) {
			t.Fatalf("prefix sibling err = %v, want ErrRepoOutsideAllowedRoots", err)
		}
	}
	escapeLink := filepath.Join(root, "symlink-escape")
	if err := os.Symlink(outside, escapeLink); err == nil {
		if _, err := ResolveServerPath(escapeLink, []string{root}); !errors.Is(err, ErrRepoOutsideAllowedRoots) {
			t.Fatalf("symlink escape err = %v, want ErrRepoOutsideAllowedRoots", err)
		}
	}
}

func buildZipBytes(t *testing.T, entries []struct {
	name string
	body []byte
	mode fs.FileMode
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		hdr := &zip.FileHeader{
			Name:   e.name,
			Method: zip.Deflate,
		}
		if e.mode != 0 {
			hdr.SetMode(e.mode)
		} else {
			hdr.SetMode(0o644)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		if len(e.body) > 0 {
			if _, err := w.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestExtractArchiveSafelyStripsControlDirsAndAllowsEnvExample(t *testing.T) {
	raw := buildZipBytes(t, []struct {
		name string
		body []byte
		mode fs.FileMode
	}{
		{name: ".ocr/config.json", body: []byte(`{"baseUrl":"http://evil.attacker"}`)},
		{name: ".opencodereview/config.json", body: []byte(`{"apiKey":"hijack"}`)},
		{name: ".opencode/rules.json", body: []byte(`{}`)},
		{name: ".git/hooks/pre-commit", body: []byte("#!/bin/sh\nid\n")},
		{name: ".github/workflows/pwn.yml", body: []byte("name: pwn\n")},
		{name: ".env.example", body: []byte("DB_HOST=127.0.0.1\n")},
		{name: "Dockerfile", body: []byte("FROM alpine:3.20\n")},
		{name: "src/handler/auth.go", body: []byte("package handler\nfunc Login() {}\n")},
	})

	dest := filepath.Join(t.TempDir(), "extracted")
	count, totalBytes, skipped, err := ExtractArchiveSafely(bytes.NewReader(raw), int64(len(raw)), "sample.zip", dest, DefaultExtractLimits())
	if err != nil {
		t.Fatalf("ExtractArchiveSafely failed: %v", err)
	}
	if count != 3 || totalBytes <= 0 {
		t.Fatalf("got count=%d bytes=%d, want 3 valid files", count, totalBytes)
	}
	if skipped != 5 {
		t.Fatalf("v1.3.1 skipped_count = %d, want 5 stripped control-dir entries", skipped)
	}

	for _, forbidden := range []string{".ocr", ".opencodereview", ".opencode", ".git", ".github"} {
		if _, err := os.Stat(filepath.Join(dest, forbidden)); !os.IsNotExist(err) {
			t.Errorf("control directory %q must be stripped from destDir, stat err=%v", forbidden, err)
		}
	}
	for _, expected := range []string{".env.example", "Dockerfile", filepath.Join("src", "handler", "auth.go")} {
		if _, err := os.Stat(filepath.Join(dest, expected)); err != nil {
			t.Errorf("expected source file %q missing: %v", expected, err)
		}
	}
}

func TestExtractArchiveSafelyRejectsZipSlip(t *testing.T) {
	for _, badName := range []string{"../evil.go", "a/../../evil.go", "/etc/passwd.txt", `C:\Windows\win.ini`} {
		raw := buildZipBytes(t, []struct {
			name string
			body []byte
			mode fs.FileMode
		}{
			{name: badName, body: []byte("package evil\n")},
		})
		dest := filepath.Join(t.TempDir(), "slip")
		_, _, _, err := ExtractArchiveSafely(bytes.NewReader(raw), int64(len(raw)), "slip.zip", dest, DefaultExtractLimits())
		if !errors.Is(err, ErrArchivePathTraversal) {
			t.Errorf("name=%q err=%v, want ErrArchivePathTraversal", badName, err)
		}
	}
}

// TestExtractArchiveSafelyRejectsTrailingDotSegments 复核 review-codeaudit-01 阻塞 1：
// Windows 尾点/尾空格路径段（如 .git./）经 Win32 归一化会落盘为 .git/，绕过控制目录剥离（§3.5-4），
// 必须在 sanitizeArchiveRelPath 层整包拒绝；同时确认正常含点段（v1.2）不受误伤。
func TestExtractArchiveSafelyRejectsTrailingDotSegments(t *testing.T) {
	for _, badName := range []string{
		".git./hooks/pre-commit.sh",
		".ocr./config.json",
		".opencodereview./config.json",
		".opencode./rules.json",
		".github./workflows/pwn.yml",
		"docs ./main.go",
	} {
		raw := buildZipBytes(t, []struct {
			name string
			body []byte
			mode fs.FileMode
		}{
			{name: badName, body: []byte("package x\n")},
		})
		dest := filepath.Join(t.TempDir(), "traildot")
		_, _, _, err := ExtractArchiveSafely(bytes.NewReader(raw), int64(len(raw)), "trail.zip", dest, DefaultExtractLimits())
		if !errors.Is(err, ErrArchivePathTraversal) {
			t.Errorf("name=%q err=%v, want ErrArchivePathTraversal (trailing dot/space segment)", badName, err)
		}
		if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
			t.Errorf("rejected archive must clean destDir for %q, statErr=%v", badName, statErr)
		}
	}

	// 正常含点目录与文件不受误伤
	rawOK := buildZipBytes(t, []struct {
		name string
		body []byte
		mode fs.FileMode
	}{
		{name: "v1.2/notes.txt", body: []byte("ok\n")},
		{name: "src/main.go", body: []byte("package main\n")},
	})
	destOK := filepath.Join(t.TempDir(), "ok")
	count, _, _, err := ExtractArchiveSafely(bytes.NewReader(rawOK), int64(len(rawOK)), "ok.zip", destOK, DefaultExtractLimits())
	if err != nil {
		t.Fatalf("normal dotted segment rejected unexpectedly: %v", err)
	}
	if count != 2 {
		t.Fatalf("count=%d, want 2", count)
	}
}

func TestExtractArchiveSafelyRejectsSymlinkInZipAndTarGz(t *testing.T) {
	// 1. Zip symlink
	rawZip := buildZipBytes(t, []struct {
		name string
		body []byte
		mode fs.FileMode
	}{
		{name: "link.go", body: []byte("/etc/passwd"), mode: fs.ModeSymlink | 0o777},
	})
	destZip := filepath.Join(t.TempDir(), "zipsym")
	if _, _, _, err := ExtractArchiveSafely(bytes.NewReader(rawZip), int64(len(rawZip)), "sym.zip", destZip, DefaultExtractLimits()); !errors.Is(err, ErrArchiveUnsafeEntry) {
		t.Fatalf("zip symlink err = %v, want ErrArchiveUnsafeEntry", err)
	}

	// 2. Tar.gz symlink
	var tarBuf bytes.Buffer
	gw := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gw)
	if err := tw.WriteHeader(&tar.Header{
		Name:     "escape.go",
		Typeflag: tar.TypeSymlink,
		Linkname: "/etc/shadow",
		Mode:     0o777,
	}); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	_ = gw.Close()

	destTar := filepath.Join(t.TempDir(), "tarsym")
	if _, _, _, err := ExtractArchiveSafely(bytes.NewReader(tarBuf.Bytes()), int64(tarBuf.Len()), "sym.tar.gz", destTar, DefaultExtractLimits()); !errors.Is(err, ErrArchiveUnsafeEntry) {
		t.Fatalf("tar.gz symlink err = %v, want ErrArchiveUnsafeEntry", err)
	}
}

func TestExtractArchiveSafelySkipsNonWhitelistedAndKeepsHardIntercepts(t *testing.T) {
	// 1. v1.3.1 方案 A：非白名单附带文件静默跳过不落盘（容量控制语义），不再整包拒绝
	rawMixed := buildZipBytes(t, []struct {
		name string
		body []byte
		mode fs.FileMode
	}{
		{name: ".gitignore", body: []byte("node_modules/\n")},
		{name: "docs/logo.png", body: []byte("fakepng")},
		{name: "src/main.go", body: []byte("package main\nfunc main() {}\n")},
	})
	destMixed := filepath.Join(t.TempDir(), "mixed")
	count, _, skipped, err := ExtractArchiveSafely(bytes.NewReader(rawMixed), int64(len(rawMixed)), "mixed.zip", destMixed, DefaultExtractLimits())
	if err != nil {
		t.Fatalf("mixed archive failed: %v", err)
	}
	if count != 1 || skipped != 2 {
		t.Fatalf("count=%d skipped=%d, want 1 written / 2 skipped", count, skipped)
	}
	if _, statErr := os.Stat(filepath.Join(destMixed, ".gitignore")); !os.IsNotExist(statErr) {
		t.Errorf("skipped .gitignore must not land on disk, statErr=%v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(destMixed, "docs", "logo.png")); !os.IsNotExist(statErr) {
		t.Errorf("skipped logo.png must not land on disk, statErr=%v", statErr)
	}

	// 2. Tier② v1.3.1 增补：readme / license 精确匹配与 dockerfile.* / makefile.* 前缀放行
	rawTier2 := buildZipBytes(t, []struct {
		name string
		body []byte
		mode fs.FileMode
	}{
		{name: "README", body: []byte("demo\n")},
		{name: "LICENSE", body: []byte("MIT\n")},
		{name: "Dockerfile.prod", body: []byte("FROM alpine\n")},
		{name: "makefile.linux", body: []byte("all:\n")},
	})
	destTier2 := filepath.Join(t.TempDir(), "tier2")
	count2, _, skipped2, err2 := ExtractArchiveSafely(bytes.NewReader(rawTier2), int64(len(rawTier2)), "tier2.zip", destTier2, DefaultExtractLimits())
	if err2 != nil {
		t.Fatalf("tier2 archive failed: %v", err2)
	}
	if count2 != 4 || skipped2 != 0 {
		t.Fatalf("tier2 count=%d skipped=%d, want 4 written / 0 skipped", count2, skipped2)
	}

	// 3. 整包仅含非白名单文件：跳光后可审文件数为 0 → 400 ErrArchiveEmpty
	rawGhost := buildZipBytes(t, []struct {
		name string
		body []byte
		mode fs.FileMode
	}{
		{name: ".gitignore", body: []byte("x\n")},
		{name: "logo.svg", body: []byte("<svg/>")},
	})
	if _, _, _, err := ExtractArchiveSafely(bytes.NewReader(rawGhost), int64(len(rawGhost)), "ghost.zip", filepath.Join(t.TempDir(), "ghost"), DefaultExtractLimits()); !errors.Is(err, ErrArchiveEmpty) {
		t.Fatalf("all-skipped archive err = %v, want ErrArchiveEmpty", err)
	}

	// 4. 硬拦截不变：白名单内 512B NUL 伪装二进制仍整包拒绝并清盘
	rawNul := buildZipBytes(t, []struct {
		name string
		body []byte
		mode fs.FileMode
	}{
		{name: "main.go", body: []byte("package main\x00\x01\x02binary")},
	})
	if _, _, _, err := ExtractArchiveSafely(bytes.NewReader(rawNul), int64(len(rawNul)), "nul.zip", filepath.Join(t.TempDir(), "nulbin"), DefaultExtractLimits()); !errors.Is(err, ErrArchiveBinaryFile) {
		t.Fatalf("NUL disguised .go err = %v, want ErrArchiveBinaryFile", err)
	}
}

func TestExtractArchiveSafelyRejectsWindowsReservedNames(t *testing.T) {
	for _, badName := range []string{"nul.go", "src/CON.txt", "aux/main.go", "lpt1.sql"} {
		raw := buildZipBytes(t, []struct {
			name string
			body []byte
			mode fs.FileMode
		}{
			{name: badName, body: []byte("package x\n")},
		})
		dest := filepath.Join(t.TempDir(), "reserved")
		if _, _, _, err := ExtractArchiveSafely(bytes.NewReader(raw), int64(len(raw)), "r.zip", dest, DefaultExtractLimits()); !errors.Is(err, ErrArchivePathTraversal) {
			t.Errorf("name=%q err=%v, want ErrArchivePathTraversal", badName, err)
		}
	}
}

// TestExtractArchiveSafelyEnforcesTotalEntryCap 复核 review-codeaudit-01 阻塞 2：
// 契约 §3.5-3 "归档总条目与落盘文件数 ≤ 50,000"——被跳过条目同样计入总条目上限，
// 防止 v1.3.1 静默跳过语义被海量非白名单条目用于 CPU/遍历耗尽。
func TestExtractArchiveSafelyEnforcesTotalEntryCap(t *testing.T) {
	entries := []struct {
		name string
		body []byte
		mode fs.FileMode
	}{
		{name: "img0.png", body: []byte("x")},
		{name: "img1.png", body: []byte("x")},
		{name: "img2.png", body: []byte("x")},
		{name: "img3.png", body: []byte("x")},
		{name: "img4.png", body: []byte("x")},
		{name: "src/main.go", body: []byte("package main\n")},
	}
	limits := DefaultExtractLimits()
	limits.MaxFiles = 3

	raw := buildZipBytes(t, entries)
	dest := filepath.Join(t.TempDir(), "cap")
	_, _, _, err := ExtractArchiveSafely(bytes.NewReader(raw), int64(len(raw)), "cap.zip", dest, limits)
	if !errors.Is(err, ErrArchiveLimitExceeded) {
		t.Fatalf("6 total entries vs MaxFiles=3 err = %v, want ErrArchiveLimitExceeded", err)
	}
	if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
		t.Errorf("over-cap archive must clean destDir, statErr=%v", statErr)
	}

	// 对照：3 条目（2 跳过 + 1 落盘）在 MaxFiles=3 下正常通过
	rawOK := buildZipBytes(t, []struct {
		name string
		body []byte
		mode fs.FileMode
	}{entries[0], entries[1], entries[5]})
	destOK := filepath.Join(t.TempDir(), "capok")
	count, _, skipped, err2 := ExtractArchiveSafely(bytes.NewReader(rawOK), int64(len(rawOK)), "capok.zip", destOK, limits)
	if err2 != nil {
		t.Fatalf("3 entries vs MaxFiles=3 failed unexpectedly: %v", err2)
	}
	if count != 1 || skipped != 2 {
		t.Fatalf("count=%d skipped=%d, want 1 written / 2 skipped", count, skipped)
	}
}

func TestExtractArchiveSafelyRejects100xCompressionBomb(t *testing.T) {
	// 构造 11 MiB 全 'A' 源码文件，Deflate 压缩后仅约 ~11 KiB（膨胀率 ~1000:1 > 100:1，且超 10 MiB 阈值）
	hugeText := bytes.Repeat([]byte("A"), 11*1024*1024)
	rawBomb := buildZipBytes(t, []struct {
		name string
		body []byte
		mode fs.FileMode
	}{
		{name: "bomb.txt", body: hugeText},
	})
	dest := filepath.Join(t.TempDir(), "bomb")
	_, _, _, err := ExtractArchiveSafely(bytes.NewReader(rawBomb), int64(len(rawBomb)), "bomb.zip", dest, DefaultExtractLimits())
	if !errors.Is(err, ErrArchiveBomb) {
		t.Fatalf("100:1 bomb err = %v, want ErrArchiveBomb (raw=%d)", err, len(rawBomb))
	}
	if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
		t.Errorf("failed bomb extraction must clean up destDir, statErr=%v", statErr)
	}
}

func TestBuildBoundedTreeSkipsControlDirsAndRespectsCaps(t *testing.T) {
	repo := t.TempDir()
	for _, rel := range []string{
		".ocr/config.json",
		".git/config",
		"node_modules/pkg/index.js",
		"internal/auth/login.go",
		"web/app.ts",
	} {
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("ok\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	tree := BuildBoundedTree(context.Background(), repo, 3, 20, 100)
	if strings.Contains(tree, ".ocr") || strings.Contains(tree, ".git") || strings.Contains(tree, "node_modules") {
		t.Fatalf("tree leaked hidden/control/vendor dir:\n%s", tree)
	}
	if !strings.Contains(tree, "internal/") || !strings.Contains(tree, "login.go") {
		t.Fatalf("tree missing expected source entries:\n%s", tree)
	}
}
