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
	count, totalBytes, err := ExtractArchiveSafely(bytes.NewReader(raw), int64(len(raw)), "sample.zip", dest, DefaultExtractLimits())
	if err != nil {
		t.Fatalf("ExtractArchiveSafely failed: %v", err)
	}
	if count != 3 || totalBytes <= 0 {
		t.Fatalf("got count=%d bytes=%d, want 3 valid files", count, totalBytes)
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
		_, _, err := ExtractArchiveSafely(bytes.NewReader(raw), int64(len(raw)), "slip.zip", dest, DefaultExtractLimits())
		if !errors.Is(err, ErrArchivePathTraversal) {
			t.Errorf("name=%q err=%v, want ErrArchivePathTraversal", badName, err)
		}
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
	if _, _, err := ExtractArchiveSafely(bytes.NewReader(rawZip), int64(len(rawZip)), "sym.zip", destZip, DefaultExtractLimits()); !errors.Is(err, ErrArchiveUnsafeEntry) {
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
	if _, _, err := ExtractArchiveSafely(bytes.NewReader(tarBuf.Bytes()), int64(tarBuf.Len()), "sym.tar.gz", destTar, DefaultExtractLimits()); !errors.Is(err, ErrArchiveUnsafeEntry) {
		t.Fatalf("tar.gz symlink err = %v, want ErrArchiveUnsafeEntry", err)
	}
}

func TestExtractArchiveSafelyRejectsDisallowedExtAndNulBinary(t *testing.T) {
	// 1. 非白名单 .exe
	rawExe := buildZipBytes(t, []struct {
		name string
		body []byte
		mode fs.FileMode
	}{
		{name: "bin/dropper.exe", body: []byte("MZ-text-only")},
	})
	if _, _, err := ExtractArchiveSafely(bytes.NewReader(rawExe), int64(len(rawExe)), "exe.zip", filepath.Join(t.TempDir(), "exe"), DefaultExtractLimits()); !errors.Is(err, ErrArchiveDisallowedFile) {
		t.Fatalf(".exe err = %v, want ErrArchiveDisallowedFile", err)
	}

	// 2. 伪装为 .go 的含 NUL 字节二进制
	rawNul := buildZipBytes(t, []struct {
		name string
		body []byte
		mode fs.FileMode
	}{
		{name: "main.go", body: []byte("package main\x00\x01\x02binary")},
	})
	if _, _, err := ExtractArchiveSafely(bytes.NewReader(rawNul), int64(len(rawNul)), "nul.zip", filepath.Join(t.TempDir(), "nulbin"), DefaultExtractLimits()); !errors.Is(err, ErrArchiveBinaryFile) {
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
		if _, _, err := ExtractArchiveSafely(bytes.NewReader(raw), int64(len(raw)), "r.zip", dest, DefaultExtractLimits()); !errors.Is(err, ErrArchivePathTraversal) {
			t.Errorf("name=%q err=%v, want ErrArchivePathTraversal", badName, err)
		}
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
	_, _, err := ExtractArchiveSafely(bytes.NewReader(rawBomb), int64(len(rawBomb)), "bomb.zip", dest, DefaultExtractLimits())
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
