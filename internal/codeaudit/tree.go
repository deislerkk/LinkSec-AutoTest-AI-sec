package codeaudit

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	DefaultTreeMaxDepth   = 3
	DefaultTreeMaxLines   = 80
	DefaultTreeMaxEntries = 2000
)

var skippedWalkDirs = map[string]bool{
	".git":            true,
	".hg":             true,
	".svn":            true,
	".ocr":            true,
	".opencodereview": true,
	".opencode":       true,
	".github":         true,
	"node_modules":    true,
	"vendor":          true,
	"target":          true,
	"__pycache__":     true,
	"dist":            true,
	"build":           true,
	"data":            true,
}

// ResolveServerPath 校验并解析 server_path 本地目录路径：
// 1. allowedRoots 为空时无条件返回 ErrServerPathDisabled；
// 2. 通过 EvalSymlinks 解析真实物理路径，阻止软链接逃逸；
// 3. 要求真实物理路径为现存目录且严格位于至少一个有效白名单根目录内。
func ResolveServerPath(rawPath string, allowedRoots []string) (string, error) {
	var validRoots []string
	for _, r := range allowedRoots {
		if trimmed := strings.TrimSpace(r); trimmed != "" {
			validRoots = append(validRoots, trimmed)
		}
	}
	if len(validRoots) == 0 {
		return "", ErrServerPathDisabled
	}

	rawPath = strings.TrimSpace(rawPath)
	if rawPath == "" {
		return "", ErrInvalidRepoPath
	}
	absTarget, err := filepath.Abs(rawPath)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidRepoPath, err)
	}
	realTarget, err := filepath.EvalSymlinks(absTarget)
	if err != nil {
		return "", fmt.Errorf("%w: %s", ErrInvalidRepoPath, rawPath)
	}
	st, err := os.Stat(realTarget)
	if err != nil || !st.IsDir() {
		return "", fmt.Errorf("%w: %s", ErrInvalidRepoPath, rawPath)
	}

	for _, root := range validRoots {
		absRoot, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		realRoot, err := filepath.EvalSymlinks(absRoot)
		if err != nil {
			continue
		}
		rootInfo, err := os.Stat(realRoot)
		if err != nil || !rootInfo.IsDir() {
			continue
		}
		if isPathWithinRoot(realRoot, realTarget) {
			return realTarget, nil
		}
	}
	return "", fmt.Errorf("%w: %s", ErrRepoOutsideAllowedRoots, rawPath)
}

func isPathWithinRoot(realRoot, realTarget string) bool {
	rel, err := filepath.Rel(realRoot, realTarget)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

// BuildBoundedTree 生成有界仓库目录树，自动跳过隐藏目录、控制目录（.ocr/.git 等）与重型依赖目录。
func BuildBoundedTree(ctx context.Context, root string, maxDepth, maxLines, maxEntries int) string {
	root = strings.TrimSpace(root)
	if root == "" {
		return ""
	}
	if maxDepth < 0 {
		maxDepth = 0
	}
	if maxLines <= 0 {
		maxLines = DefaultTreeMaxLines
	}
	if maxEntries <= 0 {
		maxEntries = DefaultTreeMaxEntries
	}

	var lines []string
	entries := 0
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if ctx.Err() != nil || entries >= maxEntries || len(lines) >= maxLines {
			return filepath.SkipAll
		}
		if p == root {
			return nil
		}
		entries++

		name := d.Name()
		lower := strings.ToLower(name)
		if d.IsDir() {
			if skippedWalkDirs[lower] || strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
		} else if IsIgnoredControlPath(name) {
			return nil
		}

		rel, err := filepath.Rel(root, p)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if IsIgnoredControlPath(relSlash) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		depth := strings.Count(relSlash, "/")
		if depth > maxDepth {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		indent := strings.Repeat("  ", depth)
		if d.IsDir() {
			lines = append(lines, indent+name+"/")
		} else if IsAllowedSourceFile(relSlash) {
			lines = append(lines, indent+name)
		}
		return nil
	})

	if len(lines) > maxLines {
		lines = lines[:maxLines]
	}
	return strings.Join(lines, "\n")
}

// TopLevelDirsFromTree 从目录树提取顶层目录名（有序去重）。
func TopLevelDirsFromTree(tree string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, line := range strings.Split(tree, "\n") {
		if line == "" || strings.HasPrefix(line, " ") || !strings.HasSuffix(line, "/") {
			continue
		}
		dir := strings.TrimSuffix(line, "/")
		if dir == "" || seen[dir] {
			continue
		}
		seen[dir] = true
		out = append(out, dir)
	}
	sort.Strings(out)
	return out
}
