package codeaudit

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ExtractLimits 定义五重解压防护边界（契约 v1.3 §3.5）。
type ExtractLimits struct {
	MaxRawBytes         int64 // 原始压缩包上限，默认 200 MiB
	MaxExtractBytes     int64 // 解压累计字节上限，默认 1 GiB
	MaxFiles            int   // 解压最大文件数，默认 50,000
	RatioThresholdBytes int64 // 启动膨胀率检查的解压体积阈值，默认 10 MiB
	MaxExpansionRatio   int64 // 最大允许膨胀比，默认 100（100:1）
}

// DefaultExtractLimits 返回契约 v1.3 默认五重解压限制。
func DefaultExtractLimits() ExtractLimits {
	return ExtractLimits{
		MaxRawBytes:         200 << 20,
		MaxExtractBytes:     1024 << 20,
		MaxFiles:            50000,
		RatioThresholdBytes: 10 << 20,
		MaxExpansionRatio:   100,
	}
}

func (l ExtractLimits) withDefaults() ExtractLimits {
	d := DefaultExtractLimits()
	if l.MaxRawBytes <= 0 {
		l.MaxRawBytes = d.MaxRawBytes
	}
	if l.MaxExtractBytes <= 0 {
		l.MaxExtractBytes = d.MaxExtractBytes
	}
	if l.MaxFiles <= 0 {
		l.MaxFiles = d.MaxFiles
	}
	if l.RatioThresholdBytes <= 0 {
		l.RatioThresholdBytes = d.RatioThresholdBytes
	}
	if l.MaxExpansionRatio <= 0 {
		l.MaxExpansionRatio = d.MaxExpansionRatio
	}
	return l
}

var ignoredControlDirs = map[string]bool{
	".git":            true,
	".ocr":            true,
	".opencodereview": true,
	".opencode":       true,
	".github":         true,
}

var exactAllowedBasenames = map[string]bool{
	"dockerfile":  true,
	"makefile":    true,
	"jenkinsfile": true,
	"procfile":    true,
	"readme":      true, // v1.3.1 Tier② 增补（无扩展名精确匹配）
	"license":     true, // v1.3.1 Tier② 增补（无扩展名精确匹配）
}

var allowedSingleDotExts = map[string]bool{
	".go": true, ".py": true, ".java": true, ".kt": true, ".kts": true, ".scala": true, ".groovy": true,
	".js": true, ".jsx": true, ".ts": true, ".tsx": true, ".mjs": true, ".cjs": true, ".vue": true, ".svelte": true,
	".c": true, ".h": true, ".cpp": true, ".hpp": true, ".cc": true, ".cs": true, ".rs": true, ".php": true, ".rb": true, ".swift": true, ".lua": true,
	".sh": true, ".bash": true, ".ps1": true, ".sql": true,
	".yaml": true, ".yml": true, ".json": true, ".toml": true, ".xml": true, ".properties": true, ".ini": true, ".conf": true, ".cfg": true,
	".gradle": true, ".mod": true, ".sum": true, ".tf": true, ".hcl": true, ".graphql": true, ".proto": true,
	".html": true, ".htm": true, ".css": true, ".scss": true, ".md": true, ".txt": true,
}

// IsIgnoredControlPath 判断相对路径是否属于必须静默剥离的隐藏控制目录（防 .ocr / .git 配置劫持）。
func IsIgnoredControlPath(relPath string) bool {
	slash := strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/")
	slash = strings.Trim(slash, "/")
	if slash == "" {
		return false
	}
	for _, seg := range strings.Split(slash, "/") {
		if ignoredControlDirs[strings.ToLower(seg)] {
			return true
		}
	}
	return false
}

// IsAllowedSourceFile 按契约 v1.3.1 §3.5 三层顺序严格校验源码/配置文件白名单：
// ① *.env.example / .env.example 后缀特判（先于 filepath.Ext）；
// ② 无扩展名精确匹配（dockerfile / makefile / jenkinsfile / procfile / readme / license）
//
//	与构建变体前缀（dockerfile.* / makefile.*，v1.3.1 增补）；
//
// ③ 单点扩展名白名单集合。
// 未命中者由调用方按 v1.3.1 方案 A 静默跳过（容量控制语义，非安全豁免）。
func IsAllowedSourceFile(relPath string) bool {
	slash := strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/")
	slash = strings.TrimRight(slash, "/")
	if slash == "" {
		return false
	}
	base := strings.ToLower(path.Base(slash))
	if base == "" || base == "." || base == "/" {
		return false
	}
	// ① 后缀特判（先于 Ext，否则 .env.example 会取到 .example）
	if base == ".env.example" || strings.HasSuffix(base, ".env.example") {
		return true
	}
	// ② 无扩展名精确匹配与构建变体前缀（v1.3.1）
	if exactAllowedBasenames[base] {
		return true
	}
	if strings.HasPrefix(base, "dockerfile.") || strings.HasPrefix(base, "makefile.") {
		return true
	}
	// ③ 单点扩展名集合
	ext := strings.ToLower(path.Ext(base))
	if ext == "" {
		return false
	}
	return allowedSingleDotExts[ext]
}

// ExtractArchiveSafely 执行不可信代码包五重安全防护解压（支持 .zip / .tar.gz / .tgz / .tar）。
// 任一硬拦截（Zip-Slip / Symlink / 炸弹 / 白名单内 NUL 二进制）触发时立即中止并清理 destDir；
// v1.3.1 方案 A：非白名单附带文件与控制目录条目静默跳过不落盘，计入 skippedCount（容量控制语义）。
// 若跳过后落盘的有效可审源码文件数为 0，返回 ErrArchiveEmpty。
func ExtractArchiveSafely(r io.Reader, rawSize int64, filename, destDir string, limits ExtractLimits) (fileCount int, extractedBytes int64, skippedCount int, err error) {
	limits = limits.withDefaults()
	if rawSize > limits.MaxRawBytes {
		return 0, 0, 0, fmt.Errorf("%w: 原始体积 %d 超出上限 %d", ErrArchiveBomb, rawSize, limits.MaxRawBytes)
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return 0, 0, 0, err
	}
	if err := os.MkdirAll(absDest, 0o755); err != nil {
		return 0, 0, 0, err
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(absDest)
		}
	}()

	kind, readerAt, effectiveRawSize, streamReader, cleanupTmp, prepErr := prepareArchiveInput(r, rawSize, filename, limits.MaxRawBytes)
	if cleanupTmp != nil {
		defer cleanupTmp()
	}
	if prepErr != nil {
		return 0, 0, 0, prepErr
	}

	state := &extractState{
		absDest: absDest,
		rawSize: effectiveRawSize,
		limits:  limits,
	}

	switch kind {
	case "zip":
		if err := extractZip(readerAt, effectiveRawSize, state); err != nil {
			return 0, 0, 0, err
		}
	case "targz":
		gz, gzErr := gzip.NewReader(streamReader)
		if gzErr != nil {
			return 0, 0, 0, fmt.Errorf("%w: %v", ErrArchiveFormat, gzErr)
		}
		defer gz.Close()
		if err := extractTar(tar.NewReader(gz), state); err != nil {
			return 0, 0, 0, err
		}
	case "tar":
		if err := extractTar(tar.NewReader(streamReader), state); err != nil {
			return 0, 0, 0, err
		}
	default:
		return 0, 0, 0, ErrArchiveFormat
	}

	if state.fileCount == 0 {
		return 0, 0, 0, ErrArchiveEmpty
	}
	return state.fileCount, state.extractedBytes, state.skippedCount, nil
}

type extractState struct {
	absDest        string
	rawSize        int64
	limits         ExtractLimits
	entries        int  // 归档总条目数（含跳过/剥离条目，契约 §3.5-3 ≤ MaxFiles）
	fileCount      int
	extractedBytes int64
	skippedCount   int // v1.3.1：控制目录剥离 + 非白名单静默跳过的条目总数
}

// countEntry 对每个归档条目（无论后续落盘/剥离/跳过）计数并执行总条目上限熔断，
// 防止 v1.3.1 静默跳过语义被海量非白名单条目用于遍历耗尽（review-codeaudit-01 阻塞 2）。
func (st *extractState) countEntry() error {
	st.entries++
	if st.entries > st.limits.MaxFiles {
		return fmt.Errorf("%w: 归档总条目数超出 %d 上限", ErrArchiveLimitExceeded, st.limits.MaxFiles)
	}
	return nil
}

func prepareArchiveInput(r io.Reader, rawSize int64, filename string, maxRaw int64) (kind string, ra io.ReaderAt, size int64, sr io.Reader, cleanup func(), err error) {
	lower := strings.ToLower(strings.TrimSpace(filename))
	switch {
	case strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz"):
		kind = "targz"
	case strings.HasSuffix(lower, ".tar"):
		kind = "tar"
	case strings.HasSuffix(lower, ".zip"):
		kind = "zip"
	}

	// 将流限制在 maxRaw+1 字节以防声明大小欺骗；若已经是 ReaderAt 且 rawSize > 0 且是 zip，可零拷贝读取
	if kind == "zip" && rawSize > 0 && rawSize <= maxRaw {
		if existingRA, ok := r.(io.ReaderAt); ok {
			return "zip", existingRA, rawSize, nil, nil, nil
		}
	}

	tmpFile, err := os.CreateTemp("", "ca-upload-raw-*")
	if err != nil {
		return "", nil, 0, nil, nil, err
	}
	tmpPath := tmpFile.Name()
	cleanupFn := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}

	written, copyErr := io.Copy(tmpFile, io.LimitReader(r, maxRaw+1))
	if copyErr != nil {
		cleanupFn()
		return "", nil, 0, nil, nil, copyErr
	}
	if written > maxRaw {
		cleanupFn()
		return "", nil, 0, nil, nil, fmt.Errorf("%w: 压缩包流超出 %d 字节", ErrArchiveBomb, maxRaw)
	}
	if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
		cleanupFn()
		return "", nil, 0, nil, nil, err
	}

	if kind == "" {
		var magic [4]byte
		n, _ := tmpFile.Read(magic[:])
		_, _ = tmpFile.Seek(0, io.SeekStart)
		switch {
		case n >= 4 && magic[0] == 'P' && magic[1] == 'K' && magic[2] == 0x03 && magic[3] == 0x04:
			kind = "zip"
		case n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b:
			kind = "targz"
		default:
			cleanupFn()
			return "", nil, 0, nil, nil, ErrArchiveFormat
		}
	}

	// 以实际落盘字节数作为膨胀率分母，不信任调用方声明的 rawSize。
	return kind, tmpFile, written, tmpFile, cleanupFn, nil
}

func extractZip(ra io.ReaderAt, size int64, st *extractState) error {
	zr, err := zip.NewReader(ra, size)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrArchiveFormat, err)
	}
	for _, zf := range zr.File {
		if err := st.countEntry(); err != nil {
			return err
		}
		mode := zf.Mode()
		isDir := zf.FileInfo().IsDir() || strings.HasSuffix(zf.Name, "/") || strings.HasSuffix(zf.Name, `\`)

		// 1. 路径穿越（Zip-Slip）阻断（最先检查，防止 ../.git 绕过）
		cleanRel, err := sanitizeArchiveRelPath(zf.Name, isDir)
		if err != nil {
			return err
		}
		// 2. 符号链接与特殊设备节点阻断
		if mode&(fs.ModeType&^fs.ModeDir) != 0 || isUnixZipSymlinkOrSpecial(zf) {
			return fmt.Errorf("%w: %s", ErrArchiveUnsafeEntry, zf.Name)
		}
		if isDir || cleanRel == "" {
			continue
		}
		// 4. 静默剥离 .git / .ocr / .opencodereview / .opencode / .github 控制目录（计入 skipped）
		if IsIgnoredControlPath(cleanRel) {
			st.skippedCount++
			continue
		}
		// 5a. 三层白名单未命中 → v1.3.1 方案 A：静默跳过不落盘（容量控制语义，非安全豁免）
		if !IsAllowedSourceFile(cleanRel) {
			st.skippedCount++
			continue
		}

		rc, err := zf.Open()
		if err != nil {
			return err
		}
		writeErr := st.writeEntryStream(cleanRel, rc)
		_ = rc.Close()
		if writeErr != nil {
			return writeErr
		}
	}
	return nil
}

func isUnixZipSymlinkOrSpecial(zf *zip.File) bool {
	// Unix creator (3) high 16 bits of ExternalAttrs carry S_IFMT
	if zf.CreatorVersion>>8 != 3 {
		return false
	}
	ft := (zf.ExternalAttrs >> 16) & 0o170000
	if ft == 0 {
		return false
	}
	// 仅允许常规文件 0100000 与目录 0040000
	return ft != 0o100000 && ft != 0o040000
}

func extractTar(tr *tar.Reader, st *extractState) error {
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w: %v", ErrArchiveFormat, err)
		}
		if err := st.countEntry(); err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader || hdr.Typeflag == tar.TypeXHeader {
			continue
		}
		isDir := hdr.Typeflag == tar.TypeDir

		// 1. 路径穿越阻断
		cleanRel, err := sanitizeArchiveRelPath(hdr.Name, isDir)
		if err != nil {
			return err
		}
		// 2. 符号链接、硬链接、设备节点、FIFO 阻断
		switch hdr.Typeflag {
		case tar.TypeDir, tar.TypeReg, tar.TypeRegA:
			if hdr.FileInfo().Mode()&(fs.ModeType&^fs.ModeDir) != 0 {
				return fmt.Errorf("%w: %s", ErrArchiveUnsafeEntry, hdr.Name)
			}
		default:
			return fmt.Errorf("%w: %s (type=%c)", ErrArchiveUnsafeEntry, hdr.Name, hdr.Typeflag)
		}
		if isDir || cleanRel == "" {
			continue
		}
		// 4. 静默剥离控制目录（计入 skipped）
		if IsIgnoredControlPath(cleanRel) {
			st.skippedCount++
			continue
		}
		// 5a. 三层白名单未命中 → v1.3.1 方案 A：静默跳过不落盘
		if !IsAllowedSourceFile(cleanRel) {
			st.skippedCount++
			continue
		}
		if err := st.writeEntryStream(cleanRel, tr); err != nil {
			return err
		}
	}
}

func sanitizeArchiveRelPath(rawName string, isDir bool) (string, error) {
	trimmed := strings.TrimSpace(rawName)
	if trimmed == "" {
		return "", ErrArchivePathTraversal
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", ErrArchivePathTraversal
	}
	// 拦截盘符（C:...）与前导斜杠/反斜杠绝对路径
	if (len(trimmed) >= 2 && trimmed[1] == ':') || strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, `\`) {
		return "", fmt.Errorf("%w: %s", ErrArchivePathTraversal, rawName)
	}
	slash := strings.ReplaceAll(trimmed, `\`, "/")
	for _, seg := range strings.Split(slash, "/") {
		// 尾点/尾空格段（如 ".git./"）：Win32 归一化后会剥掉尾点，绕过控制目录字面剥离
		// （review-codeaudit-01 阻塞 1，契约 §3.5-4），一律按路径穿越整包拒绝。
		if seg == ".." || isWindowsReservedName(seg) || strings.ContainsAny(seg, `:*?"<>|`) || strings.TrimRight(seg, ". ") != seg {
			return "", fmt.Errorf("%w: %s", ErrArchivePathTraversal, rawName)
		}
	}
	clean := path.Clean(slash)
	if clean == "." {
		if isDir {
			return "", nil
		}
		return "", fmt.Errorf("%w: %s", ErrArchivePathTraversal, rawName)
	}
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("%w: %s", ErrArchivePathTraversal, rawName)
	}
	return clean, nil
}

// isWindowsReservedName 拦截 Windows 设备保留名（CON/PRN/AUX/NUL/COM1-9/LPT1-9，含任意扩展名），
// 防止跨平台解压时写入设备节点或产生不可删除文件。
func isWindowsReservedName(seg string) bool {
	base := strings.ToLower(strings.TrimSpace(seg))
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	base = strings.TrimRight(base, " ")
	switch base {
	case "con", "prn", "aux", "nul":
		return true
	}
	if len(base) == 4 && (strings.HasPrefix(base, "com") || strings.HasPrefix(base, "lpt")) && base[3] >= '1' && base[3] <= '9' {
		return true
	}
	return false
}

func (st *extractState) writeEntryStream(cleanRel string, r io.Reader) error {
	if st.fileCount+1 > st.limits.MaxFiles {
		return fmt.Errorf("%w: 超出 %d 个文件上限", ErrArchiveLimitExceeded, st.limits.MaxFiles)
	}

	targetPath := filepath.Join(st.absDest, filepath.FromSlash(cleanRel))
	if !isPathWithinRoot(st.absDest, targetPath) {
		return fmt.Errorf("%w: %s", ErrArchivePathTraversal, cleanRel)
	}

	// 读取前 512 字节做 NUL 伪装二进制嗅探（契约 v1.3.1 §3.5-5⑤：仅对白名单内拟落盘文件）
	var head [512]byte
	headN, headErr := io.ReadFull(r, head[:])
	if headErr != nil && headErr != io.EOF && headErr != io.ErrUnexpectedEOF {
		return headErr
	}
	if headN > 0 && bytes.IndexByte(head[:headN], 0x00) >= 0 {
		return fmt.Errorf("%w: %s", ErrArchiveBinaryFile, cleanRel)
	}

	if err := st.addExtractedBytes(int64(headN)); err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
		return err
	}
	outFile, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer outFile.Close()

	if headN > 0 {
		if _, err := outFile.Write(head[:headN]); err != nil {
			return err
		}
	}

	buf := make([]byte, 32*1024)
	for {
		n, readErr := r.Read(buf)
		if n > 0 {
			if err := st.addExtractedBytes(int64(n)); err != nil {
				return err
			}
			if _, wErr := outFile.Write(buf[:n]); wErr != nil {
				return wErr
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return readErr
		}
	}

	st.fileCount++
	return nil
}

func (st *extractState) addExtractedBytes(delta int64) error {
	st.extractedBytes += delta
	if st.extractedBytes > st.limits.MaxExtractBytes {
		return fmt.Errorf("%w: 解压累计字节超出 %d 上限", ErrArchiveBomb, st.limits.MaxExtractBytes)
	}
	// 解压超 10 MiB 后校验膨胀比 <= 100:1
	if st.extractedBytes > st.limits.RatioThresholdBytes && st.rawSize > 0 {
		if st.extractedBytes > st.rawSize*st.limits.MaxExpansionRatio {
			return fmt.Errorf("%w: 解压膨胀比超出 %d:1", ErrArchiveBomb, st.limits.MaxExpansionRatio)
		}
	}
	return nil
}
