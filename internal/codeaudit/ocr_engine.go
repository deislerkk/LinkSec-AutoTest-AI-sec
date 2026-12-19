package codeaudit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"linksec-ai/internal/config"
)

// ResolveOCRBinary 探测本机可用的 ocr 可执行文件路径。
func ResolveOCRBinary(configuredPath string) (string, bool) {
	return config.ResolveOCRBinaryPath(configuredPath)
}

// OCRRawComment 对应 ocr scan --format json 输出中的单条发现结构（兼容多字段别名，契约 v1.3 §8.1）。
type OCRRawComment struct {
	Path           string `json:"path"`
	File           string `json:"file"`
	StartLine      int    `json:"startLine"`
	Line           int    `json:"line"`
	EndLine        int    `json:"endLine"`
	Severity       string `json:"severity"`
	Category       string `json:"category"`
	RuleID         string `json:"ruleId"`
	Title          string `json:"title"`
	Content        string `json:"content"`
	Message        string `json:"message"`
	ExistingCode   string `json:"existingCode"`
	Snippet        string `json:"snippet"`
	SuggestionCode string `json:"suggestionCode"`
	Suggestion     string `json:"suggestion"`
	Confidence     string `json:"confidence"`
	Evidence       string `json:"evidence"`
}

type ocrOutputDocument struct {
	Comments     []OCRRawComment `json:"comments"`
	Findings     []OCRRawComment `json:"findings"`
	FilesScanned int             `json:"filesScanned"`
}

// OCREngine 是 Tier 1 主力生产引擎（engine="ocr", degraded=false）：
// 通过沙箱隔离的子进程调用 open-code-review (ocr CLI)，强制所有模型调用经主进程回环网关计量。
type OCREngine struct {
	ocrBin   string
	proxy    *LoopbackMeteringGateway
	resolver UpstreamConfigResolver

	// 仅供 Go TestHelperProcess 注入测试参数与标志，生产环境恒为空
	helperPrefixArgs []string
	helperExtraEnv   []string
}

// NewOCREngine 构造 Tier 1 OCREngine。
func NewOCREngine(ocrBin string, proxy *LoopbackMeteringGateway, resolver UpstreamConfigResolver) *OCREngine {
	return &OCREngine{
		ocrBin:   strings.TrimSpace(ocrBin),
		proxy:    proxy,
		resolver: resolver,
	}
}

func (*OCREngine) Name() string   { return EngineOCR }
func (*OCREngine) Degraded() bool { return false }

// AuditStep 在独立临时 HOME 沙箱与最小环境变量白名单中执行 ocr scan 子进程。
func (e *OCREngine) AuditStep(ctx context.Context, req StepAuditRequest) ([]AuditFinding, error) {
	if e == nil || strings.TrimSpace(e.ocrBin) == "" {
		return nil, fmt.Errorf("OCREngine 未配置 ocr 可执行文件路径")
	}
	if e.proxy == nil {
		return nil, fmt.Errorf("OCREngine 未绑定回环计量网关")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	absRepo, err := filepath.Abs(strings.TrimSpace(req.RepoRoot))
	if err != nil {
		return nil, fmt.Errorf("无效的仓库目录: %w", err)
	}

	modelName := "default"
	if e.resolver != nil {
		if _, _, m, ok := e.resolver(); ok && strings.TrimSpace(m) != "" {
			modelName = strings.TrimSpace(m)
		}
	}

	// 1. 签发一次性回环会话令牌，函数退出立即吊销
	jobToken, tokensUsedFn, revoke := e.proxy.IssueSession(ProxySessionMeta{
		ProjectID: req.ProjectID,
		Actor:     req.Actor,
		RunID:     JobRunID(req.JobID),
		Title:     "源码审计 OCR 引擎审查",
	})
	defer revoke()

	// 2. 创建步骤专属私有沙箱目录（含隔离 HOME 与输出文件路径）
	sandboxDir, err := os.MkdirTemp("", "ca-ocr-"+sanitizeLowerASCIIID(req.JobID)+"-*")
	if err != nil {
		return nil, fmt.Errorf("创建 OCR 沙箱目录失败: %w", err)
	}
	defer os.RemoveAll(sandboxDir)

	homeDir := filepath.Join(sandboxDir, "home")
	ocrCfgDir := filepath.Join(homeDir, ".opencodereview")
	if err := os.MkdirAll(ocrCfgDir, 0o700); err != nil {
		return nil, fmt.Errorf("初始化沙箱 HOME 失败: %w", err)
	}
	proxyV1 := strings.TrimRight(e.proxy.BaseURL(), "/") + "/v1"
	minCfg, _ := json.Marshal(map[string]any{
		"provider": "openai",
		"providers": map[string]any{
			"openai": map[string]any{
				"url":     proxyV1,
				"api_key": jobToken,
			},
		},
	})
	if err := os.WriteFile(filepath.Join(ocrCfgDir, "config.json"), minCfg, 0o600); err != nil {
		return nil, fmt.Errorf("写入沙箱 OCR 配置失败: %w", err)
	}

	outFile := filepath.Join(sandboxDir, "step-output.json")

	// 3. 构造 ocr scan 命令行参数（强制合并控制目录排除项，防 server_path 局部配置劫持）
	var cliArgs []string
	cliArgs = append(cliArgs, e.helperPrefixArgs...)
	cliArgs = append(cliArgs,
		"scan",
		"--format", "json",
		"--output", outFile,
		"--audience", "agent",
		"--model", modelName,
	)
	if tp := strings.TrimSpace(req.Step.TargetPath); tp != "" {
		cleanTP, ok := normalizeTargetPath(tp)
		if !ok {
			return nil, ErrInvalidPlan
		}
		if cleanTP != "" {
			cliArgs = append(cliArgs, "--path", cleanTP)
		}
	}
	bg := buildOCRBackground(req.Step.Detail, req.Requirement)
	if bg != "" {
		cliArgs = append(cliArgs, "--background", bg)
	}
	excludeCSV := buildOCRExcludeCSV(req.ExcludeGlobs)
	if excludeCSV != "" {
		cliArgs = append(cliArgs, "--exclude", excludeCSV)
	}

	cmd := exec.CommandContext(ctx, e.ocrBin, cliArgs...)
	cmd.Dir = absRepo
	cmd.Env = buildSandboxedSubprocessEnv(homeDir, proxyV1, jobToken, e.helperExtraEnv)
	cmd.WaitDelay = 500 * time.Millisecond

	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	runErr := cmd.Run()
	if used := tokensUsedFn(); used > 0 && req.OnTokensUsed != nil {
		req.OnTokensUsed(used)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	rawOut, readErr := os.ReadFile(outFile)
	if readErr != nil {
		if runErr != nil {
			return nil, fmt.Errorf("ocr 执行失败: %v (%s)", runErr, truncateRunes(strings.TrimSpace(stderr.String()), 240))
		}
		return nil, fmt.Errorf("ocr 未产出结果文件: %w", readErr)
	}

	doc, parseErr := parseOCROutput(rawOut)
	if parseErr != nil {
		return nil, fmt.Errorf("解析 ocr 输出 JSON 失败: %w", parseErr)
	}

	if req.OnFilesScanned != nil {
		scanned := doc.FilesScanned
		if scanned <= 0 {
			scanned = countEligibleFiles(ctx, absRepo, req.Step.TargetPath, req.ExcludeGlobs)
		}
		if scanned > 0 {
			req.OnFilesScanned(scanned)
		}
	}

	rawItems := doc.Comments
	if len(rawItems) == 0 && len(doc.Findings) > 0 {
		rawItems = doc.Findings
	}

	seen := make(map[string]bool, len(rawItems))
	var findings []AuditFinding
	for i, item := range rawItems {
		f := NormalizeOCRFinding(item, req.JobID, req.Step.ID, i+1)
		if f.File == "" || IsIgnoredControlPath(f.File) {
			continue
		}
		if !isPathWithinRoot(absRepo, filepath.Join(absRepo, filepath.FromSlash(f.File))) {
			continue
		}
		dedupKey := fmt.Sprintf("%s:%d:%s", f.File, f.LineStart, f.Category)
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true
		findings = append(findings, f)
	}
	return findings, nil
}

// NormalizeOCRFinding 按契约 v1.3 §8.1 将单条 ocr 原始评论归一为 AuditFinding。
func NormalizeOCRFinding(raw OCRRawComment, jobID, stepID string, seq int) AuditFinding {
	rawPath := strings.TrimSpace(raw.Path)
	if rawPath == "" {
		rawPath = strings.TrimSpace(raw.File)
	}
	cleanFile := normalizeFindingRelFile(rawPath)

	ls := raw.StartLine
	if ls == 0 && raw.Line > 0 {
		ls = raw.Line
	}
	if ls < 0 {
		ls = 0
	}
	le := raw.EndLine
	if le < ls {
		le = ls
	}

	desc := strings.TrimSpace(raw.Content)
	if desc == "" {
		desc = strings.TrimSpace(raw.Message)
	}

	sevSrc := strings.TrimSpace(raw.Severity)
	if sevSrc == "" {
		sevSrc = desc
	}
	sev := ExtractAndNormalizeSeverity(sevSrc)

	cat := NormalizeCategory(raw.Category)
	if cat == CategoryOther && strings.TrimSpace(raw.RuleID) != "" {
		cat = NormalizeCategory(raw.RuleID)
	}

	title := truncateRunes(strings.TrimSpace(raw.Title), 120)
	if title == "" {
		first := firstSentence(desc)
		if first == "" {
			first = "代码安全风险"
		}
		title = truncateRunes(fmt.Sprintf("[%s] %s", cat, first), 80)
	}

	snippet := raw.ExistingCode
	if strings.TrimSpace(snippet) == "" {
		snippet = raw.Snippet
	}
	snippet = capLines(snippet, MaxSnippetLines)

	suggestion := strings.TrimSpace(raw.SuggestionCode)
	if suggestion == "" {
		suggestion = strings.TrimSpace(raw.Suggestion)
	}

	var confidence string
	switch strings.ToLower(strings.TrimSpace(raw.Confidence)) {
	case ConfidenceCertain, ConfidenceLikely, ConfidenceSpeculative:
		confidence = strings.ToLower(strings.TrimSpace(raw.Confidence))
	default:
		if strings.TrimSpace(raw.RuleID) != "" {
			confidence = ConfidenceCertain
		} else {
			confidence = ConfidenceLikely
		}
	}

	evidence := strings.TrimSpace(raw.Evidence)
	if evidence == "" {
		var parts []string
		parts = append(parts, "OCR 引擎检出")
		if r := strings.TrimSpace(raw.RuleID); r != "" {
			parts = append(parts, "rule="+r)
		}
		if stepID != "" {
			parts = append(parts, "step="+stepID)
		}
		evidence = strings.Join(parts, " · ")
	}

	return AuditFinding{
		ID:          BuildFindingID(jobID, seq),
		JobID:       jobID,
		StepID:      stepID,
		Severity:    sev,
		Title:       title,
		Description: truncateRunes(desc, 4000),
		File:        cleanFile,
		LineStart:   ls,
		LineEnd:     le,
		Snippet:     snippet,
		Category:    cat,
		Confidence:  confidence,
		Evidence:    truncateRunes(evidence, 1000),
		Suggestion:  truncateRunes(suggestion, 2000),
		Status:      FindingStatusOpen,
	}
}

// buildSandboxedSubprocessEnv 构造严格白名单环境变量，绝不继承 os.Environ() 全量副本或宿主机密钥。
func buildSandboxedSubprocessEnv(homeDir, proxyV1, jobToken string, extra []string) []string {
	allowedHostKeys := []string{
		"PATH",
		"SYSTEMROOT",
		"SystemRoot",
		"WINDIR",
		"ComSpec",
		"COMSPEC",
		"PATHEXT",
		"TEMP",
		"TMP",
		"TMPDIR",
		"LANG",
		"LC_ALL",
		"SSL_CERT_FILE",
		"SSL_CERT_DIR",
	}
	seen := make(map[string]bool, len(allowedHostKeys)+8)
	var env []string
	for _, k := range allowedHostKeys {
		upper := strings.ToUpper(k)
		if seen[upper] {
			continue
		}
		if v := os.Getenv(k); v != "" {
			seen[upper] = true
			env = append(env, k+"="+v)
		}
	}
	env = append(env,
		"HOME="+homeDir,
		"USERPROFILE="+homeDir,
		"XDG_CONFIG_HOME="+filepath.Join(homeDir, ".config"),
		"OPENAI_BASE_URL="+proxyV1,
		"OPENAI_API_KEY="+jobToken,
		"NO_COLOR=1",
		"CI=1",
	)
	env = append(env, extra...)
	return env
}

func buildOCRBackground(stepDetail, requirement string) string {
	d := strings.TrimSpace(stepDetail)
	r := strings.TrimSpace(requirement)
	switch {
	case d != "" && r != "" && !strings.Contains(d, r):
		return truncateRunes(d+"；总体需求："+r, 1500)
	case d != "":
		return truncateRunes(d, 1500)
	default:
		return truncateRunes(r, 1500)
	}
}

func buildOCRExcludeCSV(globs []string) string {
	mandatory := []string{
		"**/.ocr/**",
		"**/.opencodereview/**",
		"**/.opencode/**",
		"**/.git/**",
		"**/.github/**",
	}
	all := append(mandatory, globs...)
	var cleaned []string
	for _, g := range dedupeStrings(all) {
		g = strings.TrimSpace(g)
		if g != "" && !strings.ContainsAny(g, ",\r\n\x00") {
			cleaned = append(cleaned, g)
		}
	}
	return strings.Join(cleaned, ",")
}

func parseOCROutput(raw []byte) (ocrOutputDocument, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ocrOutputDocument{}, nil
	}
	if trimmed[0] == '[' {
		var arr []OCRRawComment
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return ocrOutputDocument{}, err
		}
		return ocrOutputDocument{Comments: arr}, nil
	}
	var doc ocrOutputDocument
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return ocrOutputDocument{}, err
	}
	return doc, nil
}

func firstSentence(s string) string {
	s = strings.TrimSpace(s)
	for _, sep := range []string{"\n", "。", "；", ". ", "; "} {
		if idx := strings.Index(s, sep); idx > 0 {
			s = s[:idx]
		}
	}
	return strings.TrimSpace(s)
}

func countEligibleFiles(ctx context.Context, absRepo, targetPath string, excludeGlobs []string) int {
	scanDir := absRepo
	if tp, ok := normalizeTargetPath(targetPath); ok && tp != "" {
		cand := filepath.Join(absRepo, filepath.FromSlash(tp))
		if isPathWithinRoot(absRepo, cand) {
			if _, err := os.Stat(cand); err == nil {
				scanDir = cand
			}
		}
	}
	count := 0
	deadline := time.Now().Add(2 * time.Second)
	_ = filepath.WalkDir(scanDir, func(p string, d os.DirEntry, err error) error {
		if err != nil || ctx.Err() != nil || time.Now().After(deadline) || count >= 50000 {
			return filepath.SkipAll
		}
		rel, rErr := filepath.Rel(absRepo, p)
		if rErr != nil || rel == "." {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if d.IsDir() {
			if skippedWalkDirs[strings.ToLower(d.Name())] || strings.HasPrefix(d.Name(), ".") || IsIgnoredControlPath(relSlash) || matchAnyExcludeGlob(relSlash, excludeGlobs) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() && !IsIgnoredControlPath(relSlash) && IsAllowedSourceFile(relSlash) && !matchAnyExcludeGlob(relSlash, excludeGlobs) {
			count++
		}
		return nil
	})
	return count
}
