package codeaudit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"linksec-ai/internal/tokenmeter"
)

// TestOCRHelperProcess 模拟外部 ocr CLI 子进程（由 Go TestHelperProcess 模式拉起，无需宿主机安装真实 ocr）。
func TestOCRHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_OCR_HELPER_PROCESS") != "1" {
		return
	}
	args := os.Args
	sep := -1
	for i, a := range args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep < 0 || sep+1 >= len(args) {
		fmt.Fprintln(os.Stderr, "missing -- separator in helper process")
		os.Exit(2)
	}
	ocrArgs := args[sep+1:]

	// 1. 密钥零泄露校验：父进程设置的敏感环境变量绝对不得穿透进子进程
	if leak := os.Getenv("HOST_SECRET_CANARY"); leak != "" {
		fmt.Fprintf(os.Stderr, "SECURITY LEAK: HOST_SECRET_CANARY=%q leaked into ocr subprocess!\n", leak)
		os.Exit(3)
	}
	// 2. HOME / USERPROFILE 必须被隔离到沙箱私有目录，且预置了 .opencodereview/config.json
	home := os.Getenv("HOME")
	if home == "" {
		fmt.Fprintln(os.Stderr, "HOME is empty in ocr subprocess")
		os.Exit(4)
	}
	if _, err := os.Stat(home + "/.opencodereview/config.json"); err != nil {
		fmt.Fprintf(os.Stderr, "missing sandboxed .opencodereview/config.json: %v\n", err)
		os.Exit(5)
	}
	// 3. config.json 必须是 v1.3.2 providers 段格式（providers.openai.url / api_key 非空）
	cfgRaw, err := os.ReadFile(home + "/.opencodereview/config.json")
	if err != nil {
		fmt.Fprintf(os.Stderr, "read .opencodereview/config.json failed: %v\n", err)
		os.Exit(5)
	}
	var cfg struct {
		Provider  string `json:"provider"`
		Providers map[string]struct {
			URL    string `json:"url"`
			APIKey string `json:"api_key"`
		} `json:"providers"`
	}
	if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
		fmt.Fprintf(os.Stderr, "parse .opencodereview/config.json failed: %v\n", err)
		os.Exit(5)
	}
	gatewayURL := strings.TrimRight(os.Getenv("OPENAI_BASE_URL"), "/")
	if cfg.Provider != "openai" || cfg.Providers["openai"].URL != gatewayURL || cfg.Providers["openai"].APIKey == "" {
		fmt.Fprintf(os.Stderr, "config.json must use providers map (provider=%q url=%q want_url=%q api_key_set=%v)\n",
			cfg.Provider, cfg.Providers["openai"].URL, gatewayURL, cfg.Providers["openai"].APIKey != "")
		os.Exit(5)
	}

	var outPath, bg string
	for i := 0; i < len(ocrArgs); i++ {
		switch ocrArgs[i] {
		case "--output":
			if i+1 < len(ocrArgs) {
				outPath = ocrArgs[i+1]
				i++
			}
		case "--background":
			if i+1 < len(ocrArgs) {
				bg = ocrArgs[i+1]
				i++
			}
		}
	}
	if outPath == "" {
		fmt.Fprintln(os.Stderr, "missing --output flag")
		os.Exit(6)
	}

	// 模式分支：取消强杀测试
	if strings.Contains(bg, "MODE_HANG_FOREVER") {
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}

	baseURL := strings.TrimRight(os.Getenv("OPENAI_BASE_URL"), "/")
	jobToken := os.Getenv("OPENAI_API_KEY")
	if baseURL == "" || !strings.HasPrefix(jobToken, "ca-tok-") {
		fmt.Fprintf(os.Stderr, "invalid OPENAI_BASE_URL=%q or OPENAI_API_KEY=%q\n", baseURL, jobToken)
		os.Exit(7)
	}

	// 模式分支：上游 500 错误测试
	if strings.Contains(bg, "MODE_UPSTREAM_500") {
		reqBody := `{"model":"ocr-sub","messages":[{"role":"user","content":"ping"}]}`
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/chat/completions", strings.NewReader(reqBody))
		req.Header.Set("Authorization", "Bearer "+jobToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "http call failed: %v\n", err)
			os.Exit(8)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusInternalServerError {
			fmt.Fprintf(os.Stderr, "expected 500 from proxy, got %d\n", resp.StatusCode)
			os.Exit(9)
		}
		// 把捕获到的 token 写入临时输出供父测试断言吊销后 401
		_ = os.WriteFile(outPath, []byte(fmt.Sprintf(`{"comments":[{"path":"token_probe.go","startLine":1,"severity":"info","category":"config","content":%q}]}`, jobToken)), 0o600)
		os.Exit(0)
	}

	// 默认模式：连续发起 1 次非流式 JSON 请求（ReAct）+ 1 次 SSE 流式请求（Reflector）
	// 请求 1：非流式 JSON
	nonStreamBody := `{"model":"glm-4.6","stream":false,"messages":[{"role":"user","content":"react turn 1"}]}`
	req1, _ := http.NewRequest(http.MethodPost, baseURL+"/chat/completions", strings.NewReader(nonStreamBody))
	req1.Header.Set("Authorization", "Bearer "+jobToken)
	req1.Header.Set("Content-Type", "application/json")
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil || resp1.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "non-stream call failed: status=%v err=%v\n", statusOf(resp1), err)
		os.Exit(10)
	}
	_, _ = io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()

	// 请求 2：SSE 流式（刻意不带 stream_options，验证回环网关自动补 include_usage:true）
	streamBody := `{"model":"glm-4.6","stream":true,"messages":[{"role":"user","content":"reflector turn 2"}]}`
	req2, _ := http.NewRequest(http.MethodPost, baseURL+"/chat/completions", strings.NewReader(streamBody))
	req2.Header.Set("Authorization", "Bearer "+jobToken)
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil || resp2.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "stream call failed: status=%v err=%v\n", statusOf(resp2), err)
		os.Exit(11)
	}
	sc := bufio.NewScanner(resp2.Body)
	chunks := 0
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "data:") {
			chunks++
		}
	}
	_ = resp2.Body.Close()
	if chunks < 2 {
		fmt.Fprintf(os.Stderr, "expected streamed SSE data lines, got %d\n", chunks)
		os.Exit(12)
	}

	// 写出 ocr scan --format json 标准结果文件（含 2 条 comments，其中中文 "SQL 注入" 需归一为 injection，超 20 行代码需截断）
	var twentyFiveLines strings.Builder
	for i := 1; i <= 25; i++ {
		fmt.Fprintf(&twentyFiveLines, "line %02d: query := \"SELECT * FROM t WHERE id=\" + id\n", i)
	}
	outDoc := map[string]any{
		"comments": []map[string]any{
			{
				"path":           "./src/dao/user_dao.go",
				"startLine":      42,
				"endLine":        45,
				"severity":       "[CRITICAL]",
				"category":       "SQL 注入",
				"content":        "动态拼接用户输入到 SQL 查询语句。攻击者可构造闭合引号窃取全表数据。",
				"existingCode":   twentyFiveLines.String(),
				"suggestionCode": "使用参数化占位符 db.Query(\"SELECT * FROM t WHERE id = ?\", id)",
				"ruleId":         "go-sql-concat",
			},
			{
				"path":           "src/api/order.go",
				"startLine":      88,
				"endLine":        80, // < startLine，应自动修正为 88
				"severity":       "HIGH",
				"category":       "越权访问",
				"title":          "订单查询接口缺少属主校验",
				"content":        "未核对当前会话用户与订单 user_id，存在水平越权风险。",
				"existingCode":   "order := db.FindOrder(id)",
				"suggestionCode": "校验 order.UserID == currentUserID",
			},
		},
	}
	rawJSON, _ := json.Marshal(outDoc)
	if err := os.WriteFile(outPath, rawJSON, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write output json: %v\n", err)
		os.Exit(13)
	}
	os.Exit(0)
}

func statusOf(r *http.Response) int {
	if r == nil {
		return 0
	}
	return r.StatusCode
}

func newHelperOCREngine(proxy *LoopbackMeteringGateway, resolver UpstreamConfigResolver) *OCREngine {
	eng := NewOCREngine(os.Args[0], proxy, resolver)
	eng.helperPrefixArgs = []string{"-test.run=^TestOCRHelperProcess$", "--"}
	eng.helperExtraEnv = []string{"GO_WANT_OCR_HELPER_PROCESS=1"}
	return eng
}

func TestOCREngineDualModeMeteringAndEnvIsolation(t *testing.T) {
	t.Setenv("HOST_SECRET_CANARY", "top-secret-host-credential-must-not-leak")

	const upstreamRealKey = "sk-real-upstream-key-never-exposed-to-child"
	var sawIncludeUsage atomic.Bool
	var mu sync.Mutex
	var authHeaders []string

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		mu.Unlock()

		bodyBytes, _ := io.ReadAll(r.Body)
		var payload map[string]any
		_ = json.Unmarshal(bodyBytes, &payload)
		isStream, _ := payload["stream"].(bool)

		if isStream {
			if so, ok := payload["stream_options"].(map[string]any); ok {
				if inc, _ := so["include_usage"].(bool); inc {
					sawIncludeUsage.Store(true)
				}
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			fmt.Fprint(w, "data: {\"id\":\"1\",\"model\":\"glm-4.6\",\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n")
			if fl != nil {
				fl.Flush()
			}
			fmt.Fprint(w, "data: {\"id\":\"1\",\"model\":\"glm-4.6\",\"choices\":[],\"usage\":{\"prompt_tokens\":300,\"completion_tokens\":50,\"total_tokens\":350}}\n\n")
			fmt.Fprint(w, "data: [DONE]\n\n")
			if fl != nil {
				fl.Flush()
			}
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{"id":"0","model":"glm-4.6","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":200,"completion_tokens":40,"total_tokens":240}}`)
	}))
	defer upstream.Close()

	resolver := func() (string, string, string, bool) {
		return upstream.URL + "/v1", upstreamRealKey, "glm-4.6", true
	}
	sink := &entrySink{}
	gw, err := NewLoopbackMeteringGateway(resolver, sink.record)
	if err != nil {
		t.Fatalf("NewLoopbackMeteringGateway: %v", err)
	}
	defer gw.Close()

	if !strings.HasPrefix(gw.BaseURL(), "http://127.0.0.1:") {
		t.Fatalf("gateway must bind strictly to 127.0.0.1, got %q", gw.BaseURL())
	}

	repo := mkRepo(t, map[string]string{
		"src/dao/user_dao.go": "package dao\n",
		"src/api/order.go":    "package api\n",
	})
	eng := newHelperOCREngine(gw, resolver)
	if eng.Name() != EngineOCR || eng.Degraded() {
		t.Fatalf("OCREngine labels = %q/%v, want ocr/false", eng.Name(), eng.Degraded())
	}

	var totalTokensCallback int
	findings, err := eng.AuditStep(context.Background(), StepAuditRequest{
		JobID:        "ca-100-abcd",
		ProjectID:    "proj-ocr",
		Actor:        "auditor1",
		Requirement:  "审计 SQL 注入与越权访问",
		RepoRoot:     repo,
		Step:         AuditStep{ID: "s2", Action: ActionLLMReview, TargetPath: "src", Detail: "审查持久层与订单接口"},
		ExcludeGlobs: []string{"**/test/**"},
		OnTokensUsed: func(delta int) { totalTokensCallback += delta },
	})
	if err != nil {
		t.Fatalf("OCREngine.AuditStep failed: %v", err)
	}

	// 验证网关在 SSE 请求中自动注入了 stream_options.include_usage=true，且替换为真实上游 API Key
	if !sawIncludeUsage.Load() {
		t.Error("回环网关未自动向 stream:true 请求注入 stream_options.include_usage=true")
	}
	mu.Lock()
	gotAuth := append([]string(nil), authHeaders...)
	mu.Unlock()
	if len(gotAuth) != 2 || gotAuth[0] != "Bearer "+upstreamRealKey || gotAuth[1] != "Bearer "+upstreamRealKey {
		t.Errorf("上游收到的 Authorization 头不正确: %v", gotAuth)
	}

	// 验证精确记账 2 笔（240 + 350 = 590 tokens），全部归属 kind=code_audit
	entries := sink.all()
	if len(entries) != 2 {
		t.Fatalf("expected 2 metered entries (1 JSON + 1 SSE), got %d: %+v", len(entries), entries)
	}
	if entries[0].Kind != tokenmeter.KindCodeAudit || entries[0].RunID != "codeaudit:ca-100-abcd" || entries[0].Usage.TotalTokens != 240 {
		t.Errorf("entry[0] mismatch: %+v", entries[0])
	}
	if entries[1].Kind != tokenmeter.KindCodeAudit || entries[1].RunID != "codeaudit:ca-100-abcd" || entries[1].Usage.TotalTokens != 350 {
		t.Errorf("entry[1] mismatch: %+v", entries[1])
	}
	if totalTokensCallback != 590 {
		t.Errorf("OnTokensUsed = %d, want 590", totalTokensCallback)
	}

	// 验证 2 条 AuditFinding 标准化归一（契约 v1.3 §8.1）
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d: %+v", len(findings), findings)
	}
	f0, f1 := findings[0], findings[1]
	if f0.File != "src/dao/user_dao.go" || f0.Severity != SeverityCritical || f0.Category != CategoryInjection || f0.Confidence != ConfidenceCertain {
		t.Errorf("f0 normalization mismatch: %+v", f0)
	}
	if lines := strings.Split(f0.Snippet, "\n"); len(lines) > MaxSnippetLines {
		t.Errorf("f0 snippet lines = %d, want <= %d", len(lines), MaxSnippetLines)
	}
	if f1.File != "src/api/order.go" || f1.LineEnd != 88 || f1.Severity != SeverityHigh || f1.Category != CategoryAuthz || f1.Confidence != ConfidenceLikely {
		t.Errorf("f1 normalization mismatch: %+v", f1)
	}
}

func TestOCRProxyUpstreamFailureNoMeteringAndTokenRevoked(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, `{"error":"upstream overloaded"}`)
	}))
	defer upstream.Close()

	resolver := func() (string, string, string, bool) {
		return upstream.URL + "/v1", "sk-real", "glm-4.6", true
	}
	sink := &entrySink{}
	gw, err := NewLoopbackMeteringGateway(resolver, sink.record)
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()

	repo := mkRepo(t, map[string]string{"token_probe.go": "package p\n"})
	eng := newHelperOCREngine(gw, resolver)
	findings, err := eng.AuditStep(context.Background(), StepAuditRequest{
		JobID:       "ca-101-abcd",
		ProjectID:   "proj-ocr",
		Requirement: "MODE_UPSTREAM_500",
		RepoRoot:    repo,
		Step:        AuditStep{ID: "s1", Action: ActionLLMReview, Detail: "MODE_UPSTREAM_500"},
	})
	if err != nil {
		t.Fatalf("AuditStep: %v", err)
	}
	if len(sink.all()) != 0 {
		t.Fatalf("上游 500 失败调用严禁记账，got %d", len(sink.all()))
	}
	if len(findings) != 1 || !strings.HasPrefix(findings[0].Description, "ca-tok-") {
		t.Fatalf("probe finding missing job token: %+v", findings)
	}
	revokedToken := findings[0].Description

	// AuditStep 返回后，短期令牌必须已被 defer revoke() 立即吊销，再次请求必须 401
	req, _ := http.NewRequest(http.MethodPost, gw.BaseURL()+"/v1/chat/completions", bytes.NewBufferString(`{"messages":[]}`))
	req.Header.Set("Authorization", "Bearer "+revokedToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post-revoke request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked job token returned status %d, want 401 Unauthorized", resp.StatusCode)
	}
}

func TestOCREngineContextCancelKillsSubprocessPromptly(t *testing.T) {
	resolver := func() (string, string, string, bool) {
		return "http://127.0.0.1:9/v1", "sk-x", "glm-4.6", true
	}
	gw, err := NewLoopbackMeteringGateway(resolver, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()

	repo := mkRepo(t, map[string]string{"main.go": "package main\n"})
	eng := newHelperOCREngine(gw, resolver)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(120 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	_, runErr := eng.AuditStep(ctx, StepAuditRequest{
		JobID:       "ca-102-abcd",
		ProjectID:   "proj-ocr",
		Requirement: "MODE_HANG_FOREVER",
		RepoRoot:    repo,
		Step:        AuditStep{ID: "s1", Action: ActionLLMReview, Detail: "MODE_HANG_FOREVER"},
	})
	elapsed := time.Since(start)
	if runErr == nil {
		t.Fatal("cancelled AuditStep must return error")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("AuditStep took %v after cancel, want prompt termination (< 2s)", elapsed)
	}
}
