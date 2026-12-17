package handler

import (
	"archive/zip"
	"bytes"
	"context"
	crand "crypto/rand"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"linksec-ai/internal/audit"
	"linksec-ai/internal/codeaudit"
	"linksec-ai/internal/config"
	"linksec-ai/internal/database"
	"linksec-ai/internal/security"

	"github.com/gin-gonic/gin"
)

type fakeCAProjectAccess struct {
	projects map[string]bool
	grants   map[string]map[string]bool // userID -> projectID -> allowed
}

func (f *fakeCAProjectAccess) ProjectExists(projectID string) bool {
	return f.projects[projectID]
}

func (f *fakeCAProjectAccess) CanAccessProject(userID, scope, projectID string) bool {
	if scope == "" || scope == database.RBACScopeAll {
		return true
	}
	if f.grants == nil || f.grants[userID] == nil {
		return false
	}
	return f.grants[userID][projectID]
}

type recordedCAAudit struct {
	category string
	action   string
	resType  string
	resID    string
	actor    string
}

type fakeCAAuditor struct {
	mu    sync.Mutex
	calls []recordedCAAudit
}

func (a *fakeCAAuditor) RecordOK(c *gin.Context, category, action, message, resourceType, resourceID string, detail map[string]interface{}) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, recordedCAAudit{
		category: category,
		action:   action,
		resType:  resourceType,
		resID:    resourceID,
	})
}

func (a *fakeCAAuditor) RecordSystem(e audit.Entry) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, recordedCAAudit{
		category: e.Category,
		action:   e.Action,
		resType:  e.ResourceType,
		resID:    e.ResourceID,
		actor:    e.Actor,
	})
}

func (a *fakeCAAuditor) finishActors() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]string, 0, len(a.calls))
	for _, c := range a.calls {
		if c.action == "codeaudit_job_finish" {
			out = append(out, c.actor)
		}
	}
	return out
}

func (a *fakeCAAuditor) actions() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]string, 0, len(a.calls))
	for _, c := range a.calls {
		out = append(out, c.category+":"+c.action)
	}
	return out
}

type handlerBlockingEngine struct {
	name     string
	degraded bool
	block    bool
	findings []codeaudit.AuditFinding
}

func (e *handlerBlockingEngine) Name() string   { return e.name }
func (e *handlerBlockingEngine) Degraded() bool { return e.degraded }
func (e *handlerBlockingEngine) AuditStep(ctx context.Context, req codeaudit.StepAuditRequest) ([]codeaudit.AuditFinding, error) {
	if e.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return append([]codeaudit.AuditFinding(nil), e.findings...), nil
}

type caTestEnv struct {
	router      *gin.Engine
	svc         *codeaudit.Service
	handler     *CodeAuditHandler
	auditor     *fakeCAAuditor
	allowedRoot string
	repoDir     string
	sessionFn   func(r *http.Request) (security.Session, bool)
}

func setupCodeAuditHandlerTest(t *testing.T, eng codeaudit.Engine, maxPerProj int) *caTestEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)

	allowedRoot := t.TempDir()
	repoDir := filepath.Join(allowedRoot, "sample-repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{}
	cfg.Project.DefaultProjectID = "proj-default"
	cfg.CodeAudit.UploadMaxMB = 1 // handler 层上传体积上限 = 1MiB + 1MiB multipart 开销余量

	auditor := &fakeCAAuditor{}
	access := &fakeCAProjectAccess{
		projects: map[string]bool{
			"proj-1":       true,
			"proj-2":       true,
			"proj-default": true,
		},
		grants: map[string]map[string]bool{
			"u-assigned": {"proj-1": true},
			"u-own-a":    {"proj-1": true},
			"u-own-b":    {"proj-1": true},
		},
	}

	if maxPerProj <= 0 {
		maxPerProj = 3
	}
	var h *CodeAuditHandler
	svc := codeaudit.NewService(codeaudit.NewMemStore(), codeaudit.ServiceOptions{
		AllowedRoots:            []string{allowedRoot},
		UploadDir:               t.TempDir(),
		MaxConcurrentPerProject: maxPerProj,
		EngineOverride:          eng,
		OnJobFinish: func(job codeaudit.AuditJob) {
			if h != nil {
				h.RecordJobFinish(job)
			}
		},
	})
	t.Cleanup(func() {
		svc.Shutdown(context.Background())
	})

	h = NewCodeAuditHandler(svc, cfg, access, nil)
	h.auditor = auditor

	env := &caTestEnv{
		svc:         svc,
		handler:     h,
		auditor:     auditor,
		allowedRoot: allowedRoot,
		repoDir:     repoDir,
		sessionFn: func(r *http.Request) (security.Session, bool) {
			if r.Header.Get("X-Test-Anonymous") == "1" {
				return security.Session{}, false
			}
			uid := r.Header.Get("X-Test-UserID")
			if uid == "" {
				uid = "u-admin"
			}
			uname := r.Header.Get("X-Test-Username")
			if uname == "" {
				uname = "admin"
			}
			scope := r.Header.Get("X-Test-Scope")
			if scope == "" {
				scope = database.RBACScopeAll
			}
			return security.Session{
				UserID:   uid,
				Username: uname,
				Scope:    scope,
				Permissions: map[string]bool{
					"codeaudit:read":  true,
					"codeaudit:write": true,
				},
			}, true
		},
	}

	r := gin.New()
	r.Use(func(c *gin.Context) {
		if sess, ok := env.sessionFn(c.Request); ok {
			c.Set(security.ContextSessionKey, sess)
			c.Set(security.ContextUsernameKey, sess.Username)
			c.Set(security.ContextUserScopeKey, sess.Scope)
		}
		c.Next()
	})
	r.POST("/api/code-audit/plan", h.Plan)
	r.POST("/api/code-audit/jobs", h.CreateJob)
	r.GET("/api/code-audit/jobs", h.ListJobs)
	r.GET("/api/code-audit/jobs/:id", h.GetJob)
	r.POST("/api/code-audit/jobs/:id/cancel", h.CancelJob)
	r.POST("/api/code-audit/findings/:id/status", h.UpdateFindingStatus)
	r.POST("/api/code-audit/uploads", h.Upload)
	env.router = r
	return env
}

func makeTestZipMultipart(t *testing.T, projectID string) (*bytes.Buffer, string) {
	t.Helper()
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	fw, err := zw.Create("src/app.go")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte("package src\n"))
	// v1.3.1：附带非白名单文件（静默跳过，计入 skipped_count）
	fwSkip, _ := zw.Create(".gitignore")
	_, _ = fwSkip.Write([]byte("node_modules/\n"))
	fwLogo, _ := zw.Create("docs/logo.png")
	_, _ = fwLogo.Write([]byte("fakepng"))
	_ = zw.Close()

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if projectID != "" {
		_ = mw.WriteField("project_id", projectID)
	}
	part, err := mw.CreateFormFile("file", "repo.zip")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write(zbuf.Bytes())
	_ = mw.Close()
	return &body, mw.FormDataContentType()
}

func TestCodeAuditSevenEndpointsLifecycleAndAuditEvents(t *testing.T) {
	eng := &handlerBlockingEngine{
		name:     codeaudit.EngineOCR,
		degraded: false,
		findings: []codeaudit.AuditFinding{
			{File: "src/app.go", LineStart: 1, LineEnd: 1, Severity: codeaudit.SeverityHigh, Category: codeaudit.CategoryInjection, Title: "注入发现", Confidence: codeaudit.ConfidenceCertain},
		},
	}
	env := setupCodeAuditHandlerTest(t, eng, 3)

	// 1. POST /api/code-audit/uploads → 201 Created 且精确含契约 5 字段
	mpBody, mpCT := makeTestZipMultipart(t, "proj-1")
	wUp := httptest.NewRecorder()
	reqUp := httptest.NewRequest(http.MethodPost, "/api/code-audit/uploads", mpBody)
	reqUp.Header.Set("Content-Type", mpCT)
	env.router.ServeHTTP(wUp, reqUp)
	if wUp.Code != http.StatusCreated {
		t.Fatalf("POST /uploads status = %d, want 201: %s", wUp.Code, wUp.Body.String())
	}
	var upMap map[string]any
	if err := json.Unmarshal(wUp.Body.Bytes(), &upMap); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"upload_id", "project_id", "file_count", "extracted_bytes", "expires_at", "skipped_count"} {
		if _, ok := upMap[k]; !ok {
			t.Errorf("uploads 201 missing field %q: %v", k, upMap)
		}
	}
	if len(upMap) != 6 {
		t.Errorf("uploads 201 should contain exact 6 fields (v1.3.1 +skipped_count), got %d: %v", len(upMap), upMap)
	}
	if upMap["skipped_count"] != float64(2) {
		t.Errorf("uploads 201 skipped_count = %v, want 2 (.gitignore + docs/logo.png)", upMap["skipped_count"])
	}
	if upMap["file_count"] != float64(1) {
		t.Errorf("uploads 201 file_count = %v, want 1", upMap["file_count"])
	}
	uploadID, _ := upMap["upload_id"].(string)

	// 2. POST /api/code-audit/plan → 200 OK 且含 engine_hint:"ocr"
	planPayload, _ := json.Marshal(map[string]any{
		"project_id":  "proj-1",
		"requirement": "审计 SQL 注入",
		"repo":        map[string]any{"mode": "upload", "upload_id": uploadID},
	})
	wPlan := httptest.NewRecorder()
	reqPlan := httptest.NewRequest(http.MethodPost, "/api/code-audit/plan", bytes.NewReader(planPayload))
	reqPlan.Header.Set("Content-Type", "application/json")
	env.router.ServeHTTP(wPlan, reqPlan)
	if wPlan.Code != http.StatusOK {
		t.Fatalf("POST /plan status = %d, want 200: %s", wPlan.Code, wPlan.Body.String())
	}
	var planResp codeaudit.PlanResponse
	_ = json.Unmarshal(wPlan.Body.Bytes(), &planResp)
	if planResp.EngineHint != "ocr" || planResp.PlanID == "" {
		t.Fatalf("plan response mismatch: %+v", planResp)
	}

	// 3. POST /api/code-audit/jobs → 202 Accepted
	jobPayload, _ := json.Marshal(map[string]any{
		"project_id": "proj-1",
		"plan_id":    planResp.PlanID,
		"repo":       map[string]any{"mode": "upload", "upload_id": uploadID},
	})
	wJob := httptest.NewRecorder()
	reqJob := httptest.NewRequest(http.MethodPost, "/api/code-audit/jobs", bytes.NewReader(jobPayload))
	reqJob.Header.Set("Content-Type", "application/json")
	env.router.ServeHTTP(wJob, reqJob)
	if wJob.Code != http.StatusAccepted {
		t.Fatalf("POST /jobs status = %d, want 202: %s", wJob.Code, wJob.Body.String())
	}
	var createdJob codeaudit.AuditJob
	_ = json.Unmarshal(wJob.Body.Bytes(), &createdJob)

	// 等待异步作业完成
	var detailMap map[string]any
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		wDet := httptest.NewRecorder()
		reqDet := httptest.NewRequest(http.MethodGet, "/api/code-audit/jobs/"+createdJob.ID+"?include=findings,logs", nil)
		env.router.ServeHTTP(wDet, reqDet)
		if wDet.Code != http.StatusOK {
			t.Fatalf("GET /jobs/:id status = %d", wDet.Code)
		}
		_ = json.Unmarshal(wDet.Body.Bytes(), &detailMap)
		if detailMap["status"] == codeaudit.StatusCompleted {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if detailMap["status"] != codeaudit.StatusCompleted {
		t.Fatalf("job did not complete: %v", detailMap)
	}

	// v1.3.1 G1 要求①：作业日志必须携带剥离计数行
	logArr, _ := detailMap["logs"].([]any)
	hasSkipLog := false
	for _, l := range logArr {
		if s, ok := l.(string); ok && strings.Contains(s, "剥离跳过") && strings.Contains(s, "2 个") {
			hasSkipLog = true
		}
	}
	if !hasSkipLog {
		t.Errorf("job logs must carry skipped_count line (2 skipped), got %v", logArr)
	}

	// 4. GET /api/code-audit/jobs → 200 OK 且列表摘要不含 findings 与 logs
	wList := httptest.NewRecorder()
	reqList := httptest.NewRequest(http.MethodGet, "/api/code-audit/jobs?project_id=proj-1", nil)
	env.router.ServeHTTP(wList, reqList)
	if wList.Code != http.StatusOK {
		t.Fatalf("GET /jobs status = %d", wList.Code)
	}
	var listMap map[string]any
	_ = json.Unmarshal(wList.Body.Bytes(), &listMap)
	jobsArr, _ := listMap["jobs"].([]any)
	if len(jobsArr) != 1 {
		t.Fatalf("expected 1 job in list, got %v", listMap)
	}
	firstSummary, _ := jobsArr[0].(map[string]any)
	if _, hasF := firstSummary["findings"]; hasF {
		t.Error("list summary must omit findings")
	}
	if _, hasL := firstSummary["logs"]; hasL {
		t.Error("list summary must omit logs")
	}

	// 5. POST /api/code-audit/findings/:id/status → 200 OK
	findingsArr, _ := detailMap["findings"].([]any)
	if len(findingsArr) != 1 {
		t.Fatalf("expected 1 finding in detail, got %v", detailMap["findings"])
	}
	f0, _ := findingsArr[0].(map[string]any)
	fid, _ := f0["id"].(string)

	stPayload, _ := json.Marshal(map[string]any{"status": "confirmed", "note": "已复核"})
	wSt := httptest.NewRecorder()
	reqSt := httptest.NewRequest(http.MethodPost, "/api/code-audit/findings/"+fid+"/status", bytes.NewReader(stPayload))
	reqSt.Header.Set("Content-Type", "application/json")
	env.router.ServeHTTP(wSt, reqSt)
	if wSt.Code != http.StatusOK {
		t.Fatalf("POST /findings/:id/status = %d: %s", wSt.Code, wSt.Body.String())
	}

	// 6. 终态作业调用 POST /api/code-audit/jobs/:id/cancel → 409 Conflict
	wCancelDone := httptest.NewRecorder()
	reqCancelDone := httptest.NewRequest(http.MethodPost, "/api/code-audit/jobs/"+createdJob.ID+"/cancel", nil)
	env.router.ServeHTTP(wCancelDone, reqCancelDone)
	if wCancelDone.Code != http.StatusConflict {
		t.Fatalf("cancel completed job status = %d, want 409", wCancelDone.Code)
	}

	// 验证审计事件已记录 upload / job_start / job_finish / finding_status（稍作等待确保异步回调落定）
	time.Sleep(20 * time.Millisecond)
	recorded := env.auditor.actions()
	for _, want := range []string{
		"code-audit:codeaudit_upload",
		"code-audit:codeaudit_job_start",
		"code-audit:codeaudit_job_finish",
		"code-audit:codeaudit_finding_status",
	} {
		found := false
		for _, got := range recorded {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing audit event %q in %v", want, recorded)
		}
	}
}

func TestCodeAuditAttributionScopeIsolationRateLimitAndConflicts(t *testing.T) {
	blockEng := &handlerBlockingEngine{name: codeaudit.EngineOCR, block: true}
	env := setupCodeAuditHandlerTest(t, blockEng, 1)

	// 1. 缺失 project_id → 400 error_kind="project_required"
	wMissing := httptest.NewRecorder()
	reqMissing := httptest.NewRequest(http.MethodGet, "/api/code-audit/jobs", nil)
	env.router.ServeHTTP(wMissing, reqMissing)
	if wMissing.Code != http.StatusBadRequest {
		t.Fatalf("missing project_id status = %d, want 400", wMissing.Code)
	}
	var errBody map[string]any
	_ = json.Unmarshal(wMissing.Body.Bytes(), &errBody)
	if errBody["error_kind"] != "project_required" {
		t.Errorf("error_kind = %v, want project_required", errBody["error_kind"])
	}

	// 2. 不存在的 project_id → 400 error_kind="project_not_found"
	wNotFound := httptest.NewRecorder()
	reqNotFound := httptest.NewRequest(http.MethodGet, "/api/code-audit/jobs?project_id=proj-ghost", nil)
	env.router.ServeHTTP(wNotFound, reqNotFound)
	if wNotFound.Code != http.StatusBadRequest {
		t.Fatalf("nonexistent project_id status = %d, want 400", wNotFound.Code)
	}
	_ = json.Unmarshal(wNotFound.Body.Bytes(), &errBody)
	if errBody["error_kind"] != "project_not_found" {
		t.Errorf("error_kind = %v, want project_not_found", errBody["error_kind"])
	}

	// 3. 机器人无登录态回退 default_project_id 且 created_by == "anonymous"
	robotBody, _ := json.Marshal(map[string]any{
		"requirement": "机器人审计",
		"repo":        map[string]any{"mode": "server_path", "path": env.repoDir},
	})
	wRobot := httptest.NewRecorder()
	reqRobot := httptest.NewRequest(http.MethodPost, "/api/code-audit/jobs", bytes.NewReader(robotBody))
	reqRobot.Header.Set("Content-Type", "application/json")
	reqRobot.Header.Set("X-Test-Anonymous", "1")
	env.router.ServeHTTP(wRobot, reqRobot)
	if wRobot.Code != http.StatusAccepted {
		t.Fatalf("robot fallback CreateJob = %d, want 202: %s", wRobot.Code, wRobot.Body.String())
	}
	var robotJob codeaudit.AuditJob
	_ = json.Unmarshal(wRobot.Body.Bytes(), &robotJob)
	if robotJob.ProjectID != "proj-default" || robotJob.CreatedBy != "anonymous" {
		t.Errorf("robot job attribution mismatch: project=%q creator=%q", robotJob.ProjectID, robotJob.CreatedBy)
	}
	// 取消该机器人作业并校验 codeaudit_job_cancel 审计事件
	wCancelRobot := httptest.NewRecorder()
	reqCancelRobot := httptest.NewRequest(http.MethodPost, "/api/code-audit/jobs/"+robotJob.ID+"/cancel", nil)
	env.router.ServeHTTP(wCancelRobot, reqCancelRobot)
	if wCancelRobot.Code != http.StatusOK {
		t.Fatalf("cancel running job = %d, want 200", wCancelRobot.Code)
	}
	hasCancelAudit := false
	for _, act := range env.auditor.actions() {
		if act == "code-audit:codeaudit_job_cancel" {
			hasCancelAudit = true
		}
	}
	if !hasCancelAudit {
		t.Errorf("expected codeaudit_job_cancel audit event, got %v", env.auditor.actions())
	}

	// 4. assigned Scope 用户访问未授权项目 proj-2 → 403
	wAssignedDeny := httptest.NewRecorder()
	reqAssignedDeny := httptest.NewRequest(http.MethodGet, "/api/code-audit/jobs?project_id=proj-2", nil)
	reqAssignedDeny.Header.Set("X-Test-UserID", "u-assigned")
	reqAssignedDeny.Header.Set("X-Test-Username", "assigned_op")
	reqAssignedDeny.Header.Set("X-Test-Scope", database.RBACScopeAssigned)
	env.router.ServeHTTP(wAssignedDeny, reqAssignedDeny)
	if wAssignedDeny.Code != http.StatusForbidden {
		t.Fatalf("assigned scope unauthorized project status = %d, want 403", wAssignedDeny.Code)
	}

	// 5. own Scope 跨用户隔离 + 单项目并发冲突 409
	ownABody, _ := json.Marshal(map[string]any{
		"project_id":  "proj-1",
		"requirement": "用户A审计",
		"repo":        map[string]any{"mode": "server_path", "path": env.repoDir},
	})
	wOwnA := httptest.NewRecorder()
	reqOwnA := httptest.NewRequest(http.MethodPost, "/api/code-audit/jobs", bytes.NewReader(ownABody))
	reqOwnA.Header.Set("Content-Type", "application/json")
	reqOwnA.Header.Set("X-Test-UserID", "u-own-a")
	reqOwnA.Header.Set("X-Test-Username", "alice")
	reqOwnA.Header.Set("X-Test-Scope", database.RBACScopeOwn)
	env.router.ServeHTTP(wOwnA, reqOwnA)
	if wOwnA.Code != http.StatusAccepted {
		t.Fatalf("own user A CreateJob = %d: %s", wOwnA.Code, wOwnA.Body.String())
	}
	var jobA codeaudit.AuditJob
	_ = json.Unmarshal(wOwnA.Body.Bytes(), &jobA)

	// maxPerProj=1 时再次提交同项目作业 → 409 Conflict
	wCap409 := httptest.NewRecorder()
	reqCap409 := httptest.NewRequest(http.MethodPost, "/api/code-audit/jobs", bytes.NewReader(ownABody))
	reqCap409.Header.Set("Content-Type", "application/json")
	env.router.ServeHTTP(wCap409, reqCap409)
	if wCap409.Code != http.StatusConflict {
		t.Fatalf("concurrent limit status = %d, want 409", wCap409.Code)
	}

	// own 用户 B 访问或取消用户 A 的作业 → 403；列表查询仅见 0 条本人作业
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/code-audit/jobs/" + jobA.ID},
		{http.MethodPost, "/api/code-audit/jobs/" + jobA.ID + "/cancel"},
	} {
		wB := httptest.NewRecorder()
		reqB := httptest.NewRequest(tc.method, tc.path, nil)
		reqB.Header.Set("X-Test-UserID", "u-own-b")
		reqB.Header.Set("X-Test-Username", "bob")
		reqB.Header.Set("X-Test-Scope", database.RBACScopeOwn)
		env.router.ServeHTTP(wB, reqB)
		if wB.Code != http.StatusForbidden {
			t.Errorf("own user B %s %s = %d, want 403", tc.method, tc.path, wB.Code)
		}
	}
	wListB := httptest.NewRecorder()
	reqListB := httptest.NewRequest(http.MethodGet, "/api/code-audit/jobs?project_id=proj-1", nil)
	reqListB.Header.Set("X-Test-UserID", "u-own-b")
	reqListB.Header.Set("X-Test-Username", "bob")
	reqListB.Header.Set("X-Test-Scope", database.RBACScopeOwn)
	env.router.ServeHTTP(wListB, reqListB)
	var listB map[string]any
	_ = json.Unmarshal(wListB.Body.Bytes(), &listB)
	if listB["total"] != float64(0) {
		t.Errorf("own user B list should only see own jobs (0), got %v", listB)
	}

	// 6. POST /api/code-audit/plan 单用户每分钟 <= 5 次限频，第 6 次返 429 且不影响另一用户
	planBody, _ := json.Marshal(map[string]any{
		"project_id":  "proj-1",
		"requirement": "限频测试",
		"repo":        map[string]any{"mode": "server_path", "path": env.repoDir},
	})
	for i := 1; i <= 5; i++ {
		wP := httptest.NewRecorder()
		reqP := httptest.NewRequest(http.MethodPost, "/api/code-audit/plan", bytes.NewReader(planBody))
		reqP.Header.Set("Content-Type", "application/json")
		reqP.Header.Set("X-Test-UserID", "u-ratelimit-1")
		env.router.ServeHTTP(wP, reqP)
		if wP.Code != http.StatusOK {
			t.Fatalf("plan call #%d status = %d, want 200", i, wP.Code)
		}
	}
	wP6 := httptest.NewRecorder()
	reqP6 := httptest.NewRequest(http.MethodPost, "/api/code-audit/plan", bytes.NewReader(planBody))
	reqP6.Header.Set("Content-Type", "application/json")
	reqP6.Header.Set("X-Test-UserID", "u-ratelimit-1")
	env.router.ServeHTTP(wP6, reqP6)
	if wP6.Code != http.StatusTooManyRequests {
		t.Fatalf("6th plan call status = %d, want 429: %s", wP6.Code, wP6.Body.String())
	}
	wPOther := httptest.NewRecorder()
	reqPOther := httptest.NewRequest(http.MethodPost, "/api/code-audit/plan", bytes.NewReader(planBody))
	reqPOther.Header.Set("Content-Type", "application/json")
	reqPOther.Header.Set("X-Test-UserID", "u-ratelimit-2")
	env.router.ServeHTTP(wPOther, reqPOther)
	if wPOther.Code != http.StatusOK {
		t.Fatalf("other user plan call status = %d, want 200", wPOther.Code)
	}

	// 7. 单项目上传暂存包配额上限 5 个，第 6 个返 409 Conflict
	for i := 1; i <= 5; i++ {
		b, ct := makeTestZipMultipart(t, "proj-2")
		wU := httptest.NewRecorder()
		reqU := httptest.NewRequest(http.MethodPost, "/api/code-audit/uploads", b)
		reqU.Header.Set("Content-Type", ct)
		env.router.ServeHTTP(wU, reqU)
		if wU.Code != http.StatusCreated {
			t.Fatalf("upload #%d = %d, want 201", i, wU.Code)
		}
	}
	b6, ct6 := makeTestZipMultipart(t, "proj-2")
	wU6 := httptest.NewRecorder()
	reqU6 := httptest.NewRequest(http.MethodPost, "/api/code-audit/uploads", b6)
	reqU6.Header.Set("Content-Type", ct6)
	env.router.ServeHTTP(wU6, reqU6)
	if wU6.Code != http.StatusConflict {
		t.Fatalf("6th upload status = %d, want 409: %s", wU6.Code, wU6.Body.String())
	}
}

func TestCodeAuditUploadRejectsOversizedBodyBeforeSpooling(t *testing.T) {
	eng := &handlerBlockingEngine{name: codeaudit.EngineOCR}
	env := setupCodeAuditHandlerTest(t, eng, 3)

	// 构造不可压缩的 ~5MiB zip（setup 已设 UploadMaxMB=1，handler 上限 2MiB）：
	// 修复前 gin 会把整个请求体全量落盘临时目录后才在服务层拒绝（磁盘耗尽 DoS）。
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	fw, err := zw.Create("src/big.bin")
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 256*1024)
	if _, err := crand.Read(chunk); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if _, err := fw.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("project_id", "proj-1")
	part, err := mw.CreateFormFile("file", "big.zip")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(zbuf.Bytes()); err != nil {
		t.Fatal(err)
	}
	_ = mw.Close()

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/code-audit/uploads", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	env.router.ServeHTTP(w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized upload status = %d, want 413: %s", w.Code, w.Body.String())
	}
}

func TestCodeAuditJobFinishAuditAttributedToCreator(t *testing.T) {
	eng := &handlerBlockingEngine{
		name:     codeaudit.EngineLLM,
		degraded: true,
		findings: []codeaudit.AuditFinding{
			{File: "src/app.go", LineStart: 1, LineEnd: 1, Severity: codeaudit.SeverityMedium, Category: codeaudit.CategoryXSS, Title: "反射型 XSS", Confidence: codeaudit.ConfidenceLikely},
		},
	}
	env := setupCodeAuditHandlerTest(t, eng, 3)

	// alice（own Scope）创建作业并等待完成：job_finish 审计 actor 必须是 alice 而非默认 admin
	payload, _ := json.Marshal(map[string]any{
		"project_id":  "proj-1",
		"requirement": "alice 的审计",
		"repo":        map[string]any{"mode": "server_path", "path": env.repoDir},
	})
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/code-audit/jobs", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-UserID", "u-own-a")
	req.Header.Set("X-Test-Username", "alice")
	req.Header.Set("X-Test-Scope", database.RBACScopeOwn)
	env.router.ServeHTTP(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("alice CreateJob = %d: %s", w.Code, w.Body.String())
	}
	var job codeaudit.AuditJob
	_ = json.Unmarshal(w.Body.Bytes(), &job)

	deadline := time.Now().Add(2 * time.Second)
	completed := false
	for time.Now().Before(deadline) {
		wd := httptest.NewRecorder()
		reqd := httptest.NewRequest(http.MethodGet, "/api/code-audit/jobs/"+job.ID, nil)
		env.router.ServeHTTP(wd, reqd)
		var dm map[string]any
		_ = json.Unmarshal(wd.Body.Bytes(), &dm)
		if dm["status"] == codeaudit.StatusCompleted {
			completed = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !completed {
		t.Fatalf("alice job did not complete: id=%s", job.ID)
	}
	time.Sleep(30 * time.Millisecond) // 等待 OnJobFinish 异步回调落定

	actors := env.auditor.finishActors()
	if len(actors) == 0 {
		t.Fatalf("no codeaudit_job_finish audit event recorded, calls=%v", env.auditor.actions())
	}
	for _, actor := range actors {
		if actor != "alice" {
			t.Errorf("job_finish audit actor = %q, want %q (job creator, not default admin)", actor, "alice")
		}
	}
}
