package codeaudit

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeBlackboard struct {
	mu         sync.Mutex
	upserted   []BlackboardFact
	deprecated []string
}

func (b *fakeBlackboard) UpsertFindingFact(f BlackboardFact) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.upserted = append(b.upserted, f)
	return nil
}

func (b *fakeBlackboard) DeprecateFindingFact(projectID, factKey string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.deprecated = append(b.deprecated, projectID+":"+factKey)
	return nil
}

type stubEngine struct {
	name     string
	degraded bool
	findings []AuditFinding
	block    bool
	panicNow bool
	started  chan struct{}
}

func (e *stubEngine) Name() string   { return e.name }
func (e *stubEngine) Degraded() bool { return e.degraded }
func (e *stubEngine) AuditStep(ctx context.Context, req StepAuditRequest) ([]AuditFinding, error) {
	if e.started != nil {
		select {
		case e.started <- struct{}{}:
		default:
		}
	}
	if e.panicNow {
		panic("boom inside engine")
	}
	if e.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if req.OnFilesScanned != nil {
		req.OnFilesScanned(2)
	}
	out := make([]AuditFinding, len(e.findings))
	copy(out, e.findings)
	for i := range out {
		out[i].JobID = req.JobID
		out[i].StepID = req.Step.ID
	}
	return out, nil
}

func waitJobTerminal(t *testing.T, svc *Service, jobID string) AuditJobDetail {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		d, err := svc.GetJob(jobID, true, true, 100)
		if err != nil {
			t.Fatalf("GetJob(%s): %v", jobID, err)
		}
		if IsTerminalStatus(d.Status) {
			return d
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("job %s did not reach terminal status within 3s", jobID)
	return AuditJobDetail{}
}

func TestServiceThreeTierEngineResolutionAndSemgrepDegradation(t *testing.T) {
	allowedRoot := t.TempDir()
	repo := filepath.Join(allowedRoot, "app")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	fakeOCRBin := filepath.Join(t.TempDir(), "ocr.exe")
	if err := os.WriteFile(fakeOCRBin, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeOCREng := &stubEngine{
		name:     EngineOCR,
		degraded: false,
		findings: []AuditFinding{{File: "main.go", LineStart: 1, LineEnd: 1, Severity: SeverityHigh, Category: CategoryInjection, Title: "SQL 注入", Confidence: ConfidenceCertain}},
	}

	// 1. Tier 1: 有 ocr + 有 AI → engine="ocr", degraded=false
	st1 := NewMemStore()
	svc1 := NewService(st1, ServiceOptions{
		AllowedRoots:     []string{allowedRoot},
		OCRBin:           fakeOCRBin,
		Completer:        &fakeCompleter{available: true},
		OCREngineFactory: func(bin string) Engine { return fakeOCREng },
	})
	defer svc1.Shutdown(context.Background())

	eng1, warn1 := svc1.ResolveActiveEngine()
	if eng1.Name() != EngineOCR || eng1.Degraded() || len(warn1) != 0 {
		t.Fatalf("Tier 1 mismatch: engine=%s degraded=%v warnings=%v", eng1.Name(), eng1.Degraded(), warn1)
	}

	// 计划含未安装 semgrep 配方时，即使走 ocr 也必须诚实标注 job.Degraded == true
	jobSemgrep, err := svc1.CreateJob(context.Background(), CreateJobInput{
		ProjectID:   "p1",
		CreatedBy:   "alice",
		Requirement: "扫描 SQL 注入",
		Repo:        RepoRef{Mode: RepoModeServerPath, Path: repo},
		PlanOverride: &AuditPlan{
			Summary: "混合扫描",
			Tools:   []string{"ocr", "semgrep"},
			Steps:   []AuditStep{{ID: "s1", Action: ActionSAST, Tool: "semgrep", Detail: "SAST 扫描"}},
		},
	})
	if err != nil {
		t.Fatalf("CreateJob with semgrep plan: %v", err)
	}
	finSemgrep := waitJobTerminal(t, svc1, jobSemgrep.ID)
	if finSemgrep.Status != StatusCompleted || finSemgrep.Engine != EngineOCR || !finSemgrep.Degraded {
		t.Fatalf("semgrep missing recipe must mark job Degraded=true even on ocr: %+v", finSemgrep.AuditJob)
	}

	// 纯 ocr 计划 → job.Degraded == false
	jobCleanOCR, err := svc1.CreateJob(context.Background(), CreateJobInput{
		ProjectID:   "p1",
		CreatedBy:   "alice",
		Requirement: "扫描 SQL 注入",
		Repo:        RepoRef{Mode: RepoModeServerPath, Path: repo},
		PlanOverride: &AuditPlan{
			Summary: "纯 OCR",
			Tools:   []string{"ocr"},
			Steps:   []AuditStep{{ID: "s1", Action: ActionLLMReview, Tool: "ocr", Detail: "审查"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	finCleanOCR := waitJobTerminal(t, svc1, jobCleanOCR.ID)
	if finCleanOCR.Status != StatusCompleted || finCleanOCR.Engine != EngineOCR || finCleanOCR.Degraded {
		t.Fatalf("clean ocr plan must have Engine=ocr, Degraded=false: %+v", finCleanOCR.AuditJob)
	}

	// 2. Tier 2: 无 ocr + 有 AI → engine="llm", degraded=true
	svc2 := NewService(NewMemStore(), ServiceOptions{
		AllowedRoots: []string{allowedRoot},
		OCRBin:       filepath.Join(t.TempDir(), "missing-ocr"),
		Completer:    &fakeCompleter{available: true},
	})
	defer svc2.Shutdown(context.Background())
	eng2, warn2 := svc2.ResolveActiveEngine()
	if eng2.Name() != EngineLLM || !eng2.Degraded() || len(warn2) == 0 {
		t.Fatalf("Tier 2 mismatch: engine=%s degraded=%v warnings=%v", eng2.Name(), eng2.Degraded(), warn2)
	}

	// 3. Tier 3: 无可用 AI 通道 → engine="demo", degraded=true
	svc3 := NewService(NewMemStore(), ServiceOptions{
		AllowedRoots: []string{allowedRoot},
		OCRBin:       fakeOCRBin,
		Completer:    &fakeCompleter{available: false},
	})
	defer svc3.Shutdown(context.Background())
	eng3, warn3 := svc3.ResolveActiveEngine()
	if eng3.Name() != EngineDemo || !eng3.Degraded() || len(warn3) == 0 {
		t.Fatalf("Tier 3 mismatch: engine=%s degraded=%v warnings=%v", eng3.Name(), eng3.Degraded(), warn3)
	}
}

func TestServiceProjectConcurrencyCapCancelPanicAndSeverityFloor(t *testing.T) {
	allowedRoot := t.TempDir()
	repo := filepath.Join(allowedRoot, "svc")
	_ = os.MkdirAll(repo, 0o755)
	_ = os.WriteFile(filepath.Join(repo, "a.go"), []byte("package a\n"), 0o644)

	// 1. 单项目并发上限 3，第 4 个返 ErrProjectConcurrencyLimit，且 CancelJob 立即收敛为 cancelled
	blockEng := &stubEngine{name: EngineOCR, block: true, started: make(chan struct{}, 4)}
	svc := NewService(NewMemStore(), ServiceOptions{
		AllowedRoots:            []string{allowedRoot},
		MaxConcurrentPerProject: 3,
		MaxGlobalConcurrent:     6,
		EngineOverride:          blockEng,
	})
	defer svc.Shutdown(context.Background())

	var createdIDs []string
	for i := 0; i < 3; i++ {
		j, err := svc.CreateJob(context.Background(), CreateJobInput{
			ProjectID:   "p-cap",
			CreatedBy:   "alice",
			Requirement: "并发测试",
			Repo:        RepoRef{Mode: RepoModeServerPath, Path: repo},
		})
		if err != nil {
			t.Fatalf("CreateJob #%d failed: %v", i+1, err)
		}
		createdIDs = append(createdIDs, j.ID)
	}
	if _, err := svc.CreateJob(context.Background(), CreateJobInput{
		ProjectID:   "p-cap",
		CreatedBy:   "alice",
		Requirement: "超出项目并发上限",
		Repo:        RepoRef{Mode: RepoModeServerPath, Path: repo},
	}); !errors.Is(err, ErrProjectConcurrencyLimit) {
		t.Fatalf("4th concurrent job in same project err = %v, want ErrProjectConcurrencyLimit", err)
	}

	// 另一项目不受 p-cap 影响
	otherProjJob, err := svc.CreateJob(context.Background(), CreateJobInput{
		ProjectID:   "p-other",
		CreatedBy:   "bob",
		Requirement: "跨项目隔离",
		Repo:        RepoRef{Mode: RepoModeServerPath, Path: repo},
	})
	if err != nil {
		t.Fatalf("other project CreateJob failed: %v", err)
	}

	// 取消第一个作业 → status == "cancelled"，终态再取消返 ErrJobAlreadyTerminal
	cancelled, err := svc.CancelJob(createdIDs[0])
	if err != nil || cancelled.Status != StatusCancelled || cancelled.Error != "" {
		t.Fatalf("CancelJob result = %+v, err = %v", cancelled, err)
	}
	if _, err := svc.CancelJob(createdIDs[0]); !errors.Is(err, ErrJobAlreadyTerminal) {
		t.Fatalf("second CancelJob err = %v, want ErrJobAlreadyTerminal", err)
	}
	_, _ = svc.CancelJob(otherProjJob.ID)

	// 2. 引擎 panic recover → status == "failed" 且不崩溃进程
	svcPanic := NewService(NewMemStore(), ServiceOptions{
		AllowedRoots:   []string{allowedRoot},
		EngineOverride: &stubEngine{name: EngineOCR, panicNow: true},
	})
	defer svcPanic.Shutdown(context.Background())
	pJob, err := svcPanic.CreateJob(context.Background(), CreateJobInput{
		ProjectID:   "p1",
		CreatedBy:   "alice",
		Requirement: "panic 测试",
		Repo:        RepoRef{Mode: RepoModeServerPath, Path: repo},
	})
	if err != nil {
		t.Fatal(err)
	}
	pFin := waitJobTerminal(t, svcPanic, pJob.ID)
	if pFin.Status != StatusFailed || pFin.Error == "" {
		t.Fatalf("panic job must become failed with non-empty error: %+v", pFin.AuditJob)
	}

	// 3. severity_floor="high" 过滤 medium/low/info 并记入 filtered_out_count
	svcFloor := NewService(NewMemStore(), ServiceOptions{
		AllowedRoots: []string{allowedRoot},
		EngineOverride: &stubEngine{
			name: EngineOCR,
			findings: []AuditFinding{
				{File: "a.go", LineStart: 10, Severity: SeverityCritical, Category: CategoryInjection, Title: "C1"},
				{File: "a.go", LineStart: 20, Severity: SeverityHigh, Category: CategoryAuthz, Title: "H1"},
				{File: "a.go", LineStart: 30, Severity: SeverityMedium, Category: CategoryConfig, Title: "M1"},
				{File: "a.go", LineStart: 40, Severity: SeverityLow, Category: CategoryOther, Title: "L1"},
			},
		},
	})
	defer svcFloor.Shutdown(context.Background())
	fJob, err := svcFloor.CreateJob(context.Background(), CreateJobInput{
		ProjectID:   "p1",
		CreatedBy:   "alice",
		Requirement: "过滤低危",
		Repo:        RepoRef{Mode: RepoModeServerPath, Path: repo},
		Options:     JobOptions{SeverityFloor: SeverityHigh},
		PlanOverride: &AuditPlan{
			Summary: "单步",
			Tools:   []string{"ocr"},
			Steps:   []AuditStep{{ID: "s1", Action: ActionLLMReview, Detail: "单步"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	fFin := waitJobTerminal(t, svcFloor, fJob.ID)
	if fFin.Stats.FindingsCount != 2 || fFin.Stats.FilteredOutCount != 2 || len(fFin.Findings) != 2 {
		t.Fatalf("severity_floor stats/findings mismatch: stats=%+v findings=%d", fFin.Stats, len(fFin.Findings))
	}
}

func TestServiceBlackboardASCIIKeyBidirectionalSync(t *testing.T) {
	allowedRoot := t.TempDir()
	repo := filepath.Join(allowedRoot, "bb")
	_ = os.MkdirAll(repo, 0o755)
	_ = os.WriteFile(filepath.Join(repo, "dao.go"), []byte("package bb\n"), 0o644)

	bb := &fakeBlackboard{}
	svc := NewService(NewMemStore(), ServiceOptions{
		AllowedRoots: []string{allowedRoot},
		Blackboard:   bb,
		EngineOverride: &stubEngine{
			name: EngineOCR,
			findings: []AuditFinding{
				{
					File:        "dao.go",
					LineStart:   15,
					LineEnd:     18,
					Severity:    SeverityCritical,
					Category:    CategoryInjection,
					Title:       "订单管理模块动态 SQL 拼接注入高危漏洞", // 含全中文标题
					Description: "直接拼接外部参数",
				},
			},
		},
	})
	defer svc.Shutdown(context.Background())

	job, err := svc.CreateJob(context.Background(), CreateJobInput{
		ProjectID:   "proj-bb",
		CreatedBy:   "alice",
		Requirement: "黑板沉淀测试",
		Repo:        RepoRef{Mode: RepoModeServerPath, Path: repo},
		PlanOverride: &AuditPlan{
			Summary: "单步",
			Tools:   []string{"ocr"},
			Steps:   []AuditStep{{ID: "s1", Action: ActionLLMReview, Detail: "单步"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	fin := waitJobTerminal(t, svc, job.ID)
	if len(fin.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(fin.Findings))
	}
	fid := fin.Findings[0].ID

	// 1. 置 confirmed → 写入纯 ASCII fact_key = "finding/" + finding.ID（严格匹配 database.ValidateFactKey 正则）
	updated, _, err := svc.UpdateFindingStatus(fid, FindingStatusConfirmed, "人工复核确认真实可利用")
	if err != nil {
		t.Fatalf("UpdateFindingStatus confirmed: %v", err)
	}
	factKeyPattern := regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/-]*$`)
	if updated.BlackboardRef != "finding/"+fid || !factKeyPattern.MatchString(updated.BlackboardRef) {
		t.Fatalf("BlackboardRef = %q, want valid pure-ASCII finding/%s", updated.BlackboardRef, fid)
	}
	if len(bb.upserted) != 1 || bb.upserted[0].FactKey != "finding/"+fid || bb.upserted[0].Category != "finding" || bb.upserted[0].Confidence != "confirmed" {
		t.Fatalf("blackboard upserted mismatch: %+v", bb.upserted)
	}

	// 2. 从 confirmed 改判 false_positive → 调用 DeprecateFindingFact 废弃黑板事实
	fpUpdated, _, err := svc.UpdateFindingStatus(fid, FindingStatusFalsePositive, "上游网关已做参数白名单拦截")
	if err != nil {
		t.Fatalf("UpdateFindingStatus false_positive: %v", err)
	}
	if fpUpdated.Status != FindingStatusFalsePositive {
		t.Fatalf("status = %q, want false_positive", fpUpdated.Status)
	}
	if len(bb.deprecated) != 1 || bb.deprecated[0] != "proj-bb:finding/"+fid {
		t.Fatalf("blackboard deprecated mismatch: %v", bb.deprecated)
	}
}

func TestServiceMarkInterruptedAndReferenceAwareUploadCleanup(t *testing.T) {
	st := NewMemStore()
	uploadRoot := t.TempDir()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.Local)
	currentNow := now

	// 1. 预置 3 个僵尸进行态作业占满项目 p-zombie 配额
	for _, id := range []string{"ca-z1", "ca-z2", "ca-z3"} {
		_ = st.CreateJob(AuditJob{
			ID:        id,
			ProjectID: "p-zombie",
			CreatedBy: "alice",
			Status:    StatusRunning,
			CreatedAt: now.Format(TimeLayout),
		})
	}

	allowedRoot := t.TempDir()
	repo := filepath.Join(allowedRoot, "r")
	_ = os.MkdirAll(repo, 0o755)
	_ = os.WriteFile(filepath.Join(repo, "m.go"), []byte("package m\n"), 0o644)

	svc := NewService(st, ServiceOptions{
		AllowedRoots:            []string{allowedRoot},
		UploadDir:               uploadRoot,
		MaxConcurrentPerProject: 3,
		Now:                     func() time.Time { return currentNow },
	})
	defer svc.Shutdown(context.Background())

	// MarkInterrupted 前创建第 4 个作业应触发并发上限
	if _, err := svc.CreateJob(context.Background(), CreateJobInput{
		ProjectID:   "p-zombie",
		CreatedBy:   "alice",
		Requirement: "被僵尸作业阻塞",
		Repo:        RepoRef{Mode: RepoModeServerPath, Path: repo},
	}); !errors.Is(err, ErrProjectConcurrencyLimit) {
		t.Fatalf("before MarkInterrupted err = %v, want ErrProjectConcurrencyLimit", err)
	}

	// MarkInterrupted 将遗留进行态统一置为 status="failed"（绝不输出 interrupted），并释放配额
	n, err := svc.MarkInterrupted()
	if err != nil || n != 3 {
		t.Fatalf("MarkInterrupted = (%d, %v), want (3, nil)", n, err)
	}
	for _, id := range []string{"ca-z1", "ca-z2", "ca-z3"} {
		j, _ := st.GetJob(id)
		if j.Status != StatusFailed || !strings.Contains(j.Error, "服务重启") {
			t.Fatalf("zombie job %s after MarkInterrupted = %+v, want status=failed", id, j)
		}
	}

	// MarkInterrupted 后同项目可正常提交作业
	afterJob, err := svc.CreateJob(context.Background(), CreateJobInput{
		ProjectID:   "p-zombie",
		CreatedBy:   "alice",
		Requirement: "配额已恢复",
		Repo:        RepoRef{Mode: RepoModeServerPath, Path: repo},
	})
	if err != nil {
		t.Fatalf("CreateJob after MarkInterrupted failed: %v", err)
	}
	waitJobTerminal(t, svc, afterJob.ID)

	// 2. 引用感知的过期 upload 清理：关联活跃作业的过期目录必须保留，无活跃引用的过期目录必须清理
	zipRaw := buildZipBytes(t, []struct {
		name string
		body []byte
		mode fs.FileMode
	}{
		{name: "app.go", body: []byte("package main\n")},
	})
	uProtected, err := svc.UploadArchive(context.Background(), "p-up", "alice", "a.zip", bytes.NewReader(zipRaw), int64(len(zipRaw)))
	if err != nil {
		t.Fatalf("UploadArchive uProtected: %v", err)
	}
	uOrphan, err := svc.UploadArchive(context.Background(), "p-up", "alice", "b.zip", bytes.NewReader(zipRaw), int64(len(zipRaw)))
	if err != nil {
		t.Fatalf("UploadArchive uOrphan: %v", err)
	}

	// 插入一条关联 uProtected 的 running 作业
	_ = st.CreateJob(AuditJob{
		ID:        "ca-active-ref",
		ProjectID: "p-up",
		CreatedBy: "alice",
		Status:    StatusRunning,
		Repo:      RepoRef{Mode: RepoModeUpload, UploadID: uProtected.UploadID},
		CreatedAt: currentNow.Format(TimeLayout),
	})

	// 时钟推进 3 小时（超过 2h TTL）
	currentNow = currentNow.Add(3 * time.Hour)
	cleaned, err := svc.CleanupExpiredUploads()
	if err != nil || cleaned != 1 {
		t.Fatalf("CleanupExpiredUploads = (%d, %v), want (1, nil)", cleaned, err)
	}
	if _, err := os.Stat(uProtected.DestDir); err != nil {
		t.Errorf("protected upload dir referenced by active job was prematurely deleted: %v", err)
	}
	if _, err := os.Stat(uOrphan.DestDir); !os.IsNotExist(err) {
		t.Errorf("expired orphan upload dir should be removed, stat err=%v", err)
	}
}
