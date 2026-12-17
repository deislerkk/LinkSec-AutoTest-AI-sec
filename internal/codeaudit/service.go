package codeaudit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// BlackboardFact 是沉淀至项目黑板（project_facts）的标准化事实载荷。
type BlackboardFact struct {
	ProjectID  string
	FactKey    string
	Category   string
	Summary    string
	Body       string
	Confidence string
}

// BlackboardSink 是项目黑板双向同步接缝（生产由 internal/database/codeaudit_store.go 实现）。
type BlackboardSink interface {
	UpsertFindingFact(fact BlackboardFact) error
	DeprecateFindingFact(projectID, factKey string) error
}

// ServicePlanInput 是 POST /api/code-audit/plan 的业务入参。
type ServicePlanInput struct {
	ProjectID   string
	Actor       string
	Requirement string
	Repo        RepoRef
}

// CreateJobInput 是 POST /api/code-audit/jobs 的业务入参。
type CreateJobInput struct {
	ProjectID    string
	CreatedBy    string
	PlanID       string
	Requirement  string
	PlanOverride *AuditPlan
	Repo         RepoRef
	Options      JobOptions
}

// ServiceOptions 配置源码审计编排核心。
type ServiceOptions struct {
	AllowedRoots            []string
	OCRBin                  string
	PreferredEngine         string
	MaxConcurrentPerProject int
	MaxGlobalConcurrent     int
	JobTimeout              time.Duration
	UploadDir               string
	ExtractLimits           ExtractLimits
	UploadsPerProjectCap    int
	UploadTTL               time.Duration
	MaxLLMCallsPerJob       int

	Completer        ChatCompleter
	UpstreamResolver UpstreamConfigResolver
	Gateway          *LoopbackMeteringGateway
	Planner          Planner
	Recorder         UsageRecorder
	Blackboard       BlackboardSink
	OnJobFinish      func(job AuditJob)
	Now              func() time.Time

	// 测试替身注入点（生产留空）
	EngineOverride   Engine
	OCREngineFactory func(ocrBin string) Engine
}

type runningJobHandle struct {
	cancel          context.CancelFunc
	cancelledByUser bool
}

// Service 是源码审计模块的唯一业务编排入口：拥有三级引擎选型、六态状态机、双层并发门控、
// 黑板纯 ASCII 键双向同步与引用感知的暂存包 TTL 清理。
type Service struct {
	store Store
	opts  ServiceOptions

	maxPerProject        int
	maxGlobal            int
	jobTimeout           time.Duration
	uploadDir            string
	uploadsPerProjectCap int
	uploadTTL            time.Duration
	maxLLMCalls          int

	gateway    *LoopbackMeteringGateway
	blackboard BlackboardSink

	globalSlots chan struct{}
	rootCtx     context.Context
	rootCancel  context.CancelFunc

	mu      sync.Mutex
	closed  bool
	running map[string]*runningJobHandle
	wg      sync.WaitGroup
}

// NewService 装配源码审计编排服务。
func NewService(st Store, opts ServiceOptions) *Service {
	if st == nil {
		st = NewMemStore()
	}
	maxPerProj := opts.MaxConcurrentPerProject
	if maxPerProj <= 0 {
		maxPerProj = 3
	}
	maxGlobal := opts.MaxGlobalConcurrent
	if maxGlobal <= 0 {
		maxGlobal = 6
	}
	timeout := opts.JobTimeout
	if timeout <= 0 {
		timeout = 600 * time.Second
	}
	upDir := strings.TrimSpace(opts.UploadDir)
	if upDir == "" {
		upDir = filepath.Join(os.TempDir(), "linksec_codeaudit_uploads")
	}
	upCap := opts.UploadsPerProjectCap
	if upCap <= 0 {
		upCap = DefaultUploadsCap
	}
	upTTL := opts.UploadTTL
	if upTTL <= 0 {
		upTTL = DefaultUploadTTL
	}
	maxCalls := opts.MaxLLMCallsPerJob
	if maxCalls <= 0 {
		maxCalls = defaultMaxLLMCalls
	}

	gw := opts.Gateway
	if gw == nil && opts.UpstreamResolver != nil {
		if created, err := NewLoopbackMeteringGateway(opts.UpstreamResolver, opts.Recorder); err == nil {
			gw = created
		}
	}

	rootCtx, rootCancel := context.WithCancel(context.Background())
	return &Service{
		store:                st,
		opts:                 opts,
		maxPerProject:        maxPerProj,
		maxGlobal:            maxGlobal,
		jobTimeout:           timeout,
		uploadDir:            upDir,
		uploadsPerProjectCap: upCap,
		uploadTTL:            upTTL,
		maxLLMCalls:          maxCalls,
		gateway:              gw,
		blackboard:           opts.Blackboard,
		globalSlots:          make(chan struct{}, maxGlobal),
		rootCtx:              rootCtx,
		rootCancel:           rootCancel,
		running:              make(map[string]*runningJobHandle),
	}
}

func (s *Service) now() time.Time {
	if s.opts.Now != nil {
		return s.opts.Now()
	}
	return time.Now()
}

func (s *Service) nowStr() string {
	return s.now().In(time.Local).Format(TimeLayout)
}

func (s *Service) aiChannelAvailable() bool {
	if s.opts.Completer != nil && s.opts.Completer.Available() {
		return true
	}
	if s.opts.UpstreamResolver != nil {
		base, _, _, ok := s.opts.UpstreamResolver()
		return ok && strings.TrimSpace(base) != ""
	}
	return false
}

// ResolveActiveEngine 按契约 v1.3 §1.3 三级引擎优先级确定性选型：
// Tier 1: OCREngine (engine="ocr", degraded=false)
// Tier 2: LLMEngine (engine="llm", degraded=true)
// Tier 3: DemoEngine (engine="demo", degraded=true)
func (s *Service) ResolveActiveEngine() (Engine, []string) {
	if s.opts.EngineOverride != nil {
		return s.opts.EngineOverride, EngineHintWarnings(s.opts.EngineOverride.Name())
	}

	pref := strings.ToLower(strings.TrimSpace(s.opts.PreferredEngine))
	if pref == "" {
		pref = "auto"
	}
	if pref == EngineDemo || !s.aiChannelAvailable() {
		return DemoEngine{}, EngineHintWarnings(EngineDemo)
	}
	if pref == EngineLLM {
		return &LLMEngine{Client: s.opts.Completer}, EngineHintWarnings(EngineLLM)
	}

	// pref == "auto" 或 "ocr"
	if ocrPath, ok := ResolveOCRBinary(s.opts.OCRBin); ok {
		if s.opts.OCREngineFactory != nil {
			return s.opts.OCREngineFactory(ocrPath), nil
		}
		if s.gateway != nil {
			return NewOCREngine(ocrPath, s.gateway, s.opts.UpstreamResolver), nil
		}
	}
	if s.opts.Completer != nil && s.opts.Completer.Available() {
		return &LLMEngine{Client: s.opts.Completer}, EngineHintWarnings(EngineLLM)
	}
	return DemoEngine{}, EngineHintWarnings(EngineDemo)
}

func (s *Service) activePlanner() Planner {
	if s.opts.Planner != nil {
		return s.opts.Planner
	}
	if s.opts.Completer != nil && s.opts.Completer.Available() {
		return &LLMPlanner{
			Client:   s.opts.Completer,
			Recorder: s.opts.Recorder,
		}
	}
	return DeterministicPlanner{}
}

// UploadArchive 执行代码压缩包五重安全解压并登记 2h TTL 元数据（单项目未过期暂存包上限 5 个）。
func (s *Service) UploadArchive(ctx context.Context, projectID, actor, filename string, r io.Reader, rawSize int64) (UploadMeta, error) {
	if err := ctx.Err(); err != nil {
		return UploadMeta{}, err
	}
	projectID = strings.TrimSpace(projectID)
	actor = normalizeActor(actor)

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return UploadMeta{}, ErrServiceClosed
	}
	now := s.now().In(time.Local)
	nowStr := now.Format(TimeLayout)
	existing, err := s.store.ListUploads(projectID)
	if err != nil {
		s.mu.Unlock()
		return UploadMeta{}, err
	}
	activeCount := 0
	for _, u := range existing {
		if u.ExpiresAt == "" || u.ExpiresAt > nowStr {
			activeCount++
		}
	}
	if activeCount >= s.uploadsPerProjectCap {
		s.mu.Unlock()
		return UploadMeta{}, ErrUploadQuotaExceeded
	}
	uploadID := NewPrefixedID("upl", now)
	s.mu.Unlock()

	destDir := filepath.Join(s.uploadDir, sanitizeLowerASCIIID(projectID), uploadID)
	fileCount, extractedBytes, skippedCount, err := ExtractArchiveSafely(r, rawSize, filename, destDir, s.opts.ExtractLimits)
	if err != nil {
		return UploadMeta{}, err
	}

	meta := UploadMeta{
		UploadID:       uploadID,
		ProjectID:      projectID,
		CreatedBy:      actor,
		Filename:       truncateRunes(strings.TrimSpace(filename), 200),
		DestDir:        destDir,
		FileCount:      fileCount,
		ExtractedBytes: extractedBytes,
		SkippedCount:   skippedCount,
		CreatedAt:      nowStr,
		ExpiresAt:      now.Add(s.uploadTTL).Format(TimeLayout),
	}
	if err := s.store.SaveUpload(meta); err != nil {
		_ = os.RemoveAll(destDir)
		return UploadMeta{}, err
	}
	return meta, nil
}

// Plan 校验需求与仓库来源，生成并持久化扫描计划（含三级引擎预检提示 engine_hint）。
func (s *Service) Plan(ctx context.Context, input ServicePlanInput) (PlanResponse, error) {
	reqText, err := validateRequirement(input.Requirement)
	if err != nil {
		return PlanResponse{}, err
	}
	repo, repoRoot, err := s.resolveRepoRoot(input.ProjectID, input.Repo)
	if err != nil {
		return PlanResponse{}, err
	}

	eng, _ := s.ResolveActiveEngine()
	engineHint := eng.Name()
	now := s.now().In(time.Local)
	planID := NewPrefixedID("plan", now)
	actor := normalizeActor(input.Actor)

	tree := BuildBoundedTree(ctx, repoRoot, DefaultTreeMaxDepth, DefaultTreeMaxLines, DefaultTreeMaxEntries)
	if err := ctx.Err(); err != nil {
		return PlanResponse{}, err
	}

	plan, warnings, err := GeneratePlan(ctx, s.activePlanner(), PlanRequest{
		ProjectID:   strings.TrimSpace(input.ProjectID),
		Actor:       actor,
		PlanID:      planID,
		Requirement: reqText,
		RepoRoot:    repoRoot,
		Tree:        tree,
		EngineHint:  engineHint,
	})
	if err != nil {
		return PlanResponse{}, err
	}
	if warnings == nil {
		warnings = []string{}
	}

	stored := StoredPlan{
		ID:          planID,
		ProjectID:   strings.TrimSpace(input.ProjectID),
		CreatedBy:   actor,
		Requirement: reqText,
		Repo:        repo,
		Plan:        plan,
		Warnings:    warnings,
		EngineHint:  engineHint,
		CreatedAt:   now.Format(TimeLayout),
	}
	if err := s.store.SavePlan(stored); err != nil {
		return PlanResponse{}, err
	}
	return PlanResponse{
		PlanID:     planID,
		Plan:       plan,
		Warnings:   warnings,
		EngineHint: engineHint,
	}, nil
}

// CreateJob 启动异步源码审计作业（返回 202 Accepted 初始态 status="pending"）。
func (s *Service) CreateJob(ctx context.Context, input CreateJobInput) (AuditJob, error) {
	projectID := strings.TrimSpace(input.ProjectID)
	actor := normalizeActor(input.CreatedBy)

	severityFloor := strings.ToLower(strings.TrimSpace(input.Options.SeverityFloor))
	if severityFloor == "" {
		severityFloor = SeverityLow
	} else if _, ok := NormalizeSeverity(severityFloor); !ok {
		return AuditJob{}, ErrInvalidSeverityFloor
	}

	requirementRaw := input.Requirement
	repoInput := input.Repo
	planID := strings.TrimSpace(input.PlanID)

	var preloadedPlan *AuditPlan
	if planID != "" {
		sp, err := s.store.GetPlan(planID)
		if err != nil || sp.ProjectID != projectID {
			return AuditJob{}, ErrPlanNotFound
		}
		if strings.TrimSpace(requirementRaw) == "" {
			requirementRaw = sp.Requirement
		}
		if strings.TrimSpace(repoInput.Mode) == "" {
			repoInput = sp.Repo
		}
		planCopy := sp.Plan
		preloadedPlan = &planCopy
	}

	reqText, err := validateRequirement(requirementRaw)
	if err != nil {
		return AuditJob{}, err
	}
	repo, repoRoot, err := s.resolveRepoRoot(projectID, repoInput)
	if err != nil {
		return AuditJob{}, err
	}

	eng, engineWarnings := s.ResolveActiveEngine()
	ocrAvail := eng.Name() == EngineOCR
	degraded := eng.Degraded()

	var resolvedPlan AuditPlan
	var planWarnings []string
	needAsyncPlan := false

	switch {
	case input.PlanOverride != nil:
		if planHasStepOrToolDegradation(*input.PlanOverride, ocrAvail) {
			degraded = true
		}
		normPlan, w, normErr := NormalizePlan(*input.PlanOverride, NormalizeOptions{
			Requirement:  reqText,
			RepoRoot:     repoRoot,
			ActiveEngine: eng.Name(),
			OCRAvailable: ocrAvail,
			Strict:       true,
		})
		if normErr != nil {
			return AuditJob{}, normErr
		}
		if len(PlanMissingTools(normPlan, ocrAvail)) > 0 {
			degraded = true
		}
		resolvedPlan = normPlan
		planWarnings = w
	case preloadedPlan != nil:
		if planHasStepOrToolDegradation(*preloadedPlan, ocrAvail) {
			degraded = true
		}
		normPlan, w, normErr := NormalizePlan(*preloadedPlan, NormalizeOptions{
			Requirement:  reqText,
			RepoRoot:     repoRoot,
			ActiveEngine: eng.Name(),
			OCRAvailable: ocrAvail,
			Strict:       false,
		})
		if normErr != nil {
			return AuditJob{}, normErr
		}
		if len(PlanMissingTools(normPlan, ocrAvail)) > 0 {
			degraded = true
		}
		resolvedPlan = normPlan
		planWarnings = w
	default:
		needAsyncPlan = true
		resolvedPlan = AuditPlan{
			Summary: "待生成扫描计划：" + truncateRunes(reqText, 80),
			Scope:   AuditScope{Languages: []string{}, Focus: []string{}},
			Steps:   []AuditStep{},
			Tools:   []string{},
			Constraints: AuditConstraints{
				MaxFiles:     defaultPlanMaxFiles,
				MaxDepth:     defaultPlanMaxDepth,
				ExcludeGlobs: append([]string(nil), defaultExcludeGlobs...),
			},
		}
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return AuditJob{}, ErrServiceClosed
	}
	activeJobs, err := s.store.ListActiveJobs()
	if err != nil {
		s.mu.Unlock()
		return AuditJob{}, err
	}
	projActive := 0
	for _, aj := range activeJobs {
		if aj.ProjectID == projectID {
			projActive++
		}
	}
	if projActive >= s.maxPerProject {
		s.mu.Unlock()
		return AuditJob{}, ErrProjectConcurrencyLimit
	}

	select {
	case s.globalSlots <- struct{}{}:
	default:
		s.mu.Unlock()
		return AuditJob{}, ErrGlobalConcurrencyLimit
	}

	now := s.now().In(time.Local)
	nowStr := now.Format(TimeLayout)
	jobID := NewPrefixedID("ca", now)

	var initLogs []string
	initLogs = append(initLogs, fmt.Sprintf("[%s] 作业已创建，选定执行引擎=%s (degraded=%t)", nowStr, eng.Name(), degraded))
	for _, w := range dedupeStrings(append(engineWarnings, planWarnings...)) {
		initLogs = append(initLogs, "[warn] "+w)
	}
	// v1.3.1 G1 要求①：upload 模式作业启动日志必须携带与 201 响应同源的剥离计数。
	if repo.Mode == RepoModeUpload {
		if u, uErr := s.store.GetUpload(repo.UploadID); uErr == nil && u.UploadID != "" {
			initLogs = append(initLogs, fmt.Sprintf("[%s] 代码包 %s：%d 个文件落盘，%d 个条目剥离跳过（控制目录+非白名单）",
				nowStr, u.UploadID, u.FileCount, u.SkippedCount))
		}
	}

	job := AuditJob{
		ID:          jobID,
		ProjectID:   projectID,
		CreatedBy:   actor,
		Status:      StatusPending,
		Requirement: reqText,
		PlanID:      planID,
		Plan:        resolvedPlan,
		Repo:        repo,
		Engine:      eng.Name(),
		Degraded:    degraded,
		Stats: AuditStats{
			StartedAt: nowStr,
		},
		Error:     "",
		CreatedAt: nowStr,
		UpdatedAt: nowStr,
		Logs:      initLogs,
	}
	if err := s.store.CreateJob(job); err != nil {
		<-s.globalSlots
		s.mu.Unlock()
		return AuditJob{}, err
	}

	jobCtx, jobCancel := context.WithTimeout(s.rootCtx, s.jobTimeout)
	handle := &runningJobHandle{cancel: jobCancel}
	s.running[jobID] = handle
	s.wg.Add(1)
	s.mu.Unlock()

	go s.runJob(jobCtx, handle, job, repoRoot, eng, severityFloor, needAsyncPlan)
	return cloneJob(job), nil
}

func (s *Service) runJob(ctx context.Context, handle *runningJobHandle, job AuditJob, repoRoot string, eng Engine, severityFloor string, needAsyncPlan bool) {
	defer func() {
		handle.cancel()
		s.mu.Lock()
		delete(s.running, job.ID)
		s.mu.Unlock()
		<-s.globalSlots
		s.wg.Done()
	}()

	defer func() {
		if r := recover(); r != nil {
			s.finalizeFailedJob(job.ID, fmt.Sprintf("审计作业引擎运行异常: %v", r))
		}
	}()

	appendJobLog := func(line string) {
		if len(job.Logs) >= MaxJobLogs {
			job.Logs = job.Logs[len(job.Logs)-MaxJobLogs+1:]
		}
		job.Logs = append(job.Logs, fmt.Sprintf("[%s] %s", s.nowStr(), line))
	}

	saveJobProgress := func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		if handle.cancelledByUser {
			return false
		}
		latest, err := s.store.GetJob(job.ID)
		if err == nil && latest.Status == StatusCancelled {
			return false
		}
		job.UpdatedAt = s.nowStr()
		_ = s.store.UpdateJob(job)
		return true
	}

	if needAsyncPlan {
		job.Status = StatusPlanning
		appendJobLog("进入 planning 阶段：解析目录树并生成扫描计划")
		if !saveJobProgress() || ctx.Err() != nil {
			s.finalizeContextExit(ctx, handle, job)
			return
		}

		planID := NewPrefixedID("plan", s.now().In(time.Local))
		tree := BuildBoundedTree(ctx, repoRoot, DefaultTreeMaxDepth, DefaultTreeMaxLines, DefaultTreeMaxEntries)
		generated, warnings, planErr := GeneratePlan(ctx, s.activePlanner(), PlanRequest{
			ProjectID:   job.ProjectID,
			Actor:       job.CreatedBy,
			PlanID:      planID,
			Requirement: job.Requirement,
			RepoRoot:    repoRoot,
			Tree:        tree,
			EngineHint:  eng.Name(),
		})
		if planErr != nil {
			if ctx.Err() != nil {
				s.finalizeContextExit(ctx, handle, job)
				return
			}
			s.finalizeFailedJob(job.ID, "生成扫描计划失败: "+planErr.Error())
			return
		}
		if len(PlanMissingTools(generated, eng.Name() == EngineOCR)) > 0 {
			job.Degraded = true
		}
		job.Plan = generated
		if job.PlanID == "" {
			job.PlanID = planID
		}
		for _, w := range warnings {
			appendJobLog("[warn] " + w)
		}
	}

	if ctx.Err() != nil {
		s.finalizeContextExit(ctx, handle, job)
		return
	}

	job.Status = StatusRunning
	appendJobLog(fmt.Sprintf("进入 running 阶段：共 %d 个计划步骤", len(job.Plan.Steps)))
	if !saveJobProgress() {
		return
	}

	budget := NewCallBudget(s.maxLLMCalls)
	var rawFindings []AuditFinding
	reviewSteps := 0
	failedSteps := 0
	var lastStepErr error

	for idx, step := range job.Plan.Steps {
		if ctx.Err() != nil {
			s.finalizeContextExit(ctx, handle, job)
			return
		}
		switch step.Action {
		case ActionIndex:
			appendJobLog(fmt.Sprintf("[%d/%d] 步骤 %s (index): %s", idx+1, len(job.Plan.Steps), step.ID, step.Detail))
			_ = saveJobProgress()
		case ActionReport:
			appendJobLog(fmt.Sprintf("[%d/%d] 步骤 %s (report): %s", idx+1, len(job.Plan.Steps), step.ID, step.Detail))
			_ = saveJobProgress()
		case ActionLLMReview, ActionSAST, ActionCorrelate:
			reviewSteps++
			targetLabel := step.TargetPath
			if targetLabel == "" {
				targetLabel = "整仓"
			}
			appendJobLog(fmt.Sprintf("[%d/%d] 执行审查步骤 %s (%s)...", idx+1, len(job.Plan.Steps), step.ID, targetLabel))
			_ = saveJobProgress()

			stepFindings, stepErr := eng.AuditStep(ctx, StepAuditRequest{
				JobID:        job.ID,
				ProjectID:    job.ProjectID,
				Actor:        job.CreatedBy,
				Requirement:  job.Requirement,
				RepoRoot:     repoRoot,
				Step:         step,
				ExcludeGlobs: job.Plan.Constraints.ExcludeGlobs,
				MaxFiles:     job.Plan.Constraints.MaxFiles,
				MaxDepth:     job.Plan.Constraints.MaxDepth,
				Recorder:     s.opts.Recorder,
				Budget:       budget,
				OnFilesScanned: func(n int) {
					job.Stats.FilesScanned += n
				},
				OnTokensUsed: func(delta int) {
					job.Stats.TokensUsed += delta
				},
				OnLog: func(msg string) {
					appendJobLog(msg)
				},
			})
			if ctx.Err() != nil {
				s.finalizeContextExit(ctx, handle, job)
				return
			}
			if stepErr != nil {
				failedSteps++
				lastStepErr = stepErr
				appendJobLog(fmt.Sprintf("步骤 %s 执行失败: %v", step.ID, stepErr))
				_ = saveJobProgress()
				continue
			}
			rawFindings = append(rawFindings, stepFindings...)
			appendJobLog(fmt.Sprintf("步骤 %s 完成：检出 %d 条候选发现", step.ID, len(stepFindings)))
			_ = saveJobProgress()
		}
	}

	if reviewSteps > 0 && failedSteps == reviewSteps && lastStepErr != nil {
		s.finalizeFailedJob(job.ID, "全部审查步骤执行失败: "+lastStepErr.Error())
		return
	}

	// 去重 + severity_floor 过滤 + ID 分配
	floorRank := SeverityRank(severityFloor)
	seen := make(map[string]bool, len(rawFindings))
	var kept []AuditFinding
	filteredOut := 0
	nowStr := s.nowStr()

	for _, f := range rawFindings {
		f.Severity = ExtractAndNormalizeSeverity(f.Severity)
		f.Category = NormalizeCategory(f.Category)
		f.File = normalizeFindingRelFile(f.File)
		if f.File == "" {
			f.File = "."
		}
		if f.LineStart < 0 {
			f.LineStart = 0
		}
		if f.LineEnd < f.LineStart {
			f.LineEnd = f.LineStart
		}
		f.Snippet = capLines(f.Snippet, MaxSnippetLines)
		dedupKey := fmt.Sprintf("%s:%d:%s", f.File, f.LineStart, f.Category)
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true

		if SeverityRank(f.Severity) < floorRank {
			filteredOut++
			continue
		}
		seq := len(kept) + 1
		f.ID = BuildFindingID(job.ID, seq)
		f.JobID = job.ID
		f.Status = FindingStatusOpen
		f.CreatedAt = nowStr
		f.UpdatedAt = nowStr
		kept = append(kept, f)
	}

	SortFindings(kept)

	s.mu.Lock()
	if handle.cancelledByUser {
		s.mu.Unlock()
		return
	}
	if latest, err := s.store.GetJob(job.ID); err == nil && latest.Status == StatusCancelled {
		s.mu.Unlock()
		return
	}
	if len(kept) > 0 {
		_ = s.store.InsertFindings(kept)
	}
	finishStr := s.nowStr()
	job.Stats.FindingsCount = len(kept)
	job.Stats.FilteredOutCount = filteredOut
	job.Stats.FinishedAt = finishStr
	job.Status = StatusCompleted
	job.Error = ""
	job.UpdatedAt = finishStr
	appendJobLog(fmt.Sprintf("审计完成：落库发现 %d 条，低于 %s 过滤 %d 条", len(kept), severityFloor, filteredOut))
	_ = s.store.UpdateJob(job)
	finCopy := cloneJob(job)
	s.mu.Unlock()

	if s.opts.OnJobFinish != nil {
		s.opts.OnJobFinish(finCopy)
	}
}

func (s *Service) finalizeContextExit(ctx context.Context, handle *runningJobHandle, job AuditJob) {
	s.mu.Lock()
	isUserCancel := handle.cancelledByUser
	isClosed := s.closed
	latest, err := s.store.GetJob(job.ID)
	if err == nil && latest.Status == StatusCancelled {
		s.mu.Unlock()
		return
	}
	nowStr := s.nowStr()
	if isUserCancel {
		job.Status = StatusCancelled
		job.Error = ""
		job.Logs = append(job.Logs, fmt.Sprintf("[%s] 作业已按用户请求取消", nowStr))
	} else if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		job.Status = StatusFailed
		job.Error = "审计作业执行超时"
		job.Logs = append(job.Logs, fmt.Sprintf("[%s] 审计作业执行超时", nowStr))
	} else if isClosed {
		job.Status = StatusFailed
		job.Error = "服务关闭，未完成审计作业已中止"
		job.Logs = append(job.Logs, fmt.Sprintf("[%s] 服务关闭，未完成审计作业已中止", nowStr))
	} else {
		job.Status = StatusCancelled
		job.Error = ""
	}
	job.Stats.FinishedAt = nowStr
	job.UpdatedAt = nowStr
	_ = s.store.UpdateJob(job)
	finCopy := cloneJob(job)
	s.mu.Unlock()

	if s.opts.OnJobFinish != nil {
		s.opts.OnJobFinish(finCopy)
	}
}

func (s *Service) finalizeFailedJob(jobID, reason string) {
	s.mu.Lock()
	job, err := s.store.GetJob(jobID)
	if err != nil || IsTerminalStatus(job.Status) {
		s.mu.Unlock()
		return
	}
	nowStr := s.nowStr()
	job.Status = StatusFailed
	job.Error = truncateRunes(strings.TrimSpace(reason), 1000)
	if job.Error == "" {
		job.Error = "审计作业执行失败"
	}
	job.Stats.FinishedAt = nowStr
	job.UpdatedAt = nowStr
	job.Logs = append(job.Logs, fmt.Sprintf("[%s] [error] %s", nowStr, job.Error))
	_ = s.store.UpdateJob(job)
	finCopy := cloneJob(job)
	s.mu.Unlock()

	if s.opts.OnJobFinish != nil {
		s.opts.OnJobFinish(finCopy)
	}
}

// ListJobs 分页查询审计作业列表（不含 findings 与 logs）。
func (s *Service) ListJobs(f JobFilter) ([]AuditJob, int, error) {
	if f.Limit <= 0 {
		f.Limit = DefaultPageLimit
	}
	if f.Limit > MaxPageLimit {
		f.Limit = MaxPageLimit
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	jobs, total, err := s.store.ListJobs(f)
	if err != nil {
		return nil, 0, err
	}
	if jobs == nil {
		jobs = []AuditJob{}
	}
	return jobs, total, nil
}

// GetJob 查询审计作业详情，按 include 控制附加 findings[]（按严重度降序）与 logs[]（尾部截断）。
func (s *Service) GetJob(id string, includeFindings, includeLogs bool, logsTail int) (AuditJobDetail, error) {
	job, err := s.store.GetJob(strings.TrimSpace(id))
	if err != nil {
		return AuditJobDetail{}, err
	}
	detail := AuditJobDetail{
		AuditJob:     job,
		ShowFindings: includeFindings,
		ShowLogs:     includeLogs,
	}
	if includeFindings {
		fs, fErr := s.store.ListFindings(job.ID)
		if fErr != nil {
			return AuditJobDetail{}, fErr
		}
		if fs == nil {
			fs = []AuditFinding{}
		}
		SortFindings(fs)
		detail.Findings = fs
	}
	if includeLogs {
		if logsTail <= 0 {
			logsTail = DefaultLogsTail
		}
		if logsTail > MaxJobLogs {
			logsTail = MaxJobLogs
		}
		logs := job.Logs
		if len(logs) > logsTail {
			logs = logs[len(logs)-logsTail:]
		}
		detail.Logs = append([]string(nil), logs...)
		if detail.Logs == nil {
			detail.Logs = []string{}
		}
	}
	return detail, nil
}

// CancelJob 取消进行态作业（同步触发子进程强杀与回环令牌吊销）；已终态作业返回 ErrJobAlreadyTerminal。
func (s *Service) CancelJob(id string) (AuditJob, error) {
	id = strings.TrimSpace(id)
	s.mu.Lock()
	job, err := s.store.GetJob(id)
	if err != nil {
		s.mu.Unlock()
		return AuditJob{}, err
	}
	if IsTerminalStatus(job.Status) {
		s.mu.Unlock()
		return AuditJob{}, ErrJobAlreadyTerminal
	}

	if h, ok := s.running[id]; ok {
		h.cancelledByUser = true
		h.cancel()
	}
	nowStr := s.nowStr()
	job.Status = StatusCancelled
	job.Error = ""
	job.Stats.FinishedAt = nowStr
	job.UpdatedAt = nowStr
	job.Logs = append(job.Logs, fmt.Sprintf("[%s] 用户请求取消作业", nowStr))
	if err := s.store.UpdateJob(job); err != nil {
		s.mu.Unlock()
		return AuditJob{}, err
	}
	finCopy := cloneJob(job)
	s.mu.Unlock()
	return finCopy, nil
}

// GetFindingWithJob 查询发现及其关联作业（供 HTTP 层在复核写库前先执行 RBAC 资源级 Scope 鉴权）。
func (s *Service) GetFindingWithJob(findingID string) (AuditFinding, AuditJob, error) {
	finding, err := s.store.GetFinding(strings.TrimSpace(findingID))
	if err != nil {
		return AuditFinding{}, AuditJob{}, err
	}
	job, err := s.store.GetJob(finding.JobID)
	if err != nil {
		return AuditFinding{}, AuditJob{}, err
	}
	return finding, job, nil
}

// UpdateFindingStatus 更新发现复核状态并与项目黑板双向同步：
// 1. 置 confirmed：写入纯 ASCII 键 fact_key = "finding/" + finding.ID，回填 blackboard_ref；
// 2. 从 confirmed 改判 false_positive：调用 DeprecateFindingFact 废弃黑板事实。
func (s *Service) UpdateFindingStatus(findingID, newStatus, note string) (AuditFinding, AuditJob, error) {
	newStatus = strings.ToLower(strings.TrimSpace(newStatus))
	switch newStatus {
	case FindingStatusConfirmed, FindingStatusFalsePositive, FindingStatusFixed:
	default:
		return AuditFinding{}, AuditJob{}, ErrInvalidFindingStatus
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	finding, err := s.store.GetFinding(strings.TrimSpace(findingID))
	if err != nil {
		return AuditFinding{}, AuditJob{}, err
	}
	job, err := s.store.GetJob(finding.JobID)
	if err != nil {
		return AuditFinding{}, AuditJob{}, err
	}

	prevStatus := finding.Status
	finding.Status = newStatus
	finding.ReviewNote = truncateRunes(strings.TrimSpace(note), 1000)
	finding.UpdatedAt = s.nowStr()

	switch {
	case newStatus == FindingStatusConfirmed:
		factKey := FactKeyForFindingID(finding.ID)
		if s.blackboard != nil {
			summary := truncateRunes(fmt.Sprintf("[%s] %s (%s:%d)", strings.ToUpper(finding.Severity), finding.Title, finding.File, finding.LineStart), 200)
			body := buildBlackboardFactBody(finding)
			if err := s.blackboard.UpsertFindingFact(BlackboardFact{
				ProjectID:  job.ProjectID,
				FactKey:    factKey,
				Category:   "finding",
				Summary:    summary,
				Body:       body,
				Confidence: "confirmed",
			}); err != nil {
				return AuditFinding{}, AuditJob{}, err
			}
		}
		finding.BlackboardRef = factKey
	case prevStatus == FindingStatusConfirmed && newStatus == FindingStatusFalsePositive && finding.BlackboardRef != "":
		if s.blackboard != nil {
			if err := s.blackboard.DeprecateFindingFact(job.ProjectID, finding.BlackboardRef); err != nil {
				return AuditFinding{}, AuditJob{}, err
			}
		}
	}

	if err := s.store.UpdateFinding(finding); err != nil {
		return AuditFinding{}, AuditJob{}, err
	}
	return finding, job, nil
}

// MarkInterrupted 在服务启动时将遗留进行态作业统一收敛为 status="failed"（严禁输出契约外状态），释放项目配额。
func (s *Service) MarkInterrupted() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	active, err := s.store.ListActiveJobs()
	if err != nil {
		return 0, err
	}
	nowStr := s.nowStr()
	count := 0
	for _, job := range active {
		job.Status = StatusFailed
		job.Error = "服务重启，未完成审计作业已中止"
		if job.Stats.FinishedAt == "" {
			job.Stats.FinishedAt = nowStr
		}
		job.UpdatedAt = nowStr
		job.Logs = append(job.Logs, fmt.Sprintf("[%s] 服务重启，未完成审计作业已中止", nowStr))
		if err := s.store.UpdateJob(job); err == nil {
			count++
		}
	}
	return count, nil
}

// CleanupExpiredUploads 清理超过 2h TTL 的暂存解压目录，自动保护仍被进行态作业引用的上传包。
func (s *Service) CleanupExpiredUploads() (int, error) {
	s.mu.Lock()
	activeJobs, err := s.store.ListActiveJobs()
	if err != nil {
		s.mu.Unlock()
		return 0, err
	}
	protected := make(map[string]bool, len(activeJobs))
	for _, j := range activeJobs {
		if j.Repo.Mode == RepoModeUpload && j.Repo.UploadID != "" {
			protected[j.Repo.UploadID] = true
		}
	}
	uploads, err := s.store.ListUploads("")
	if err != nil {
		s.mu.Unlock()
		return 0, err
	}
	nowStr := s.nowStr()
	s.mu.Unlock()

	cleaned := 0
	for _, u := range uploads {
		if u.ExpiresAt == "" || u.ExpiresAt > nowStr {
			continue
		}
		if protected[u.UploadID] {
			continue
		}
		if u.DestDir != "" {
			_ = os.RemoveAll(u.DestDir)
		}
		if err := s.store.DeleteUpload(u.UploadID); err == nil {
			cleaned++
		}
	}
	return cleaned, nil
}

// Shutdown 依次取消所有活跃作业 → 等待后台协程退出 → 关闭回环 LLM 计量网关。
func (s *Service) Shutdown(ctx context.Context) {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		s.rootCancel()
		for _, h := range s.running {
			h.cancel()
		}
	}
	gw := s.gateway
	s.mu.Unlock()

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
	if gw != nil {
		_ = gw.Close()
	}
}

func (s *Service) resolveRepoRoot(projectID string, repo RepoRef) (RepoRef, string, error) {
	mode := strings.ToLower(strings.TrimSpace(repo.Mode))
	switch mode {
	case RepoModeUpload:
		uid := strings.TrimSpace(repo.UploadID)
		if uid == "" {
			return RepoRef{}, "", ErrUploadNotFound
		}
		u, err := s.store.GetUpload(uid)
		if err != nil || u.ProjectID != strings.TrimSpace(projectID) {
			return RepoRef{}, "", ErrUploadNotFound
		}
		if u.ExpiresAt != "" && u.ExpiresAt <= s.nowStr() {
			return RepoRef{}, "", ErrUploadExpired
		}
		st, statErr := os.Stat(u.DestDir)
		if statErr != nil || !st.IsDir() {
			return RepoRef{}, "", ErrUploadNotFound
		}
		return RepoRef{Mode: RepoModeUpload, UploadID: uid}, u.DestDir, nil
	case RepoModeServerPath:
		resolved, err := ResolveServerPath(repo.Path, s.opts.AllowedRoots)
		if err != nil {
			return RepoRef{}, "", err
		}
		return RepoRef{Mode: RepoModeServerPath, Path: strings.TrimSpace(repo.Path)}, resolved, nil
	default:
		return RepoRef{}, "", ErrInvalidRepoMode
	}
}

func validateRequirement(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ErrEmptyRequirement
	}
	if utf8.RuneCountInString(trimmed) > MaxRequirementRunes {
		return "", ErrRequirementTooLong
	}
	return trimmed, nil
}

func normalizeActor(actor string) string {
	a := strings.TrimSpace(actor)
	if a == "" {
		return "anonymous"
	}
	return a
}

func planHasStepOrToolDegradation(plan AuditPlan, ocrAvailable bool) bool {
	if len(PlanMissingTools(plan, ocrAvailable)) > 0 {
		return true
	}
	for _, st := range plan.Steps {
		act := strings.ToLower(strings.TrimSpace(st.Action))
		if act == ActionSAST || act == ActionCorrelate {
			return true
		}
		if t := strings.ToLower(strings.TrimSpace(st.Tool)); t != "" && !toolAvailable(t, ocrAvailable) {
			return true
		}
	}
	return false
}

func buildBlackboardFactBody(f AuditFinding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "- 严重度: %s\n- 类别: %s\n- 位置: %s:%d-%d\n- 置信度: %s\n", f.Severity, f.Category, f.File, f.LineStart, f.LineEnd, f.Confidence)
	if f.Description != "" {
		fmt.Fprintf(&b, "\n### 漏洞描述\n%s\n", f.Description)
	}
	if f.Snippet != "" {
		fmt.Fprintf(&b, "\n### 代码片段\n```\n%s\n```\n", f.Snippet)
	}
	if f.Evidence != "" {
		fmt.Fprintf(&b, "\n### 判定依据\n%s\n", f.Evidence)
	}
	if f.Suggestion != "" {
		fmt.Fprintf(&b, "\n### 修复建议\n%s\n", f.Suggestion)
	}
	if f.ReviewNote != "" {
		fmt.Fprintf(&b, "\n### 复核备注\n%s\n", f.ReviewNote)
	}
	return b.String()
}
