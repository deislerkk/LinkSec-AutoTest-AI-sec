package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"linksec-ai/internal/codeaudit"
)

// CodeAuditStore 是 codeaudit.Store 与 codeaudit.BlackboardSink 的 SQLite 生产适配器。
type CodeAuditStore struct {
	db *DB
}

// NewCodeAuditStore 构造源码审计 SQLite 存储与项目黑板同步器。
func NewCodeAuditStore(db *DB) *CodeAuditStore {
	return &CodeAuditStore{db: db}
}

// SavePlan 持久化扫描计划快照。
func (s *CodeAuditStore) SavePlan(p codeaudit.StoredPlan) error {
	if s.db == nil {
		return fmt.Errorf("database is nil")
	}
	repoJSON, err := json.Marshal(p.Repo)
	if err != nil {
		return err
	}
	planJSON, err := json.Marshal(p.Plan)
	if err != nil {
		return err
	}
	warnings := p.Warnings
	if warnings == nil {
		warnings = []string{}
	}
	warningsJSON, err := json.Marshal(warnings)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`
		INSERT INTO code_audit_plans (
			id, project_id, created_by, requirement, repo_json, plan_json, warnings_json, engine_hint, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			plan_json = excluded.plan_json,
			warnings_json = excluded.warnings_json,
			engine_hint = excluded.engine_hint`,
		p.ID, p.ProjectID, p.CreatedBy, p.Requirement,
		string(repoJSON), string(planJSON), string(warningsJSON), p.EngineHint, p.CreatedAt,
	)
	return err
}

// GetPlan 按计划 ID 读取扫描计划快照。
func (s *CodeAuditStore) GetPlan(id string) (codeaudit.StoredPlan, error) {
	if s.db == nil {
		return codeaudit.StoredPlan{}, fmt.Errorf("database is nil")
	}
	var p codeaudit.StoredPlan
	var repoRaw, planRaw, warningsRaw string
	err := s.db.QueryRow(`
		SELECT id, project_id, created_by, requirement, repo_json, plan_json, warnings_json, engine_hint, created_at
		FROM code_audit_plans WHERE id = ?`, id,
	).Scan(&p.ID, &p.ProjectID, &p.CreatedBy, &p.Requirement, &repoRaw, &planRaw, &warningsRaw, &p.EngineHint, &p.CreatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return codeaudit.StoredPlan{}, codeaudit.ErrPlanNotFound
		}
		return codeaudit.StoredPlan{}, err
	}
	_ = json.Unmarshal([]byte(repoRaw), &p.Repo)
	_ = json.Unmarshal([]byte(planRaw), &p.Plan)
	_ = json.Unmarshal([]byte(warningsRaw), &p.Warnings)
	if p.Warnings == nil {
		p.Warnings = []string{}
	}
	return p, nil
}

// CreateJob 插入新建的审计作业记录。
func (s *CodeAuditStore) CreateJob(j codeaudit.AuditJob) error {
	if s.db == nil {
		return fmt.Errorf("database is nil")
	}
	planJSON, _ := json.Marshal(j.Plan)
	repoJSON, _ := json.Marshal(j.Repo)
	statsJSON, _ := json.Marshal(j.Stats)
	logs := j.Logs
	if logs == nil {
		logs = []string{}
	}
	logsJSON, _ := json.Marshal(logs)
	_, err := s.db.Exec(`
		INSERT INTO code_audit_jobs (
			id, project_id, created_by, status, requirement, plan_id,
			plan_json, repo_json, engine, degraded, stats_json, logs_json, error, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		j.ID, j.ProjectID, j.CreatedBy, j.Status, j.Requirement, j.PlanID,
		string(planJSON), string(repoJSON), j.Engine, boolToInt(j.Degraded),
		string(statsJSON), string(logsJSON), j.Error, j.CreatedAt, j.UpdatedAt,
	)
	return err
}

// UpdateJob 更新现存审计作业的状态、统计、日志与错误。
func (s *CodeAuditStore) UpdateJob(j codeaudit.AuditJob) error {
	if s.db == nil {
		return fmt.Errorf("database is nil")
	}
	planJSON, _ := json.Marshal(j.Plan)
	repoJSON, _ := json.Marshal(j.Repo)
	statsJSON, _ := json.Marshal(j.Stats)
	logs := j.Logs
	if logs == nil {
		logs = []string{}
	}
	logsJSON, _ := json.Marshal(logs)
	res, err := s.db.Exec(`
		UPDATE code_audit_jobs SET
			status = ?, plan_id = ?, plan_json = ?, repo_json = ?, engine = ?, degraded = ?,
			stats_json = ?, logs_json = ?, error = ?, updated_at = ?
		WHERE id = ?`,
		j.Status, j.PlanID, string(planJSON), string(repoJSON), j.Engine, boolToInt(j.Degraded),
		string(statsJSON), string(logsJSON), j.Error, j.UpdatedAt, j.ID,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return codeaudit.ErrJobNotFound
	}
	return nil
}

// GetJob 按 ID 查询单条审计作业。
func (s *CodeAuditStore) GetJob(id string) (codeaudit.AuditJob, error) {
	if s.db == nil {
		return codeaudit.AuditJob{}, fmt.Errorf("database is nil")
	}
	row := s.db.QueryRow(`
		SELECT id, project_id, created_by, status, requirement, plan_id,
			plan_json, repo_json, engine, degraded, stats_json, logs_json, error, created_at, updated_at
		FROM code_audit_jobs WHERE id = ?`, id,
	)
	return scanCodeAuditJobRow(row)
}

// ListJobs 按项目、创建人（own Scope）、状态过滤并分页返回审计作业列表。
func (s *CodeAuditStore) ListJobs(f codeaudit.JobFilter) ([]codeaudit.AuditJob, int, error) {
	if s.db == nil {
		return nil, 0, fmt.Errorf("database is nil")
	}
	where := " WHERE 1=1"
	var args []any
	if f.ProjectID != "" {
		where += " AND project_id = ?"
		args = append(args, f.ProjectID)
	}
	if f.CreatedBy != "" {
		where += " AND created_by = ?"
		args = append(args, f.CreatedBy)
	}
	if f.Status != "" {
		where += " AND status = ?"
		args = append(args, f.Status)
	}

	var total int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM code_audit_jobs"+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	limit := f.Limit
	if limit <= 0 {
		limit = codeaudit.DefaultPageLimit
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	queryArgs := append(append([]any(nil), args...), limit, offset)
	rows, err := s.db.Query(`
		SELECT id, project_id, created_by, status, requirement, plan_id,
			plan_json, repo_json, engine, degraded, stats_json, logs_json, error, created_at, updated_at
		FROM code_audit_jobs`+where+` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`,
		queryArgs...,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	jobs, err := scanCodeAuditJobs(rows)
	return jobs, total, err
}

// ListActiveJobs 查询全部进行态（pending / planning / running）审计作业。
func (s *CodeAuditStore) ListActiveJobs() ([]codeaudit.AuditJob, error) {
	if s.db == nil {
		return nil, fmt.Errorf("database is nil")
	}
	rows, err := s.db.Query(`
		SELECT id, project_id, created_by, status, requirement, plan_id,
			plan_json, repo_json, engine, degraded, stats_json, logs_json, error, created_at, updated_at
		FROM code_audit_jobs WHERE status IN ('pending', 'planning', 'running')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCodeAuditJobs(rows)
}

// InsertFindings 批量写入审计发现。
func (s *CodeAuditStore) InsertFindings(fs []codeaudit.AuditFinding) error {
	if s.db == nil {
		return fmt.Errorf("database is nil")
	}
	if len(fs) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(`
		INSERT INTO code_audit_findings (
			id, job_id, step_id, severity, title, description, file, line_start, line_end,
			snippet, category, confidence, evidence, suggestion, status, review_note, blackboard_ref,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			status = excluded.status,
			review_note = excluded.review_note,
			blackboard_ref = excluded.blackboard_ref,
			updated_at = excluded.updated_at`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, f := range fs {
		if _, err := stmt.Exec(
			f.ID, f.JobID, f.StepID, f.Severity, f.Title, f.Description, f.File, f.LineStart, f.LineEnd,
			f.Snippet, f.Category, f.Confidence, f.Evidence, f.Suggestion, f.Status, f.ReviewNote, f.BlackboardRef,
			f.CreatedAt, f.UpdatedAt,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListFindings 查询指定作业的全部发现并按严重度降序排列。
func (s *CodeAuditStore) ListFindings(jobID string) ([]codeaudit.AuditFinding, error) {
	if s.db == nil {
		return nil, fmt.Errorf("database is nil")
	}
	rows, err := s.db.Query(`
		SELECT id, job_id, step_id, severity, title, description, file, line_start, line_end,
			snippet, category, confidence, evidence, suggestion, status, review_note, blackboard_ref,
			created_at, updated_at
		FROM code_audit_findings WHERE job_id = ?`, jobID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []codeaudit.AuditFinding
	for rows.Next() {
		var f codeaudit.AuditFinding
		if err := rows.Scan(
			&f.ID, &f.JobID, &f.StepID, &f.Severity, &f.Title, &f.Description, &f.File, &f.LineStart, &f.LineEnd,
			&f.Snippet, &f.Category, &f.Confidence, &f.Evidence, &f.Suggestion, &f.Status, &f.ReviewNote, &f.BlackboardRef,
			&f.CreatedAt, &f.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	codeaudit.SortFindings(out)
	return out, nil
}

// GetFinding 按发现 ID 查询单条发现。
func (s *CodeAuditStore) GetFinding(id string) (codeaudit.AuditFinding, error) {
	if s.db == nil {
		return codeaudit.AuditFinding{}, fmt.Errorf("database is nil")
	}
	var f codeaudit.AuditFinding
	err := s.db.QueryRow(`
		SELECT id, job_id, step_id, severity, title, description, file, line_start, line_end,
			snippet, category, confidence, evidence, suggestion, status, review_note, blackboard_ref,
			created_at, updated_at
		FROM code_audit_findings WHERE id = ?`, id,
	).Scan(
		&f.ID, &f.JobID, &f.StepID, &f.Severity, &f.Title, &f.Description, &f.File, &f.LineStart, &f.LineEnd,
		&f.Snippet, &f.Category, &f.Confidence, &f.Evidence, &f.Suggestion, &f.Status, &f.ReviewNote, &f.BlackboardRef,
		&f.CreatedAt, &f.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return codeaudit.AuditFinding{}, codeaudit.ErrFindingNotFound
		}
		return codeaudit.AuditFinding{}, err
	}
	return f, nil
}

// UpdateFinding 更新发现的复核状态、备注与黑板引用键。
func (s *CodeAuditStore) UpdateFinding(f codeaudit.AuditFinding) error {
	if s.db == nil {
		return fmt.Errorf("database is nil")
	}
	res, err := s.db.Exec(`
		UPDATE code_audit_findings SET
			status = ?, review_note = ?, blackboard_ref = ?, updated_at = ?
		WHERE id = ?`,
		f.Status, f.ReviewNote, f.BlackboardRef, f.UpdatedAt, f.ID,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return codeaudit.ErrFindingNotFound
	}
	return nil
}

// SaveUpload 保存代码压缩包暂存元数据。
func (s *CodeAuditStore) SaveUpload(u codeaudit.UploadMeta) error {
	if s.db == nil {
		return fmt.Errorf("database is nil")
	}
	_, err := s.db.Exec(`
		INSERT INTO code_audit_uploads (
			upload_id, project_id, created_by, filename, dest_dir, file_count, extracted_bytes, skipped_count, created_at, expires_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(upload_id) DO UPDATE SET
			expires_at = excluded.expires_at,
			skipped_count = excluded.skipped_count`,
		u.UploadID, u.ProjectID, u.CreatedBy, u.Filename, u.DestDir, u.FileCount, u.ExtractedBytes, u.SkippedCount, u.CreatedAt, u.ExpiresAt,
	)
	return err
}

// GetUpload 按 upload_id 获取暂存包元数据。
func (s *CodeAuditStore) GetUpload(id string) (codeaudit.UploadMeta, error) {
	if s.db == nil {
		return codeaudit.UploadMeta{}, fmt.Errorf("database is nil")
	}
	var u codeaudit.UploadMeta
	err := s.db.QueryRow(`
		SELECT upload_id, project_id, created_by, filename, dest_dir, file_count, extracted_bytes, skipped_count, created_at, expires_at
		FROM code_audit_uploads WHERE upload_id = ?`, id,
	).Scan(&u.UploadID, &u.ProjectID, &u.CreatedBy, &u.Filename, &u.DestDir, &u.FileCount, &u.ExtractedBytes, &u.SkippedCount, &u.CreatedAt, &u.ExpiresAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return codeaudit.UploadMeta{}, codeaudit.ErrUploadNotFound
		}
		return codeaudit.UploadMeta{}, err
	}
	return u, nil
}

// ListUploads 列出指定项目（或空串表示全部项目）的暂存包元数据。
func (s *CodeAuditStore) ListUploads(projectID string) ([]codeaudit.UploadMeta, error) {
	if s.db == nil {
		return nil, fmt.Errorf("database is nil")
	}
	query := `SELECT upload_id, project_id, created_by, filename, dest_dir, file_count, extracted_bytes, skipped_count, created_at, expires_at FROM code_audit_uploads`
	var args []any
	if strings.TrimSpace(projectID) != "" {
		query += " WHERE project_id = ?"
		args = append(args, strings.TrimSpace(projectID))
	}
	query += " ORDER BY created_at ASC, upload_id ASC"
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []codeaudit.UploadMeta
	for rows.Next() {
		var u codeaudit.UploadMeta
		if err := rows.Scan(&u.UploadID, &u.ProjectID, &u.CreatedBy, &u.Filename, &u.DestDir, &u.FileCount, &u.ExtractedBytes, &u.SkippedCount, &u.CreatedAt, &u.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// DeleteUpload 删除暂存包数据库记录。
func (s *CodeAuditStore) DeleteUpload(id string) error {
	if s.db == nil {
		return fmt.Errorf("database is nil")
	}
	_, err := s.db.Exec(`DELETE FROM code_audit_uploads WHERE upload_id = ?`, id)
	return err
}

// UpsertFindingFact 实现 codeaudit.BlackboardSink：将 confirmed 审计发现沉淀至项目黑板。
func (s *CodeAuditStore) UpsertFindingFact(fact codeaudit.BlackboardFact) error {
	if s.db == nil {
		return fmt.Errorf("database is nil")
	}
	_, err := s.db.UpsertProjectFact(&ProjectFact{
		ProjectID:  fact.ProjectID,
		FactKey:    fact.FactKey,
		Category:   fact.Category,
		Summary:    fact.Summary,
		Body:       fact.Body,
		Confidence: fact.Confidence,
	})
	return err
}

// DeprecateFindingFact 实现 codeaudit.BlackboardSink：将改判 false_positive 的已沉淀事实置为 deprecated。
func (s *CodeAuditStore) DeprecateFindingFact(projectID, factKey string) error {
	if s.db == nil {
		return fmt.Errorf("database is nil")
	}
	err := s.db.DeprecateProjectFact(projectID, factKey)
	if err != nil && strings.Contains(err.Error(), "事实不存在") {
		return nil
	}
	return err
}

func scanCodeAuditJobRow(row *sql.Row) (codeaudit.AuditJob, error) {
	var j codeaudit.AuditJob
	var planRaw, repoRaw, statsRaw, logsRaw string
	var degradedInt int
	err := row.Scan(
		&j.ID, &j.ProjectID, &j.CreatedBy, &j.Status, &j.Requirement, &j.PlanID,
		&planRaw, &repoRaw, &j.Engine, &degradedInt, &statsRaw, &logsRaw, &j.Error, &j.CreatedAt, &j.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return codeaudit.AuditJob{}, codeaudit.ErrJobNotFound
		}
		return codeaudit.AuditJob{}, err
	}
	hydrateCodeAuditJob(&j, planRaw, repoRaw, statsRaw, logsRaw, degradedInt)
	return j, nil
}

func scanCodeAuditJobs(rows *sql.Rows) ([]codeaudit.AuditJob, error) {
	var out []codeaudit.AuditJob
	for rows.Next() {
		var j codeaudit.AuditJob
		var planRaw, repoRaw, statsRaw, logsRaw string
		var degradedInt int
		if err := rows.Scan(
			&j.ID, &j.ProjectID, &j.CreatedBy, &j.Status, &j.Requirement, &j.PlanID,
			&planRaw, &repoRaw, &j.Engine, &degradedInt, &statsRaw, &logsRaw, &j.Error, &j.CreatedAt, &j.UpdatedAt,
		); err != nil {
			return nil, err
		}
		hydrateCodeAuditJob(&j, planRaw, repoRaw, statsRaw, logsRaw, degradedInt)
		out = append(out, j)
	}
	return out, rows.Err()
}

func hydrateCodeAuditJob(j *codeaudit.AuditJob, planRaw, repoRaw, statsRaw, logsRaw string, degradedInt int) {
	j.Degraded = degradedInt != 0
	_ = json.Unmarshal([]byte(planRaw), &j.Plan)
	_ = json.Unmarshal([]byte(repoRaw), &j.Repo)
	_ = json.Unmarshal([]byte(statsRaw), &j.Stats)
	_ = json.Unmarshal([]byte(logsRaw), &j.Logs)
	if j.Logs == nil {
		j.Logs = []string{}
	}
	if j.Plan.Steps == nil {
		j.Plan.Steps = []codeaudit.AuditStep{}
	}
	if j.Plan.Tools == nil {
		j.Plan.Tools = []string{}
	}
	if j.Plan.Scope.Languages == nil {
		j.Plan.Scope.Languages = []string{}
	}
	if j.Plan.Scope.Focus == nil {
		j.Plan.Scope.Focus = []string{}
	}
	if j.Plan.Constraints.ExcludeGlobs == nil {
		j.Plan.Constraints.ExcludeGlobs = []string{}
	}
}
