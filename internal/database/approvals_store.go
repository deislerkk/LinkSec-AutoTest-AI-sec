package database

import (
	"fmt"
	"time"

	"linksec-ai/internal/approvals"
)

// ApprovalsStore 是 approvals.Store 的 SQLite 生产适配器。
type ApprovalsStore struct {
	db       *DB
	onCreate approvals.CreateAuditFunc
}

// NewApprovalsStore 构造审批中心 SQLite 存储。
func NewApprovalsStore(db *DB) *ApprovalsStore {
	return &ApprovalsStore{db: db}
}

// SetCreateAudit 装配 approval_create 审计钩子（nil 安全，未装配则不触发）。
func (s *ApprovalsStore) SetCreateAudit(f approvals.CreateAuditFunc) { s.onCreate = f }

const approvalColumns = "id, action_type, display, note, method, path, query, body_retained, project_id, requester, status, decided_by, decided_at, decision_note, result, http_status, created_at, attempts, content_type"

// EnsureReplaySchema is called at application assembly before any approval
// queries. v1.2 §9 permits exactly these two additive migrations; result and
// http_status already exist in the frozen v1.0 CREATE TABLE.
func (s *ApprovalsStore) EnsureReplaySchema() error {
	if s.db == nil {
		return fmt.Errorf("database is nil")
	}
	if err := s.db.addColumnIfMissing("approvals", "attempts",
		"ALTER TABLE approvals ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	return s.db.addColumnIfMissing("approvals", "content_type",
		"ALTER TABLE approvals ADD COLUMN content_type TEXT NOT NULL DEFAULT ''")
}

// CreateApprovalTicket 实现 approvals.Store（body_retained 落 BLOB，body_preview 读取时回显）。
func (s *ApprovalsStore) CreateApprovalTicket(req approvals.TicketRequest) (approvals.ApprovalTicket, error) {
	if s.db == nil {
		return approvals.ApprovalTicket{}, fmt.Errorf("database is nil")
	}
	now := time.Now()
	ticket, err := approvals.BuildTicket(req, approvals.NewID("apr", now), now)
	if err != nil {
		return approvals.ApprovalTicket{}, err
	}
	_, err = s.db.Exec(`
		INSERT INTO approvals (`+approvalColumns+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ticket.ID, ticket.ActionType, ticket.Display, ticket.Note, ticket.Method, ticket.Path, ticket.Query,
		ticket.BodyRetained, ticket.ProjectID, ticket.Requester, ticket.Status, ticket.DecidedBy,
		ticket.DecidedAt, ticket.DecisionNote, ticket.Result, ticket.HTTPStatus, ticket.CreatedAt,
		ticket.Attempts, ticket.ContentType)
	if err != nil {
		return approvals.ApprovalTicket{}, err
	}
	approvals.FireCreateAudit(s.onCreate, ticket)
	return ticket, nil
}

// ListApprovals 实现 approvals.Store：status 过滤 + created_at 降序分页。
func (s *ApprovalsStore) ListApprovals(status string, limit, offset int) ([]approvals.ApprovalTicket, int, error) {
	if s.db == nil {
		return nil, 0, fmt.Errorf("database is nil")
	}
	where := ""
	args := []interface{}{}
	if status != "" {
		where = " WHERE status = ?"
		args = append(args, status)
	}
	var total int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM approvals"+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	queryArgs := append(append([]interface{}(nil), args...), limit, offset)
	rows, err := s.db.Query(`
		SELECT `+approvalColumns+`
		FROM approvals`+where+` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []approvals.ApprovalTicket{}
	for rows.Next() {
		t, err := scanApproval(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, t)
	}
	return out, total, rows.Err()
}

// GetApproval 实现 approvals.Store。
func (s *ApprovalsStore) GetApproval(id string) (approvals.ApprovalTicket, bool) {
	if s.db == nil {
		return approvals.ApprovalTicket{}, false
	}
	row := s.db.QueryRow(`SELECT `+approvalColumns+` FROM approvals WHERE id = ?`, id)
	t, err := scanApproval(row)
	if err != nil {
		return approvals.ApprovalTicket{}, false
	}
	return t, true
}

// Decide 实现 approvals.Store：pending → approved|denied；已决策返回 AlreadyDecidedError。
func (s *ApprovalsStore) Decide(id, decision, decider, note string) (approvals.ApprovalTicket, error) {
	if decision != approvals.StatusApproved && decision != approvals.StatusDenied {
		return approvals.ApprovalTicket{}, approvals.ErrInvalidDecision
	}
	if s.db == nil {
		return approvals.ApprovalTicket{}, fmt.Errorf("database is nil")
	}
	t, ok := s.GetApproval(id)
	if !ok {
		return approvals.ApprovalTicket{}, approvals.ErrNotFound
	}
	if t.Status != approvals.StatusPending {
		return t, approvals.AlreadyDecidedError{Status: t.Status}
	}
	now := time.Now().Format(approvals.TimeLayout)
	res, err := s.db.Exec(`
		UPDATE approvals SET status = ?, decided_by = ?, decided_at = ?, decision_note = ? WHERE id = ? AND status = ?`,
		decision, decider, now, approvals.ClampText(note, approvals.MaxDecisionNoteLen), id, approvals.StatusPending)
	if err != nil {
		return approvals.ApprovalTicket{}, err
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return approvals.ApprovalTicket{}, err
	}
	updated, ok := s.GetApproval(id)
	if !ok {
		return approvals.ApprovalTicket{}, approvals.ErrNotFound
	}
	if rows != 1 {
		return updated, approvals.AlreadyDecidedError{Status: updated.Status}
	}
	return updated, nil
}

// BeginReplay atomically consumes one persisted attempt, before any side effect.
func (s *ApprovalsStore) BeginReplay(id string) (approvals.ApprovalTicket, error) {
	if s.db == nil {
		return approvals.ApprovalTicket{}, fmt.Errorf("database is nil")
	}
	res, err := s.db.Exec(`UPDATE approvals SET attempts = attempts + 1 WHERE id = ? AND status = ? AND attempts < ?`,
		id, approvals.StatusApproved, approvals.MaxReplayAttempts)
	if err != nil {
		return approvals.ApprovalTicket{}, err
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return approvals.ApprovalTicket{}, err
	}
	if rows == 0 {
		// Recover an interrupted last attempt: never dispatch a fifth operation.
		if _, err := s.db.Exec(`UPDATE approvals SET status = ? WHERE id = ? AND status = ? AND attempts >= ?`,
			approvals.StatusFailed, id, approvals.StatusApproved, approvals.MaxReplayAttempts); err != nil {
			return approvals.ApprovalTicket{}, err
		}
	}
	t, ok := s.GetApproval(id)
	if !ok {
		return approvals.ApprovalTicket{}, approvals.ErrNotFound
	}
	if rows != 1 {
		return t, approvals.ReplayConflictError{Status: t.Status}
	}
	return t, nil
}

// FinishReplay is conditional on both state and claimed attempt number. A late
// or duplicate completion cannot overwrite a newer attempt or terminal state.
func (s *ApprovalsStore) FinishReplay(id string, attempt int, out approvals.ReplayOutcome) (approvals.ApprovalTicket, error) {
	if s.db == nil {
		return approvals.ApprovalTicket{}, fmt.Errorf("database is nil")
	}
	if attempt < 1 || attempt > approvals.MaxReplayAttempts {
		return approvals.ApprovalTicket{}, approvals.ReplayConflictError{Status: approvals.StatusApproved}
	}
	res, err := s.db.Exec(`UPDATE approvals SET status = ?, result = ?, http_status = ? WHERE id = ? AND status = ? AND attempts = ?`,
		approvals.ReplayStatus(attempt, out.Success), approvals.ClampText(out.Summary, 512), out.HTTPStatus,
		id, approvals.StatusApproved, attempt)
	if err != nil {
		return approvals.ApprovalTicket{}, err
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return approvals.ApprovalTicket{}, err
	}
	t, ok := s.GetApproval(id)
	if !ok {
		return approvals.ApprovalTicket{}, approvals.ErrNotFound
	}
	if rows != 1 {
		return t, approvals.ReplayConflictError{Status: t.Status}
	}
	return t, nil
}

var _ approvals.ReplayStore = (*ApprovalsStore)(nil)

func scanApproval(sc rowScanner) (approvals.ApprovalTicket, error) {
	var t approvals.ApprovalTicket
	var bodyRetained []byte
	if err := sc.Scan(&t.ID, &t.ActionType, &t.Display, &t.Note, &t.Method, &t.Path, &t.Query, &bodyRetained,
		&t.ProjectID, &t.Requester, &t.Status, &t.DecidedBy, &t.DecidedAt, &t.DecisionNote, &t.Result, &t.HTTPStatus, &t.CreatedAt,
		&t.Attempts, &t.ContentType); err != nil {
		return approvals.ApprovalTicket{}, err
	}
	t.BodyRetained = bodyRetained
	t.BodyPreview = approvals.BodyPreview(bodyRetained)
	return t, nil
}
