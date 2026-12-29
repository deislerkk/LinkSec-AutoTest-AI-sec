package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"

	"linksec-ai/internal/approvals"
)

// approvalSQLFixture exercises the adapter's emitted SQL and bound values,
// without opening mattn's CGO-only SQLite driver. It is not a SQLite engine.
type approvalSQLFixture struct {
	mu           sync.Mutex
	columns      map[string]bool
	rows         map[string][]driver.Value
	alters       int
	failDDL      bool
	loseDecision bool
}
type approvalConnector struct{ state *approvalSQLFixture }

func (c approvalConnector) Connect(context.Context) (driver.Conn, error) {
	return approvalConnection{c.state}, nil
}
func (c approvalConnector) Driver() driver.Driver { return approvalDriver{c.state} }

type approvalDriver struct{ state *approvalSQLFixture }

func (d approvalDriver) Open(string) (driver.Conn, error) { return approvalConnection{d.state}, nil }

type approvalConnection struct{ state *approvalSQLFixture }

func (c approvalConnection) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("fixture: prepare not supported")
}
func (c approvalConnection) Close() error { return nil }
func (c approvalConnection) Begin() (driver.Tx, error) {
	return nil, errors.New("fixture: transaction not supported")
}

const approvalFixtureColumns = "id, action_type, display, note, method, path, query, body_retained, project_id, requester, status, decided_by, decided_at, decision_note, result, http_status, created_at, attempts, content_type"

func (c approvalConnection) ExecContext(_ context.Context, q string, a []driver.NamedValue) (driver.Result, error) {
	s := c.state
	s.mu.Lock()
	defer s.mu.Unlock()
	q = strings.Join(strings.Fields(q), " ")
	if strings.HasPrefix(q, "ALTER TABLE approvals ADD COLUMN ") {
		if s.failDDL {
			return nil, errors.New("fixture DDL failure")
		}
		var column string
		switch q {
		case "ALTER TABLE approvals ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0":
			column = "attempts"
		case "ALTER TABLE approvals ADD COLUMN content_type TEXT NOT NULL DEFAULT ''":
			column = "content_type"
		default:
			return nil, fmt.Errorf("unexpected migration %s", q)
		}
		if s.columns[column] {
			return nil, errors.New("duplicate column")
		}
		s.columns[column] = true
		s.alters++
		return driver.RowsAffected(0), nil
	}
	if strings.HasPrefix(q, "INSERT INTO approvals (") {
		if !strings.Contains(q, "("+approvalFixtureColumns+")") || len(a) != 19 {
			return nil, fmt.Errorf("unexpected insert/args: %s (%d)", q, len(a))
		}
		row := make([]driver.Value, len(a))
		for i, v := range a {
			row[i] = v.Value
		}
		s.rows[a[0].Value.(string)] = row
		return driver.RowsAffected(1), nil
	}
	switch q {
	case "UPDATE approvals SET attempts = attempts + 1 WHERE id = ? AND status = ? AND attempts < ?":
		row := s.rows[a[0].Value.(string)]
		if row == nil || row[10] != a[1].Value || row[17].(int64) >= a[2].Value.(int64) {
			return driver.RowsAffected(0), nil
		}
		row[17] = row[17].(int64) + 1
	case "UPDATE approvals SET status = ? WHERE id = ? AND status = ? AND attempts >= ?":
		row := s.rows[a[1].Value.(string)]
		if row == nil || row[10] != a[2].Value || row[17].(int64) < a[3].Value.(int64) {
			return driver.RowsAffected(0), nil
		}
		row[10] = a[0].Value
	case "UPDATE approvals SET status = ?, result = ?, http_status = ? WHERE id = ? AND status = ? AND attempts = ?":
		row := s.rows[a[3].Value.(string)]
		if row == nil || row[10] != a[4].Value || row[17] != a[5].Value {
			return driver.RowsAffected(0), nil
		}
		row[10] = a[0].Value
		row[14] = a[1].Value
		row[15] = a[2].Value
	case "UPDATE approvals SET status = ?, decided_by = ?, decided_at = ?, decision_note = ? WHERE id = ? AND status = ?":
		row := s.rows[a[4].Value.(string)]
		if row == nil {
			return driver.RowsAffected(0), nil
		}
		if s.loseDecision {
			row[10] = "executed"
			s.loseDecision = false
		}
		if row[10] != a[5].Value {
			return driver.RowsAffected(0), nil
		}
		for i := 0; i < 4; i++ {
			idx := 10 + i
			row[idx] = a[i].Value
		}
	default:
		return nil, fmt.Errorf("unexpected or unguarded SQL: %s", q)
	}
	return driver.RowsAffected(1), nil
}

type approvalFixtureRows struct {
	columns []string
	values  [][]driver.Value
	index   int
}

func (r *approvalFixtureRows) Columns() []string { return r.columns }
func (r *approvalFixtureRows) Close() error      { return nil }
func (r *approvalFixtureRows) Next(dest []driver.Value) error {
	if r.index >= len(r.values) {
		return io.EOF
	}
	copy(dest, r.values[r.index])
	r.index++
	return nil
}
func (c approvalConnection) QueryContext(_ context.Context, q string, a []driver.NamedValue) (driver.Rows, error) {
	s := c.state
	s.mu.Lock()
	defer s.mu.Unlock()
	q = strings.Join(strings.Fields(q), " ")
	if q == "SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?" {
		if a[0].Value != "approvals" {
			return nil, errors.New("wrong migration table")
		}
		var count int64
		if s.columns[a[1].Value.(string)] {
			count = 1
		}
		return &approvalFixtureRows{columns: []string{"count"}, values: [][]driver.Value{{count}}}, nil
	}
	count := strings.HasPrefix(q, "SELECT COUNT(*) FROM approvals")
	if !count && !strings.HasPrefix(q, "SELECT "+approvalFixtureColumns+" FROM approvals") {
		return nil, fmt.Errorf("unexpected select: %s", q)
	}
	values := [][]driver.Value{}
	for _, row := range s.rows {
		if strings.Contains(q, "WHERE id = ?") && row[0] != a[0].Value {
			continue
		}
		if strings.Contains(q, "WHERE status = ?") && row[10] != a[0].Value {
			continue
		}
		values = append(values, append([]driver.Value(nil), row...))
	}
	if count {
		return &approvalFixtureRows{columns: []string{"count"}, values: [][]driver.Value{{int64(len(values))}}}, nil
	}
	return &approvalFixtureRows{columns: strings.Split(approvalFixtureColumns, ", "), values: values}, nil
}
func approvalSQLStore(t *testing.T, state *approvalSQLFixture) *ApprovalsStore {
	t.Helper()
	db := sql.OpenDB(approvalConnector{state})
	t.Cleanup(func() { _ = db.Close() })
	return NewApprovalsStore(&DB{DB: db})
}
func newApprovalSQLState() *approvalSQLFixture {
	return &approvalSQLFixture{columns: map[string]bool{}, rows: map[string][]driver.Value{}}
}

func TestApprovalsReplaySQLMigrationIdempotent(t *testing.T) {
	state := newApprovalSQLState()
	s := approvalSQLStore(t, state)
	if err := s.EnsureReplaySchema(); err != nil {
		t.Fatal(err)
	}
	if err := s.EnsureReplaySchema(); err != nil {
		t.Fatal(err)
	}
	if state.alters != 2 {
		t.Fatalf("migrations=%d want exactly 2", state.alters)
	}
	state = newApprovalSQLState()
	state.failDDL = true
	if err := approvalSQLStore(t, state).EnsureReplaySchema(); err == nil {
		t.Fatal("migration error hidden")
	}
}

func TestApprovalsReplaySQLRoundTripAndPersistentBudget(t *testing.T) {
	state := newApprovalSQLState()
	s := approvalSQLStore(t, state)
	if err := s.EnsureReplaySchema(); err != nil {
		t.Fatal(err)
	}
	a, err := s.CreateApprovalTicket(approvals.TicketRequest{ActionType: approvals.ActionTerminalCommand, Method: "POST", Path: "/api/terminal/run", Query: "arg='; fixture", Body: []byte("private\x00body"), ContentType: "multipart/form-data; boundary=original", Requester: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	a, err = s.Decide(a.ID, approvals.StatusApproved, "bob", "")
	if err != nil {
		t.Fatal(err)
	}
	for n := 1; n <= 4; n++ {
		// Recreate both store and sql.DB; only the external database fixture persists.
		s = approvalSQLStore(t, state)
		claimed, err := s.BeginReplay(a.ID)
		if err != nil || claimed.Attempts != n {
			t.Fatalf("claim %d: %+v %v", n, claimed, err)
		}
		if string(claimed.BodyRetained) != "private\x00body" || claimed.ContentType != "multipart/form-data; boundary=original" || claimed.Query != "arg='; fixture" {
			t.Fatalf("snapshot changed: %+v", claimed)
		}
		if _, err = s.FinishReplay(a.ID, n+1, approvals.ReplayOutcome{HTTPStatus: 200, Success: true}); err == nil {
			t.Fatal("stale completion accepted")
		}
		got, err := s.FinishReplay(a.ID, n, approvals.ReplayOutcome{HTTPStatus: 503, Summary: `{"kind":"http","success":false}`})
		want := approvals.StatusApproved
		if n == 4 {
			want = approvals.StatusFailed
		}
		if err != nil || got.Status != want || got.Attempts != n || got.HTTPStatus != 503 || got.Result != `{"kind":"http","success":false}` {
			t.Fatalf("finish %d: %+v %v", n, got, err)
		}
	}
	s = approvalSQLStore(t, state)
	_, err = s.BeginReplay(a.ID)
	var conflict approvals.ReplayConflictError
	if !errors.As(err, &conflict) || conflict.Status != approvals.StatusFailed {
		t.Fatalf("limit after reopen: %v", err)
	}
	list, total, err := s.ListApprovals("failed", 50, 0)
	if err != nil || total != 1 || len(list) != 1 || list[0].Attempts != 4 || list[0].HTTPStatus != 503 {
		t.Fatalf("list: %+v %d %v", list, total, err)
	}
}

func TestApprovalsReplaySQLSuccessAndDecisionCAS(t *testing.T) {
	state := newApprovalSQLState()
	s := approvalSQLStore(t, state)
	if err := s.EnsureReplaySchema(); err != nil {
		t.Fatal(err)
	}
	a, err := s.CreateApprovalTicket(approvals.TicketRequest{ActionType: approvals.ActionTerminalCommand, Requester: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	state.loseDecision = true
	_, err = s.Decide(a.ID, approvals.StatusApproved, "bob", "")
	var decided approvals.AlreadyDecidedError
	if !errors.As(err, &decided) || decided.Status != approvals.StatusExecuted {
		t.Fatalf("terminal state overwritten: %v", err)
	}
	b, _ := s.CreateApprovalTicket(approvals.TicketRequest{ActionType: approvals.ActionTerminalCommand, Requester: "alice"})
	_, _ = s.Decide(b.ID, approvals.StatusApproved, "bob", "")
	claimed, err := s.BeginReplay(b.ID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.FinishReplay(b.ID, claimed.Attempts, approvals.ReplayOutcome{HTTPStatus: 204, Success: true, Summary: strings.Repeat("x", 600)})
	if err != nil || got.Status != approvals.StatusExecuted || got.HTTPStatus != 204 || len(got.Result) != 512 {
		t.Fatalf("success: %+v %v", got, err)
	}
	_, err = s.BeginReplay(b.ID)
	var conflict approvals.ReplayConflictError
	if !errors.As(err, &conflict) || conflict.Status != approvals.StatusExecuted {
		t.Fatalf("executed retried: %v", err)
	}
}

func TestApprovalsReplaySQLInterruptedLastAttemptAndNonApproved(t *testing.T) {
	state := newApprovalSQLState()
	s := approvalSQLStore(t, state)
	if err := s.EnsureReplaySchema(); err != nil {
		t.Fatal(err)
	}
	a, _ := s.CreateApprovalTicket(approvals.TicketRequest{ActionType: approvals.ActionTerminalCommand, Requester: "alice"})
	_, err := s.BeginReplay(a.ID)
	var conflict approvals.ReplayConflictError
	if !errors.As(err, &conflict) || conflict.Status != approvals.StatusPending {
		t.Fatalf("pending: %v", err)
	}
	_, _ = s.Decide(a.ID, approvals.StatusApproved, "bob", "")
	for n := 1; n <= 4; n++ {
		if _, err = s.BeginReplay(a.ID); err != nil {
			t.Fatal(err)
		}
	}
	s = approvalSQLStore(t, state)
	_, err = s.BeginReplay(a.ID)
	if !errors.As(err, &conflict) || conflict.Status != approvals.StatusFailed {
		t.Fatalf("interrupted fourth: %v", err)
	}
	got, _ := s.GetApproval(a.ID)
	if got.Attempts != 4 {
		t.Fatalf("budget changed: %+v", got)
	}
	if _, err = s.BeginReplay("missing"); !errors.Is(err, approvals.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
}

// TestApprovalsStoreCreateAuditHook 静态断言：生产 SQLite store 已装配 approval_create 审计钩子
// （onCreate 字段 + SetCreateAudit + 成功创建后调用 approvals.FireCreateAudit），
// 防止与 MemStore 双实现漂移（契约 §1.4「approval_create（创建接缝触发）」生产链路落地）。
func TestApprovalsStoreCreateAuditHook(t *testing.T) {
	src, err := os.ReadFile("approvals_store.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	for _, want := range []string{
		"onCreate",
		"SetCreateAudit",
		"approvals.CreateAuditFunc",
		"approvals.FireCreateAudit",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("approvals_store.go 缺审批创建审计钩子 %q", want)
		}
	}
}
