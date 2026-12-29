package approvals

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func replayTicket(t *testing.T, s *MemStore) ApprovalTicket {
	t.Helper()
	a, err := s.CreateApprovalTicket(TicketRequest{ActionType: ActionTerminalCommand, Method: "POST", Path: "/api/terminal/run", Query: "mode=a%2Bb&mode=c", ContentType: "multipart/form-data; boundary=fixture", Body: []byte("private\x00request"), Requester: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	a, err = s.Decide(a.ID, StatusApproved, "bob", "")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func replayExecutor(t *testing.T, s ReplayStore, target http.Handler, audit func(ReplayEvent)) *ReplayExecutor {
	t.Helper()
	routes, err := NewDefaultGateRouter()
	if err != nil {
		t.Fatal(err)
	}
	return NewReplayExecutor(s, routes, target, audit)
}

func TestReplayReconstructsSnapshotAndIdentity(t *testing.T) {
	s := NewMemStore()
	a := replayTicket(t, s)
	var events []ReplayEvent
	e := replayExecutor(t, s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		grant, ok := ReplayGrantForRequest(r)
		if !ok || grant.Actor != "system:replay" || grant.OnBehalfOf != "bob" || grant.ID != a.ID {
			t.Errorf("bad grant: %+v %v", grant, ok)
		}
		if r.Method != "POST" || r.URL.Path != "/api/terminal/run" || r.URL.RawQuery != "mode=a%2Bb&mode=c" {
			t.Errorf("request not reconstructed: %s %s", r.Method, r.URL)
		}
		if r.Header.Get("Content-Type") != "multipart/form-data; boundary=fixture" || len(r.Header) != 1 {
			t.Errorf("headers: %+v", r.Header)
		}
		body, _ := io.ReadAll(r.Body)
		if string(body) != "private\x00request" {
			t.Errorf("body changed: %q", body)
		}
		w.WriteHeader(201)
		_, _ = io.WriteString(w, `{"token":"RESPONSE_SECRET","nested":{"password":"hidden"}}`)
	}), func(ev ReplayEvent) { events = append(events, ev) })
	got, err := e.Replay(context.Background(), a.ID, "carol")
	if err != nil || got.Status != StatusExecuted || got.Attempts != 1 || got.HTTPStatus != 201 {
		t.Fatalf("got %+v, %v", got, err)
	}
	if strings.Contains(got.Result, "RESPONSE_SECRET") || strings.Contains(got.Result, "hidden") || !json.Valid([]byte(got.Result)) {
		t.Fatalf("unsafe summary %s", got.Result)
	}
	if len(events) != 1 || events[0].Actor != "system:replay" || events[0].OnBehalfOf != "bob" || events[0].Attempts != 1 || events[0].HTTPStatus != 201 {
		t.Fatalf("events %+v", events)
	}
	_, err = e.Replay(context.Background(), a.ID, "carol")
	var conflict ReplayConflictError
	if !errors.As(err, &conflict) || conflict.Status != StatusExecuted {
		t.Fatalf("terminal replay: %v", err)
	}
}

func TestReplayFourManualAttemptsSurviveExecutorRestart(t *testing.T) {
	s := NewMemStore()
	a := replayTicket(t, s)
	var calls int
	var events []ReplayEvent
	target := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(503) })
	for n := 1; n <= 4; n++ {
		e := replayExecutor(t, s, target, func(ev ReplayEvent) { events = append(events, ev) })
		got, err := e.Replay(context.Background(), a.ID, "operator")
		status := StatusApproved
		if n == 4 {
			status = StatusFailed
		}
		if err != nil || got.Attempts != n || got.Status != status || got.HTTPStatus != 503 || calls != n {
			t.Fatalf("try %d: %+v %v calls=%d", n, got, err, calls)
		}
	}
	e := replayExecutor(t, s, target, func(ev ReplayEvent) { events = append(events, ev) })
	_, err := e.Replay(context.Background(), a.ID, "operator")
	var conflict ReplayConflictError
	if !errors.As(err, &conflict) || conflict.Status != StatusFailed || calls != 4 || len(events) != 4 {
		t.Fatalf("limit: %v calls=%d events=%+v", err, calls, events)
	}
	for i, ev := range events {
		if ev.Attempts != i+1 || ev.OnBehalfOf != "bob" {
			t.Errorf("audit %d: %+v", i, ev)
		}
	}
}

func TestReplayOrderAndOnlyApproved(t *testing.T) {
	s := NewMemStore()
	a := replayTicket(t, s)
	e := replayExecutor(t, s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("rejected replay executed") }), nil)
	if _, err := e.Replay(context.Background(), "absent", "alice"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("404 order: %v", err)
	}
	if _, err := e.Replay(context.Background(), a.ID, "alice"); !errors.Is(err, ErrReplayForbidden) {
		t.Fatalf("SoD: %v", err)
	}
	for _, status := range []string{StatusPending, StatusDenied} {
		b, _ := s.CreateApprovalTicket(TicketRequest{ActionType: ActionTerminalCommand, Requester: "alice", Method: "POST", Path: "/api/terminal/run"})
		if status == StatusDenied {
			_, _ = s.Decide(b.ID, status, "bob", "")
		}
		_, err := e.Replay(context.Background(), b.ID, "alice")
		if !errors.Is(err, ErrReplayForbidden) {
			t.Errorf("SoD before %s: %v", status, err)
		}
		_, err = e.Replay(context.Background(), b.ID, "carol")
		var conflict ReplayConflictError
		if !errors.As(err, &conflict) || conflict.Status != status {
			t.Errorf("%s: %v", status, err)
		}
	}
	got, _ := s.GetApproval(a.ID)
	if got.Attempts != 0 {
		t.Fatalf("rejections consumed attempts: %+v", got)
	}
}

func TestReplayDeadlineAndBusyUntilWorkerStops(t *testing.T) {
	s := NewMemStore()
	a := replayTicket(t, s)
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	e := replayExecutor(t, s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		close(entered)
		<-release
		w.WriteHeader(200)
	}), nil)
	var cancel context.CancelFunc
	e.timeoutContext = func(parent context.Context, d time.Duration) (context.Context, context.CancelFunc) {
		if d != 30*time.Second {
			t.Errorf("deadline=%v", d)
		}
		ctx, c := context.WithCancel(parent)
		cancel = c
		return ctx, c
	}
	done := make(chan ApprovalTicket, 1)
	go func() { got, _ := e.Replay(context.Background(), a.ID, "carol"); done <- got }()
	<-entered
	_, err := e.Replay(context.Background(), a.ID, "carol")
	var conflict ReplayConflictError
	if !errors.As(err, &conflict) || conflict.Status != StatusApproved {
		t.Fatalf("parallel replay: %v", err)
	}
	cancel()
	select {
	case got := <-done:
		if got.Status != StatusApproved || got.HTTPStatus != 504 || got.Attempts != 1 {
			t.Errorf("timeout: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("deadline did not return")
	}
	_, err = e.Replay(context.Background(), a.ID, "carol")
	if !errors.As(err, &conflict) || calls.Load() != 1 {
		t.Errorf("timed out worker allowed overlap: %v %d", err, calls.Load())
	}
	close(release)
}

func TestReplayPanicIsFailureAndDoesNotLeak(t *testing.T) {
	s := NewMemStore()
	a := replayTicket(t, s)
	e := replayExecutor(t, s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { panic("SECRET_PANIC") }), nil)
	got, err := e.Replay(context.Background(), a.ID, "carol")
	if err != nil || got.Status != StatusApproved || got.HTTPStatus != 500 || strings.Contains(got.Result, "SECRET_PANIC") {
		t.Fatalf("panic: %+v %v", got, err)
	}
}

func TestReplayStoreRejectsStaleCompletionAndOverBudgetAfterCrash(t *testing.T) {
	s := NewMemStore()
	a := replayTicket(t, s)
	first, err := s.BeginReplay(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.FinishReplay(a.ID, first.Attempts+1, ReplayOutcome{HTTPStatus: 200, Success: true, Summary: "wrong"}); err == nil {
		t.Fatal("stale completion accepted")
	}
	for n := 2; n <= 4; n++ {
		if _, err = s.BeginReplay(a.ID); err != nil {
			t.Fatal(err)
		}
	}
	_, err = s.BeginReplay(a.ID)
	var conflict ReplayConflictError
	if !errors.As(err, &conflict) || conflict.Status != StatusFailed {
		t.Fatalf("exhausted after interrupted attempt: %v", err)
	}
}

func TestReplayFourthAttemptMaySucceed(t *testing.T) {
	s := NewMemStore()
	a := replayTicket(t, s)
	calls := 0
	e := replayExecutor(t, s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls < 4 {
			w.WriteHeader(502)
			return
		}
		w.WriteHeader(204)
	}), nil)
	for n := 1; n <= 4; n++ {
		got, err := e.Replay(context.Background(), a.ID, "operator")
		if err != nil {
			t.Fatal(err)
		}
		if n == 4 && (got.Status != StatusExecuted || got.Attempts != 4 || got.HTTPStatus != 204) {
			t.Fatalf("fourth success: %+v", got)
		}
	}
}

func TestReplayEmptyContentTypeAndNoCredentialForwarding(t *testing.T) {
	s := NewMemStore()
	a, _ := s.CreateApprovalTicket(TicketRequest{ActionType: ActionTerminalCommand, Method: "POST", Path: "/api/terminal/run", Requester: "alice"})
	_, _ = s.Decide(a.ID, StatusApproved, "bob", "")
	e := replayExecutor(t, s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header) != 0 {
			t.Errorf("unexpected forwarded headers: %v", r.Header)
		}
		mutated := r.Clone(r.Context())
		mutated.URL.Path = "/api/c2/tasks"
		if _, ok := ReplayGrantForRequest(mutated); ok {
			t.Error("grant accepted a different target")
		}
		w.WriteHeader(204)
	}), nil)
	if _, err := e.Replay(context.Background(), a.ID, "carol"); err != nil {
		t.Fatal(err)
	}
}

func TestReplayStreamingTimeoutPreservesWrittenHTTPStatus(t *testing.T) {
	s := NewMemStore()
	a := replayTicket(t, s)
	var cancel context.CancelFunc
	e := replayExecutor(t, s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: fixture\n\n")
		w.(http.Flusher).Flush()
		cancel()
		<-r.Context().Done()
	}), nil)
	e.timeoutContext = func(parent context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
		ctx, c := context.WithCancel(parent)
		cancel = c
		return ctx, c
	}
	got, err := e.Replay(context.Background(), a.ID, "carol")
	if err != nil || got.HTTPStatus != 200 || got.Status != StatusApproved || !strings.Contains(got.Result, `"kind":"timeout"`) {
		t.Fatalf("streaming timeout: %+v %v", got, err)
	}
}

func TestReplayBusinessFailuresInsideHTTP200(t *testing.T) {
	for _, tc := range []struct {
		path, action, body string
		success            bool
	}{
		{"/api/terminal/run", ActionTerminalCommand, `{"stdout":"fixture","stderr":"PRIVATE_ERROR","exit_code":2,"error":"PRIVATE_ERROR"}`, false},
		{"/api/terminal/run", ActionTerminalCommand, `{"stdout":"contains \\\"exit_code\\\":9","exit_code":0}`, true},
		{"/api/webshell/exec", ActionWebshellExec, `{"output":"PRIVATE_OUTPUT","http_code":500,"ok":false}`, false},
		{"/api/webshell/file", ActionWebshellExec, `{"output":"PRIVATE_OUTPUT","ok":false,"error":"PRIVATE_ERROR"}`, false},
		{"/api/webshell/exec", ActionWebshellExec, `{"output":"{\"ok\":false}","ok":true}`, true},
		{"/api/terminal/run/stream", ActionTerminalCommand, "data:{\"t\":\"out\",\"d\":\"{\\\"t\\\":\\\"exit\\\",\\\"c\\\":0}\",\"c\":0}\n\ndata:{\"t\":\"exit\",\"c\":7}\n\n", false},
		{"/api/terminal/run/stream", ActionTerminalCommand, "data:{\"t\":\"err\",\"d\":\"PRIVATE_ERROR\",\"c\":0}\n\ndata:{\"t\":\"exit\",\"c\":0}\n\n", true},
		{"/api/terminal/run/stream", ActionTerminalCommand, "data:{\"t\":\"out\",\"d\":\"no completion\",\"c\":0}\n\n", false},
		{"/api/c2/tasks", ActionC2Command, `{"task":{"status":"queued","ok":false}}`, true},
	} {
		t.Run(tc.path+tc.body[:8], func(t *testing.T) {
			s := NewMemStore()
			a, _ := s.CreateApprovalTicket(TicketRequest{ActionType: tc.action, Method: "POST", Path: tc.path, Requester: "alice"})
			_, _ = s.Decide(a.ID, StatusApproved, "bob", "")
			e := replayExecutor(t, s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(200)
				// Fragment keys, values and SSE framing across writes.
				for _, b := range []byte(tc.body) {
					_, _ = w.Write([]byte{b})
				}
			}), nil)
			got, err := e.Replay(context.Background(), a.ID, "carol")
			want := StatusApproved
			if tc.success {
				want = StatusExecuted
			}
			if err != nil || got.Status != want || got.HTTPStatus != 200 {
				t.Fatalf("business outcome: %+v %v want %s", got, err, want)
			}
			if strings.Contains(got.Result, "PRIVATE_") {
				t.Fatalf("sensitive summary %s", got.Result)
			}
			if !tc.success && !strings.Contains(tc.body, "no completion") && !strings.Contains(got.Result, `"kind":"business_failure"`) {
				t.Fatalf("explicit failure metadata was not recognized: %s", got.Result)
			}
		})
	}
}

func TestReplayLargeOutputDoesNotHideBusinessFailure(t *testing.T) {
	s := NewMemStore()
	a := replayTicket(t, s)
	e := replayExecutor(t, s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"stdout":"`)
		chunk := strings.Repeat("p", 4096)
		for i := 0; i < 512; i++ {
			_, _ = io.WriteString(w, chunk)
		}
		_, _ = io.WriteString(w, `","exit_code":-1,"stderr":"PRIVATE_ERROR"}`)
	}), nil)
	got, err := e.Replay(context.Background(), a.ID, "carol")
	if err != nil || got.Status != StatusApproved || got.HTTPStatus != 200 || len(got.Result) > 512 || strings.Contains(got.Result, "PRIVATE_ERROR") || !strings.Contains(got.Result, `"exit_code":-1`) {
		t.Fatalf("large output: %+v %v", got, err)
	}
}
