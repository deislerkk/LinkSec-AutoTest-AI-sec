package approvals

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"
)

const (
	ReplayActor       = "system:replay"
	MaxReplayAttempts = 4 // v1.2 §9.1: first attempt + three manual retries
	ReplayTimeout     = 30 * time.Second
)

var ErrReplayForbidden = errors.New("职责分离：发起人不得回放自己发起的审批单")

// ReplayConflictError carries the current state for every 409, including busy.
type ReplayConflictError struct{ Status string }

func (e ReplayConflictError) Error() string {
	return "审批单不可回放或正在回放：" + e.Status
}

// ReplayStore persists the attempt BEFORE dispatch, so restart cannot reset the budget.
type ReplayStore interface {
	Store
	BeginReplay(id string) (ApprovalTicket, error)
	FinishReplay(id string, attempt int, outcome ReplayOutcome) (ApprovalTicket, error)
}

type ReplayOutcome struct {
	HTTPStatus int
	Success    bool
	Summary    string
}

type ReplayEvent struct {
	ID         string
	Attempts   int
	Actor      string
	OnBehalfOf string
	HTTPStatus int
	Result     string
	Status     string
}

// ReplayGrant is an operation-specific capability created only after a persisted
// approval is claimed. It grants this frozen route/request, never a user session.
type ReplayGrant struct {
	ID                  string
	Actor               string
	OnBehalfOf          string
	Route               GateRoute
	method, path, query string
}
type replayContextKey struct{}

// ReplayGrantForRequest is read-only: neither headers, Gin string keys nor JSON
// can construct the private context key. A grant cannot be reused on another URL.
func ReplayGrantForRequest(r *http.Request) (ReplayGrant, bool) {
	if r == nil || r.URL == nil {
		return ReplayGrant{}, false
	}
	g, ok := r.Context().Value(replayContextKey{}).(ReplayGrant)
	return g, ok && g.ID != "" && g.Actor == ReplayActor &&
		g.method == r.Method && g.path == r.URL.Path && g.query == r.URL.RawQuery
}

type ReplayExecutor struct {
	store          ReplayStore
	routes         *GateRouter
	target         http.Handler
	audit          func(ReplayEvent)
	timeoutContext func(context.Context, time.Duration) (context.Context, context.CancelFunc)
	mu             sync.Mutex
	active         map[string]bool
}

// NewReplayExecutor is assembled once. The target is an in-process dispatcher;
// it must never be a network client, redirect follower or caller-supplied URL.
func NewReplayExecutor(store ReplayStore, routes *GateRouter, target http.Handler, audit func(ReplayEvent)) *ReplayExecutor {
	return &ReplayExecutor{store: store, routes: routes, target: target, audit: audit,
		timeoutContext: context.WithTimeout, active: make(map[string]bool)}
}

func (e *ReplayExecutor) release(id string) { e.mu.Lock(); delete(e.active, id); e.mu.Unlock() }

func (e *ReplayExecutor) Replay(parent context.Context, id, requester string) (ApprovalTicket, error) {
	t, ok := e.store.GetApproval(id)
	if !ok {
		return ApprovalTicket{}, ErrNotFound
	}
	if requester == "" {
		requester = "anonymous"
	}
	if t.Requester == requester {
		return t, ErrReplayForbidden
	}
	if t.Status != StatusApproved {
		return t, ReplayConflictError{Status: t.Status}
	}
	e.mu.Lock()
	if e.active[id] {
		e.mu.Unlock()
		return t, ReplayConflictError{Status: t.Status}
	}
	e.active[id] = true
	e.mu.Unlock()
	t, err := e.store.BeginReplay(id)
	if err != nil {
		e.release(id)
		return t, err
	}
	ctx, cancel := e.timeoutContext(parent, ReplayTimeout)
	defer cancel()
	done := make(chan ReplayOutcome, 1)
	stopped := make(chan struct{})
	// A timed-out handler may ignore cancellation. Keep the single-flight slot
	// until it actually stops, preventing a second non-idempotent operation.
	defer func() {
		select {
		case <-stopped:
			e.release(id)
		default:
			go func() { <-stopped; e.release(id) }()
		}
	}()
	w := &replayResponse{header: make(http.Header), semantics: replaySemantics{path: t.Path}}
	go func() {
		outcome := ReplayOutcome{}
		defer func() {
			if recover() != nil {
				outcome = w.outcome(http.StatusInternalServerError, "panic", false)
			}
			close(stopped)
			done <- outcome
		}()
		route, matched := e.routes.Match(t.Method, t.Path)
		if !matched || route.ActionType != t.ActionType || t.DecidedBy == "" || e.target == nil {
			outcome = w.outcome(http.StatusForbidden, "invalid_target", false)
			return
		}
		grant := ReplayGrant{ID: t.ID, Actor: ReplayActor, OnBehalfOf: t.DecidedBy, Route: route,
			method: t.Method, path: t.Path, query: t.Query}
		u := &url.URL{Path: t.Path, RawQuery: t.Query}
		r := (&http.Request{Method: t.Method, URL: u, Header: make(http.Header),
			Body: io.NopCloser(bytes.NewReader(t.BodyRetained)), ContentLength: int64(len(t.BodyRetained)),
			RequestURI: u.RequestURI()}).WithContext(context.WithValue(ctx, replayContextKey{}, grant))
		defer r.Body.Close()
		if t.ContentType != "" {
			r.Header.Set("Content-Type", t.ContentType)
		}
		if ctx.Err() != nil {
			outcome = w.outcome(http.StatusGatewayTimeout, "timeout", false)
			return
		}
		e.target.ServeHTTP(w, r)
		outcome = w.outcome(http.StatusOK, "http", true)
	}()
	var outcome ReplayOutcome
	select {
	case outcome = <-done:
		if ctx.Err() != nil {
			outcome = w.outcome(http.StatusGatewayTimeout, "timeout", false)
		}
	case <-ctx.Done():
		outcome = w.outcome(http.StatusGatewayTimeout, "timeout", false)
	}
	updated, saveErr := e.store.FinishReplay(t.ID, t.Attempts, outcome)
	if e.audit != nil {
		status := updated.Status
		if saveErr != nil {
			status = "write_failed"
		}
		e.audit(ReplayEvent{ID: t.ID, Attempts: t.Attempts, Actor: ReplayActor, OnBehalfOf: t.DecidedBy,
			HTTPStatus: outcome.HTTPStatus, Result: outcome.Summary, Status: status})
	}
	return updated, saveErr
}

// Discard response bodies rather than attempting to redact arbitrary JSON,
// SSE, binary payloads or plaintext. Only bounded structural metadata is saved.
type replayResponse struct {
	mu        sync.Mutex
	header    http.Header
	code      int
	bytes     int64
	semantics replaySemantics
}

func (w *replayResponse) Header() http.Header { return w.header }
func (w *replayResponse) WriteHeader(code int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.code == 0 && code >= 200 {
		w.code = code
	}
}
func (w *replayResponse) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.code == 0 {
		w.code = http.StatusOK
	}
	w.bytes += int64(len(p))
	w.semantics.write(p)
	return len(p), nil
}
func (w *replayResponse) Flush() { w.WriteHeader(http.StatusOK) }
func (w *replayResponse) outcome(fallback int, kind string, normal bool) ReplayOutcome {
	w.mu.Lock()
	defer w.mu.Unlock()
	code := w.code
	if code == 0 {
		code = fallback
	}
	success := normal && code >= 200 && code < 300
	var exitCode *int
	if success && code == http.StatusOK {
		applies, complete, ok, exit := w.semantics.result()
		if applies {
			if complete {
				exitCode = exit
			}
			if !complete {
				success = false
				kind = "incomplete_result"
			} else if !ok {
				success = false
				kind = "business_failure"
			}
		}
	}
	raw, _ := json.Marshal(struct {
		Kind          string `json:"kind"`
		Success       bool   `json:"success"`
		HTTPStatus    int    `json:"http_status"`
		ResponseBytes int64  `json:"response_bytes"`
		ExitCode      *int   `json:"exit_code,omitempty"`
	}{kind, success, code, w.bytes, exitCode})
	return ReplayOutcome{HTTPStatus: code, Success: success, Summary: string(raw)}
}

// ReplayStatus is shared by MemStore and SQLite; no reverse transition exists.
func ReplayStatus(attempt int, success bool) string {
	if success {
		return StatusExecuted
	}
	if attempt >= MaxReplayAttempts {
		return StatusFailed
	}
	return StatusApproved
}

func (m *MemStore) BeginReplay(id string) (ApprovalTicket, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.tickets {
		t := &m.tickets[i]
		if t.ID != id {
			continue
		}
		if t.Status != StatusApproved {
			return *t, ReplayConflictError{Status: t.Status}
		}
		if t.Attempts >= MaxReplayAttempts {
			t.Status = StatusFailed
			return *t, ReplayConflictError{Status: t.Status}
		}
		t.Attempts++
		return *t, nil
	}
	return ApprovalTicket{}, ErrNotFound
}

func (m *MemStore) FinishReplay(id string, attempt int, out ReplayOutcome) (ApprovalTicket, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.tickets {
		t := &m.tickets[i]
		if t.ID != id {
			continue
		}
		if t.Status != StatusApproved || t.Attempts != attempt || attempt < 1 {
			return *t, ReplayConflictError{Status: t.Status}
		}
		t.Status = ReplayStatus(attempt, out.Success)
		t.HTTPStatus = out.HTTPStatus
		t.Result = ClampText(out.Summary, 512)
		return *t, nil
	}
	return ApprovalTicket{}, ErrNotFound
}
