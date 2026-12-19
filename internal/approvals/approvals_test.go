package approvals

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func testStore() *MemStore {
	m := NewMemStore()
	i := 0
	m.now = func() time.Time {
		i++
		return time.Date(2026, 1, 2, 3, 4, i, 0, time.Local)
	}
	return m
}

func TestMemStoreCreate(t *testing.T) {
	m := testStore()
	ticket, err := m.CreateApprovalTicket(TicketRequest{
		ActionType: ActionC2Command,
		Display:    strings.Repeat("展", 300),
		Note:       "发起备注",
		Method:     "POST",
		Path:       "/api/c2/sessions/",
		Query:      "a=b",
		Body:       []byte("{\"cmd\":\"id\"}"),
		ProjectID:  "proj-1",
		Requester:  "",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ticket.ID, "apr-") {
		t.Fatalf("ID 前缀错：%q", ticket.ID)
	}
	if ticket.ActionType != ActionC2Command || ticket.Status != StatusPending {
		t.Fatalf("action/status 错：%+v", ticket)
	}
	if len(ticket.Display) != MaxDisplayLen {
		t.Fatalf("display 未截断：len=%d", len(ticket.Display))
	}
	if ticket.Requester != "anonymous" {
		t.Fatalf("requester 空应回退 anonymous，got %q", ticket.Requester)
	}
	if ticket.BodyPreview != "{\"cmd\":\"id\"}" {
		t.Fatalf("body_preview=%q", ticket.BodyPreview)
	}
	if ticket.CreatedAt == "" || ticket.DecidedAt != "" {
		t.Fatalf("created_at/decided_at 错：%+v", ticket)
	}
}

func TestMemStoreBodyTooLarge(t *testing.T) {
	m := testStore()
	big := make([]byte, MaxBodyBytes+1)
	_, err := m.CreateApprovalTicket(TicketRequest{ActionType: ActionC2Command, Body: big})
	if !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("应 ErrBodyTooLarge，got %v", err)
	}
}

func TestMemStoreInvalidActionType(t *testing.T) {
	m := testStore()
	_, err := m.CreateApprovalTicket(TicketRequest{ActionType: "unknown_action"})
	if !errors.Is(err, ErrInvalidActionType) {
		t.Fatalf("应 ErrInvalidActionType，got %v", err)
	}
}

func TestMemStoreDecideApprove(t *testing.T) {
	m := testStore()
	ticket, _ := m.CreateApprovalTicket(TicketRequest{ActionType: ActionTerminalCommand, Requester: "alice"})
	got, err := m.Decide(ticket.ID, StatusApproved, "bob", "批准")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusApproved || got.DecidedBy != "bob" || got.DecisionNote != "批准" {
		t.Fatalf("approve 结果错：%+v", got)
	}
	if got.DecidedAt == "" {
		t.Fatal("decided_at 应落时间")
	}
}

func TestMemStoreDecideDeny(t *testing.T) {
	m := testStore()
	ticket, _ := m.CreateApprovalTicket(TicketRequest{ActionType: ActionWebshellExec})
	got, err := m.Decide(ticket.ID, StatusDenied, "bob", "")
	if err != nil || got.Status != StatusDenied {
		t.Fatalf("deny 结果错：%+v err=%v", got, err)
	}
}

func TestMemStoreDecideAlreadyDecided(t *testing.T) {
	m := testStore()
	ticket, _ := m.CreateApprovalTicket(TicketRequest{ActionType: ActionSkillExec})
	if _, err := m.Decide(ticket.ID, StatusApproved, "bob", ""); err != nil {
		t.Fatal(err)
	}
	_, err := m.Decide(ticket.ID, StatusDenied, "carol", "")
	var ad AlreadyDecidedError
	if !errors.As(err, &ad) {
		t.Fatalf("应 AlreadyDecidedError，got %v", err)
	}
	if ad.Status != StatusApproved {
		t.Fatalf("409 应携带当前状态 approved，got %q", ad.Status)
	}
}

func TestMemStoreDecideNotFound(t *testing.T) {
	m := testStore()
	if _, err := m.Decide("apr-ghost", StatusApproved, "bob", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("应 ErrNotFound，got %v", err)
	}
}

func TestMemStoreDecideInvalidDecision(t *testing.T) {
	m := testStore()
	ticket, _ := m.CreateApprovalTicket(TicketRequest{ActionType: ActionSkillExec})
	if _, err := m.Decide(ticket.ID, "maybe", "bob", ""); !errors.Is(err, ErrInvalidDecision) {
		t.Fatalf("应 ErrInvalidDecision，got %v", err)
	}
}

func TestMemStoreListSortFilterPagination(t *testing.T) {
	m := testStore()
	// 创建 3 单（created_at 递增：05,06,07 → 降序应为 07,06,05）
	a, _ := m.CreateApprovalTicket(TicketRequest{ActionType: ActionC2Command, Display: "A"})
	b, _ := m.CreateApprovalTicket(TicketRequest{ActionType: ActionTerminalCommand, Display: "B"})
	c, _ := m.CreateApprovalTicket(TicketRequest{ActionType: ActionSkillExec, Display: "C"})
	m.Decide(a.ID, StatusApproved, "bob", "")

	list, total, err := m.ListApprovals("", 50, 0)
	if err != nil || total != 3 || len(list) != 3 {
		t.Fatalf("total=%d len=%d err=%v", total, len(list), err)
	}
	// created_at 降序：c > b > a
	if list[0].ID != c.ID || list[1].ID != b.ID || list[2].ID != a.ID {
		t.Fatalf("降序错：%s %s %s", list[0].ID, list[1].ID, list[2].ID)
	}

	// status 过滤
	pending, ptotal, _ := m.ListApprovals(StatusPending, 50, 0)
	if ptotal != 2 || len(pending) != 2 {
		t.Fatalf("pending 过滤 total=%d len=%d want 2", ptotal, len(pending))
	}
	approved, atotal, _ := m.ListApprovals(StatusApproved, 50, 0)
	if atotal != 1 || approved[0].ID != a.ID {
		t.Fatalf("approved 过滤错：total=%d", atotal)
	}

	// 分页
	page, _, _ := m.ListApprovals("", 1, 1)
	if len(page) != 1 || page[0].ID != b.ID {
		t.Fatalf("分页 offset=1 错：%+v", page)
	}
}

func TestBodyRetainedNeverSerialized(t *testing.T) {
	m := testStore()
	ticket, _ := m.CreateApprovalTicket(TicketRequest{
		ActionType: ActionC2Command,
		Body:       []byte("SECRET_BODY_PAYLOAD"),
	})
	raw, err := json.Marshal(ticket)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]interface{}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if _, ok := out["body_retained"]; ok {
		t.Fatal("body_retained 严禁序列化到 API 响应")
	}
	if out["body_preview"] != "SECRET_BODY_PAYLOAD" {
		t.Fatalf("body_preview=%v", out["body_preview"])
	}
}

func TestBodyPreviewTruncated(t *testing.T) {
	m := testStore()
	long := []byte(strings.Repeat("x", 250))
	ticket, _ := m.CreateApprovalTicket(TicketRequest{ActionType: ActionC2Command, Body: long})
	if len(ticket.BodyPreview) != MaxBodyPreview {
		t.Fatalf("body_preview 应截断 200，len=%d", len(ticket.BodyPreview))
	}
}

func TestMemStoreCreateTriggersAudit(t *testing.T) {
	m := testStore()
	var gotID, gotAction, gotRequester string
	m.SetCreateAudit(func(id, actionType, requester string) {
		gotID, gotAction, gotRequester = id, actionType, requester
	})
	ticket, err := m.CreateApprovalTicket(TicketRequest{
		ActionType: ActionC2Command,
		Requester:  "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	if gotID != ticket.ID || gotAction != ActionC2Command || gotRequester != "alice" {
		t.Fatalf("approval_create 审计钩子未触发或参数错：id=%q action=%q requester=%q", gotID, gotAction, gotRequester)
	}
}

func TestFireCreateAudit(t *testing.T) {
	var gotID, gotAction, gotRequester string
	FireCreateAudit(func(id, actionType, requester string) {
		gotID, gotAction, gotRequester = id, actionType, requester
	}, ApprovalTicket{ID: "apr-1", ActionType: ActionC2Command, Requester: "alice"})
	if gotID != "apr-1" || gotAction != ActionC2Command || gotRequester != "alice" {
		t.Fatalf("FireCreateAudit 参数错：id=%q action=%q requester=%q", gotID, gotAction, gotRequester)
	}
	FireCreateAudit(nil, ApprovalTicket{ID: "apr-2"}) // nil 安全，不 panic
}
