package session

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// mockCancelDeps 顶替 provider / risk / notify / user 四个下游，
// 并把「发给谁、标题是什么」记下来 —— 取消功能的核心承诺是「用户被明确告知」，
// 只看 HTTP 200 证明不了这件事发生过。
type cancelDeps struct {
	mu       sync.Mutex
	notifies []map[string]any
}

func (d *cancelDeps) titles() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, 0, len(d.notifies))
	for _, n := range d.notifies {
		if s, ok := n["title"].(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func (d *cancelDeps) bodies() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var b strings.Builder
	for _, n := range d.notifies {
		if s, ok := n["body"].(string); ok {
			b.WriteString(s)
			b.WriteString("\n")
		}
	}
	return b.String()
}

func (d *cancelDeps) countTo(userID string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, item := range d.notifies {
		if item["user_id"] == userID {
			n++
		}
	}
	return n
}

func mockCancelDeps(t *testing.T) *cancelDeps {
	t.Helper()
	d := &cancelDeps{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/internal/providers":
			_, _ = io.WriteString(w, `{"code":0,"message":"ok","data":{"items":[{"id":"prv_001","user_id":"usr_p","review_status":"approved"}]}}`)
		case "/internal/users/admins":
			_, _ = io.WriteString(w, `{"code":0,"message":"ok","data":{"items":[{"id":"usr_admin"}]}}`)
		case "/internal/notifications":
			raw, _ := io.ReadAll(r.Body)
			var item map[string]any
			_ = json.Unmarshal(raw, &item)
			d.mu.Lock()
			d.notifies = append(d.notifies, item)
			d.mu.Unlock()
			_, _ = io.WriteString(w, `{"code":0,"message":"ok","data":{"id":"ntf_1"}}`)
		default:
			_, _ = io.WriteString(w, `{"code":0,"message":"ok","data":{"decision":"allow"}}`)
		}
	}))
	t.Setenv("SERVICE_PROVIDER_URL", srv.URL)
	t.Setenv("SERVICE_RISK_URL", srv.URL)
	t.Setenv("SERVICE_NOTIFY_URL", srv.URL)
	t.Setenv("SERVICE_USER_URL", srv.URL)
	t.Cleanup(srv.Close)
	return d
}

// bookAndConfirm 造一条「已确认」的预约，返回预约 id（取消前的主场景）。
func bookAndConfirm(t *testing.T, s *Service, slotID string) string {
	t.Helper()
	s.slots.Put(openSlot(slotID))
	rec := httptest.NewRecorder()
	s.createBooking(rec, asRole(http.MethodPost, "/api/v1/bookings", "usr_u", "user",
		`{"slot_id":"`+slotID+`"}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create booking failed: %d %s", rec.Code, rec.Body.String())
	}
	b := decodeBooking(t, rec)
	confirm := httptest.NewRecorder()
	s.confirmBooking(confirm, withID(asRole(http.MethodPost, "/api/v1/bookings/"+b.ID+"/confirm",
		"usr_p", "provider", `{}`), b.ID))
	if confirm.Code != http.StatusOK {
		t.Fatalf("confirm failed: %s", confirm.Body.String())
	}
	return b.ID
}

func cancelPayload(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var env struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("bad cancel response: %s", rec.Body.String())
	}
	return env.Data
}

func TestProviderCancelGuardsRoleAndReason(t *testing.T) {
	mockCancelDeps(t)
	s := New()
	id := bookAndConfirm(t, s, "slot_g1")

	// 用户端不能走这条路径（服务端第二道闸门，绕过网关也一样）。
	rec := httptest.NewRecorder()
	s.providerCancelBooking(rec, withID(asRole(http.MethodPost,
		"/api/v1/bookings/"+id+"/provider-cancel", "usr_u", "user", `{"reason":"illness"}`), id))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("user must not provider-cancel, got %d %s", rec.Code, rec.Body.String())
	}

	// 原因为空 / 不在枚举内一律 400：自由文本会被用来塞联系方式。
	for _, body := range []string{`{}`, `{"reason":"不想播了"}`, `{"reason":""}`} {
		rec = httptest.NewRecorder()
		s.providerCancelBooking(rec, withID(asRole(http.MethodPost,
			"/api/v1/bookings/"+id+"/provider-cancel", "usr_p", "provider", body), id))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("reason %q must be rejected, got %d %s", body, rec.Code, rec.Body.String())
		}
	}

	// 拒绝之后状态不能被动过：占位仍在、状态仍是 confirmed。
	after, _ := s.bookings.Get(id)
	slot, _ := s.slots.Get("slot_g1")
	if after.Status != "confirmed" || slot.State != "booked" {
		t.Fatalf("rejected attempts must not change state: booking=%+v slot=%+v", after, slot)
	}
}

func TestProviderCancelReleasesSlotAndTellsUserNoCharge(t *testing.T) {
	d := mockCancelDeps(t)
	s := New()
	id := bookAndConfirm(t, s, "slot_c1")

	rec := httptest.NewRecorder()
	s.providerCancelBooking(rec, withID(asRole(http.MethodPost,
		"/api/v1/bookings/"+id+"/provider-cancel", "usr_p", "provider",
		`{"reason":"illness","note":"突发高烧，已去医院"}`), id))
	if rec.Code != http.StatusOK {
		t.Fatalf("cancel failed: %d %s", rec.Code, rec.Body.String())
	}
	data := cancelPayload(t, rec)
	if data["reason_label"] != "身体不适" {
		t.Fatalf("reason_label should be human readable, got %v", data["reason_label"])
	}

	after, _ := s.bookings.Get(id)
	if after.Status != "provider_cancelled" || after.CancelledBy != "provider" ||
		after.CancelReason != "illness" || after.CancelNote == "" {
		t.Fatalf("booking should record provider cancellation: %+v", after)
	}
	// 提前量必须为正（时段在未来），且被落进记录 —— 「提前一天」与「开场前十分钟」不是一回事。
	if after.LeadMinutes <= 0 || data["lead_minutes"].(float64) <= 0 {
		t.Fatalf("lead_minutes should be positive, booking=%d resp=%v", after.LeadMinutes, data["lead_minutes"])
	}
	freed, _ := s.slots.Get("slot_c1")
	if freed.State != "open" || freed.BookingID != "" {
		t.Fatalf("provider cancel must release slot: %+v", freed)
	}

	// 用户必须收到通知，而且文案里必须明说「没有扣费」——
	// 预约本身不产生资金，但用户第一反应就是「我的钱呢」。
	// 注意：建单与确认本身也会给用户发站内信，所以不能断言「只有 1 条」，
	// 要断言「取消这一条确实存在且只发了一条」。
	cancelNotes := 0
	for _, title := range d.titles() {
		if title == "主播取消了你的预约" {
			cancelNotes++
		}
	}
	if cancelNotes != 1 {
		t.Fatalf("user should receive exactly one cancellation notice, got %d (%v)", cancelNotes, d.titles())
	}
	if d.countTo("usr_u") == 0 {
		t.Fatalf("cancellation notice must target the booker, got %v", d.titles())
	}
	if !strings.Contains(d.bodies(), "不收取任何费用") || !strings.Contains(d.bodies(), "身体不适") {
		t.Fatalf("notification must explain no charge and the reason, got: %s", d.bodies())
	}
}

func TestProviderCancelCountsAndAlertsAdminOncePerDay(t *testing.T) {
	d := mockCancelDeps(t)
	s := New()

	var lastResp map[string]any
	for i := 0; i < providerCancelAlertThreshold; i++ {
		id := bookAndConfirm(t, s, "slot_a"+string(rune('1'+i)))
		rec := httptest.NewRecorder()
		s.providerCancelBooking(rec, withID(asRole(http.MethodPost,
			"/api/v1/bookings/"+id+"/provider-cancel", "usr_p", "provider",
			`{"reason":"schedule_conflict"}`), id))
		if rec.Code != http.StatusOK {
			t.Fatalf("cancel %d failed: %s", i, rec.Body.String())
		}
		lastResp = cancelPayload(t, rec)
	}
	// 第三次达到阈值：计数正确、且真的通知了管理员。
	if lastResp["recent_cancels"].(float64) != float64(providerCancelAlertThreshold) {
		t.Fatalf("recent_cancels should reach threshold, got %v", lastResp["recent_cancels"])
	}
	if lastResp["alerted_admin"] != true {
		t.Fatalf("admin should be alerted at threshold, got %v", lastResp["alerted_admin"])
	}
	if d.countTo("usr_admin") == 0 {
		t.Fatalf("admin notification missing: %v", d.titles())
	}
	if !strings.Contains(d.bodies(), "频繁") && !strings.Contains(d.bodies(), "取消") {
		t.Fatalf("admin alert body should describe the pattern, got: %s", d.bodies())
	}

	// 同一天再来一次：计数继续涨，但不重复惊动管理员（去重键按 服务者×日期）。
	id := bookAndConfirm(t, s, "slot_a9")
	rec := httptest.NewRecorder()
	s.providerCancelBooking(rec, withID(asRole(http.MethodPost,
		"/api/v1/bookings/"+id+"/provider-cancel", "usr_p", "provider",
		`{"reason":"other"}`), id))
	resp := cancelPayload(t, rec)
	if resp["alerted_admin"] != false {
		t.Fatalf("same-day repeat must not re-alert, got %v", resp["alerted_admin"])
	}
	adminNotes := 0
	for _, title := range d.titles() {
		if title == "服务者频繁取消预约" {
			adminNotes++
		}
	}
	if adminNotes != 1 {
		t.Fatalf("admin should be alerted exactly once per day, got %d", adminNotes)
	}

	// 用户撤回不计入服务者责任：这是另一方的动作。
	s.slots.Put(openSlot("slot_u1"))
	r2 := httptest.NewRecorder()
	s.createBooking(r2, asRole(http.MethodPost, "/api/v1/bookings", "usr_u", "user", `{"slot_id":"slot_u1"}`))
	b2 := decodeBooking(t, r2)
	c := httptest.NewRecorder()
	s.cancelBooking(c, withID(asRole(http.MethodPost, "/api/v1/bookings/"+b2.ID+"/cancel",
		"usr_u", "user", `{}`), b2.ID))
	if got := s.countProviderCancels("prv_001", providerCancelWindow); got != providerCancelAlertThreshold+1 {
		t.Fatalf("user cancellation must not count as provider responsibility, got %d", got)
	}
}

func TestProviderCancelRejectsFinishedBooking(t *testing.T) {
	mockCancelDeps(t)
	s := New()
	id := bookAndConfirm(t, s, "slot_f1")

	// 先由主播完成，再想取消：已完结的预约不允许再改状态。
	done := httptest.NewRecorder()
	s.completeBooking(done, withID(asRole(http.MethodPost, "/api/v1/bookings/"+id+"/complete",
		"usr_p", "provider", `{}`), id))
	rec := httptest.NewRecorder()
	s.providerCancelBooking(rec, withID(asRole(http.MethodPost,
		"/api/v1/bookings/"+id+"/provider-cancel", "usr_p", "provider", `{"reason":"other"}`), id))
	if rec.Code != http.StatusConflict {
		t.Fatalf("completed booking must not be cancellable, got %d %s", rec.Code, rec.Body.String())
	}

	// 归属校验：别的主播不能取消这条预约。
	id2 := bookAndConfirm(t, s, "slot_f2")
	other := httptest.NewRecorder()
	s.providerCancelBooking(other, withID(asRole(http.MethodPost,
		"/api/v1/bookings/"+id2+"/provider-cancel", "usr_other", "provider", `{"reason":"other"}`), id2))
	if other.Code != http.StatusForbidden {
		t.Fatalf("other provider must be rejected, got %d", other.Code)
	}

	// 补充说明长度上限。
	long := strings.Repeat("说", providerCancelNoteLimit+1)
	rec = httptest.NewRecorder()
	s.providerCancelBooking(rec, withID(asRole(http.MethodPost,
		"/api/v1/bookings/"+id2+"/provider-cancel", "usr_p", "provider",
		`{"reason":"other","note":"`+long+`"}`), id2))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("overlong note must be rejected, got %d", rec.Code)
	}
}
