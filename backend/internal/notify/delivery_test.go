package notify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

func notifyReq(method, path, uid, body string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if uid != "" {
		r.Header.Set("X-Gateway", "1")
		r.Header.Set("X-User-ID", uid)
		r.Header.Set("X-User-Role", "user")
	}
	return r
}

func TestQuietHoursCrossesMidnight(t *testing.T) {
	night := time.Date(2026, 12, 1, 23, 0, 0, 0, time.Local)
	morning := time.Date(2026, 12, 1, 6, 0, 0, 0, time.Local)
	noon := time.Date(2026, 12, 1, 12, 0, 0, 0, time.Local)
	if !inQuietHours("22:00-08:00", night) || !inQuietHours("22:00-08:00", morning) {
		t.Fatal("23 点与 6 点都应处于静默时段")
	}
	if inQuietHours("22:00-08:00", noon) {
		t.Fatal("12 点不应静默")
	}
	if inQuietHours("坏配置", night) {
		t.Fatal("误配静默窗口时不应吞掉通知")
	}
}

func TestNotificationDeliveriesDedupeAndDisabled(t *testing.T) {
	t.Setenv("NOTIFY_PROVIDER", "log")
	t.Setenv("NOTIFY_ENDPOINT", "")
	t.Setenv("NOTIFY_QUIET_HOURS", "")
	s := New()
	body := `{"user_id":"usr_u","title":"已匹配","body":"请进入连线","channels":["inbox","push"],"template":"instant.matched","dedupe_key":"irq_1:matched","priority":"critical"}`
	first := httptest.NewRecorder()
	s.create(first, notifyReq(http.MethodPost, "/internal/notifications", "", body))
	if first.Code != http.StatusCreated {
		t.Fatalf("first = %d %s", first.Code, first.Body.String())
	}
	second := httptest.NewRecorder()
	s.create(second, notifyReq(http.MethodPost, "/internal/notifications", "", body))
	if second.Code != http.StatusCreated {
		t.Fatalf("second = %d", second.Code)
	}
	items := s.deliveries.List()
	// 两次调用共四条渠道记录：inbox 每次都落（它是站内信本身就是台账），
	// push 第二次必须被 dedupe_key 拦下并标 duplicate。
	if len(items) != 4 {
		t.Fatalf("两次调用应共四条渠道记录，实际 %d", len(items))
	}
	states := map[string][]string{}
	for _, d := range items {
		states[d.Channel] = append(states[d.Channel], d.State)
	}
	// Find 的顺序不保证与写入顺序一致，这里只断言两种状态各出现一次。
	for _, channel := range []string{"push", "inbox"} {
		got := states[channel]
		if len(got) != 2 {
			t.Fatalf("%s 投递记录数 = %d, want 2", channel, len(got))
		}
		sent, dup := 0, 0
		for _, v := range got {
			if v == deliverySent {
				sent++
			}
			if v == deliveryDuplicate {
				dup++
			}
		}
		if sent != 1 || dup != 1 {
			t.Fatalf("%s 投递状态 = %v, want 一次 sent + 一次 duplicate", channel, got)
		}
	}
	// 未配置 http 出口时如实标 disabled，不能假装送出。
	t.Setenv("NOTIFY_PROVIDER", "http")
	third := httptest.NewRecorder()
	s.create(third, notifyReq(http.MethodPost, "/internal/notifications", "",
		`{"user_id":"usr_u","title":"退款到账","channels":["push"],"template":"instant.refunded","dedupe_key":"irq_2:refunded","priority":"critical"}`))
	found := false
	for _, d := range s.deliveries.List() {
		if d.DedupeKey == "irq_2:refunded" {
			found = true
			if d.State != deliveryDisabled {
				t.Fatalf("未配置出口应标 disabled，实际 %s", d.State)
			}
		}
	}
	if !found {
		t.Fatal("未配置出口也必须落投递台账")
	}
}

func TestNotificationDeliveryFailureNeverBlocks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	t.Setenv("NOTIFY_PROVIDER", "http")
	t.Setenv("NOTIFY_ENDPOINT", srv.URL)
	t.Setenv("NOTIFY_QUIET_HOURS", "")
	s := New()
	rec := httptest.NewRecorder()
	s.create(rec, notifyReq(http.MethodPost, "/internal/notifications", "",
		`{"user_id":"usr_u","title":"匹配成功","channels":["push"],"priority":"critical","dedupe_key":"irq_3:matched"}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("外推失败不应阻塞登记，实际 %d", rec.Code)
	}
	for _, d := range s.deliveries.List() {
		if d.Channel == "push" {
			if d.State != deliveryFailed || d.Error == "" {
				t.Fatalf("失败必须留原因：%+v", d)
			}
			return
		}
	}
	t.Fatal("没有投递记录")
}

func TestNotificationPreferencesKeepInbox(t *testing.T) {
	s := New()
	rec := httptest.NewRecorder()
	s.putPreferences(rec, notifyReq(http.MethodPost, "/api/v1/notifications/preferences", "usr_u",
		`{"channels":["sms","bogus"],"quiet_hours":"23:00-07:00"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("save = %d %s", rec.Code, rec.Body.String())
	}
	pref, ok := s.preferences.Get("usr_u")
	if !ok {
		t.Fatal("偏好未落库")
	}
	if len(pref.Channels) != 2 || pref.Channels[0] != "inbox" || pref.Channels[1] != "sms" {
		t.Fatalf("inbox 不可关闭且非法渠道被丢弃：%+v", pref.Channels)
	}
	getRec := httptest.NewRecorder()
	s.getPreferences(getRec, notifyReq(http.MethodGet, "/api/v1/notifications/preferences", "usr_u", ""))
	var env shared.Envelope
	_ = json.Unmarshal(getRec.Body.Bytes(), &env)
	if env.Code != 0 {
		t.Fatalf("read = %s", getRec.Body.String())
	}
}
