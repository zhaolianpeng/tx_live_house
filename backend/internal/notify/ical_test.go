package notify

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCalendarAttachmentOnlyForBookingTemplates(t *testing.T) {
	params := map[string]any{
		"start_at": "2026-12-02T10:00:00+08:00",
		"end_at":   "2026-12-02T10:30:00+08:00",
		"uid":      "bk_123", "title": "一对一预约, 咨询",
	}
	att, ok := calendarAttachment("booking.confirmed", params)
	if !ok {
		t.Fatal("预约确认应生成日历附件")
	}
	if att.Filename != "booking.ics" {
		t.Fatalf("filename = %s", att.Filename)
	}
	for _, want := range []string{
		"BEGIN:VCALENDAR", "BEGIN:VEVENT", "VERSION:2.0",
		"DTSTART:20261202T020000Z", "DTEND:20261202T023000Z",
		`SUMMARY:一对一预约\, 咨询`, "UID:bk_123@live-platform", "END:VCALENDAR",
	} {
		if !strings.Contains(att.Content, want) {
			t.Fatalf("ICS 缺少 %q：%s", want, att.Content)
		}
	}
	if !strings.Contains(att.Content, "\r\n") {
		t.Fatal("RFC 5545 要求 CRLF 换行")
	}
	if _, ok := calendarAttachment("instant.matched", params); ok {
		t.Fatal("即时匹配没有日历语义，不应生成附件")
	}
	if _, ok := calendarAttachment("booking.confirmed", map[string]any{"start_at": "bad"}); ok {
		t.Fatal("时间不可解析时宁可无附件，也不能生成错误日历")
	}
}

func TestCalendarAttachmentFoldsLongLines(t *testing.T) {
	params := map[string]any{
		"start_at": "2026-12-02T10:00:00Z", "end_at": "2026-12-02T11:00:00Z",
		"uid": "bk_456", "title": strings.Repeat("长", 60),
	}
	att, ok := calendarAttachment("booking.reminder", params)
	if !ok {
		t.Fatal("reminder 也应生成附件")
	}
	for _, line := range strings.Split(att.Content, "\r\n") {
		if len(line) > 76 { // 75 字节 + 续行首空格
			t.Fatalf("行未折叠，长度 %d", len(line))
		}
	}
}

func TestDeliveryEmailCarriesCalendarAttachment(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/contact") {
			_, _ = w.Write([]byte(`{"code":0,"data":{"email":"u@example.com","phone":""}}`))
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	t.Setenv("NOTIFY_PROVIDER", "http")
	t.Setenv("NOTIFY_ENDPOINT", srv.URL)
	t.Setenv("SERVICE_USER_URL", srv.URL)
	t.Setenv("NOTIFY_QUIET_HOURS", "")
	s := New()
	body := `{"user_id":"usr_u","title":"预约已确认","body":"已确认","channels":["email"],
		"template":"booking.confirmed","priority":"critical","dedupe_key":"bk_9:confirmed",
		"params":{"start_at":"2026-12-02T10:00:00+08:00","end_at":"2026-12-02T10:30:00+08:00","uid":"bk_9","title":"一对一预约"}}`
	rec := httptest.NewRecorder()
	s.create(rec, notifyReq(http.MethodPost, "/internal/notifications", "", body))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d", rec.Code)
	}
	attachments, ok := got["attachments"].([]any)
	if !ok || len(attachments) != 1 {
		t.Fatalf("邮件报文缺少附件：%v", got)
	}
	att, _ := attachments[0].(map[string]any)
	if att["filename"] != "booking.ics" || att["content_type"] != "text/calendar" {
		t.Fatalf("附件形态错误：%v", att)
	}
	raw, err := base64.StdEncoding.DecodeString(stringValue(att["content_base64"]))
	if err != nil || !strings.Contains(string(raw), "BEGIN:VCALENDAR") {
		t.Fatalf("附件内容不是合法 ICS：%v %s", err, raw)
	}
}

func stringValue(v any) string {
	s, _ := v.(string)
	return s
}
