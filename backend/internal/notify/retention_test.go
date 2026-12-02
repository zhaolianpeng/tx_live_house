package notify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.53 已读站内信保存期限：已读超期清理、未读与新鲜已读保留、口径自描述。
// ---------------------------------------------------------------------------

func putNotification(t *testing.T, s *Service, uid, title, createdAt string, read bool) {
	t.Helper()
	s.items.Put(shared.Notification{
		ID: shared.NewID("ntf"), UserID: uid, Title: title, Body: "body",
		Channel: "inbox", Read: read, CreatedAt: createdAt,
	})
}

func TestNotificationReadRetention(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	uid := "usr_ret"

	putNotification(t, s, uid, "已读超期（应被清理）",
		time.Now().AddDate(0, 0, -readRetentionDays()-5).Format(time.RFC3339), true)
	putNotification(t, s, uid, "已读新鲜（应保留）", shared.Now(), true)
	putNotification(t, s, uid, "未读超期（应保留）",
		time.Now().AddDate(0, 0, -readRetentionDays()-5).Format(time.RFC3339), false)
	// 他人的已读超期通知：不属于本人视角，不被本人读取路径清理。
	putNotification(t, s, "usr_other", "他人通知（不动）",
		time.Now().AddDate(0, 0, -readRetentionDays()-5).Format(time.RFC3339), true)

	code, data := callNotify(t, mux, "GET", "/api/v1/notifications", "", false)
	_ = code
	// callNotify 不带身份头（匿名视图，网关层负责拦截）：不触发清理。
	if _, ok := data["retention_days"]; !ok {
		t.Fatalf("响应应带 retention_days 口径：%v", data)
	}
	if n := len(s.items.List()); n != 4 {
		t.Fatalf("匿名读取不应触发清理，应仍 4 条，实际 %d", n)
	}

	// 本人视角读取：已读超期被惰性清理，未读与新鲜已读保留。
	req := httptest.NewRequest(http.MethodGet, "/api/v1/notifications", nil)
	req.Header.Set("X-Gateway", "1")
	req.Header.Set("X-User-ID", uid)
	req.Header.Set("X-User-Role", "user")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	var env struct {
		Code int `json:"code"`
		Data struct {
			Items         []map[string]any `json:"items"`
			RetentionDays int              `json:"retention_days"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	if env.Data.RetentionDays != readRetentionDays() {
		t.Fatalf("retention_days 应与配置一致，实际 %d", env.Data.RetentionDays)
	}
	titles := map[string]bool{}
	for _, it := range env.Data.Items {
		titles[it["title"].(string)] = true
	}
	if titles["已读超期（应被清理）"] {
		t.Fatal("已读超期通知应被清理")
	}
	if !titles["已读新鲜（应保留）"] || !titles["未读超期（应保留）"] {
		t.Fatalf("新鲜已读与未读通知应保留：%v", titles)
	}
	if n := len(s.items.List()); n != 3 {
		t.Fatalf("清理应精确到本人已读超期一条（他人通知不动），应 3 条，实际 %d", n)
	}
}
