package notify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.58 站内信生命周期：删除权在通知上的落地。
//
// 钉住四件事：
//  1. **清空已读只清已读**——未读通知（还没送达用户的告警）不动；
//  2. **管理员视角拒绝批量删除**——listMine 对 admin 是运营全量视图，
//     放行等于让管理员一键删掉全平台的通知；
//  3. **单条删除本人归属**——不存在与不属于本人同一口径（不给枚举通道）；
//  4. 未读也可删（删除权不区分已读与否）。
// ---------------------------------------------------------------------------

// authReq 构造带网关注入头的请求（{id} 通配由 ServeMux 匹配后自动可取）。
func authReq(method, path, uid, role string) *http.Request {
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("X-Gateway", "1")
	req.Header.Set("X-User-ID", uid)
	req.Header.Set("X-User-Role", role)
	return req
}

func TestClearReadKeepsUnread(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	putNotification(t, s, "usr_c", "已读A", shared.Now(), true)
	putNotification(t, s, "usr_c", "已读B", shared.Now(), true)
	putNotification(t, s, "usr_c", "未读告警", shared.Now(), false)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, authReq(http.MethodPost, "/api/v1/notifications/clear-read", "usr_c", "user"))
	if rec.Code != http.StatusOK {
		t.Fatalf("清空已读应 200，实际 %d", rec.Code)
	}
	var env struct {
		Data struct {
			Cleared int `json:"cleared"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	if env.Data.Cleared != 2 {
		t.Fatalf("应清空 2 条已读，实际 %d", env.Data.Cleared)
	}
	if n := len(s.items.List()); n != 1 {
		t.Fatalf("未读通知应保留，实际剩 %d 条", n)
	}
	left := s.items.List()[0]
	if left.Read || left.Title != "未读告警" {
		t.Fatalf("留下的应是未读告警：%+v", left)
	}
}

func TestClearReadRejectsAdminScope(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	putNotification(t, s, "usr_a", "用户A已读", shared.Now(), true)
	putNotification(t, s, "usr_b", "用户B已读", shared.Now(), true)

	// 管理员视角是运营全量视图：批量删除必须拒绝，否则一键删光全平台通知。
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, authReq(http.MethodPost, "/api/v1/notifications/clear-read", "usr_admin", "admin"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("管理员批量删除应 403，实际 %d", rec.Code)
	}
	if n := len(s.items.List()); n != 2 {
		t.Fatalf("拒绝后不应删除任何通知，实际剩 %d 条", n)
	}
	// 普通用户视角只清自己的。
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, authReq(http.MethodPost, "/api/v1/notifications/clear-read", "usr_a", "user"))
	if rec.Code != http.StatusOK {
		t.Fatalf("本人清空应 200，实际 %d", rec.Code)
	}
	if n := len(s.items.List()); n != 1 {
		t.Fatalf("只应清掉 usr_a 的一条，实际剩 %d 条", n)
	}
}

func TestDeleteOneOwnership(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	s.items.Put(shared.Notification{ID: "ntf_own", UserID: "usr_own", Title: "我的通知",
		Channel: "inbox", Read: false, CreatedAt: shared.Now()})

	// 本人可删未读通知（删除权不区分已读与否）。
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, authReq(http.MethodPost, "/api/v1/notifications/ntf_own/delete", "usr_own", "user"))
	if rec.Code != http.StatusOK {
		t.Fatalf("本人删除应 200，实际 %d", rec.Code)
	}
	if n := len(s.items.List()); n != 0 {
		t.Fatalf("删除后应不剩通知，实际 %d", n)
	}

	// 不存在与不属于本人同一口径（不给枚举他人通知 ID 的通道）。
	s.items.Put(shared.Notification{ID: "ntf_x", UserID: "usr_other", Title: "别人的",
		Channel: "inbox", Read: false, CreatedAt: shared.Now()})
	for _, tc := range []struct{ uid, id, name string }{
		{"usr_own", "ntf_other", "他人通知"},
		{"usr_own", "ntf_missing", "不存在"},
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, authReq(http.MethodPost, "/api/v1/notifications/"+tc.id+"/delete", tc.uid, "user"))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s 删除应 404，实际 %d", tc.name, rec.Code)
		}
	}
	if n := len(s.items.List()); n != 1 {
		t.Fatalf("他人通知不应被删除，实际剩 %d 条", n)
	}
}
