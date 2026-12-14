package session

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// v3.70：强制断流的公网路由已删除。此前它与内部路由指向同一个没有身份校验
// 的处理函数，任意登录用户都能终止别人的会话并触发退款；管理端的入口是
// POST /api/v1/admin/terminate（经 admin-svc 走内部路由）。
func TestTerminateNotExposedOnPublicRoute(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	r := asRole(http.MethodPost, "/api/v1/sessions/ses_1/terminate", "usr_plain", "user", `{}`)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, r)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("公网断流路由应已删除（404），实际 %d %s", rec.Code, rec.Body.String())
	}
}

// v3.70：预约动作的状态预判收成一个函数，锁外预判与 Mutate 内复核共用。
func TestBookingActionAllowed(t *testing.T) {
	cases := []struct {
		status, from string
		want         bool
	}{
		{"requested", "requested", true},
		{"confirmed", "requested", false},
		{"expired", "requested", false},
		{"requested", "any", true},
		{"confirmed", "any", true},
		{"cancelled", "any", false},
	}
	for _, c := range cases {
		if got := bookingActionAllowed(c.status, c.from); got != c.want {
			t.Fatalf("bookingActionAllowed(%q,%q) = %v，应为 %v", c.status, c.from, got, c.want)
		}
	}
}
