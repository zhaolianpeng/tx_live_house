package gateway

import (
	"net/http"
	"testing"
)

// 网关层角色写操作白名单：用户端没有任何开播入口，主播端不能付费邀请。
func TestRequiredRolePolicy(t *testing.T) {
	cases := []struct {
		method string
		path   string
		want   string
	}{
		{http.MethodPost, "/api/v1/broadcasts", "provider"},
		{http.MethodPost, "/api/v1/broadcasts/brd_1/close", "provider"},
		{http.MethodPost, "/api/v1/invitations", "user"},
		{http.MethodPost, "/api/v1/invitations/inv_1/cancel", "user"},
		{http.MethodPost, "/api/v1/invitations/inv_1/retry", "user"},
		{http.MethodPost, "/api/v1/invitations/inv_1/accept", "provider"},
		{http.MethodPost, "/api/v1/invitations/inv_1/reject", "provider"},
		{http.MethodPost, "/api/v1/sessions", "user"},
		{http.MethodPost, "/api/v1/sessions/ses_1/camera", "user"},
		// v1.4 / P0：呼叫、同意书、小结按端隔离；课前资料双方均可写。
		{http.MethodPost, "/api/v1/sessions/ses_1/consent", "user"},
		{http.MethodPost, "/api/v1/sessions/ses_1/call", "provider"},
		{http.MethodPost, "/api/v1/sessions/ses_1/call/answer", "user"},
		{http.MethodPost, "/api/v1/sessions/ses_1/call/decline", "user"},
		{http.MethodPost, "/api/v1/sessions/ses_1/call/cancel", "provider"},
		{http.MethodPost, "/api/v1/sessions/ses_1/summary", "provider"},
		{http.MethodPost, "/api/v1/sessions/ses_1/materials", ""},
		{http.MethodPost, "/api/v1/bookings/bkg_1/no-show", "user"},
		// v3.20：服务者侧取消只在主播端；用户端要取消走 /cancel
		{http.MethodPost, "/api/v1/bookings/bkg_1/provider-cancel", "provider"},
		// v3.21：改期 —— 提议权在服务者，决定权在用户
		{http.MethodPost, "/api/v1/bookings/bkg_1/reschedule", "provider"},
		{http.MethodPost, "/api/v1/bookings/bkg_1/reschedule/accept", "user"},
		{http.MethodPost, "/api/v1/bookings/bkg_1/reschedule/decline", "user"},
		// v2.1 垂类：衣橱档案与情绪自评是用户本人的结构化输入，仅用户端可写。
		{http.MethodPost, "/api/v1/sessions/ses_1/wardrobe", "user"},
		{http.MethodPost, "/api/v1/sessions/ses_1/mood", "user"},
		// v3.30 即时倾诉：发起/取消仅用户端，接单/忽略仅主播端。
		{http.MethodPost, "/api/v1/instant/requests", "user"},
		{http.MethodPost, "/api/v1/instant/requests/irq_1/cancel", "user"},
		{http.MethodPost, "/api/v1/instant/requests/irq_1/accept", "provider"},
		{http.MethodPost, "/api/v1/instant/requests/irq_1/decline", "provider"},
		{http.MethodPost, "/api/v1/broadcasts/brd_1/instant", "provider"},
		// v3.32 需求推荐只给登录用户端，需求描述可能含个人状况。
		{http.MethodPost, "/api/v1/providers/recommend", "user"},
		// v3.33 衣橱照片上传只允许会话所属用户端。
		{http.MethodPost, "/api/v1/sessions/ses_1/wardrobe/images", "user"},
		// v3.35 绑定支付方式只允许登录用户端。
		{http.MethodPost, "/api/v1/payments/methods", "user"},
		{http.MethodGet, "/api/v1/instant/requests", ""},
		{http.MethodGet, "/api/v1/sessions/ses_1/wardrobe", ""},
		{http.MethodPost, "/api/v1/sessions/ses_1/start", ""},
		{http.MethodPost, "/api/v1/sessions/ses_1/end", ""},
		{http.MethodGet, "/api/v1/broadcasts", ""},
		{http.MethodGet, "/api/v1/invitations", ""},
		{http.MethodPost, "/api/v1/auth/login", ""},
		{http.MethodPost, "/api/v1/orders/ord_1/pay", ""},
	}
	for _, tc := range cases {
		if got := requiredRole(tc.method, tc.path); got != tc.want {
			t.Errorf("requiredRole(%s %s) = %q, want %q", tc.method, tc.path, got, tc.want)
		}
	}
}

func TestBroadcastRoutesAreNotPublic(t *testing.T) {
	for _, p := range []string{"/api/v1/broadcasts", "/api/v1/invitations"} {
		r, _ := http.NewRequest(http.MethodGet, p, nil)
		if publicPath(r) {
			t.Fatalf("%s must not be anonymously public", p)
		}
	}
}
