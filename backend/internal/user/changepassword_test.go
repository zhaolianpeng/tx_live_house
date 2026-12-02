package user

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

// v3.7：修改密码端到端。关注五件事：
//  ① 旧口令校验与登录守卫同源（错旧口令会计数、会锁、锁定期内不能改密绕锁）；
//  ② 新口令必须过 v3.6 弱口令检查（给存量用户留的窗不能再开回弱口令）；
//  ③ 改密后旧口令立即失效、新口令可登录、摘要重写为 argon2id（顺带完成算法迁移）；
//  ④ 审计与通知都发出（改密是安全事件，本人应收到站内信）；
//  ⑤ 未登录 / 新旧相同 / 关闭弱口令开关的边界行为。

func newChangeService(t *testing.T) (*httptest.Server, *stubDownstream) {
	t.Helper()
	st := newStub(t)
	// 桩掉 notify，才能断言「改密通知真的发了」。
	t.Setenv("SERVICE_NOTIFY_URL", st.srv.URL)
	t.Setenv("PASSWORD_ARGON2_MEMORY", "8192")
	t.Setenv("PASSWORD_ARGON2_ITERATIONS", "1")
	t.Setenv("PASSWORD_ARGON2_PARALLELISM", "1")
	svc := New()
	mux := http.NewServeMux()
	svc.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, st
}

func registerAndLogin(t *testing.T, srv *httptest.Server) (uid, phone string) {
	t.Helper()
	phone = "13875931643"
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/register", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345", "nickname": "改密测试"}, "")
	if code != http.StatusCreated {
		t.Fatalf("注册应 201，实际 %d（%v）", code, out["message"])
	}
	data, _ := out["data"].(map[string]any)
	user, _ := data["user"].(map[string]any)
	uid, _ = user["id"].(string)
	if uid == "" {
		t.Fatalf("注册响应缺少 user.id：%v", out)
	}
	return uid, phone
}

func stubPaths(st *stubDownstream) []string {
	st.mu.Lock()
	defer st.mu.Unlock()
	return append([]string(nil), st.paths...)
}

func TestChangePasswordEndToEnd(t *testing.T) {
	srv, st := newChangeService(t)
	uid, phone := registerAndLogin(t, srv)

	// 错误旧口令：401（走登录守卫计数，但未达阈值不 429）。
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/change-password", uid, "user",
		map[string]any{"old_password": "Wrong@99999", "new_password": "Solid@42Qm!"}, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("错误旧口令应 401，实际 %d（%v）", code, out["message"])
	}

	// 正确旧口令 + 合格新口令：200，返回新 token，摘要为 argon2id。
	code, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/change-password", uid, "user",
		map[string]any{"old_password": "Guard@12345", "new_password": "Solid@42Qm!"}, "")
	data, _ := out["data"].(map[string]any)
	if code != http.StatusOK || data["changed"] != true {
		t.Fatalf("改密应 200 且 changed=true，实际 %d（%v）", code, out)
	}
	if scheme, _ := data["scheme"].(string); scheme != shared.Argon2Scheme {
		t.Fatalf("改密后摘要应为 %s，实际 %q", shared.Argon2Scheme, data["scheme"])
	}
	if tok, _ := data["token"].(string); tok == "" {
		t.Fatal("响应应返回新 token 供客户端切换")
	}

	// 旧口令失效、新口令可登录。
	code, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345"}, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("旧口令登录应 401，实际 %d", code)
	}
	code, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": "Solid@42Qm!"}, "")
	if code != http.StatusOK {
		t.Fatalf("新口令登录应 200，实际 %d", code)
	}

	// 审计与站内信都发出（改密是安全事件）。
	paths := stubPaths(st)
	hasAudit, hasNotify := false, false
	for _, p := range paths {
		if p == "/internal/audit" {
			hasAudit = true
		}
		if p == "/internal/notifications" {
			hasNotify = true
		}
	}
	if !hasAudit {
		t.Fatal("改密应写审计链（/internal/audit）")
	}
	if !hasNotify {
		t.Fatal("改密应给本人发站内信（/internal/notifications）")
	}
}

func TestChangePasswordWeakNewRejected(t *testing.T) {
	srv, _ := newChangeService(t)
	uid, phone := registerAndLogin(t, srv)

	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/change-password", uid, "user",
		map[string]any{"old_password": "Guard@12345", "new_password": "12345678"}, "")
	msg, _ := out["message"].(string)
	if code != http.StatusBadRequest || !strings.Contains(msg, "口令强度不足") {
		t.Fatalf("弱新口令应 400 且带原因，实际 %d（%s）", code, msg)
	}

	// 拒绝后原口令不受影响。
	code, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345"}, "")
	if code != http.StatusOK {
		t.Fatalf("弱新口令被拒后原口令应仍可登录，实际 %d", code)
	}
}

func TestChangePasswordSameAsOldRejected(t *testing.T) {
	srv, _ := newChangeService(t)
	uid, _ := registerAndLogin(t, srv)
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/change-password", uid, "user",
		map[string]any{"old_password": "Guard@12345", "new_password": "Guard@12345"}, "")
	if code != http.StatusBadRequest {
		t.Fatalf("新旧相同应 400，实际 %d（%v）", code, out["message"])
	}
}

// 旧口令校验与登录守卫同源：错满阈值触发 429，锁定期内正确旧口令也不能改密。
func TestChangePasswordWrongOldLocksLikeLogin(t *testing.T) {
	freezeClock(t)
	t.Setenv("LOGIN_FAIL_LIMIT", "5")
	srv, _ := newChangeService(t)
	uid, phone := registerAndLogin(t, srv)

	for i := 1; i <= 4; i++ {
		code, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/change-password", uid, "user",
			map[string]any{"old_password": "Wrong@99999", "new_password": "Solid@42Qm!"}, "")
		if code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次错误旧口令应 401，实际 %d", i, code)
		}
	}
	code, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/change-password", uid, "user",
		map[string]any{"old_password": "Wrong@99999", "new_password": "Solid@42Qm!"}, "")
	if code != http.StatusTooManyRequests {
		t.Fatalf("第 5 次错误旧口令应 429（与登录同源计数），实际 %d", code)
	}
	// 锁定期内用正确旧口令也改不了（不能绕锁）。
	code, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/change-password", uid, "user",
		map[string]any{"old_password": "Guard@12345", "new_password": "Solid@42Qm!"}, "")
	if code != http.StatusTooManyRequests {
		t.Fatalf("锁定期内正确旧口令也应 429（改密不可绕锁），实际 %d", code)
	}
	// 登录同样被锁（同一份计数）。
	code, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345"}, "")
	if code != http.StatusTooManyRequests {
		t.Fatalf("登录应与改密共享锁定状态（429），实际 %d", code)
	}
}

func TestChangePasswordUnauthenticated(t *testing.T) {
	srv, _ := newChangeService(t)
	code, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/change-password", "", "",
		map[string]any{"old_password": "Guard@12345", "new_password": "Solid@42Qm!"}, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("未登录应 401，实际 %d", code)
	}
}

func TestChangePasswordWeakCheckDisabledStillEnforcesLength(t *testing.T) {
	t.Setenv("PASSWORD_REJECT_WEAK", "off")
	srv, _ := newChangeService(t)
	uid, _ := registerAndLogin(t, srv)

	// 开关关闭后回到只看长度：8 位纯数字可改（灰度用途）。
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/change-password", uid, "user",
		map[string]any{"old_password": "Guard@12345", "new_password": "12345678"}, "")
	if code != http.StatusOK {
		t.Fatalf("关闭弱口令检查后 8 位纯数字应可改，实际 %d（%v）", code, out["message"])
	}
	// 长度下限与开关无关。
	code, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/change-password", uid, "user",
		map[string]any{"old_password": "12345678", "new_password": "Ab@12"}, "")
	if code != http.StatusBadRequest {
		t.Fatalf("短新口令仍应 400，实际 %d", code)
	}
}
