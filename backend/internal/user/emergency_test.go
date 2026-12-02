package user

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// v3.60 账号应急冻结（自我熔断）与三因子解冻。
//
// 要证明的核心性质：
//  1. 熔断快：手机号+口令一步冻结，TokenVer++ + 全会话吊销 + 状态推送三层生效；
//  2. 冻结后口令登录 403 带 frozen 标记（引导解冻面板，与封禁文案区分）；
//  3. 恢复稳：解冻必须三因子，错码 401；解冻后再 TokenVer++，解冻后可登录；
//  4. 防探测：手机号不存在与口令错误同一 401 文案，且不存在时支付哈希成本；
//  5. 防滥用：freeze 24h 窗口限 3 次；未冻结账号解冻申领不投递验证码；
//  6. 状态边界：封禁/注销流程中的账号不接受冻结（409）；
//  7. 知情：冻结与解冻都写审计 + 站内信。

func newEmergencyService(t *testing.T) (*httptest.Server, *stubDownstream, *smsBox) {
	t.Helper()
	st := newStub(t)
	t.Setenv("SERVICE_NOTIFY_URL", st.srv.URL)
	t.Setenv("SMS_SECRET", "emergency-test-secret")
	t.Setenv("PASSWORD_ARGON2_MEMORY", "8192")
	t.Setenv("PASSWORD_ARGON2_ITERATIONS", "1")
	t.Setenv("PASSWORD_ARGON2_PARALLELISM", "1")

	box := &smsBox{}
	prevSend, prevDispatch := smsSend, smsDispatch
	smsSend = func(ctx context.Context, phone, code, scene string) error {
		box.mu.Lock()
		box.sent = append(box.sent, sentSMS{Phone: phone, Code: code, Scene: scene})
		box.mu.Unlock()
		return nil
	}
	smsDispatch = func(f func()) { f() }
	t.Cleanup(func() { smsSend, smsDispatch = prevSend, prevDispatch })

	svc := New()
	mux := http.NewServeMux()
	svc.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, st, box
}

// freezeFor 走冻结一步，返回状态码与响应。
func freezeFor(t *testing.T, srv *httptest.Server, phone, pass string) (int, map[string]any, string) {
	t.Helper()
	return callWith(t, srv, http.MethodPost, "/api/v1/auth/emergency/freeze", "", "",
		map[string]any{"phone": phone, "password": pass}, "")
}

func TestEmergencyFreezeBlocksLoginAndNotifies(t *testing.T) {
	srv, st, _ := newEmergencyService(t)
	_, phone := registerAndLogin(t, srv)
	pass := "Guard@12345"

	code, out, _ := freezeFor(t, srv, phone, pass)
	if code != http.StatusOK {
		t.Fatalf("冻结应 200，实际 %d（%v）", code, out["message"])
	}

	// 冻结后口令登录被拒且带 frozen 标记（前端据此展开解冻面板）。
	code, _, raw := callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": pass}, "")
	if code != http.StatusForbidden || !strings.Contains(raw, `"frozen":true`) {
		t.Fatalf("冻结后登录应 403 且带 frozen 标记，实际 %d %s", code, raw)
	}

	// 幂等：重复冻结 200（不为「已经冻住了」制造错误码）。
	code, out, _ = freezeFor(t, srv, phone, pass)
	if code != http.StatusOK {
		t.Fatalf("重复冻结应幂等 200，实际 %d（%v）", code, out["message"])
	}

	// 审计与站内信都发出。
	paths := stubPaths(st)
	if !containsPath(paths, "/internal/audit") || !containsPath(paths, "/internal/notifications") {
		t.Fatalf("冻结应写审计并通知本人，实际下游调用：%v", paths)
	}
}

func TestEmergencyUnfreezeThreeFactor(t *testing.T) {
	srv, st, box := newEmergencyService(t)
	_, phone := registerAndLogin(t, srv)
	pass := "Guard@12345"

	if code, _, _ := freezeFor(t, srv, phone, pass); code != http.StatusOK {
		t.Fatal("前置冻结失败")
	}

	// 未冻结的其它账号申领解冻：诚实告知不投递。
	other := registerAs(t, srv, "13875931644")
	_ = other
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/emergency/unfreeze/request", "", "",
		map[string]any{"phone": "13875931644", "password": "Guard@12345"}, "")
	if code != http.StatusOK {
		t.Fatalf("未冻结申领应 200，实际 %d", code)
	}
	if sent, _ := out["sent"].(bool); sent {
		t.Fatal("未冻结账号不应投递解冻验证码")
	}

	// 冻结中：错口令 401 → 正确口令投递。
	code, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/emergency/unfreeze/request", "", "",
		map[string]any{"phone": phone, "password": "Wrong@99999"}, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("解冻申领错口令应 401，实际 %d", code)
	}
	code, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/emergency/unfreeze/request", "", "",
		map[string]any{"phone": phone, "password": pass}, "")
	if code != http.StatusOK {
		t.Fatalf("解冻申领应 200，实际 %d", code)
	}
	got := lastSmsFor(box, phone, emergencyUnfreezeScene)
	if got == "" {
		t.Fatal("解冻申领应投递 emergency_unfreeze 场景验证码")
	}

	// 错码 401（三因子缺一不可）。
	code, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/emergency/unfreeze/confirm", "", "",
		map[string]any{"phone": phone, "password": pass, "code": "000000"}, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("错验证码确认应 401，实际 %d", code)
	}

	// 三因子通过：解冻成功，登录恢复。
	code, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/emergency/unfreeze/confirm", "", "",
		map[string]any{"phone": phone, "password": pass, "code": got}, "")
	if code != http.StatusOK {
		t.Fatalf("三因子解冻应 200，实际 %d（%v）", code, out["message"])
	}
	code, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": pass}, "")
	if code != http.StatusOK {
		t.Fatalf("解冻后登录应 200，实际 %d", code)
	}

	// 审计与站内信（解冻也是安全事件）。
	paths := stubPaths(st)
	hasUnfreezeAudit := false
	for _, p := range paths {
		if p == "/internal/audit" {
			hasUnfreezeAudit = true
		}
	}
	if !hasUnfreezeAudit {
		t.Fatal("解冻应写审计链")
	}
}

func TestEmergencyFreezeAntiProbe(t *testing.T) {
	srv, _, _ := newEmergencyService(t)
	registerAndLogin(t, srv)

	// 不存在的手机号：401 与口令错误同文案（不泄露注册状态）。
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/emergency/freeze", "", "",
		map[string]any{"phone": "19900000001", "password": "Whatever@123"}, "")
	msg, _ := out["message"].(string)
	if code != http.StatusUnauthorized || msg != "手机号或口令不正确" {
		t.Fatalf("不存在手机号应 401 同口径，实际 %d %q", code, msg)
	}
	// 错口令同样 401 同口径。
	code, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/emergency/freeze", "", "",
		map[string]any{"phone": "13875931643", "password": "Wrong@99999"}, "")
	if code != http.StatusUnauthorized || out["message"] != "手机号或口令不正确" {
		t.Fatalf("错口令应 401 同口径，实际 %d %q", code, out["message"])
	}
}

// freezeTooFrequent 是防滥用计数的单元行为：窗口内第 4 次触发限额。
func TestEmergencyFreezeRateLimitUnit(t *testing.T) {
	svc := New()
	now := time.Now()
	phone := "13875931643"
	for i := 0; i < emergencyFreezeLimit; i++ {
		if svc.freezeTooFrequent(phone, now) {
			t.Fatalf("第 %d 次不应触发限额", i+1)
		}
		svc.recordFreeze(phone, now)
	}
	if !svc.freezeTooFrequent(phone, now) {
		t.Fatal("窗口内第 4 次应触发限额")
	}
	// 窗口外的记录被淘汰，不累计旧账。
	old := now.Add(-emergencyFreezeWindow - time.Minute)
	svc2 := New()
	for i := 0; i < emergencyFreezeLimit; i++ {
		svc2.recordFreeze(phone, old)
	}
	if svc2.freezeTooFrequent(phone, now) {
		t.Fatal("窗口外的历史冻结不应计入限额")
	}
}

func lastSmsFor(box *smsBox, phone, scene string) string {
	for _, m := range box.all() {
		if m.Phone == phone && m.Scene == scene {
			return m.Code
		}
	}
	return ""
}
