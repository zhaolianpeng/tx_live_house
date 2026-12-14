package user

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// v3.67 设备信任撤销闭环：v3.64 的冷却窗只对「第一次入侵」有效——攻击者
// 的设备撑过 24h 冷却就成了永久「老设备」，此后无论受害者重置口令、应急
// 解冻还是退出所有设备，攻击者再次登录导出都不再有任何冷却。修复：
// 三类「账号可能被入侵」的信号事件撤销全部设备信任，冷却窗从「设备首次
// 出现」改为「最近一次入侵信号」，止损窗口对反复入侵持续成立。

func newRevokeEnv(t *testing.T) (*httptest.Server, *Service, *smsBox) {
	t.Helper()
	st := newStub(t)
	t.Setenv("SERVICE_NOTIFY_URL", st.srv.URL)
	t.Setenv("SMS_SECRET", "revoke-test-secret")
	t.Setenv("PASSWORD_ARGON2_MEMORY", "8192")
	t.Setenv("PASSWORD_ARGON2_ITERATIONS", "1")
	t.Setenv("PASSWORD_ARGON2_PARALLELISM", "1")
	t.Setenv("DEVICE_TRUST_COOLDOWN_HOURS", "24")
	t.Setenv("MFA_REQUIRED_ROLES", "")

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
	return srv, svc, box
}

// agedUA 登录登记指定 UA 的设备并回拨首见 30 天（成为「老设备」）。
func agedUA(t *testing.T, srv *httptest.Server, svc *Service, uid, phone, pass, ua string) {
	t.Helper()
	loginWithUA(t, srv, phone, pass, ua)
	if _, ok, err := svc.devTrust.Mutate(deviceTrustID(uid, uaHint(ua)), func(v *deviceTrust) error {
		v.FirstSeen = time.Now().Add(-30 * 24 * time.Hour)
		return nil
	}); err != nil || !ok {
		t.Fatalf("回拨首见失败：ok=%v err=%v", ok, err)
	}
}

// logoutAllWithUA 带指定 UA 调「退出所有设备」（响应里的新 token 按该 UA 重签）。
func logoutAllWithUA(t *testing.T, srv *httptest.Server, uid, ua string) (int, map[string]any, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/auth/logout-all", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Gateway", "1")
	req.Header.Set("X-User-ID", uid)
	req.Header.Set("X-User-Role", "user")
	req.Header.Set("User-Agent", ua)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("logout-all: %v", err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out, ""
}

// 重置口令撤销设备信任：老设备导出放行 → 重置 → 同设备重新登录 → 冷却重启。
func TestPasswordResetRevokesDeviceTrust(t *testing.T) {
	srv, svc, box := newRevokeEnv(t)
	uid, phone := registerAndLogin(t, srv)
	pass, ua := "Guard@12345", "Mozilla/5.0 (Macintosh) Chrome/120.0 Safari/537"

	agedUA(t, srv, svc, uid, phone, pass, ua)
	code, _, _ := exportReqWithUA(t, srv, uid, ua)
	if code != http.StatusCreated {
		t.Fatalf("前置：老设备导出应放行，实际 %d", code)
	}

	// 重置口令（短信验证码通道）。
	requestReset(t, srv, phone)
	sent, ok := box.last()
	if !ok {
		t.Fatal("应投递重置验证码")
	}
	if c, _, msg := confirmReset(t, srv, phone, sent.Code, "NewPass@42Rv"); c != http.StatusOK {
		t.Fatalf("重置应 200（%s）", msg)
	}

	// 同一台「老设备」用新口令重新登录：设备信任已被撤销，重新登记首见。
	loginWithUA(t, srv, phone, "NewPass@42Rv", ua)
	code, _, data := exportReqWithUA(t, srv, uid, ua)
	if code != http.StatusForbidden || data["device_cooldown"] != true {
		t.Fatalf("重置后老设备导出应 403 device_cooldown（冷却重启），实际 %d %v", code, data)
	}
}

// 退出所有设备撤销设备信任：本机也重新冷却（与冷却只看首见一致）。
func TestLogoutAllRevokesDeviceTrust(t *testing.T) {
	srv, svc, _ := newRevokeEnv(t)
	uid, phone := registerAndLogin(t, srv)
	pass, ua := "Guard@12345", "Mozilla/5.0 (Macintosh) Chrome/120.0 Safari/537"

	agedUA(t, srv, svc, uid, phone, pass, ua)
	if code, _, _ := exportReqWithUA(t, srv, uid, ua); code != http.StatusCreated {
		t.Fatalf("前置：老设备导出应放行，实际 %d", code)
	}

	c, out, _ := logoutAllWithUA(t, srv, uid, ua)
	if c != http.StatusOK {
		t.Fatalf("退出所有设备应 200，实际 %d（%v）", c, out["message"])
	}
	// logoutAll 内部 issueToken 重新登记首见：本机记录应回到「刚刚首见」。
	rec, ok := svc.devTrust.Get(deviceTrustID(uid, uaHint(ua)))
	if !ok || time.Since(rec.FirstSeen) > time.Minute {
		t.Fatalf("退出所有设备后本机设备信任应重建（首见=now），ok=%v", ok)
	}
	code, _, data := exportReqWithUA(t, srv, uid, ua)
	if code != http.StatusForbidden || data["device_cooldown"] != true {
		t.Fatalf("退出所有设备后导出应 403 device_cooldown，实际 %d %v", code, data)
	}
}

// 应急解冻撤销设备信任：v3.64 声明「残余风险由应急冻结兜底」，
// 兜底本身必须撤销攻击者已挣到的设备信任才成立。
func TestUnfreezeRevokesDeviceTrust(t *testing.T) {
	srv, svc, box := newRevokeEnv(t)
	uid, phone := registerAndLogin(t, srv)
	pass, ua := "Guard@12345", "Mozilla/5.0 (Macintosh) Chrome/120.0 Safari/537"

	agedUA(t, srv, svc, uid, phone, pass, ua)

	// 冻结 → 三因子解冻。
	c, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/emergency/freeze", "", "",
		map[string]any{"phone": phone, "password": pass}, "")
	if c != http.StatusOK {
		t.Fatalf("应急冻结应 200，实际 %d", c)
	}
	c, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/emergency/unfreeze/request", "", "",
		map[string]any{"phone": phone, "password": pass}, "")
	if c != http.StatusOK {
		t.Fatalf("解冻申领应 200，实际 %d", c)
	}
	var unfreezeCode string
	for _, s := range box.sent {
		if s.Scene == emergencyUnfreezeScene && s.Phone == phone {
			unfreezeCode = s.Code
		}
	}
	if unfreezeCode == "" {
		t.Fatal("应投递解冻验证码")
	}
	c, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/emergency/unfreeze/confirm", "", "",
		map[string]any{"phone": phone, "password": pass, "code": unfreezeCode}, "")
	if c != http.StatusOK {
		t.Fatalf("三因子解冻应 200，实际 %d", c)
	}

	// 解冻后同设备重新登录：设备信任已撤销，冷却重启。
	loginWithUA(t, srv, phone, pass, ua)
	code, _, data := exportReqWithUA(t, srv, uid, ua)
	if code != http.StatusForbidden || data["device_cooldown"] != true {
		t.Fatalf("解冻后老设备导出应 403 device_cooldown，实际 %d %v", code, data)
	}
}
