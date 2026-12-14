package user

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// v3.70 口令类自救通道的收口。
//
// 钉住四件事：
//  1. **应急冻结与登录共用守卫**——冻结入口的口令错误计入登录失败，
//     达阈值即锁定，锁定期内口令正确也不放行；
//  2. **解冻/解锁申领的口令错误按手机号限次**——账号处于冻结/锁定态，
//     登录守卫管不到这两个入口，此前可以无限次试探「回 401 还是回 sent」；
//  3. **限次表不随被试探过的号码只增不减**——出窗即回收；
//  4. **错验证码消耗尝试次数**——解冻与解锁的确认步骤此前不计次，
//     与「单码 5 次机会」的声明矛盾。
// ---------------------------------------------------------------------------

func TestEmergencyFreezeSharesLoginGuard(t *testing.T) {
	srv, _, _ := newEmergencyService(t)
	_, phone := registerAndLogin(t, srv)
	pass := "Guard@12345"

	for i := 0; i < 5; i++ {
		c, out, _ := freezeFor(t, srv, phone, "Wrong@99999")
		want := http.StatusUnauthorized
		if i == 4 {
			want = http.StatusTooManyRequests
		}
		if c != want {
			t.Fatalf("第 %d 次错口令应 %d，实际 %d（%v）", i+1, want, c, out["message"])
		}
	}
	// 锁定期内口令正确也不放行：否则锁定可以被「换个入口」绕过。
	if c, _, _ := freezeFor(t, srv, phone, pass); c != http.StatusTooManyRequests {
		t.Fatalf("锁定期间冻结应 429，实际 %d", c)
	}
}

func TestRescuePasswordLimiter(t *testing.T) {
	srv, _, _ := newEmergencyService(t)
	_, phone := registerAndLogin(t, srv)
	pass := "Guard@12345"
	if c, _, _ := freezeFor(t, srv, phone, pass); c != http.StatusOK {
		t.Fatal("前置冻结失败")
	}
	const path = "/api/v1/auth/emergency/unfreeze/request"

	for i := 0; i < 5; i++ {
		c, _, _ := callWith(t, srv, http.MethodPost, path, "", "",
			map[string]any{"phone": phone, "password": "Wrong@99999"}, "")
		if c != http.StatusUnauthorized {
			t.Fatalf("第 %d 次错口令应 401，实际 %d", i+1, c)
		}
	}
	// 达阈值后口令正确也拒绝：限次针对的是试探行为本身，否则「回 429 还是
	// 回 200」又成了新的口令对错答案。
	c, out, _ := callWith(t, srv, http.MethodPost, path, "", "",
		map[string]any{"phone": phone, "password": pass}, "")
	if c != http.StatusTooManyRequests {
		t.Fatalf("达阈值后应 429，实际 %d（%v）", c, out["message"])
	}
	// 不存在的号码同样计数（不成为注册状态探针）。
	for i := 0; i < 6; i++ {
		c, _, _ = callWith(t, srv, http.MethodPost, path, "", "",
			map[string]any{"phone": "19900000077", "password": "Whatever@123"}, "")
		if i < 5 && c != http.StatusUnauthorized {
			t.Fatalf("不存在号码第 %d 次应 401，实际 %d", i+1, c)
		}
	}
	if c != http.StatusTooManyRequests {
		t.Fatalf("不存在号码达阈值后应 429，实际 %d", c)
	}

	// 出窗即恢复：把守卫时钟拨过计数窗口（默认 10 分钟）。
	prev := nowForGuard
	t.Cleanup(func() { nowForGuard = prev })
	nowForGuard = func() time.Time { return time.Now().Add(11 * time.Minute) }
	c, _, _ = callWith(t, srv, http.MethodPost, path, "", "",
		map[string]any{"phone": phone, "password": pass}, "")
	if c != http.StatusOK {
		t.Fatalf("出窗后应恢复 200，实际 %d", c)
	}
}

func TestGuardUnlockRequestPasswordLimiter(t *testing.T) {
	_, srv, _ := newCloseService(t)
	phone := "13921000027"
	const path = "/api/v1/auth/guard/unlock/request"
	c, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/register", "", "",
		map[string]any{"phone": phone, "password": "Unlock@12345", "nickname": "限次测试"}, "")
	if c != http.StatusCreated {
		t.Fatalf("注册应 201，实际 %d", c)
	}
	for i := 0; i < 5; i++ {
		c, _, _ = callWith(t, srv, http.MethodPost, path, "", "",
			map[string]any{"phone": phone, "password": "Wrong@12345"}, "")
		if c != http.StatusUnauthorized {
			t.Fatalf("第 %d 次错口令应 401，实际 %d", i+1, c)
		}
	}
	c, _, _ = callWith(t, srv, http.MethodPost, path, "", "",
		map[string]any{"phone": phone, "password": "Unlock@12345"}, "")
	if c != http.StatusTooManyRequests {
		t.Fatalf("达阈值后口令正确也应 429，实际 %d", c)
	}
}

func TestRecentEventsReclaimsStaleKeys(t *testing.T) {
	now := time.Now()
	log := map[string][]time.Time{
		"stale": {now.Add(-time.Hour)},
		"fresh": {now.Add(-time.Minute), now.Add(-30 * time.Second)},
	}
	if got := recentEvents(log, "fresh", now, 10*time.Minute); got != 2 {
		t.Fatalf("窗口内应计 2 次，实际 %d", got)
	}
	if got := recentEvents(log, "stale", now, 10*time.Minute); got != 0 {
		t.Fatalf("出窗记录不应计数，实际 %d", got)
	}
	if _, exists := log["stale"]; exists {
		t.Fatal("窗口内一条不剩时应回收 key")
	}
}

// wrongCodeOf 返回一个一定不等于真码的 6 位串。
func wrongCodeOf(real string) string {
	if real == "000000" {
		return "111111"
	}
	return "000000"
}

func TestEmergencyUnfreezeWrongCodeBurnsCode(t *testing.T) {
	srv, _, box := newEmergencyService(t)
	_, phone := registerAndLogin(t, srv)
	pass := "Guard@12345"
	if c, _, _ := freezeFor(t, srv, phone, pass); c != http.StatusOK {
		t.Fatal("前置冻结失败")
	}
	if c, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/emergency/unfreeze/request", "", "",
		map[string]any{"phone": phone, "password": pass}, ""); c != http.StatusOK {
		t.Fatal("前置申领解冻码失败")
	}
	code := lastSmsFor(box, phone, emergencyUnfreezeScene)
	if code == "" {
		t.Fatal("应投递解冻验证码")
	}
	const path = "/api/v1/auth/emergency/unfreeze/confirm"
	for i := 0; i < 5; i++ {
		c, _, _ := callWith(t, srv, http.MethodPost, path, "", "",
			map[string]any{"phone": phone, "password": pass, "code": wrongCodeOf(code)}, "")
		if c != http.StatusUnauthorized {
			t.Fatalf("第 %d 次错码应 401，实际 %d", i+1, c)
		}
	}
	// 5 次用尽：真码也作废，账号仍处于冻结态。
	if c, _, _ := callWith(t, srv, http.MethodPost, path, "", "",
		map[string]any{"phone": phone, "password": pass, "code": code}, ""); c != http.StatusUnauthorized {
		t.Fatalf("次数用尽后真码也应 401，实际 %d", c)
	}
	c, _, raw := callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": pass}, "")
	if c != http.StatusForbidden || !strings.Contains(raw, `"frozen":true`) {
		t.Fatalf("账号应仍处于冻结态，实际 %d %s", c, raw)
	}
}

func TestGuardUnlockWrongCodeBurnsCode(t *testing.T) {
	_, srv, box := newCloseService(t)
	phone := "13921000028"
	const pass = "Unlock@12345"
	c, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/register", "", "",
		map[string]any{"phone": phone, "password": pass, "nickname": "错码测试"}, "")
	if c != http.StatusCreated {
		t.Fatalf("注册应 201，实际 %d", c)
	}
	for i := 0; i < 5; i++ {
		callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
			map[string]any{"phone": phone, "password": "Wrong@12345"}, "")
	}
	if c, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/guard/unlock/request", "", "",
		map[string]any{"phone": phone, "password": pass}, ""); c != http.StatusOK {
		t.Fatalf("锁定中申领应 200，实际 %d", c)
	}
	code := lastSmsFor(box, phone, guardUnlockScene)
	if code == "" {
		t.Fatal("应投递解锁验证码")
	}
	const path = "/api/v1/auth/guard/unlock/confirm"
	for i := 0; i < 5; i++ {
		c, _, _ := callWith(t, srv, http.MethodPost, path, "", "",
			map[string]any{"phone": phone, "password": pass, "code": wrongCodeOf(code)}, "")
		if c != http.StatusUnauthorized {
			t.Fatalf("第 %d 次错码应 401，实际 %d", i+1, c)
		}
	}
	if c, _, _ := callWith(t, srv, http.MethodPost, path, "", "",
		map[string]any{"phone": phone, "password": pass, "code": code}, ""); c != http.StatusUnauthorized {
		t.Fatalf("次数用尽后真码也应 401，实际 %d", c)
	}
	// 锁定未被解除。
	if c, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": pass}, ""); c != http.StatusTooManyRequests {
		t.Fatalf("账号应仍处于锁定态，实际 %d", c)
	}
}
