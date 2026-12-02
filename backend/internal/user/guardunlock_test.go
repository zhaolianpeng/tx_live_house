package user

import (
	"net/http"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// v3.52 登录锁定的自助提前解锁（三因子）。
//
// 钉住四件事：
//  1. **完整流程**——错 5 次触发锁定 → 锁定期间正确口令也被拒（守卫语义）→
//     三因子提前解锁 → 不换口令直接重新登录成功；
//  2. **防探测**——错口令 401；错验证码 401；不存在号同样 401；
//     码对但口令错也 401（三因子缺一不可，不给拆分爆破留通道）；
//  3. **未锁定不误发**——没有被锁的账号申领解锁码不投递（发给「没被锁的
//     自己」的解锁码只会变成一条可以拿去误用的短信）；confirm 幂等；
//  4. 审计与通知（auth.login.unlock_self）走 shared.Post，单测环境无 risk
//     服务会被安全忽略，由冒烟段验证。
// ---------------------------------------------------------------------------

func TestGuardUnlockFlow(t *testing.T) {
	_, srv, box := newCloseService(t)
	phone := "13921000003"
	c, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/register", "", "",
		map[string]any{"phone": phone, "password": "Unlock@12345", "nickname": "解锁测试"}, "")
	if c != http.StatusCreated {
		t.Fatalf("注册应 201，实际 %d（%v）", c, out["message"])
	}

	// 错 5 次触发锁定；锁定期间正确口令也被拒（守卫核心语义）。
	for i := 0; i < 5; i++ {
		c, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
			map[string]any{"phone": phone, "password": "Wrong@12345"}, "")
		if c != http.StatusUnauthorized && c != http.StatusTooManyRequests {
			t.Fatalf("第 %d 次错口令应 401/429，实际 %d", i+1, c)
		}
	}
	c, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": "Unlock@12345"}, "")
	if c != http.StatusTooManyRequests {
		t.Fatalf("锁定期间正确口令应 429，实际 %d（%v）", c, out["message"])
	}

	// ① 申领：错口令 401（防探测统一口径，不区分原因）。
	c, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/guard/unlock/request", "", "",
		map[string]any{"phone": phone, "password": "Wrong@12345"}, "")
	if c != http.StatusUnauthorized {
		t.Fatalf("解锁申领错口令应 401，实际 %d", c)
	}

	// ② 申领：正确口令 → 投递 guard_unlock 场景验证码。
	c, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/guard/unlock/request", "", "",
		map[string]any{"phone": phone, "password": "Unlock@12345"}, "")
	if c != 200 || out["data"].(map[string]any)["locked"] != true {
		t.Fatalf("解锁申领应 200 + locked=true，实际 %d（%v）", c, out)
	}
	var smsCode string
	for _, s := range box.all() {
		if s.Scene == "guard_unlock" && s.Phone == phone {
			smsCode = s.Code
		}
	}
	if smsCode == "" {
		t.Fatalf("应投递 guard_unlock 场景验证码，实际 %v", box.all())
	}

	// ③ 确认：错码 401 → 正码三因子解锁。
	c, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/guard/unlock/confirm", "", "",
		map[string]any{"phone": phone, "password": "Unlock@12345", "code": "000000"}, "")
	if c != http.StatusUnauthorized {
		t.Fatalf("错验证码确认应 401，实际 %d", c)
	}
	c, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/guard/unlock/confirm", "", "",
		map[string]any{"phone": phone, "password": "Unlock@12345", "code": smsCode}, "")
	if c != 200 || out["data"].(map[string]any)["unlocked"] != true {
		t.Fatalf("三因子解锁应成功，实际 %d（%v）", c, out)
	}

	// ④ 解锁后不换口令直接登录成功（凭证不轮换是本通道的核心价值）。
	c, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": "Unlock@12345"}, "")
	if c != 200 {
		t.Fatalf("解锁后应可正常登录，实际 %d（%v）", c, out["message"])
	}
}

func TestGuardUnlockNotLocked(t *testing.T) {
	_, srv, box := newCloseService(t)
	phone := "13921000004"
	c, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/register", "", "",
		map[string]any{"phone": phone, "password": "Unlock@12345", "nickname": "解锁测试"}, "")
	if c != http.StatusCreated {
		t.Fatalf("注册应 201，实际 %d", c)
	}

	// 未锁定申领：诚实告知，不投递验证码。
	c, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/guard/unlock/request", "", "",
		map[string]any{"phone": phone, "password": "Unlock@12345"}, "")
	if c != 200 || out["data"].(map[string]any)["sent"] != false {
		t.Fatalf("未锁定申领应 200 + sent=false，实际 %d（%v）", c, out)
	}
	for _, s := range box.all() {
		if s.Scene == "guard_unlock" {
			t.Fatalf("未锁定不应投递解锁码：%v", s)
		}
	}
	// 没有有效码的 confirm 一律 401（防枚举：无码放行等于零成本试探）。
	c, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/guard/unlock/confirm", "", "",
		map[string]any{"phone": phone, "password": "Unlock@12345", "code": "123456"}, "")
	if c != http.StatusUnauthorized {
		t.Fatalf("无有效码确认应 401，实际 %d", c)
	}

	// 锁定期间申领了码、confirm 前锁定期自然结束 → 幂等 unlocked=false，
	// 不重复写审计（锁已经没了，没有「解除」这个动作可记）。
	prev := nowForGuard
	t.Cleanup(func() { nowForGuard = prev })
	phone2 := "13921000006"
	c, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/register", "", "",
		map[string]any{"phone": phone2, "password": "Unlock@12345", "nickname": "解锁测试"}, "")
	if c != http.StatusCreated {
		t.Fatalf("注册应 201，实际 %d", c)
	}
	for i := 0; i < 5; i++ {
		callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
			map[string]any{"phone": phone2, "password": "Wrong@12345"}, "")
	}
	c, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/guard/unlock/request", "", "",
		map[string]any{"phone": phone2, "password": "Unlock@12345"}, "")
	if c != 200 {
		t.Fatalf("锁定中申领应 200，实际 %d", c)
	}
	var smsCode string
	for _, s := range box.all() {
		if s.Scene == "guard_unlock" && s.Phone == phone2 {
			smsCode = s.Code
		}
	}
	if smsCode == "" {
		t.Fatalf("锁定中申领应投递验证码")
	}
	// 把守卫时钟拨快 16 分钟（默认锁 15 分钟已过），验证码时钟不动仍在 TTL 内。
	nowForGuard = func() time.Time { return time.Now().Add(16 * time.Minute) }
	c, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/guard/unlock/confirm", "", "",
		map[string]any{"phone": phone2, "password": "Unlock@12345", "code": smsCode}, "")
	if c != 200 || out["data"].(map[string]any)["unlocked"] != false {
		t.Fatalf("锁过期后确认应幂等 200 + unlocked=false，实际 %d（%v）", c, out)
	}
}

func TestGuardUnlockGuards(t *testing.T) {
	_, srv, box := newCloseService(t)

	// 不存在的号：付哈希成本后统一 401，不泄露注册状态。
	c, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/guard/unlock/request", "", "",
		map[string]any{"phone": "13999990001", "password": "Whatever@123"}, "")
	if c != http.StatusUnauthorized {
		t.Fatalf("不存在号申领应 401，实际 %d", c)
	}

	// 码对但口令错：401（三因子缺一不可，不给拆分爆破留通道）。
	phone := "13921000005"
	c, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/register", "", "",
		map[string]any{"phone": phone, "password": "Unlock@12345", "nickname": "解锁测试"}, "")
	if c != http.StatusCreated {
		t.Fatalf("注册应 201，实际 %d", c)
	}
	for i := 0; i < 5; i++ {
		callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
			map[string]any{"phone": phone, "password": "Wrong@12345"}, "")
	}
	c, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/guard/unlock/request", "", "",
		map[string]any{"phone": phone, "password": "Unlock@12345"}, "")
	if c != 200 {
		t.Fatalf("申领应 200，实际 %d", c)
	}
	var smsCode string
	for _, s := range box.all() {
		if s.Scene == "guard_unlock" && s.Phone == phone {
			smsCode = s.Code
		}
	}
	if smsCode == "" {
		t.Fatalf("应投递 guard_unlock 场景验证码")
	}
	c, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/guard/unlock/confirm", "", "",
		map[string]any{"phone": phone, "password": "Wrong@12345", "code": smsCode}, "")
	if c != http.StatusUnauthorized {
		t.Fatalf("码对但口令错应 401，实际 %d", c)
	}
}
