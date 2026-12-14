package user

import (
	"net/http"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// v3.69 匿名可达存储表的过期清理。判据是「不再影响任何判断」——所以每个
// 用例除了验证过期行被清掉，还要验证仍被某条规则依赖的行被保留。

// sweepEveryWrite 让每次写入都触发清扫（默认按分钟节流，测试等不起）。
func sweepEveryWrite(t *testing.T) {
	t.Helper()
	prev := staleSweepInterval
	staleSweepInterval = 0
	t.Cleanup(func() { staleSweepInterval = prev })
}

// 过期且未锁定的失败记录被清理；锁定期内的与窗口内的近期失败都保留。
func TestLoginAttemptsPrunedAfterWindow(t *testing.T) {
	sweepEveryWrite(t)
	srv, svc, _ := newRevokeEnv(t)
	wrong := func(phone string) {
		code, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
			map[string]any{"phone": phone, "password": "Wrong@12345"}, "")
		if code != http.StatusUnauthorized {
			t.Fatalf("错口令登录应 401，实际 %d", code)
		}
	}
	stalePhone, lockedPhone, freshPhone := "13944000001", "13944000002", "13944000003"
	for _, p := range []string{stalePhone, lockedPhone, freshPhone} {
		wrong(p)
	}
	past := time.Now().Add(-2 * time.Hour)
	backdate := func(phone string) {
		if _, ok, err := svc.guard.attempts.Mutate(guardID(phone), func(v *shared.LoginAttempt) error {
			v.LastFailAt, v.UpdatedAt = past.Format(time.RFC3339), past.Format(time.RFC3339)
			return nil
		}); err != nil || !ok {
			t.Fatalf("回拨失败记录：%v ok=%v", err, ok)
		}
	}
	backdate(stalePhone)
	backdate(lockedPhone)
	// lockedPhone：虽然最后一次失败很久以前，但仍在锁定期内——必须保留
	//（「锁定期内即使口令正确也拒绝」依赖这条记录）。
	if _, ok, err := svc.guard.attempts.Mutate(guardID(lockedPhone), func(v *shared.LoginAttempt) error {
		v.LockedUntil = time.Now().Add(time.Hour).Format(time.RFC3339)
		return nil
	}); err != nil || !ok {
		t.Fatalf("设置锁定期失败：%v", err)
	}

	// 再一次失败登录（另一个号）触发惰性清扫。
	wrong("13944000004")

	has := func(phone string) bool {
		_, ok := svc.guard.attempts.Get(guardID(phone))
		return ok
	}
	if has(stalePhone) {
		t.Fatal("窗口外且未锁定的失败记录应被清理")
	}
	if !has(lockedPhone) {
		t.Fatal("锁定期内的失败记录必须保留")
	}
	if !has(freshPhone) {
		t.Fatal("窗口内的近期失败记录必须保留")
	}
	if !has("13944000004") {
		t.Fatal("触发清扫的那次失败应正常建行")
	}
}

// 过期且日限额窗口已过的验证码记录被清理；仍有效的与日限额仍依赖的都保留。
func TestSMSCodesPrunedAfterDailyWindow(t *testing.T) {
	sweepEveryWrite(t)
	srv, svc, box := newRevokeEnv(t)
	// 未注册的号码只建记录、不投递（防探测）；要验证「仍有效的码能完成
	// 重置」，需要一个真实注册过的号码。
	_, livePhone := registerAndLogin(t, srv)
	stalePhone, dailyPhone := "13945000001", "13945000003"
	for _, p := range []string{stalePhone, livePhone, dailyPhone} {
		requestReset(t, srv, p)
	}
	now := time.Now()
	backdate := func(phone string, dayStart, expires time.Time) {
		id := smsCodeID(phone, resetScene)
		if _, ok, err := svc.codes.Mutate(id, func(v *smsCode) error {
			v.DayStart, v.ExpiresAt, v.SentAt = dayStart, expires, dayStart
			return nil
		}); err != nil || !ok {
			t.Fatalf("回拨验证码记录：%v ok=%v", err, ok)
		}
	}
	backdate(stalePhone, now.Add(-25*time.Hour), now.Add(-24*time.Hour))
	// dailyPhone：验证码已过期，但日限额窗口还没过——这条记录仍决定
	// 该号码今天还能不能再申领，必须保留。
	backdate(dailyPhone, now.Add(-2*time.Hour), now.Add(-time.Minute))

	// 再申领一次（另一个号）触发惰性清扫。
	requestReset(t, srv, "13945000004")

	has := func(phone string) bool {
		_, ok := svc.codes.Get(smsCodeID(phone, resetScene))
		return ok
	}
	if has(stalePhone) {
		t.Fatal("过期且日限额窗口已过的验证码记录应被清理")
	}
	if !has(livePhone) {
		t.Fatal("仍有效的验证码记录必须保留")
	}
	if !has(dailyPhone) {
		t.Fatal("日限额窗口未过的验证码记录必须保留")
	}
	if !has("13945000004") {
		t.Fatal("触发清扫的那次申领应正常建行")
	}
	// 清理不破坏正常流程：livePhone 的验证码仍可完成重置。
	var liveCode string
	box.mu.Lock()
	for _, s := range box.sent {
		if s.Phone == livePhone && s.Scene == resetScene {
			liveCode = s.Code
		}
	}
	box.mu.Unlock()
	if liveCode == "" {
		t.Fatal("应已向 livePhone 投递验证码")
	}
	code, _, msg := confirmReset(t, srv, livePhone, liveCode, "NewPass@42Sw")
	if code != http.StatusOK {
		t.Fatalf("有效验证码应仍能完成重置，实际 %d（%s）", code, msg)
	}
}
