package user

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// v3.16：两步验证密钥纳入重封批处理。
//
// 这一组要证明的是一件很具体的事：**只清口令侧的 stale 就删旧密钥是危险的**。
// `mfa_secret` / `mfa_pending` 用的是同一套信封（AAD=`mfa|<uid>`），
// 若它们还挂在旧 key 上，删旧密钥会让所有两步验证用户立刻登不进来。
// 因此：
//  1. 批处理必须把 MFA 密钥一起重封（重封后动态码仍可算、仍可通过）；
//  2. 未确认的绑定密钥（pending）也要覆盖（否则「绑定到一半 + 删钥匙」永远启用不了）；
//  3. 状态端点必须同口径给出「旧密钥可否移除」，把人的判断变成机器可读的结论。

// 已绑定 MFA 的账号：轮换后批处理把 mfa_secret 重封到新密钥，动态码仍能通过。
func TestResealCoversMFASecret(t *testing.T) {
	enableSealing(t)
	svc, srv, _ := newMFAService(t)
	uid, phone := registerAndLogin(t, srv)
	secret, _ := enrollMFA(t, srv, uid)

	before := storedMFASecret(t, svc, uid)
	if !shared.SecretSealed(before) || shared.SecretKeyIDOf(before) != "k1" {
		t.Fatalf("前置条件：绑定后 mfa_secret 应为 k1 密文，实际 %q", before)
	}

	// 轮换到 k2（k1 留环内），批处理一次收敛。
	t.Setenv("SECRET_BOX_KEYS", "k1:"+boxKey(3)+",k2:"+boxKey(5))
	t.Setenv("SECRET_BOX_KEY_ID", "k2")
	code, out := resealCall(t, srv)
	if code != http.StatusOK {
		t.Fatalf("批处理应 200，实际 %d", code)
	}
	if numOf(out, "mfa_total") < 1 || numOf(out, "mfa_resealed") < 1 || numOf(out, "mfa_failed") != 0 {
		t.Fatalf("MFA 密钥应被重封且零失败，实际 %v", out)
	}
	if kid := shared.SecretKeyIDOf(storedMFASecret(t, svc, uid)); kid != "k2" {
		t.Fatalf("重封后 mfa_secret 应使用 k2，实际 %q", kid)
	}

	// 最硬的证据：用独立实现算的码仍能通过第二步（说明解封出的密钥是对的）。
	ticket := ticketOf(t, srv, phone, "Guard@12345")
	c, _, res := verifyMFAReq(t, srv, map[string]any{
		"ticket": ticket, "code": indepTOTP(t, secret, nextTOTPStep()),
	})
	if c != http.StatusOK {
		t.Fatalf("重封后动态码应可通过（密钥解封正确），实际 %d（%v）", c, res["message"])
	}
}

// 未确认的绑定密钥（setup 后没输码）同样要重封：否则删旧钥匙后这个用户永远启用不了 MFA。
func TestResealCoversMFAPending(t *testing.T) {
	enableSealing(t)
	svc, srv, _ := newMFAService(t)
	uid, _ := registerAndLogin(t, srv)

	// 只 setup，不 enable。
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/setup", uid, "user", nil, "")
	if code != http.StatusOK {
		t.Fatalf("setup 应 200，实际 %d（%v）", code, out["message"])
	}
	d, _ := out["data"].(map[string]any)
	secret, _ := d["secret"].(string)
	if pending := storedMFAPending(t, svc, uid); shared.SecretKeyIDOf(pending) != "k1" {
		t.Fatalf("前置条件：pending 应为 k1 密文，实际 %q", pending)
	}

	t.Setenv("SECRET_BOX_KEYS", "k1:"+boxKey(3)+",k2:"+boxKey(5))
	t.Setenv("SECRET_BOX_KEY_ID", "k2")
	_, res := resealCall(t, srv)
	if numOf(res, "mfa_pending_total") < 1 || numOf(res, "mfa_pending_resealed") < 1 {
		t.Fatalf("pending 密钥应被重封，实际 %v", res)
	}
	if kid := shared.SecretKeyIDOf(storedMFAPending(t, svc, uid)); kid != "k2" {
		t.Fatalf("重封后 pending 应使用 k2，实际 %q", kid)
	}

	// 重封后的 pending 仍可用：用原密钥算码确认绑定。
	code, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/enable", uid, "user",
		map[string]any{"code": indepTOTP(t, secret, time.Now())}, "")
	if code != http.StatusOK {
		t.Fatalf("重封后 pending 应可确认绑定，实际 %d（%v）", code, out["message"])
	}
}

// 只清口令 stale 就删旧密钥的后果：第一步能过、第二步挂掉。
// 这条是「为什么 MFA 必须与口令同批重封」的反证，也是最容易漏的坑——
// v3.15 只重封口令侧，运维看到 stale=0 就删旧钥匙，两步验证用户会在
// 「输完口令、输动态码」这一步撞墙，而错误看起来像「手机坏了」。
func TestResealMissingOldKeyBreaksMFA(t *testing.T) {
	enableSealing(t)
	svc, srv, _ := newMFAService(t)
	uid, phone := registerAndLogin(t, srv)
	secret, _ := enrollMFA(t, srv, uid)

	// 轮换到 k2（k1 留环内）。
	t.Setenv("SECRET_BOX_KEYS", "k1:"+boxKey(3)+",k2:"+boxKey(5))
	t.Setenv("SECRET_BOX_KEY_ID", "k2")

	// 模拟 v3.15 的行为：只把口令摘要重封到 k2，MFA 密钥仍留在 k1。
	u, _ := svc.users.Get(uid)
	plain, err := shared.OpenPasswordHash(uid, u.PasswordHash)
	if err != nil {
		t.Fatalf("解开口令摘要失败：%v", err)
	}
	repw, err := shared.SealPasswordHash(uid, plain)
	if err != nil {
		t.Fatalf("重封口令摘要失败：%v", err)
	}
	svc.users.Mutate(uid, func(v *shared.User) error { v.PasswordHash = repw; return nil })

	// 运维看到口令侧 stale=0（old_key_removable 也已被 v3.16 标为 false，
	// 但这里刻意无视它）后删掉 k1。
	t.Setenv("SECRET_BOX_KEYS", "k2:"+boxKey(5))

	// 第一步照常通过：口令摘要是 k2，能解开。
	ticket := ticketOf(t, srv, phone, "Guard@12345")

	// 第二步必然失败：mfa_secret 还是 k1，解不开 → 密钥为空 → 动态码校验不通过。
	if c, _, res := verifyMFAReq(t, srv, map[string]any{
		"ticket": ticket, "code": indepTOTP(t, secret, nextTOTPStep()),
	}); c == http.StatusOK {
		t.Fatalf("旧密钥缺失时两步验证不应通过（否则这个坑就不存在了），实际 %d（%v）", c, res["message"])
	}

	// 事后再跑批处理：口令侧全部跳过（已 k2），MFA 侧计数失败并指明缺失的 key id，
	// 且保留现场——这就是「能诊断、不掩盖」。
	_, out := resealCall(t, srv)
	if numOf(out, "resealed") != 0 || numOf(out, "mfa_failed") == 0 {
		t.Fatalf("应口令侧零重封、MFA 侧计数失败，实际 %v", out)
	}
	if fe, _ := out["first_error"].(string); !strings.Contains(fe, "key id") {
		t.Fatalf("失败原因应指明缺失的 key id，实际 %q", fe)
	}
	if kid := shared.SecretKeyIDOf(storedMFASecret(t, svc, uid)); kid != "k1" {
		t.Fatalf("解不开的密钥必须保留现场（仍应为 k1），实际 %q", kid)
	}
}

// 状态端点：MFA 维度计数 + old_key_removable 判断（把「能不能删旧钥匙」变成机器可读）。
func TestSealingStatusMFAFieldsAndRemovable(t *testing.T) {
	enableSealing(t)
	_, srv, _ := newMFAService(t)
	uid, _ := registerAndLogin(t, srv)
	enrollMFA(t, srv, uid)

	st := sealingStatus(t, srv)
	if st["enabled"] != true || numOf(st, "mfa_total") < 1 || numOf(st, "mfa_stale") != 0 {
		t.Fatalf("未轮换时 MFA 应全部使用活跃密钥，实际 %v", st)
	}
	if st["old_key_removable"] != true {
		t.Fatalf("没有旧密钥记录时应允许移除旧密钥，实际 %v", st)
	}

	// 轮换后：口令侧 stale > 0，old_key_removable 必须是 false——
	// 这正是「只看口令 stale 就删钥匙」会踩的坑。
	t.Setenv("SECRET_BOX_KEYS", "k1:"+boxKey(3)+",k2:"+boxKey(5))
	t.Setenv("SECRET_BOX_KEY_ID", "k2")
	rotated := sealingStatus(t, srv)
	if numOf(rotated, "stale") == 0 || numOf(rotated, "mfa_stale") == 0 {
		t.Fatalf("轮换后口令与 MFA 两个维度都应有旧密钥记录，实际 %v", rotated)
	}
	if rotated["old_key_removable"] != false {
		t.Fatalf("仍有旧密钥记录时必须拒绝「可移除」，实际 %v", rotated)
	}

	// 只重封口令、不动 MFA 的场景无法构造（批处理是同批的）——直接验证收敛后可以移除。
	if _, out := resealCall(t, srv); numOf(out, "mfa_failed") != 0 {
		t.Fatalf("重封不应有失败，实际 %v", out)
	}
	done := sealingStatus(t, srv)
	if numOf(done, "stale") != 0 || numOf(done, "mfa_stale") != 0 || done["old_key_removable"] != true {
		t.Fatalf("重封后两个维度应清零且允许移除旧密钥，实际 %v", done)
	}
}

func storedMFASecret(t *testing.T, svc *Service, uid string) string {
	t.Helper()
	u, ok := svc.users.Get(uid)
	if !ok {
		t.Fatalf("用户 %s 不存在", uid)
	}
	return u.MFASecret
}

func storedMFAPending(t *testing.T, svc *Service, uid string) string {
	t.Helper()
	u, ok := svc.users.Get(uid)
	if !ok {
		t.Fatalf("用户 %s 不存在", uid)
	}
	return u.MFAPending
}
