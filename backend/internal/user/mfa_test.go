package user

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// v3.12 两步验证（TOTP）。
//
// 这一组要证明的不是「能不能算出一个码」，而是三件事：
//  1. 口令正确**不再**直接换到 token（否则口令泄露就等于登录，两步验证是摆设）；
//  2. 动态码一次性（step 单调）——截获的码不能在有效期内再用；
//  3. 恢复码一次性，且手机丢了有出路（否则上线即事故）。
//
// 为了让「码算对了」这件事不变成自己验自己，这里的 indepTOTP 是一份**独立实现**
// （直接按 RFC 4226 §5.3 截断，不调用 shared 里任何函数）；shared 包另有
// RFC 6238 官方向量测试钉住算法本身。

// nextTOTPStep 返回「下一个时间步」的起点，专门用来生成一次性的动态码。
//
// 为什么不用 time.Now().Add(30s)：加 30 秒落在哪一步取决于当前是第几秒 ——
// 当 now 恰好处于第 29 秒时，now+31s 会跨过两个时间步，而校验只容忍 ±1 步，
// 于是断言每 30 秒就有约 3% 的概率失败（-race 更慢，更容易踩到）。
// 直接算「下一步的起点」，无论当前在第几秒都恰好是 +1 步。
func nextTOTPStep() time.Time {
	const step = 30
	return time.Unix((time.Now().Unix()/step+1)*step, 0)
}

func indepTOTP(t *testing.T, secret string, ts time.Time) string {
	t.Helper()
	raw := strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(secret))
	raw = strings.TrimRight(raw, "=")
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(raw)
	if err != nil {
		t.Fatalf("独立实现解码密钥失败：%v", err)
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(ts.Unix()/30))
	mac := hmac.New(sha1.New, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", bin%1_000_000)
}

func newMFAService(t *testing.T) (*Service, *httptest.Server, *stubDownstream) {
	t.Helper()
	st := newStub(t)
	t.Setenv("SERVICE_NOTIFY_URL", st.srv.URL)
	t.Setenv("PASSWORD_ARGON2_MEMORY", "8192")
	t.Setenv("PASSWORD_ARGON2_ITERATIONS", "1")
	t.Setenv("PASSWORD_ARGON2_PARALLELISM", "1")
	t.Setenv("LOGIN_FAIL_LIMIT", "5")
	t.Setenv("MFA_REQUIRED_ROLES", "")
	svc := New()
	mux := http.NewServeMux()
	svc.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return svc, srv, st
}

// verifyMFAReq 与 callWith 等价，但把响应头也带回来——
// 429 的 Retry-After 是「还要等多久」的唯一正确来源，不能靠猜。
func verifyMFAReq(t *testing.T, srv *httptest.Server, body map[string]any) (int, http.Header, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	resp, err := http.Post(srv.URL+"/api/v1/auth/mfa/verify", "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer resp.Body.Close()
	rawBody, _ := io.ReadAll(resp.Body)
	var env struct {
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	}
	_ = json.Unmarshal(rawBody, &env)
	if env.Data == nil {
		env.Data = map[string]any{}
	}
	return resp.StatusCode, resp.Header, map[string]any{"message": env.Message, "data": env.Data}
}

// loginOnce 只关心「第一步要不要第二因子」，因此直接返回 data。
func loginOnce(t *testing.T, srv *httptest.Server, phone, pass string) (int, map[string]any) {
	t.Helper()
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": pass}, "")
	d, _ := out["data"].(map[string]any)
	return code, d
}

// ticketOf 走一次第一步（口令正确），取出 challenge ticket。
func ticketOf(t *testing.T, srv *httptest.Server, phone, pass string) string {
	t.Helper()
	code, d := loginOnce(t, srv, phone, pass)
	if code != http.StatusOK {
		t.Fatalf("第一步应 200，实际 %d", code)
	}
	tok, _ := d["ticket"].(string)
	if tok == "" {
		t.Fatalf("应返回 challenge ticket：%v", d)
	}
	return tok
}

// enrollMFA 走完「setup → 用独立实现算码 → enable」，返回共享密钥与恢复码明文。
func enrollMFA(t *testing.T, srv *httptest.Server, uid string) (secret string, codes []string) {
	t.Helper()
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/setup", uid, "user", nil, "")
	if code != http.StatusOK {
		t.Fatalf("setup 应 200，实际 %d（%v）", code, out["message"])
	}
	d, _ := out["data"].(map[string]any)
	secret, _ = d["secret"].(string)
	if secret == "" {
		t.Fatalf("setup 应返回密钥：%v", d)
	}
	if uri, _ := d["otpauth_uri"].(string); !strings.HasPrefix(uri, "otpauth://totp/") {
		t.Fatalf("setup 应返回 otpauth URI，实际 %q", uri)
	}
	code, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/enable", uid, "user",
		map[string]any{"code": indepTOTP(t, secret, time.Now())}, "")
	if code != http.StatusOK {
		t.Fatalf("enable 应 200，实际 %d（%v）", code, out["message"])
	}
	d, _ = out["data"].(map[string]any)
	raw, _ := d["recovery_codes"].([]any)
	for _, c := range raw {
		if s, _ := c.(string); s != "" {
			codes = append(codes, s)
		}
	}
	if len(codes) != shared.RecoveryCodeCount {
		t.Fatalf("应返回 %d 个恢复码，实际 %d", shared.RecoveryCodeCount, len(codes))
	}
	return secret, codes
}

// TestMFAEnrollThenTwoStepLogin 是主链路：绑定 → 登录只拿 ticket → 用码换 token。
func TestMFAEnrollThenTwoStepLogin(t *testing.T) {
	_, srv, _ := newMFAService(t)
	uid, phone := registerAndLogin(t, srv)

	// 绑定前：状态为未启用，登录直接拿 token。
	code, out, _ := callWith(t, srv, http.MethodGet, "/api/v1/auth/mfa", uid, "user", nil, "")
	if code != http.StatusOK {
		t.Fatalf("状态接口应 200，实际 %d", code)
	}
	if d, _ := out["data"].(map[string]any); d["enabled"] != false {
		t.Fatalf("初始应为未启用：%v", d)
	}
	firstToken := loginToken(t, srv, phone, "Guard@12345")

	secret, _ := enrollMFA(t, srv, uid)

	// 绑定后：口令正确只应换到 ticket，**响应里不能有 token**。
	code, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345"}, "")
	if code != http.StatusOK {
		t.Fatalf("第一步应 200，实际 %d（%v）", code, out["message"])
	}
	d, _ := out["data"].(map[string]any)
	if d["mfa_required"] != true {
		t.Fatalf("已绑定两步验证的账号登录必须要求第二因子：%v", d)
	}
	if tok, _ := d["token"].(string); tok != "" {
		t.Fatal("第一步不得签发 token —— 那等于第二因子可以跳过")
	}
	ticket, _ := d["ticket"].(string)
	if ticket == "" {
		t.Fatalf("第一步应返回 challenge ticket：%v", d)
	}
	if exp, _ := d["expires_in"].(float64); exp <= 0 || exp > 900 {
		t.Fatalf("ticket 有效期应短（≤15 分钟），实际 %v", exp)
	}
	// 这条最容易漏：ticket 里绝不能出现 uid 以外的身份信息或密钥。
	if strings.Contains(ticket, secret) {
		t.Fatal("challenge ticket 不应包含共享密钥")
	}

	// 错码 → 401，且不签发 token。
	code, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/verify", "", "",
		map[string]any{"ticket": ticket, "code": "000000"}, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("错码应 401，实际 %d（%v）", code, out["message"])
	}

	// 正确码 → token，且 claims.MFA 必须为真（网关据此放行被强制两步验证的角色）。
	// 注意这里取**下一个时间步**的码：确认绑定用的那个码已经被消费（MFAStep 前移），
	// 同一窗口内的码再来一次会被判重放——这正是「刚绑定完立刻换设备登录」会遇到的
	// 真实情形，因此这条用例同时也把它固化成了预期行为。
	next := time.Now().Add(30 * time.Second)
	code, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/verify", "", "",
		map[string]any{"ticket": ticket, "code": indepTOTP(t, secret, next)}, "")
	if code != http.StatusOK {
		t.Fatalf("正确码应 200，实际 %d（%v）", code, out["message"])
	}
	d, _ = out["data"].(map[string]any)
	tok, _ := d["token"].(string)
	if tok == "" {
		t.Fatalf("第二因子通过后应签发 token：%v", d)
	}
	claims, err := shared.ParseToken(tok)
	if err != nil {
		t.Fatalf("签发的 token 应可解析：%v", err)
	}
	if !claims.MFA {
		t.Fatal("通过第二因子后签发的 token 必须带 mfa 标记，否则强制策略形同虚设")
	}
	if claims.Sub != uid {
		t.Fatalf("token 应属于本人，got %s want %s", claims.Sub, uid)
	}

	// 同一个码再来一次必须失败（step 单调 = 重放防护），且文案要能解释现象。
	code, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/verify", "", "",
		map[string]any{"ticket": ticket, "code": indepTOTP(t, secret, next)}, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("同一个动态码不得重放，实际 %d（%v）", code, out["message"])
	}
	if msg, _ := out["message"].(string); !strings.Contains(msg, "已被使用") {
		t.Fatalf("重放的文案应说明「码已被使用」而不是「码不正确」（否则用户只会反复重试）：%s", msg)
	}

	// 绑定前签发的 token 本身仍有效（绑定是安全升级，不该踢人下线），
	// 但它不带 mfa 标记，被强制两步验证的角色会被网关挡住。
	if c, err := shared.ParseToken(firstToken); err != nil || c.MFA {
		t.Fatalf("绑定前签发的 token 不应带 mfa 标记：err=%v claims=%+v", err, c)
	}

	// 状态接口应反映已启用与恢复码余量。
	code, out, _ = callWith(t, srv, http.MethodGet, "/api/v1/auth/mfa", uid, "user", nil, "")
	if code != http.StatusOK {
		t.Fatalf("状态接口应 200，实际 %d", code)
	}
	d, _ = out["data"].(map[string]any)
	if d["enabled"] != true {
		t.Fatalf("应显示已启用：%v", d)
	}
	if n, _ := d["recovery_remaining"].(float64); int(n) != shared.RecoveryCodeCount {
		t.Fatalf("恢复码余量应为 %d，实际 %v", shared.RecoveryCodeCount, n)
	}
	// 状态接口绝不能回吐密钥或恢复码——它是最容易被前端日志 / 埋点带走的接口。
	blob := fmt.Sprint(d)
	if strings.Contains(blob, secret) || strings.Contains(blob, "MFASecret") {
		t.Fatalf("状态接口不应包含密钥：%v", d)
	}
}

// TestMFAEnrollRequiresConfirmation 未确认的密钥不得生效：
// 否则「扫不进二维码 / 手机时钟偏差」的用户会把自己锁在门外，且没有恢复码可救。
func TestMFAEnrollRequiresConfirmation(t *testing.T) {
	_, srv, _ := newMFAService(t)
	uid, phone := registerAndLogin(t, srv)

	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/setup", uid, "user", nil, "")
	if code != http.StatusOK {
		t.Fatalf("setup 应 200，实际 %d", code)
	}
	first, _ := out["data"].(map[string]any)["secret"].(string)

	// 只 setup 不 enable：登录仍应直接拿到 token（否则用户永远进不来）。
	if _, d := loginOnce(t, srv, phone, "Guard@12345"); d["mfa_required"] == true {
		t.Fatal("未确认绑定时不应要求第二因子")
	}

	// 重复 setup 应覆盖上一条 pending（换手机 / 二维码关掉了都能重来）。
	code, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/setup", uid, "user", nil, "")
	if code != http.StatusOK {
		t.Fatalf("重复 setup 应 200（覆盖 pending），实际 %d（%v）", code, out["message"])
	}
	second, _ := out["data"].(map[string]any)["secret"].(string)
	if second == "" || second == first {
		t.Fatalf("重复 setup 应生成新的 pending 密钥（旧 %s，新 %s）", first, second)
	}

	// 用「旧 pending」算的码不能启用（pending 已被覆盖）。
	code, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/enable", uid, "user",
		map[string]any{"code": indepTOTP(t, first, time.Now())}, "")
	if code != http.StatusBadRequest {
		t.Fatalf("旧 pending 的码不应能启用，实际 %d（%v）", code, out["message"])
	}

	// 用新 pending 的码启用成功。
	code, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/enable", uid, "user",
		map[string]any{"code": indepTOTP(t, second, time.Now())}, "")
	if code != http.StatusOK {
		t.Fatalf("新 pending 的码应能启用，实际 %d（%v）", code, out["message"])
	}
	// 已启用后再次 enable 应 409：否则「再调一次 enable」就等于重置第二因子。
	code, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/enable", uid, "user",
		map[string]any{"code": indepTOTP(t, second, time.Now())}, "")
	if code != http.StatusConflict {
		t.Fatalf("重复 enable 应 409，实际 %d（%v）", code, out["message"])
	}
}

// TestMFARecoveryCodeSingleUse 恢复码是「手机丢了」的唯一出路，必须一次性。
func TestMFARecoveryCodeSingleUse(t *testing.T) {
	_, srv, _ := newMFAService(t)
	uid, phone := registerAndLogin(t, srv)
	_, codes := enrollMFA(t, srv, uid)

	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/verify", "", "",
		map[string]any{"ticket": ticketOf(t, srv, phone, "Guard@12345"), "recovery_code": codes[0]}, "")
	if code != http.StatusOK {
		t.Fatalf("恢复码应可登录，实际 %d（%v）", code, out["message"])
	}
	d, _ := out["data"].(map[string]any)
	if d["recovery_used"] != true {
		t.Fatalf("响应应标记 recovery_used：%v", d)
	}
	if n, _ := d["recovery_remaining"].(float64); int(n) != shared.RecoveryCodeCount-1 {
		t.Fatalf("用掉一个后应剩 %d，实际 %v", shared.RecoveryCodeCount-1, n)
	}
	// 同一个恢复码不能再用。
	code, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/verify", "", "",
		map[string]any{"ticket": ticketOf(t, srv, phone, "Guard@12345"), "recovery_code": codes[0]}, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("恢复码必须一次性，实际 %d（%v）", code, out["message"])
	}
	// 换一个恢复码仍可用（连字符与大小写无关紧要）。
	loose := strings.ToLower(strings.ReplaceAll(codes[1], "-", ""))
	code, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/verify", "", "",
		map[string]any{"ticket": ticketOf(t, srv, phone, "Guard@12345"), "recovery_code": loose}, "")
	if code != http.StatusOK {
		t.Fatalf("另一个恢复码（无连字符小写）应可用，实际 %d（%v）", code, out["message"])
	}
}

// TestMFABadCodeUsesLoginGuard 错码与口令错误共用同一份计数：
// 第二因子不能有一份额外的免费额度，否则 6 位码的穷举成本被砍一半。
func TestMFABadCodeUsesLoginGuard(t *testing.T) {
	_, srv, _ := newMFAService(t)
	uid, phone := registerAndLogin(t, srv)
	secret, _ := enrollMFA(t, srv, uid)

	// 关键：全程复用同一枚 ticket。每次重新登录会用正确口令清零失败计数，
	// 那样永远锁不上——这个「测试自身的坑」正好也是实现里刻意保留的语义
	// （成功一次就清零，不误锁正常用户）。
	ticket := ticketOf(t, srv, phone, "Guard@12345")

	for i := 1; i <= 5; i++ {
		code, hdr, out := verifyMFAReq(t, srv, map[string]any{"ticket": ticket, "code": "000000"})
		if i < 5 {
			if code != http.StatusUnauthorized {
				t.Fatalf("第 %d 次错码应 401，实际 %d（%v）", i, code, out["message"])
			}
			continue
		}
		if code != http.StatusTooManyRequests {
			t.Fatalf("第 5 次错码应 429（达阈值锁定），实际 %d（%v）", code, out["message"])
		}
		if hdr.Get("Retry-After") == "" {
			t.Fatal("429 应带 Retry-After 头（客户端要据此提示还要等多久）")
		}
		// 响应文案不应泄露「还剩几次」这类倒计时信息。
		if msg, _ := out["message"].(string); strings.Contains(msg, "剩余") {
			t.Fatalf("锁定文案不应暴露剩余次数：%s", msg)
		}
	}
	// 锁定期内即使码正确也拒绝——否则「锁」可以被一次正确码绕过。
	code, _, out := verifyMFAReq(t, srv, map[string]any{"ticket": ticket, "code": indepTOTP(t, secret, time.Now())})
	if code != http.StatusTooManyRequests {
		t.Fatalf("锁定期内正确码也应 429，实际 %d（%v）", code, out["message"])
	}
}

// TestMFADisableRequiresPasswordAndCode 停用是安全降级，必须三要素齐全。
// 只验 token 就能停用，等于「token 被偷 → 攻击者自己关掉两步验证」。
func TestMFADisableRequiresPasswordAndCode(t *testing.T) {
	svc, srv, st := newMFAService(t)
	uid, phone := registerAndLogin(t, srv)
	secret, _ := enrollMFA(t, srv, uid)

	before := storeVer(t, srv, uid)

	// 口令错 → 401。
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/disable", uid, "user",
		map[string]any{"password": "Wrong@99999", "code": indepTOTP(t, secret, time.Now())}, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("口令错应 401，实际 %d（%v）", code, out["message"])
	}
	// 第二因子错 → 401。
	code, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/disable", uid, "user",
		map[string]any{"password": "Guard@12345", "code": "000000"}, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("缺有效第二因子应 401，实际 %d（%v）", code, out["message"])
	}

	// 正规路径：口令 + 当前动态码。
	code, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/disable", uid, "user",
		map[string]any{"password": "Guard@12345", "code": indepTOTP(t, secret, time.Now())}, "")
	if code != http.StatusOK {
		t.Fatalf("口令 + 动态码应可停用，实际 %d（%v）", code, out["message"])
	}
	d, _ := out["data"].(map[string]any)
	if d["enabled"] != false {
		t.Fatalf("停用后 enabled 应为 false：%v", d)
	}
	// 停用是降级：必须推进 token 版本，把所有旧 token 立刻作废。
	after := storeVer(t, srv, uid)
	if after <= before {
		t.Fatalf("停用两步验证应推进 token 版本（%d → %d），否则旧 token 还能用", before, after)
	}
	if v := tokenVer(d["token"].(string)); v != after {
		t.Fatalf("停用返回的新 token 版本应为 %d，实际 %d", after, v)
	}
	// 安全事件不能只改状态：审计与站内信都要真的发出。
	if !containsPath(downstreamPaths(st), "/internal/audit") {
		t.Fatalf("停用应写审计，实际下游调用：%v", downstreamPaths(st))
	}
	// 停用后登录不再要求第二因子。
	if _, dd := loginOnce(t, srv, phone, "Guard@12345"); dd["mfa_required"] == true {
		t.Fatal("停用后登录不应再要求第二因子")
	}
	// store 里也不应残留密钥与恢复码。
	if u, ok := svc.users.Get(uid); !ok || u.MFASecret != "" || len(u.MFARecovery) != 0 || u.MFAStep != 0 {
		t.Fatalf("停用后应清空密钥 / 恢复码 / step：%+v", u)
	}
}

func containsPath(paths []string, want string) bool {
	for _, p := range paths {
		if p == want {
			return true
		}
	}
	return false
}

// downstreamPaths 返回桩收到的全部下游路径（与 pushedPaths 的区别：
// 后者只记 token 版本推送，这里记的是所有调用，用来断言「审计真的发了」）。
func downstreamPaths(st *stubDownstream) []string {
	st.mu.Lock()
	defer st.mu.Unlock()
	return append([]string(nil), st.paths...)
}

// TestMFASecretIsSealed 密钥必须和口令摘要一样走信封加密：
// 否则「加了两步验证」只是多存了一份可以直接生成动态码的明文材料。
func TestMFASecretIsSealed(t *testing.T) {
	t.Setenv("SECRET_BOX_KEYS", "k1:"+boxKey(3))
	t.Setenv("SECRET_BOX_KEY_ID", "k1")
	svc, srv, _ := newMFAService(t)
	uid, _ := registerAndLogin(t, srv)
	secret, _ := enrollMFA(t, srv, uid)

	u, ok := svc.users.Get(uid)
	if !ok {
		t.Fatal("用户应存在")
	}
	if !shared.SecretSealed(u.MFASecret) {
		t.Fatalf("密钥落库应为密文（secrets:v1: 前缀），实际 %q", u.MFASecret)
	}
	if strings.Contains(u.MFASecret, secret) {
		t.Fatal("密钥列不得包含明文 secret")
	}
	if u.MFAPending != "" {
		t.Fatal("确认绑定后应清空 pending")
	}
	for _, c := range u.MFARecovery {
		if strings.Contains(c, "-") || len(c) != 64 {
			t.Fatalf("恢复码应只存 64 位十六进制 HMAC 校验值，实际 %q", c)
		}
	}
	// 摘要列与密钥列使用不同 AAD：把密钥密文搬到摘要列必须解不开（域分离）。
	if _, err := shared.OpenPasswordHash(uid, u.MFASecret); err == nil {
		t.Fatal("MFA 密钥的密文不应能用口令摘要的 AAD 解开（域分离）")
	}
	// 但用自己的 AAD 必须解得开，且与明文一致。
	if plain, err := shared.OpenSecret(u.MFASecret, "mfa|"+uid); err != nil || plain != secret {
		t.Fatalf("密钥应能用 mfa|<uid> 解开：err=%v plain=%q", err, plain)
	}
}

// TestLoginReportsMFASetupRequired 被强制两步验证的角色在绑定前要能知道「为什么被挡」。
func TestLoginReportsMFASetupRequired(t *testing.T) {
	_, srv, _ := newMFAService(t)

	// 默认（不强制）：管理员登录不提示绑定。
	code, d := loginOnce(t, srv, "13800000000", "Admin@12345")
	if code != http.StatusOK {
		t.Fatalf("管理员登录应 200，实际 %d", code)
	}
	if d["mfa_setup_required"] == true {
		t.Fatalf("未配置强制角色时不应提示绑定：%v", d)
	}

	// 配置强制 admin 后：仍然能登录（否则永远进不了绑定页），但响应要求先绑定。
	t.Setenv("MFA_REQUIRED_ROLES", "admin")
	code, d = loginOnce(t, srv, "13800000000", "Admin@12345")
	if code != http.StatusOK {
		t.Fatalf("强制角色仍应能登录（否则无法完成绑定），实际 %d", code)
	}
	if d["mfa_setup_required"] != true {
		t.Fatalf("强制角色未绑定时应提示 mfa_setup_required：%v", d)
	}
	tok, _ := d["token"].(string)
	if tok == "" {
		t.Fatal("应签发 token 以便完成绑定（网关会拦住业务接口，但放行 MFA 端点）")
	}
	if c, err := shared.ParseToken(tok); err != nil || c.MFA {
		t.Fatalf("未通过第二因子的 token 不应带 mfa 标记：err=%v claims=%+v", err, c)
	}
	// 普通用户不受影响。
	_, phone := registerAndLogin(t, srv)
	if _, dd := loginOnce(t, srv, phone, "Guard@12345"); dd["mfa_setup_required"] == true {
		t.Fatalf("普通用户不应被要求绑定两步验证：%v", dd)
	}
}

// TestMFASetupRejectsEnabledAccount 已启用时不能靠再调一次 setup 换绑
// （否则等于绕过「停用需要口令 + 第二因子」的三要素校验）。
func TestMFASetupRejectsEnabledAccount(t *testing.T) {
	_, srv, _ := newMFAService(t)
	uid, _ := registerAndLogin(t, srv)
	enrollMFA(t, srv, uid)

	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/setup", uid, "user", nil, "")
	if code != http.StatusConflict {
		t.Fatalf("已启用后 setup 应 409，实际 %d（%v）", code, out["message"])
	}
}
