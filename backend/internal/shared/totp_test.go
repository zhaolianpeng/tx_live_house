package shared

import (
	"encoding/base32"
	"encoding/base64"
	"strconv"
	"strings"
	"testing"
	"time"
)

// b64 与 itoa 只在测试里用来手工构造畸形 / 过期的 ticket。
func ticketB64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// rfcSecret 是 RFC 6238 附录 B 使用的 ASCII 种子 "12345678901234567890"。
// 直接用它而不是自己编一个密钥：**只有对得上标准向量，才能证明「用户手机上的
// 验证器 App 算出来的码」和我们服务端算出来的是同一个**。换个自造密钥测通
// 只能证明「我们自己和自己一致」，那在真实世界里一分钱都不值。
var rfcSecret = base32.StdEncoding.WithPadding(base32.NoPadding).
	EncodeToString([]byte("12345678901234567890"))

// TestTOTPMatchesRFC6238Vectors 用 RFC 6238 附录 B 的 SHA1 向量校验 6 位码。
//
// RFC 给的是 8 位码，6 位码等于 8 位码对 10^6 取模（截断值本身不变，
// 只是取模的底不同），因此「8 位码的后 6 位」就是我们的期望值。
func TestTOTPMatchesRFC6238Vectors(t *testing.T) {
	cases := []struct {
		unix  int64
		want  string // RFC 的 8 位码
		want6 string
	}{
		{59, "94287082", "287082"},
		{1111111109, "07081804", "081804"},
		{1111111111, "14050471", "050471"},
		{1234567890, "89005924", "005924"},
		{2000000000, "69279037", "279037"},
		{20000000000, "65353130", "353130"},
	}
	for _, c := range cases {
		got, err := TOTPCode(rfcSecret, time.Unix(c.unix, 0))
		if err != nil {
			t.Fatalf("TOTPCode(%d): %v", c.unix, err)
		}
		if got != c.want6 {
			t.Fatalf("TOTPCode(%d) = %s, want %s (RFC 8 位码 %s)", c.unix, got, c.want6, c.want)
		}
		if wantTail := c.want[len(c.want)-6:]; wantTail != got {
			t.Fatalf("RFC 向量自洽性失败：%s 的后 6 位 %s != %s", c.want, wantTail, got)
		}
	}
}

// TestTOTPStepBoundaries 钉住「30 秒一步」这个边界。
// 边界错一秒，用户就会在整分钟的最后一秒反复被拒，而这类 bug 只在真实时间
// 靠近边界时出现——线上表现为「偶尔输对也说错」，最难排查。
func TestTOTPStepBoundaries(t *testing.T) {
	cases := []struct {
		unix int64
		step int64
	}{
		{0, 0}, {29, 0}, {30, 1}, {59, 1}, {60, 2}, {1799, 59}, {1800, 60},
	}
	for _, c := range cases {
		if got := TOTPStep(time.Unix(c.unix, 0)); got != c.step {
			t.Fatalf("TOTPStep(%d) = %d, want %d", c.unix, got, c.step)
		}
	}
}

// TestVerifyTOTPSkewWindow 校验容错窗口：允许 ±1 步，拒绝 ±2 步。
// 拒绝一侧更重要——把窗口放宽到 ±3 步，等于把「猜中一个码」的概率
// 从 1/10^6 抬到 7/10^6，而收益只是容忍一个连 NTP 都没校准的手机。
func TestVerifyTOTPSkewWindow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	prev, err := TOTPCode(rfcSecret, now.Add(-30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	cur, err := TOTPCode(rfcSecret, now)
	if err != nil {
		t.Fatal(err)
	}
	next, err := TOTPCode(rfcSecret, now.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	tooOld, err := TOTPCode(rfcSecret, now.Add(-90*time.Second))
	if err != nil {
		t.Fatal(err)
	}

	if step, ok := VerifyTOTP(rfcSecret, cur, now, 1); !ok || step != TOTPStep(now) {
		t.Fatalf("当前码应通过且返回当前 step，got step=%d ok=%v", step, ok)
	}
	if _, ok := VerifyTOTP(rfcSecret, prev, now, 1); !ok {
		t.Fatal("上一步的码应通过（容忍时钟慢 30 秒）")
	}
	if _, ok := VerifyTOTP(rfcSecret, next, now, 1); !ok {
		t.Fatal("下一步的码应通过（容忍时钟快 30 秒）")
	}
	if _, ok := VerifyTOTP(rfcSecret, tooOld, now, 1); ok {
		t.Fatal("三步之前的码不应通过")
	}
	// skew=0 是最严格的模式，只认当前步；同时验证 skew 会被夹紧（-5 → 0）。
	if _, ok := VerifyTOTP(rfcSecret, prev, now, 0); ok {
		t.Fatal("skew=0 时上一步的码不应通过")
	}
	if _, ok := VerifyTOTP(rfcSecret, prev, now, -5); ok {
		t.Fatal("负 skew 应被夹紧到 0，不应接受上一步")
	}
	// 放宽上限：传 99 也只能到 ±1 步，不能替攻击者扩大搜索空间。
	if _, ok := VerifyTOTP(rfcSecret, tooOld, now, 99); ok {
		t.Fatal("skew 超过上限应被夹紧，三步之前的码不应通过")
	}
}

// TestVerifyTOTPRejectsMalformed 校验输入形态：非 6 位、含非数字一律拒绝，
// 且不 panic（这几个分支都由匿名接口直接触达）。
func TestVerifyTOTPRejectsMalformed(t *testing.T) {
	now := time.Now()
	for _, code := range []string{"", "12345", "1234567", "abcdef", "12 34 5", "－123456", "12345a"} {
		if _, ok := VerifyTOTP(rfcSecret, code, now, 1); ok {
			t.Fatalf("畸形码 %q 不应通过", code)
		}
	}
	// 中间带空格的合法码应被容忍（用户从短信/便签里复制时很常见）。
	cur, err := TOTPCode(rfcSecret, now)
	if err != nil {
		t.Fatal(err)
	}
	spaced := cur[:3] + " " + cur[3:]
	if _, ok := VerifyTOTP(rfcSecret, spaced, now, 1); !ok {
		t.Fatalf("带空格的码 %q 应被容忍", spaced)
	}
}

// TestTOTPSecretTolerance 让「密钥多个空格 / 小写 / 带连字符」都能用。
// 严格拒绝只会把一次复制粘贴问题变成一张无解工单。
func TestTOTPSecretTolerance(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	want, err := TOTPCode(rfcSecret, now)
	if err != nil {
		t.Fatal(err)
	}
	variants := []string{
		rfcSecret,
		strings.ToLower(rfcSecret),
		" " + rfcSecret[:10] + " " + rfcSecret[10:] + " ",
		rfcSecret[:10] + "-" + rfcSecret[10:],
		rfcSecret + "====",
	}
	for _, v := range variants {
		got, err := TOTPCode(v, now)
		if err != nil {
			t.Fatalf("变体 %q 应可解析: %v", v, err)
		}
		if got != want {
			t.Fatalf("变体 %q 算出 %s，应为 %s", v, got, want)
		}
	}
	// 明显过短 / 非 base32 的密钥必须拒绝：这不是兼容旧数据，是有人手编了弱密钥。
	for _, bad := range []string{"", "ABC", "!!!!!!!!", "AAAA"} {
		if _, err := TOTPCode(bad, now); err == nil {
			t.Fatalf("弱密钥 %q 应被拒绝", bad)
		}
	}
}

func TestNewTOTPSecretShape(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 32; i++ {
		s, err := NewTOTPSecret()
		if err != nil {
			t.Fatal(err)
		}
		if len(s) != 32 {
			t.Fatalf("密钥长度应为 32 个 base32 字符（160 bit），got %d (%s)", len(s), s)
		}
		if strings.ContainsAny(s, "=+/") {
			t.Fatalf("密钥不应包含填充或非 base32 字符: %s", s)
		}
		if seen[s] {
			t.Fatalf("生成重复密钥 %s：随机源有问题", s)
		}
		seen[s] = true
		if _, err := TOTPCode(s, time.Now()); err != nil {
			t.Fatalf("自产密钥应能算码: %v", err)
		}
	}
}

// TestTOTPURI 校验 otpauth URI：参数必须显式写全。
// 依赖「验证器 App 的默认值恰好和我们一致」是默契，不是契约。
func TestTOTPURI(t *testing.T) {
	uri := TOTPURI("连线", "13800000000", rfcSecret)
	for _, want := range []string{
		"otpauth://totp/", "secret=" + rfcSecret, "algorithm=SHA1",
		"digits=6", "period=30", "issuer=",
	} {
		if !strings.Contains(uri, want) {
			t.Fatalf("URI 缺少 %q: %s", want, uri)
		}
	}
	// 中文发行方必须被转义，否则部分 App 会解析失败或显示乱码。
	if strings.Contains(uri, "连线") {
		t.Fatalf("issuer 应被 URL 转义: %s", uri)
	}
	if !strings.Contains(uri, "13800000000") {
		t.Fatalf("账号应出现在 label 中: %s", uri)
	}
}

// ---- challenge ticket ----

func TestMFATicketRoundTrip(t *testing.T) {
	tok := SignMFATicket("usr_abc", MFATicketTTL)
	uid, err := ParseMFATicket(tok)
	if err != nil || uid != "usr_abc" {
		t.Fatalf("ticket 往返失败: uid=%q err=%v", uid, err)
	}
	// 一枚 token（三段式 JWT）不能被当成 ticket 用——结构不同即是域分离。
	// 反向同理：ticket 也过不了 ParseToken（段数不是 3）。
	jwt := Sign(Claims{Sub: "usr_abc"}, time.Hour)
	if _, err := ParseMFATicket(jwt); err == nil {
		t.Fatal("访问 token 不应能当 challenge ticket 用")
	}
	if _, err := ParseToken(tok); err == nil {
		t.Fatal("challenge ticket 不应能当访问 token 用")
	}
}

func TestMFATicketRejectsTampered(t *testing.T) {
	tok := SignMFATicket("usr_abc", MFATicketTTL)
	// 篡改 uid：签名不覆盖就会变成「拿着 A 的 ticket 验 B 的码」。
	// 直接把 payload 换掉再拼回原签名，必须失败。
	parts := strings.Split(tok, ".")
	payload := ticketB64("usr_evil|" + itoa(time.Now().Add(time.Minute).Unix()))
	if _, err := ParseMFATicket(payload + "." + parts[1]); err == nil {
		t.Fatal("篡改 uid 的 ticket 必须被拒绝")
	}
	for _, bad := range []string{"", ".", "abc", tok + ".x", strings.ToUpper(tok)} {
		if _, err := ParseMFATicket(bad); err == nil {
			t.Fatalf("畸形 ticket %q 必须被拒绝", bad)
		}
	}
}

func TestMFATicketExpires(t *testing.T) {
	// 手工构造一个已过期的 ticket：不能靠 sleep 等 5 分钟，
	// 也不能给 SignMFATicket 传负 TTL（它会把非法 TTL 兜底成默认值）。
	past := time.Now().Add(-time.Second).Unix()
	payload := "usr_abc|" + itoa(past)
	tok := ticketB64(payload) + "." + mfaTicketMAC(payload)
	if _, err := ParseMFATicket(tok); err == nil {
		t.Fatal("过期 ticket 必须被拒绝")
	}
}

// ---- 恢复码 ----

func TestRecoveryCodes(t *testing.T) {
	codes := NewRecoveryCodes(RecoveryCodeCount)
	if len(codes) != RecoveryCodeCount {
		t.Fatalf("应生成 %d 个恢复码，got %d", RecoveryCodeCount, len(codes))
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if seen[c] {
			t.Fatalf("恢复码重复: %s", c)
		}
		seen[c] = true
		// 形如 ABCDE-FGHJK：10 位 + 1 个连字符，给人抄的格式。
		if len(c) != 11 || c[5] != '-' {
			t.Fatalf("恢复码格式应为 XXXXX-XXXXX，got %q", c)
		}
		for _, ch := range strings.ReplaceAll(c, "-", "") {
			if !strings.ContainsRune(recoveryAlphabet, ch) {
				t.Fatalf("恢复码含字母表外字符 %q: %s", ch, c)
			}
		}
		// 归一化后必须能稳定重算出同一个校验值（用户输入方式不同不该影响结果）。
		for _, variant := range []string{c, strings.ToLower(c), strings.ReplaceAll(c, "-", ""), " " + c + " "} {
			if RecoveryCheck(variant) != RecoveryCheck(c) {
				t.Fatalf("归一化失败：%q 与 %q 校验值不同", variant, c)
			}
		}
	}
}

func TestRecoveryCheckBindsSecret(t *testing.T) {
	code := "ABCDE-FGHJK"
	t.Setenv("MFA_RECOVERY_SECRET", "recovery-key-a")
	a := RecoveryCheck(code)
	t.Setenv("MFA_RECOVERY_SECRET", "recovery-key-b")
	b := RecoveryCheck(code)
	if a == b {
		t.Fatal("换密钥后恢复码校验值必须变化（否则拖库者可离线枚举）")
	}
	if RecoveryCheck("ABCDE-FGHJL") == a {
		t.Fatal("不同恢复码不应有相同校验值")
	}
	// 校验值不应包含明文码本身。
	if strings.Contains(a, "ABCDE") {
		t.Fatalf("校验值不应回显明文码: %s", a)
	}
}

// ---- 强制角色策略 ----

func TestMFARequiredRoles(t *testing.T) {
	cases := []struct {
		raw      string
		wantLen  int
		requires map[string]bool
	}{
		{"", 0, map[string]bool{"admin": false, "user": false}},
		{"admin", 1, map[string]bool{"admin": true, "user": false, "Admin": true}},
		{"admin,provider", 2, map[string]bool{"admin": true, "provider": true, "user": false}},
		{" admin ; ADMIN , user ", 3, map[string]bool{"admin": true, "user": true, "provider": false}},
		{"user", 1, map[string]bool{"admin": false, "user": true}},
	}
	for _, c := range cases {
		t.Setenv("MFA_REQUIRED_ROLES", c.raw)
		roles := MFARequiredRoles()
		if len(roles) != c.wantLen {
			t.Fatalf("MFARequiredRoles(%q) = %v，长度应为 %d", c.raw, roles, c.wantLen)
		}
		for role, want := range c.requires {
			if got := MFARoleRequires2FA(role); got != want {
				t.Fatalf("MFA_REQUIRED_ROLES=%q 时 role=%q 应为 %v，got %v", c.raw, role, want, got)
			}
		}
	}
}
