package shared

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
)

// v3.12 两步验证的周边机制：challenge ticket、恢复码、强制角色策略。
// 纯算法部分在 totp.go，这里只做「怎么把一次通过第一因子的会话
// 安全地短时传递给第二因子校验」以及「手机丢了怎么办」。

const (
	// MFATicketTTL 是 challenge ticket 的有效期。
	//
	// 5 分钟是刻意的短：ticket 只能换一次 token，但它本身在这段时间里等于
	// 「半个凭证」。给 15 分钟能容忍用户去翻手机，但也会让「口令泄露 +
	// 截获 ticket」的窗口变宽；5 分钟够正常人打开验证器 App。
	MFATicketTTL = 5 * time.Minute
	// RecoveryCodeCount 是一次生成的恢复码数量。
	RecoveryCodeCount = 10
	// recoveryAlphabet 去掉了 0/O/1/I/L 这些在打印或手抄时容易混淆的字符。
	recoveryAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	// recoveryLen 是单个恢复码的字符数（50 bit 熵），足够抵挡在线猜测，
	// 且配合「每个码只能用一次 + 错码计数锁定」后不存在离线爆破面。
	recoveryLen = 10
)

// ErrMFATicket 表示 challenge ticket 非法或已过期。
var ErrMFATicket = errors.New("invalid or expired mfa ticket")

// mfaTicketMAC 用 JWT 密钥做 HMAC，但输入里带 "mfa-ticket|" 前缀做**域分离**。
//
// 这很重要：challenge ticket 与访问 token 用同一把密钥，如果不做域分离，
// 两套格式之间就可能出现「一个可以被当成另一个用」的路径。除了前缀，
// 两段式结构本身也让它过不了 ParseToken（要求三段且 Sub 非空）。
func mfaTicketMAC(payload string) string {
	mac := hmac.New(sha256.New, []byte(JWTSecret()))
	mac.Write([]byte("mfa-ticket|" + payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// SignMFATicket 在第一因子通过后签发一枚短时 ticket。
// 载荷只含 uid 与过期时间：第二因子校验只需要知道「谁在验」，
// 多放角色/昵称就多一处泄露面，而且这些信息本来可以从 user-svc 再取。
func SignMFATicket(uid string, ttl time.Duration) string {
	if ttl <= 0 {
		ttl = MFATicketTTL
	}
	exp := time.Now().Add(ttl).Unix()
	payload := uid + "|" + strconv.FormatInt(exp, 10)
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + mfaTicketMAC(payload)
}

// ParseMFATicket 校验 ticket 并取出 uid。
//
// 只校验签名与过期，不校验「是否已用过」——因为**用不掉**：
// 换 token 还需要一个动态码，而动态码有 step 单调的重放防护（同一个码
// 用第二次会被拒），恢复码则是用掉即从列表里删。所以 ticket 天然无法重放。
func ParseMFATicket(ticket string) (string, error) {
	parts := strings.Split(ticket, ".")
	if len(parts) != 2 {
		return "", ErrMFATicket
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", ErrMFATicket
	}
	payload := string(raw)
	if subtle.ConstantTimeCompare([]byte(mfaTicketMAC(payload)), []byte(parts[1])) != 1 {
		return "", ErrMFATicket
	}
	uid, expStr, ok := strings.Cut(payload, "|")
	if !ok || uid == "" {
		return "", ErrMFATicket
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || exp < time.Now().Unix() {
		return "", ErrMFATicket
	}
	return uid, nil
}

// ---------------------------------------------------------------------------
// v3.44 step-up ticket：高危操作的第二因子「新鲜度」证明。
//
// 问题：MFAEnabled 用户的访问 token 在整个 TTL（默认较长）内都有效，
// 「token 被盗」与「口令被盗」本来就只隔一层——而像个人数据导出这类
// 一次性拿走全量数据的操作，值得要求「刚刚」再验一次动态码，
// 而不是「今天早些时候登录过」就行（NIST SP 800-63B 的 re-authentication）。
//
// 为什么是独立票据而不是往 token Claims 里塞 mfa_at：
//   1. 网关模式下业务服务拿不到原始 token（Identity 只剩网关头），
//      无法从旧 token 重签带新鲜度的 token；
//   2. 不动 Claims 结构就不牵动所有 issueToken 调用点与网关校验，改动面最小；
//   3. 票据只在需要的操作处检查，其它业务接口零成本。
//
// 与 MFATicket 的区别：那个证明「第一因子刚通过、还没验第二因子」，
// 这个证明「第二因子刚刚通过」，是登录之后的再次升级验证。
// 同样用 "stepup|" 域分离：与 token、mfa-ticket 三套格式共用一把密钥，
// 不做域分离就可能出现「一个可以被当成另一个用」的路径。
// ---------------------------------------------------------------------------

// StepUpTicketTTL 是 step-up 票据的有效期，默认 10 分钟。
//
// 够用户在导出确认后完成一次下载流程，又不至于宽到失去「新鲜」的含义；
// 上限压到 1 小时——再长的 step-up 就退化成普通登录态了。
func StepUpTicketTTL() time.Duration {
	v, err := time.ParseDuration(Env("MFA_STEPUP_TTL", "10m"))
	if err != nil || v <= 0 || v > time.Hour {
		return 10 * time.Minute
	}
	return v
}

// ErrStepUpTicket 表示 step-up 票据非法或已过期。
var ErrStepUpTicket = errors.New("invalid or expired step-up ticket")

func stepUpTicketMAC(payload string) string {
	mac := hmac.New(sha256.New, []byte(JWTSecret()))
	mac.Write([]byte("stepup|" + payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// SignStepUpTicket 在第二因子再次通过后签发一枚短时票据。
// 载荷只含 uid 与过期时间，与 MFATicket 同构：多放信息就多一处泄露面。
func SignStepUpTicket(uid string, ttl time.Duration) string {
	if ttl <= 0 {
		ttl = StepUpTicketTTL()
	}
	exp := time.Now().Add(ttl).Unix()
	payload := uid + "|" + strconv.FormatInt(exp, 10)
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + stepUpTicketMAC(payload)
}

// ParseStepUpTicket 校验 step-up 票据并取出 uid。
// 只验签名与过期；「是否已被用过」由消费方自行决定——导出凭据本身
// 一次性且绑 uid，票据在这里不需要额外的重放账本。
func ParseStepUpTicket(ticket string) (string, error) {
	parts := strings.Split(ticket, ".")
	if len(parts) != 2 {
		return "", ErrStepUpTicket
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", ErrStepUpTicket
	}
	payload := string(raw)
	if subtle.ConstantTimeCompare([]byte(stepUpTicketMAC(payload)), []byte(parts[1])) != 1 {
		return "", ErrStepUpTicket
	}
	uid, expStr, ok := strings.Cut(payload, "|")
	if !ok || uid == "" {
		return "", ErrStepUpTicket
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || exp < time.Now().Unix() {
		return "", ErrStepUpTicket
	}
	return uid, nil
}

// RecoverySecret 是恢复码校验值的密钥。
//
// 单独配置而不是直接复用 JWT 密钥：轮换 JWT 密钥不应该顺带作废所有
// 恢复码（那等于强制所有人重新绑定），反过来也一样。缺省回退 JWT 密钥
// 只是为了让本地开发不用配齐所有变量。
func RecoverySecret() string { return Env("MFA_RECOVERY_SECRET", JWTSecret()) }

// NewRecoveryCodes 生成 n 个明文恢复码（形如 "ABCDE-FGHJK"）。
//
// 明文只在这一刻存在：落库的是 RecoveryCheck 的 HMAC 校验值，
// 与 v3.5 导出口令、v3.8 短信验证码同一条原则——**服务端不留可直接用的凭证**。
func NewRecoveryCodes(n int) []string {
	if n <= 0 {
		n = RecoveryCodeCount
	}
	out := make([]string, 0, n)
	buf := make([]byte, recoveryLen)
	for i := 0; i < n; i++ {
		if _, err := rand.Read(buf); err != nil {
			return nil
		}
		var sb strings.Builder
		for j, b := range buf {
			if j == recoveryLen/2 {
				sb.WriteByte('-')
			}
			sb.WriteByte(recoveryAlphabet[int(b)%len(recoveryAlphabet)])
		}
		out = append(out, sb.String())
	}
	return out
}

// NormalizeRecoveryCode 让用户能带着连字符、空格、小写输入。
func NormalizeRecoveryCode(code string) string {
	s := strings.ToUpper(strings.TrimSpace(code))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

// RecoveryCheck 计算恢复码的校验值（绑定 RecoverySecret）。
// 与 v3.5 的 PassCheck 同构：用一个不可逆、且需要服务端密钥才能重算的
// 校验值，让拖库者无法离线枚举恢复码。
func RecoveryCheck(code string) string {
	mac := hmac.New(sha256.New, []byte(RecoverySecret()))
	mac.Write([]byte("mfa-recovery|" + NormalizeRecoveryCode(code)))
	return hex.EncodeToString(mac.Sum(nil))
}

// MFARequiredRoles 解析 MFA_REQUIRED_ROLES（逗号/空格分隔的角色名）。
//
// 默认空 = 不强制，因为本地演示与冒烟需要能直接用口令登录；
// `APP_ENV=production` 的生产守卫强制它非空且包含 admin（见 config.go）。
func MFARequiredRoles() []string {
	raw := Env("MFA_REQUIRED_ROLES", "")
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';' || r == '\t'
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f = strings.ToLower(strings.TrimSpace(f)); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// MFARoleRequires2FA 判断某个角色是否必须完成两步验证才能使用业务接口。
func MFARoleRequires2FA(role string) bool {
	role = strings.ToLower(strings.TrimSpace(role))
	for _, r := range MFARequiredRoles() {
		if r == role {
			return true
		}
	}
	return false
}

// MFAManagerAllowed 判断该角色是否被强制要求两步验证。
// 供网关与 user-svc 共用，避免两处各写一份解析逻辑而出现判定分歧。
func MFAManagerAllowed(role string) bool { return !MFARoleRequires2FA(role) }
