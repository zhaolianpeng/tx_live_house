package shared

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// v3.12 两步验证（TOTP，RFC 6238）。
//
// v3.3 让摘要难爆破、v3.4+v3.9 让在线撞库被锁、v3.10 让旧凭证能吊销、
// v3.11 让拖库拿到的是密文——这五层都在回答同一个问题：**攻击者怎么拿到口令**。
// 但它们都假设「口令是最后一道门」，于是一旦口令真的泄露（钓鱼、复用、
// 输入法/剪贴板/屏幕偷看、被撞开的第三方库），攻击者就能直接登录。
//
// 两步验证把「知道什么」和「有什么」拆开：口令对了只给一枚 5 分钟的一次性
// challenge ticket，还要再用一个 30 秒一换的 6 位码换正式 token。
// 选 TOTP 而不是短信二次验证，三个理由：**不依赖外部通道**（短信通道成本、
// 可达性、被 SIM 劫持的风险都还在，v3.8 的短信通道是给「忘记口令」用的救济，
// 不该同时承担第二因子）、**离线可用**（无网络也能算码）、**可审计**（纯算法，
// 时序与结果都能在单测里钉死）。
//
// 实现刻意只用标准库：SHA-1 是 RFC 6238 的默认算法，也是所有验证器 App
// （Google Authenticator / 1Password / Microsoft Authenticator）的默认值；
// 换成 SHA-256 需要用户手动选，属于可用性自杀。

const (
	// TOTPStepSeconds 是 TOTP 的时间步长，30 秒是 RFC 6238 与所有验证器 App 的默认值。
	TOTPStepSeconds int64 = 30
	// TOTPDigits 是动态码位数。
	TOTPDigits = 6
	// totpSecretBytes 是共享密钥的字节数：160 bit（base32 后 32 个字符），
	// RFC 4226 推荐的最小长度。
	totpSecretBytes = 20
	// totpMaxSkew 是允许的时间漂移步数上限。±1 步（±30 秒）足够覆盖常见的
	// 手机与服务器时钟偏差；放大到 ±3 步会让「撞码」的搜索空间凭空变宽 7 倍。
	totpMaxSkew = 1
)

// totpEnc 用无填充 base32（RFC 4648 §7 的大写形式），这是 otpauth:// 与
// 各家验证器 App 的通用格式；带 "=" 填充会让部分 App 解析失败。
var totpEnc = base32.StdEncoding.WithPadding(base32.NoPadding)

// ErrTOTPSecret 表示共享密钥格式非法（不是 base32、长度不对）。
var ErrTOTPSecret = errors.New("invalid totp secret")

// NewTOTPSecret 生成一枚新的共享密钥（20 字节随机 → 32 字符 base32）。
// 用 crypto/rand 而不是时间/计数器：TOTP 的安全性依赖「密钥不可预测」，
// 这里弱一次，后面所有动态码都可被离线推演。
func NewTOTPSecret() (string, error) {
	buf := make([]byte, totpSecretBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return totpEnc.EncodeToString(buf), nil
}

// TOTPStep 返回某一时刻落在第几个时间步（Unix 时间除以步长）。
// 单独暴露是为了让调用方能把「已用过的 step」落库做重放防护。
func TOTPStep(t time.Time) int64 { return t.Unix() / TOTPStepSeconds }

// decodeTOTPSecret 容忍用户在别处复制粘贴时带进来的空格、连字符与小写。
// 严格拒绝反而会把「密钥没错、只是多了个空格」变成一道无解的支持工单。
func decodeTOTPSecret(secret string) ([]byte, error) {
	s := strings.ToUpper(strings.TrimSpace(secret))
	s = strings.ReplaceAll(s, " ", "")
	s = strings.ReplaceAll(s, "-", "")
	s = strings.TrimRight(s, "=")
	if s == "" {
		return nil, ErrTOTPSecret
	}
	key, err := totpEnc.DecodeString(s)
	if err != nil {
		return nil, ErrTOTPSecret
	}
	if len(key) < 10 {
		// 少于 80 bit 的密钥不应被接受：这不是「兼容旧数据」的场景，
		// 而是「有人手工编了一个弱密钥」。
		return nil, ErrTOTPSecret
	}
	return key, nil
}

// totpAt 计算指定时间步的动态码（HOTP 的截断逻辑，RFC 4226 §5.3）。
func totpAt(secret string, step int64) (string, error) {
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return "", err
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	// 动态截断：取最后一字节低 4 位作为偏移，从该处取 4 字节并清掉符号位。
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", TOTPDigits, bin%1_000_000), nil
}

// TOTPCode 计算某一时刻的动态码（供测试与「服务端自检」使用）。
func TOTPCode(secret string, t time.Time) (string, error) {
	return totpAt(secret, TOTPStep(t))
}

// VerifyTOTP 校验动态码，返回命中的时间步。
//
// 返回 step 是为了**重放防护**：调用方把「已成功用过的最大 step」落库，
// 之后要求匹配到的 step 严格大于它。否则一个被肩窥/录屏截获的 6 位码
// 在它仍然有效的 30（±30）秒里可以被再用一次——而 6 位码只有 10^6 种，
// 每次多一个可用码就等于把穷举空间打开一格。
//
// skew 会被夹紧到 [0, totpMaxSkew]：允许调用方收紧到 0（严格同步），
// 但不允许放宽到「多试几步」——放宽等于替攻击者扩大搜索空间。
func VerifyTOTP(secret, code string, t time.Time, skew int) (int64, bool) {
	c := strings.TrimSpace(code)
	c = strings.ReplaceAll(c, " ", "")
	if len(c) != TOTPDigits {
		return 0, false
	}
	for _, ch := range c {
		if ch < '0' || ch > '9' {
			return 0, false
		}
	}
	if skew < 0 {
		skew = 0
	}
	if skew > totpMaxSkew {
		skew = totpMaxSkew
	}
	base := TOTPStep(t)
	for d := -skew; d <= skew; d++ {
		want, err := totpAt(secret, base+int64(d))
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(c)) == 1 {
			return base + int64(d), true
		}
	}
	return 0, false
}

// MFAIssuer 是 otpauth:// 里显示的发行方名称（验证器 App 用来分组）。
func MFAIssuer() string { return Env("MFA_ISSUER", "连线") }

// TOTPURI 生成 otpauth://totp/... 供前端渲染二维码或手动录入。
//
// 参数全部显式写进 URI（algorithm / digits / period）：验证器 App 的默认值
// 恰好与本实现一致，但「恰好一致」不是契约——写进去才能让换 App、换实现时
// 不依赖默契。
func TOTPURI(issuer, account, secret string) string {
	if issuer == "" {
		issuer = MFAIssuer()
	}
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(TOTPDigits))
	q.Set("period", fmt.Sprint(TOTPStepSeconds))
	return "otpauth://totp/" + label + "?" + q.Encode()
}
