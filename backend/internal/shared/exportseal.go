package shared

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// 个人数据导出口令保护（v3.5）
//
// 导出文件会离开服务器（用户本地、网盘、邮件附件），而它包含手机号、出生日期
// 与全部消费记录——此前是明文 JSON。现在申领时可选设置口令，换取得到加密信封：
//
//   key        = PBKDF2-HMAC-SHA256(口令, salt, 600_000 轮, 32 字节)
//   ciphertext = AES-256-GCM(key, nonce, plaintext, aad="liveplatform-export")
//
// 为什么这里用 PBKDF2 而登录摘要用 argon2id（v3.3）：
//   登录是「在线、服务端控制」的场景——服务器可以负担内存硬性，换取更强的抗爆破；
//   导出是「离线、用户侧解密」的场景——信封要能被用户自己的工具打开（浏览器
//   WebCrypto、Python CLI 都支持 PBKDF2，但没有原生 argon2id）。OWASP 对
//   PBKDF2-HMAC-SHA256 的推荐轮数是 600,000，这里即取该值。
//
// 三条刻意的设计约束：
//   ① 服务器不存口令本身，也不存可离线爆破的形态——工单只存
//     HMAC(EXPORT_SECRET, 口令) 的校验值，拖库者没有 EXPORT_SECRET 就试不了口令；
//   ② 加密与否由**申领时刻**固定：若换取时才决定，凭据一旦泄露就永远能换明文；
//   ③ 口令校验放在消耗一次性凭据**之前**——输错口令不该吃掉一次申领配额。
// ---------------------------------------------------------------------------

const (
	defExportIterations = 600000
	// OWASP《Password Storage Cheat Sheet》对 PBKDF2-HMAC-SHA256 的下界。
	// 参数会被夹紧到这个值以上，所以无需额外的启动守卫。
	minExportIterations = 100000
	maxExportIterations = 5000000
	exportSaltLen       = 16
	exportNonceLen      = 12
	exportAAD           = "liveplatform-export"
	exportPassMinLen    = 8
)

var ErrExportSeal = errors.New("导出口令不正确或信封已损坏")

// ExportPassMinLen 是导出口令的最小长度。
func ExportPassMinLen() int { return exportPassMinLen }

// ExportPBKDF2Iterations 读取 EXPORT_PBKDF2_ITERATIONS，非法值回退默认，
// 并夹紧到 OWASP 下界之上（「调低省 CPU」不能把加密打回形同虚设）。
func ExportPBKDF2Iterations() int {
	raw := strings.TrimSpace(os.Getenv("EXPORT_PBKDF2_ITERATIONS"))
	if raw == "" {
		return defExportIterations
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return defExportIterations
	}
	if v < minExportIterations {
		return minExportIterations
	}
	if v > maxExportIterations {
		return maxExportIterations
	}
	return v
}

// ExportPassphraseCheck 生成口令校验值（HMAC(EXPORT_SECRET) 截 16 字节）。
// 用途是「换取时刻的快速一致性校验」：口令错在消耗一次性凭据之前就被拒绝，
// 而不是等 GCM 认证失败再回滚（回滚有并发竞口）。它不是口令的存储形态——
// 离线拖库者拿不到 EXPORT_SECRET，无法对这个值做字典爆破。
func ExportPassphraseCheck(pass string) string {
	mac := hmac.New(sha256.New, []byte(ExportSecret()))
	mac.Write([]byte("export-pass|" + pass))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16])
}

// ExportPassphraseMatches 常量时间比较校验值。
func ExportPassphraseMatches(check, pass string) bool {
	return subtle.ConstantTimeCompare([]byte(check), []byte(ExportPassphraseCheck(pass))) == 1
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func b64(b []byte) string { return base64.RawStdEncoding.EncodeToString(b) }

func deriveExportKey(pass string, salt []byte, iterations int) []byte {
	key, err := pbkdf2.Key(sha256.New, pass, salt, iterations, 32)
	if err != nil {
		panic(err)
	}
	return key
}

// SealExport 用口令密封明文，返回自描述信封。
// 信封内所有参数（KDF 算法 / 轮数 / 盐 / nonce）都写明，用户侧工具无需猜配置。
//
// 注意：信封只附明文的 sha256（对整段序列化字节，枚举空间不可行），
// 绝不能附「单个敏感字段」的摘要——手机号空间只有 10^10，附了就等于泄露。
func SealExport(pass string, plaintext []byte) (map[string]any, error) {
	salt := randBytes(exportSaltLen)
	nonce := randBytes(exportNonceLen)
	iterations := ExportPBKDF2Iterations()
	key := deriveExportKey(pass, salt, iterations)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, []byte(exportAAD))
	sum := sha256.Sum256(plaintext)
	return map[string]any{
		"format":     "liveplatform-export",
		"v":          1,
		"encryption": "aes-256-gcm",
		"aad":        exportAAD,
		"kdf": map[string]any{
			"algorithm": "pbkdf2-hmac-sha256", "iterations": iterations,
			"salt_length": exportSaltLen, "key_length": 32,
		},
		"salt":             b64(salt),
		"nonce":            b64(nonce),
		"ciphertext":       b64(ct),
		"plaintext_sha256": hex.EncodeToString(sum[:]),
	}, nil
}

// OpenExportEnvelope 用口令解开封装。口令错、密文被篡改、参数不合法都返回
// ErrExportSeal（GCM 的认证标签保证这三种情况无法区分——这是特性，不是缺陷：
// 不给攻击者「哪一步错了」的信息）。供测试与用户侧工具核对。
func OpenExportEnvelope(env map[string]any, pass string) ([]byte, error) {
	str := func(k string) (string, bool) {
		v, ok := env[k].(string)
		return v, ok && v != ""
	}
	saltB64, ok := str("salt")
	nonceB64, ok2 := str("nonce")
	ctB64, ok3 := str("ciphertext")
	if !ok || !ok2 || !ok3 {
		return nil, ErrExportSeal
	}
	kdf, _ := env["kdf"].(map[string]any)
	iterations := defExportIterations
	if v, ok := kdf["iterations"]; ok {
		// 兼容两种来源：Go 内存构造的 map 是 int，JSON 反序列化出来是 float64。
		switch n := v.(type) {
		case int:
			if n > 0 {
				iterations = n
			}
		case float64:
			if n > 0 && n == float64(int(n)) {
				iterations = int(n)
			}
		}
	}
	if iterations < minExportIterations || iterations > maxExportIterations {
		return nil, ErrExportSeal
	}
	salt, err := base64.RawStdEncoding.DecodeString(saltB64)
	if err != nil || len(salt) < 8 {
		return nil, ErrExportSeal
	}
	nonce, err := base64.RawStdEncoding.DecodeString(nonceB64)
	if err != nil || len(nonce) != exportNonceLen {
		return nil, ErrExportSeal
	}
	ct, err := base64.RawStdEncoding.DecodeString(ctB64)
	if err != nil || len(ct) < 16 {
		return nil, ErrExportSeal
	}
	aad := exportAAD
	if v, ok := env["aad"].(string); ok && v != "" {
		aad = v
	}
	key := deriveExportKey(pass, salt, iterations)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrExportSeal
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrExportSeal
	}
	plain, err := gcm.Open(nil, nonce, ct, []byte(aad))
	if err != nil {
		return nil, ErrExportSeal
	}
	if want, ok := str("plaintext_sha256"); ok {
		sum := sha256.Sum256(plain)
		if subtle.ConstantTimeCompare([]byte(want), []byte(hex.EncodeToString(sum[:]))) != 1 {
			return nil, ErrExportSeal
		}
	}
	return plain, nil
}
