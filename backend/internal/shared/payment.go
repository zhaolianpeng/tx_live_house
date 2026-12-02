package shared

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// 支付机构回调验签（v2.8）
//
// 订单不能由客户端「点一下就算付了」。真实链路是：用户支付 → 持牌机构异步回调
// → 服务端验签 + 金额核对 + 去重后落账。这一层把回调契约固定下来，上线时只需
// 替换回调入口与密钥，业务状态机不用动。
//
//   回调请求  POST /internal/payments/callback
//     X-Pay-Timestamp   Unix 秒
//     X-Pay-Nonce       一次性随机串（防重放，服务端去重）
//     X-Pay-Signature   sha256=hex(HMAC-SHA256(PAY_SECRET, ts + "." + nonce + "." + body))
//     body              {"order_id","trade_no","amount_fen","status","channel","paid_at"}
//
// 时间窗（默认 ±300s）挡住旧报文重放；nonce 去重挡住窗口内的重复投递；
// trade_no 幂等挡住机构重试导致的重复记账。
// ---------------------------------------------------------------------------

var (
	ErrPaySignature = errors.New("pay callback signature invalid")
	ErrPayStale     = errors.New("pay callback timestamp out of window")
	ErrPayField     = errors.New("pay callback missing required field")
)

// PaySecret 是回调签名密钥。生产必须显式配置（守卫强制）。
func PaySecret() string { return Env("PAY_SECRET", "liveplatform-dev-pay-secret") }

// ---------------------------------------------------------------------------
// v3.41 机构密钥轮换（多密钥并行期）
//
// 单一密钥的轮换是断崖式的：换掉 PAY_SECRET 的那一刻，机构侧还在用旧密钥
// 签的回调会被拒绝——回调重试失败意味着支付状态丢失；反过来，我们切到新密钥
// 出站时机构可能还没配好。轮换必须是「并行期」：
//
//	PAY_SECRET = k2:new-secret,k1:old-secret
//	  · 第一枚是活跃密钥：所有出站签名（请款/撤销）用它，并带 X-Pay-Key-ID 头；
//	  · 其余是宽限期验签密钥：机构切换完成前，旧密钥签的回调仍然被接受；
//	  · 机构侧全部切到新密钥后，把旧密钥从列表移除、重启即完成轮换。
//
// 兼容性：裸值（不含冒号）视为单密钥（key_id=default），现有部署无需改动。
// 回调头不带 X-Pay-Key-ID 时逐一尝试所有密钥（兼容旧机构协议）。
// 密钥列表的格式校验由 ParseSecretKeys 完成，生产守卫强制合法。
// ---------------------------------------------------------------------------

// PayKey 是一枚机构密钥：ID 用于出站头、日志与状态快照，绝不含密钥本身。
type PayKey struct {
	ID     string
	Secret string
}

const DefaultSecretKeyID = "default"

// ParseSecretKeys 解析 `key_id:secret` 逗号分隔密钥列表；裸值（不含冒号）
// 兼容为单密钥（id=default）。problem 非空表示格式不合法（守卫据此拒绝启动）：
// 空段、缺 key_id、缺 secret、key_id 重复都算非法——重复 ID 会让「按 ID 选密钥」
// 变成歧义，宽限期的验签顺序也就不可预期。
func ParseSecretKeys(raw, channel string) ([]PayKey, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, channel + " 未配置"
	}
	if !strings.Contains(raw, ":") {
		return []PayKey{{ID: DefaultSecretKeyID, Secret: raw}}, ""
	}
	var out []PayKey
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, channel + " 存在空段"
		}
		i := strings.Index(part, ":")
		if i <= 0 || i == len(part)-1 {
			return nil, channel + " 密钥必须为 key_id:secret 格式：" + part
		}
		id := strings.TrimSpace(part[:i])
		secret := part[i+1:]
		if id == "" || secret == "" {
			return nil, channel + " 密钥必须为 key_id:secret 格式：" + part
		}
		if seen[id] {
			return nil, channel + " 密钥 ID 重复：" + id
		}
		seen[id] = true
		out = append(out, PayKey{ID: id, Secret: secret})
	}
	return out, ""
}

// PayKeys 返回当前生效的密钥列表（第一枚为活跃密钥）。解析失败时回退为
// 裸密钥——生产守卫会在启动前拦截非法格式，这里不 panic 只兜底。
func PayKeys() []PayKey {
	keys, problem := ParseSecretKeys(strings.TrimSpace(os.Getenv("PAY_SECRET")), "PAY_SECRET")
	if problem != "" || len(keys) == 0 {
		return []PayKey{{ID: DefaultSecretKeyID, Secret: PaySecret()}}
	}
	return keys
}

// ActivePayKey 是出站签名使用的活跃密钥（列表第一枚）。
func ActivePayKey() PayKey { return PayKeys()[0] }

func ActivePayKeyID() string { return ActivePayKey().ID }

// PayKeyStatus 是密钥配置快照：只含 ID 与数量，绝不含密钥本身。
func PayKeyStatus() map[string]any {
	keys := PayKeys()
	ids := make([]string, 0, len(keys))
	for _, k := range keys {
		ids = append(ids, k.ID)
	}
	return map[string]any{
		"active_key_id":      ids[0],
		"key_ids":            ids,
		"grace_key_count":    len(keys) - 1,
		"rotation_semantics": "第一枚为活跃密钥（出站签名），其余为宽限期验签密钥；机构侧切换完成后移除旧密钥",
	}
}

func hmacHex(secret string, parts ...[]byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	for _, p := range parts {
		mac.Write(p)
	}
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// PayCallbackWindow 是回调时间戳允许的偏移窗口，默认 ±5 分钟。
func PayCallbackWindow() time.Duration {
	v, err := time.ParseDuration(Env("PAY_CALLBACK_WINDOW", "5m"))
	if err != nil || v <= 0 {
		return 5 * time.Minute
	}
	return v
}

// MockPayAllowed 表示是否允许「客户端直付」这条演示路径。
// 生产环境恒为 false —— 即使误配 ALLOW_MOCK_PAY=true 也不会放开。
func MockPayAllowed() bool {
	if AppEnv() == "production" {
		return false
	}
	return !strings.EqualFold(strings.TrimSpace(Env("ALLOW_MOCK_PAY", "true")), "false")
}

// SignPayCallback 用活跃密钥生成回调签名，供测试与本地联调模拟机构侧使用。
func SignPayCallback(timestamp, nonce string, body []byte) string {
	return hmacHex(ActivePayKey().Secret, []byte(timestamp+"."+nonce+"."), body)
}

// verifyPayCallbackWithKey 用指定密钥常时间比较签名。
func verifyPayCallbackWithKey(secret, timestamp, nonce string, body []byte, signature string) bool {
	expect := hmacHex(secret, []byte(timestamp+"."+nonce+"."), body)
	return subtle.ConstantTimeCompare([]byte(expect), []byte(signature)) == 1
}

// VerifyPayCallback 校验回调：字段完整 → 签名（常时间比较）→ 时间窗。
//
// keyID 是回调头 X-Pay-Key-ID 的值（可为空）。轮换语义：
//   - 带了 keyID：只用该 ID 对应的密钥验签（新协议，机构明确声明用哪枚密钥），
//     ID 不在列表里直接拒绝——不逐一尝试，避免为伪造的 ID 打满全部密钥；
//   - 不带 keyID（旧机构协议）：逐一尝试列表内所有密钥，宽限期内旧密钥
//     签的回调仍然被接受，轮换不再断流。
func VerifyPayCallback(keyID, timestamp, nonce, signature string, body []byte, now time.Time) error {
	if strings.TrimSpace(timestamp) == "" || strings.TrimSpace(nonce) == "" || strings.TrimSpace(signature) == "" {
		return ErrPayField
	}
	secs, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return ErrPayField
	}
	// 先验签再判时间窗：签名不过就不必再讨论这条报文「新不新」。
	keys := PayKeys()
	ok := false
	if strings.TrimSpace(keyID) != "" {
		for _, k := range keys {
			if k.ID == strings.TrimSpace(keyID) {
				ok = verifyPayCallbackWithKey(k.Secret, timestamp, nonce, body, signature)
				break
			}
		}
	} else {
		for _, k := range keys {
			if verifyPayCallbackWithKey(k.Secret, timestamp, nonce, body, signature) {
				ok = true
			}
		}
	}
	if !ok {
		return ErrPaySignature
	}
	skew := now.Sub(time.Unix(secs, 0))
	if skew > PayCallbackWindow() || skew < -PayCallbackWindow() {
		return ErrPayStale
	}
	return nil
}

// PayCallbackError 把校验错误翻译成 HTTP 状态与对外文案，避免 handler 里散落分支。
func PayCallbackError(err error) (int, string) {
	switch {
	case errors.Is(err, ErrPaySignature):
		return 401, "回调签名校验失败"
	case errors.Is(err, ErrPayStale):
		return 401, fmt.Sprintf("回调时间戳超出允许窗口（±%s）", PayCallbackWindow())
	default:
		return 400, "回调缺少必填字段或格式不合法"
	}
}

// ---------------------------------------------------------------------------
// v3.35 预授权适配层
//
// PAY_PROVIDER=log/mock 只在开发环境提供「契约可跑通」的假机构；
// 生产必须是 http，且 PAY_ENDPOINT + PAY_SECRET 齐全。
// InstantRmbReady 是给前端的能力开关：在真实机构接入前一律 false，
// 即时匹配仍然只走金币，不把演示通道伪装成可用的免密代扣。
// ---------------------------------------------------------------------------

func PayProvider() string {
	v := strings.ToLower(strings.TrimSpace(Env("PAY_PROVIDER", "log")))
	if v == "" {
		return "log"
	}
	return v
}

func PayEndpoint() string { return strings.TrimSpace(Env("PAY_ENDPOINT", "")) }

func InstantRmbReady() bool {
	if AppEnv() != "production" {
		return PayProvider() == "http" && PayEndpoint() != "" && PaySecret() != ""
	}
	return PayProvider() == "http" && PayEndpoint() != "" && PaySecret() != ""
}

// InstantRmbEnabled 是业务开关：默认关闭。只有显式打开且适配通道是
// http（生产）或 mock（本地联调）时，即时匹配才允许 pay_with=rmb。
func InstantRmbEnabled() bool {
	if !strings.EqualFold(strings.TrimSpace(Env("INSTANT_RMB_ENABLED", "false")), "true") {
		return false
	}
	p := PayProvider()
	return p == "http" || p == "mock"
}

// SignPayRequest 用活跃密钥给出站请款/撤销请求签名，复用回调密钥契约。
// 出站请求必须同时携带 X-Pay-Key-ID 头（ActivePayKeyID），机构据此选密钥。
// 机构协议不同（V3 证书链 / RSA2）时只换这一层，业务端点不用改。
func SignPayRequest(body []byte) string {
	return hmacHex(ActivePayKey().Secret, body)
}
