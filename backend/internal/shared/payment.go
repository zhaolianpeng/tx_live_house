package shared

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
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

// SignPayCallback 生成回调签名，供测试与本地联调模拟机构侧使用。
func SignPayCallback(timestamp, nonce string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(PaySecret()))
	mac.Write([]byte(timestamp + "." + nonce + "."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyPayCallback 校验回调：字段完整 → 时间窗 → 签名（常时间比较）。
func VerifyPayCallback(timestamp, nonce, signature string, body []byte, now time.Time) error {
	if strings.TrimSpace(timestamp) == "" || strings.TrimSpace(nonce) == "" || strings.TrimSpace(signature) == "" {
		return ErrPayField
	}
	secs, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return ErrPayField
	}
	// 先验签再判时间窗：签名不过就不必再讨论这条报文「新不新」。
	expect := SignPayCallback(timestamp, nonce, body)
	if subtle.ConstantTimeCompare([]byte(expect), []byte(signature)) != 1 {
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

// SignPayRequest 给出站请款/撤销请求签名，复用回调密钥与常时间比较契约。
// 机构协议不同（V3 证书链 / RSA2）时只换这一层，业务端点不用改。
func SignPayRequest(body []byte) string {
	mac := hmac.New(sha256.New, []byte(PaySecret()))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}
