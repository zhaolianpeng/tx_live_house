package shared

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"os"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// TURN REST API 短期凭证（v2.3）
//
// 按 coturn 「REST API shared secret」规范生成：
//   username   = 凭证过期时刻的 Unix 秒（纯数字，coturn 直接按它判过期）
//   credential = base64( HMAC-SHA1( secret, username ) )
//
// TURN_SECRET 与 coturn 的 --static-auth-secret 一致。签发侧每次房间令牌
// 请求都生成新凭证，泄露任何一枚都只在 TTL 内有效，替代固定长时用户名/口令。
// ---------------------------------------------------------------------------

func TURNSecret() string { return Env("TURN_SECRET", "") }

// TURNURLs 返回配置的中继地址列表（v2.4 多地域）：TURN_URLS 以逗号 / 分号 /
// 空白分隔，支持同时声明 turn: 与 turns:（TLS）；未设置时回退单个 TURN_URL。
func TURNURLs() []string {
	raw := Env("TURN_URLS", os.Getenv("TURN_URL"))
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t'
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// HasTURNTLS 判断是否配置了 turns: TLS 中继（生产守卫要求至少一条）。
func HasTURNTLS() bool {
	for _, u := range TURNURLs() {
		if strings.HasPrefix(u, "turns:") {
			return true
		}
	}
	return false
}

// TurnTTL 短期凭证有效期，默认 15 分钟；TURN_TTL 可调（如 "30m"）。
// 应覆盖一次连线的常规时长，且与房间令牌 5 分钟刷新窗口解耦。
func TurnTTL() time.Duration {
	v, err := time.ParseDuration(Env("TURN_TTL", "15m"))
	if err != nil || v <= 0 {
		return 15 * time.Minute
	}
	return v
}

// TurnCredentials 生成一对短期凭证。secret 为空时返回空串，
// 调用方（ICEServers）据此回退到演示用静态凭证。
func TurnCredentials(ttl time.Duration, now time.Time) (string, string) {
	secret := TURNSecret()
	if secret == "" {
		return "", ""
	}
	username := strconv.FormatInt(now.Add(ttl).Unix(), 10)
	mac := hmac.New(sha1.New, []byte(secret))
	mac.Write([]byte(username))
	return username, base64.StdEncoding.EncodeToString(mac.Sum(nil))
}
