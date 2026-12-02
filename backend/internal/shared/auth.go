package shared

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

type Claims struct {
	Sub  string `json:"sub"`
	Role string `json:"role"`
	Name string `json:"name,omitempty"`
	// Ver 是 v3.10 引入的 token 版本号：签发时取用户当前的 token_ver。
	// 网关把「token 的 Ver 落后于用户当前版本」判定为已吊销（改密 / 重置 /
	// 退出所有设备 / 封禁都会把用户版本 +1）。老 token 没有这个字段 → 0，
	// 与存量用户的初始版本 0 一致，因此升级本身不会把所有人踢下线。
	Ver int64 `json:"ver,omitempty"`
	// MFA 表示这枚 token 是在「已通过第二因子」之后签发的（v3.12）。
	// 网关据此判断「被强制两步验证的角色是否真的走过第二步」——
	// 只靠「用户已绑定 MFA」是不够的：绑定后的第一次登录同样要验码，
	// 否则「绑定 MFA」就成了一次没有实际约束力的仪式。
	MFA bool `json:"mfa,omitempty"`
	// SID 是 v3.14 引入的会话 id：每次签发 token 都生成一个新的（dev_<随机>），
	// 并在 user-svc 的 login_sessions 表里登记一行。网关据此做**精确吊销**——
	// v3.10 的版本号是全集操作（改密把所有设备一起踢）， SID 让「只踢某一台」
	// 成为可能。老 token 没有 sid → 网关跳过该检查，只受版本号控制；
	// sid 是签名载荷的一部分，客户端伪造 sid 过不了签名校验。
	SID string `json:"sid,omitempty"`
	Exp int64  `json:"exp"`
	Iat int64  `json:"iat"`
}

var jwtHeader = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))

// Sign 生成 HS256 JWT。无第三方依赖，便于离线构建。
func Sign(c Claims, ttl time.Duration) string {
	now := time.Now()
	c.Iat = now.Unix()
	c.Exp = now.Add(ttl).Unix()
	payload, _ := json.Marshal(c)
	unsigned := jwtHeader + "." + base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, []byte(JWTSecret()))
	mac.Write([]byte(unsigned))
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

var ErrInvalidToken = errors.New("invalid or expired token")

func ParseToken(token string) (Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Claims{}, ErrInvalidToken
	}
	mac := hmac.New(sha256.New, []byte(JWTSecret()))
	mac.Write([]byte(parts[0] + "." + parts[1]))
	expect := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(expect), []byte(parts[2])) != 1 {
		return Claims{}, ErrInvalidToken
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Claims{}, ErrInvalidToken
	}
	var c Claims
	if err := json.Unmarshal(raw, &c); err != nil {
		return Claims{}, ErrInvalidToken
	}
	if c.Exp < time.Now().Unix() || c.Sub == "" {
		return Claims{}, ErrInvalidToken
	}
	return c, nil
}

func BearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(strings.ToLower(h), "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// Identity 优先使用网关校验后注入的身份头，其次回退到 Bearer Token。
// 业务服务永远不信任客户端自行构造的 X-User-*（网关会先行剥离）。
func Identity(r *http.Request) (uid, role, name string) {
	if r.Header.Get("X-Gateway") == "1" {
		return r.Header.Get("X-User-ID"), r.Header.Get("X-User-Role"), r.Header.Get("X-User-Name")
	}
	if c, err := ParseToken(BearerToken(r)); err == nil {
		return c.Sub, c.Role, c.Name
	}
	return "", "", ""
}

func IsInternal(r *http.Request) bool {
	return subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Internal-Token")), []byte(InternalToken())) == 1
}
