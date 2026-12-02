package shared

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// 个人数据导出凭据（v2.7）
//
// 导出不再是「前端拉 7 个端点自己拼 JSON」：服务端签发一枚短期、一次性、
// 与用户绑定的凭据，凭据有效期内才能换取数据副本，换取动作写入哈希审计链。
//
//   凭据格式  tid.exp.sig
//     tid  导出工单 ID（export_tickets 表主键）
//     exp  过期 Unix 秒
//     sig  base64url(HMAC-SHA256(EXPORT_SECRET, "export|tid|uid|exp"))
//
// 签名把 uid 覆盖在内，凭据就只能由签发对象本人使用：即便 token 被截获，
// 换一个人拿去下载也会因为 uid 不参与签名匹配而被拒绝，而不是只靠查表兜底。
//
// 一次性由 export_tickets.used_at 保证（HMAC 本身无状态，无法自证未使用）。
// ---------------------------------------------------------------------------

var ErrExportTokenInvalid = errors.New("export token invalid or expired")

// ExportSecret 是凭据签名密钥。默认复用 JWT_SECRET，生产建议单独配置。
func ExportSecret() string {
	return Env("EXPORT_SECRET", JWTSecret())
}

// ExportTicketTTL 是凭据有效期，默认 10 分钟（够完成一次下载，不长时间悬空）。
func ExportTicketTTL() time.Duration {
	v, err := time.ParseDuration(Env("EXPORT_TICKET_TTL", "10m"))
	if err != nil || v <= 0 {
		return 10 * time.Minute
	}
	return v
}

// ExportDailyLimit 是同一用户一个窗口内可申领的凭据数量上限，默认 3。
func ExportDailyLimit() int {
	n, err := strconv.Atoi(Env("EXPORT_DAILY_LIMIT", "3"))
	if err != nil || n <= 0 {
		return 3
	}
	return n
}

// ExportLimitWindow 是频次统计窗口，固定 24 小时。
func ExportLimitWindow() time.Duration { return 24 * time.Hour }

func exportSignature(tid, uid string, exp int64) string {
	mac := hmac.New(sha256.New, []byte(ExportSecret()))
	mac.Write([]byte("export|" + tid + "|" + uid + "|" + strconv.FormatInt(exp, 10)))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// SignExportTicket 为 (tid, uid) 签发一枚到期于 exp 的凭据。
func SignExportTicket(tid, uid string, exp time.Time) string {
	e := exp.Unix()
	return tid + "." + strconv.FormatInt(e, 10) + "." + exportSignature(tid, uid, e)
}

// VerifyExportTicket 完整校验凭据：格式 + 有效期 + 签名 + 归属（uid 必须与签发者一致）。
// 调用方必须传入当前登录用户，不能传客户端自报的身份。
func VerifyExportTicket(token, uid string) (tid string, exp time.Time, err error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" {
		return "", time.Time{}, ErrExportTokenInvalid
	}
	secs, convErr := strconv.ParseInt(parts[1], 10, 64)
	if convErr != nil {
		return "", time.Time{}, ErrExportTokenInvalid
	}
	exp = time.Unix(secs, 0)
	if !time.Now().Before(exp) {
		return "", time.Time{}, ErrExportTokenInvalid
	}
	expect := exportSignature(parts[0], uid, exp.Unix())
	if subtle.ConstantTimeCompare([]byte(expect), []byte(parts[2])) != 1 {
		return "", time.Time{}, ErrExportTokenInvalid
	}
	return parts[0], exp, nil
}

// ExportTicket 是一次导出申领记录。只存工单侧状态，不存任何业务数据副本。
type ExportTicket struct {
	ID        string `json:"id"`
	UserID    string `json:"user_id"`
	ExpiresAt string `json:"expires_at"`
	UsedAt    string `json:"used_at,omitempty"`
	CreatedAt string `json:"created_at"`
	RequestIP string `json:"request_ip,omitempty"`
	// Counts 记录本次导出各域的条目数，便于事后核对「导出了多少」而不必留存内容。
	Counts map[string]int `json:"counts,omitempty"`
	// v3.5 口令保护：加密与否在申领时刻固定（换取时才决定的话，泄露的凭据
	// 永远能换到明文副本）。PassCheck 是 HMAC(EXPORT_SECRET) 校验值，不是口令
	// 的存储形态——服务端不保存口令本身。
	Encrypted bool   `json:"encrypted,omitempty"`
	PassCheck string `json:"pass_check,omitempty"`
}

func (t ExportTicket) GetID() string { return t.ID }
