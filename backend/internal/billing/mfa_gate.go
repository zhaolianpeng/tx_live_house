package billing

import (
	"net/http"
	"strings"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.45 资金高危操作的 step-up 新鲜度闸门（v3.44 的推广）。
//
// v3.44 给「个人数据导出」加了 step-up 票据闸门，但只覆盖 user-svc 一处
// （它自己能查用户表知道 MFAEnabled）。真正的资金出口在 billing：
//   - POST /api/v1/orders/{id}/refund   订单原路退款
//   - POST /api/v1/coins/refund         金币余额原路退现（平台内余额变现金，最高危）
//
// billing 拿不到用户表，MFA 与否改由网关下发：签发 token 时 claims.MFA
// 已固化「该用户是否开启两步验证」，网关把它转成可信头 X-User-MFA
// （同组头已先剥离，客户端伪造不了），下游据此决定是否要求票据。
//
// 豁免范围与 v3.44 的立场一致：
//   - 未开启 MFA 的用户不受影响——没有第二因子可验，强求等于把退款锁死；
//   - 管理员与内网服务（session 的拒麦/超时退款、支付回调等）不走本闸门：
//     它们有自己的鉴权（角色 / X-Internal-Token）与审计链，且内网调用
//     没有用户登录态，本就没有 step-up 票据可带。
// ---------------------------------------------------------------------------

// requireMoneyStepUp 判断本次资金操作是否已满足第二因子新鲜度要求。
func requireMoneyStepUp(r *http.Request, uid string) bool {
	// 用户未开启两步验证（或内网调用没有 claims）：闸门不生效。
	if r.Header.Get("X-User-MFA") != "1" {
		return true
	}
	ticket := strings.TrimSpace(r.Header.Get("X-MFA-StepUp"))
	if ticket == "" {
		return false
	}
	tuid, err := shared.ParseStepUpTicket(ticket)
	// 票据必须属于本人：拿别人的有效票据也不能替自己完成 step-up。
	return err == nil && tuid == uid
}

// stepUpForbidden 返回带引导标记的 403，前端据此弹出动态码输入。
func stepUpForbidden(w http.ResponseWriter, r *http.Request) {
	shared.WriteJSON(w, http.StatusForbidden, shared.Envelope{
		Code:      http.StatusForbidden,
		Message:   "该账号已启用两步验证：退款前请先调用 POST /api/v1/auth/mfa/step-up 验证动态码，并在请求头 X-MFA-StepUp 携带返回的票据",
		Data:      map[string]any{"mfa_stepup_required": true},
		RequestID: shared.RequestID(r),
	})
}
