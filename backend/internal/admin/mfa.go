package admin

import (
	"net/http"
	"strings"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.43 管理员兜底：停用指定用户的 MFA
//
// 自助恢复（手机验证码重置恢复码）覆盖「手机号还在」的场景；手机号也换绑/
// 丢失、或用户通过客服核实身份时，管理员需要一条兜底通道——此前 admin 侧
// 没有任何 MFA 管理工具，恢复码用尽的用户只能永久锁死。
//
// 边界：管理员**拿不到恢复码明文**（重置明文只走用户本人短信通道）；这里是
// 停用 MFA + 吊销全部 token/会话，用户重新登录后立即重新绑定。必须写审计
//（critical 级动作，双人复核流程由客服工单承担，本端点只留台账）。
// ---------------------------------------------------------------------------

func (s *Service) disableUserMFA(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	if role != "admin" {
		shared.Fail(w, r, http.StatusForbidden, "仅管理员可执行 MFA 兜底停用")
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	target := strings.TrimSpace(r.PathValue("id"))
	if target == "" {
		shared.Fail(w, r, http.StatusBadRequest, "缺少用户标识")
		return
	}
	var out struct {
		Disabled   bool `json:"disabled"`
		Idempotent bool `json:"idempotent"`
	}
	if err := shared.Post(r.Context(), "user", "/internal/mfa/disable", map[string]any{
		"user_id": target,
		"reason":  "admin:" + uid + ":" + strings.TrimSpace(in.Reason),
	}, &out); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, "停用失败："+err.Error())
		return
	}
	payload := "target=" + target + " disabled=true idempotent=" + boolStr(out.Idempotent) +
		" reason=" + strings.TrimSpace(in.Reason)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "admin.mfa.disable", "target": target, "payload": payload,
	}, nil)
	shared.FireAlert(r.Context(), "warning", "admin", "mfa_admin_disable",
		"管理员停用了用户 "+target+" 的两步验证",
		"操作人 "+uid+"，原因："+strings.TrimSpace(in.Reason)+
			"；该用户全部 token 与会话已吊销，需重新登录并重新绑定验证器",
		target)
	shared.OK(w, r, map[string]any{"disabled": out.Disabled, "idempotent": out.Idempotent})
}

func boolStr(v bool) string {
	if v {
		return "true"
	}
	return "false"
}
