package admin

import (
	"net/http"
	"strings"

	"liveplatform/internal/shared"
)

// 登录防护（v3.4）：管理端统一入口，转发 user-svc 的内部端点并留痕。
//
// 为什么放在 admin-svc 而不是让管理端直连 user-svc：/api/v1/admin/* 在网关就有
// 角色闸门（非 admin 直接 403），BFF 再转发内部端点，等于两道校验；
// 而且运营看板本来就是聚合入口，多一个域不需要前端记住新的服务前缀。
func (s *Service) loginGuard(w http.ResponseWriter, r *http.Request) {
	var out any
	if err := shared.Get(r.Context(), "user", "/internal/login-guard", &out); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	shared.OK(w, r, out)
}

// unlockLoginGuard 解除某个手机号的临时锁定。
//
// 存在的意义：临时锁定本身是可用性风险（有人恶意拿错口令把别人的号锁住，
// 或运营自己连续输错被锁）。没有人工解除通道，就只能干等 15 分钟。
func (s *Service) unlockLoginGuard(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Phone string `json:"phone"`
		ID    string `json:"id"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	in.Phone = strings.TrimSpace(in.Phone)
	in.ID = strings.TrimSpace(in.ID)
	if in.Phone == "" && in.ID == "" {
		shared.Fail(w, r, http.StatusBadRequest, "请提供 phone 或 id")
		return
	}
	var out struct {
		Unlocked bool   `json:"unlocked"`
		ID       string `json:"id"`
	}
	if err := shared.Post(r.Context(), "user", "/internal/login-guard/unlock", in, &out); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	actor, _, _ := shared.Identity(r)
	target := in.ID
	if target == "" {
		// 审计链里不留明文手机号：人工定位靠脱敏号 + 时间，必要时再回 user-svc 查。
		target = shared.MaskPhone(in.Phone)
	}
	// 查无记录也留痕：管理员点了一次解锁却什么也没解开，本身就是需要被看见的事实
	// （比如误以为号被锁、实际是密码真的错了）。
	payload := "人工解除登录临时锁定"
	if !out.Unlocked {
		payload = "人工解锁请求：无匹配记录（可能已自动过期或未锁定）"
	}
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": actor, "action": "admin.login.unlock", "target": target, "payload": payload,
	}, nil)
	shared.OK(w, r, map[string]any{"unlocked": out.Unlocked, "id": out.ID})
}
