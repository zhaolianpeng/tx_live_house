package admin

import (
	"fmt"
	"net/http"

	"liveplatform/internal/shared"
)

// v3.16 重封进度观测：把 user-svc 的内部诊断端点转成管理端可读的视图。
//
// 为什么不直接让前端调内部端点：/internal/* 只认内部令牌，浏览器不该持有它；
// 而这条信息（尤其 old_key_removable）是运营决定「能不能删旧密钥」的依据，
// 必须走 /api/v1/admin/* 的角色闸门。
//
// 只读转发，不写审计：观测不是治理动作，审计链留给真正会改数据的操作。
func (s *Service) passwordSealing(w http.ResponseWriter, r *http.Request) {
	var out map[string]any
	if err := shared.Get(r.Context(), "user", "/internal/auth/password-sealing", &out); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	shared.OK(w, r, out)
}

// v3.15 摘要重封批处理：管理端触发，转发 user-svc 的内部端点并留痕。
//
// 为什么需要它：v3.11 的信封加密与密钥轮换靠「登录时惰性重封」推进，
// 长期不登录的账号会永远停在旧 key——密钥环里的旧密钥因此永远不能删，
// 轮换没有终点。重封不需要明文口令（信封里包的是摘要字符串），所以可以
// 离线批量完成；argon2 参数重算仍需明文，不在此列。
//
// 转发放 admin-svc 而不是让管理端直连 user-svc：/api/v1/admin/* 在网关就有
// 角色闸门，BFF 再转发内部端点等于两道校验；且重封属于密钥治理动作，
// 必须写审计链（谁在什么时候把多少条摘要重封到了哪个 key）。
func (s *Service) resealPasswords(w http.ResponseWriter, r *http.Request) {
	var out struct {
		KeyID string `json:"key_id"`
		// 口令维度（v3.15 起的既有口径）
		Total      int    `json:"total"`
		Resealed   int    `json:"resealed"`
		Skipped    int    `json:"skipped"`
		Failed     int    `json:"failed"`
		FirstError string `json:"first_error,omitempty"`
		// 两步验证密钥维度（v3.16）：与口令同批收敛，删旧密钥前两者都必须为 0
		MFATotal    int `json:"mfa_total"`
		MFAResealed int `json:"mfa_resealed"`
		MFASkipped  int `json:"mfa_skipped"`
		MFAFailed   int `json:"mfa_failed"`

		MFAPendingTotal    int `json:"mfa_pending_total"`
		MFAPendingResealed int `json:"mfa_pending_resealed"`
		MFAPendingSkipped  int `json:"mfa_pending_skipped"`
		MFAPendingFailed   int `json:"mfa_pending_failed"`
	}
	if err := shared.Post(r.Context(), "user", "/internal/auth/password-reseal", map[string]any{}, &out); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	actor, _, _ := shared.Identity(r)
	// 审计只记数量与 key id，不记任何账号标识——重封是批量动作，
	// 逐条明细在 user-svc 的处理日志与下次 password-sealing 观测里已经足够。
	payload := fmt.Sprintf("重封：口令 %d 条 / 两步验证 %d 条 / 未确认绑定 %d 条 → 活跃密钥 %s（口令总计 %d 跳过 %d 失败 %d）",
		out.Resealed, out.MFAResealed, out.MFAPendingResealed, out.KeyID,
		out.Total, out.Skipped, out.Failed+out.MFAFailed+out.MFAPendingFailed)
	if out.Failed > 0 && out.FirstError != "" {
		payload += "；失败：" + out.FirstError
	}
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": actor, "action": "admin.password.reseal", "target": out.KeyID, "payload": payload,
	}, nil)
	shared.OK(w, r, map[string]any{
		"key_id": out.KeyID, "total": out.Total, "resealed": out.Resealed,
		"skipped": out.Skipped, "failed": out.Failed, "first_error": out.FirstError,
		"mfa_total": out.MFATotal, "mfa_resealed": out.MFAResealed,
		"mfa_skipped": out.MFASkipped, "mfa_failed": out.MFAFailed,
		"mfa_pending_total": out.MFAPendingTotal, "mfa_pending_resealed": out.MFAPendingResealed,
		"mfa_pending_skipped": out.MFAPendingSkipped, "mfa_pending_failed": out.MFAPendingFailed,
	})
}
