package notify

import (
	"net/http"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.58 站内信的生命周期管理（删除权在通知上的落地 + 批量操作）。
//
// 删除权（v3.50/3.54）落在账号档案与 UGC 内容上，还剩通知这一块：
// 站内信是**私人数据**（提醒，不是公开内容、不影响任何评分），用户应当
// 可以删除——不留「已删除但还在」的软态。三个操作：
//
//   - `POST /notifications/clear-read`：一键清空全部已读——已读即送达目的
//     达成（v3.53 的立场），主动清空是同一逻辑的用户侧版本；
//   - `POST /notifications/{id}/delete`：单条删除，本人归属校验；
//
// 两条口径：
//   - **删除不写审计链**：通知是私人数据，无公开性、无评分影响、无治理
//     语义——写链反而让审计链成为需要本人授权才能治理的存储（与 v3.53
//     保存期清理同一立场；对比 v3.54 评价删除写链——评价曾公开且计入
//     评分，删除需要可追责）；
//   - **管理员视角不提供批量删除**：listMine 对 admin 是运营全量视图，
//     clear-read 若放行会误删他人的通知——批量操作只属于数据主体本人。
//
// 诚实边界：删除不可撤销；未读通知也可删（删除权不区分已读与否），
// 但删除含安全告警的通知等于主动放弃知情——确认弹窗由前端承担，
// 服务端不做「重要通知保护」：哪些通知重要，本人说了算。
// ---------------------------------------------------------------------------

func (s *Service) clearRead(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	if role == "admin" {
		// 管理员的 listMine 是运营全量视图：放行批量删除等于让管理员
		// 一键删掉全平台的通知——批量操作只属于数据主体本人。
		shared.Fail(w, r, http.StatusForbidden, "批量操作仅限本人视角使用")
		return
	}
	cleared := 0
	for _, n := range s.items.Find(func(v shared.Notification) bool {
		return v.UserID == uid && v.Read
	}) {
		if s.items.Delete(n.ID) {
			cleared++
		}
	}
	shared.OK(w, r, map[string]any{"cleared": cleared})
}

func (s *Service) deleteOne(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	id := r.PathValue("id")
	n, ok := s.items.Get(id)
	if !ok || n.UserID != uid {
		// 不存在与不属于本人同一口径：不给枚举他人通知 ID 的通道。
		shared.Fail(w, r, http.StatusNotFound, "通知不存在")
		return
	}
	s.items.Delete(id)
	shared.OK(w, r, map[string]any{"deleted": true})
}
