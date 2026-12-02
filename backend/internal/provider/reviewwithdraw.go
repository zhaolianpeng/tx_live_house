package provider

import (
	"log"
	"net/http"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.54 评价的撤回与删除（删除权在 UGC 内容上的落地）。
//
// 评价一经提交就无法撤回——pending 的躺在审核队列里，approved 的永久公开
// 并计入服务者评分。评价是用户的**主观表达**，不是交易事实记录（那部分
// 由订单与会话承载），删除权在这里没有「依法保留」的挡箭牌：用户应当
// 可以删除自己发表的评价，服务者的声誉不应该建立在他无法收回的发言上。
//
// 状态机：pending / approved / rejected → withdrawn（终态）。
// 三条设计取舍：
//   - **软删而不是物理删**：公开列表不再出现、不计入评分（approved 撤回
//     后评分立即重算），但本体带时间戳保留——刷分识别（v3.46）仍统计
//     withdrawn 的近期满分，「删掉差评再刷一条」洗不白历史；审计链记
//     review.withdraw，「谁删了哪条」同样可追责；
//   - **删除即重算**：approved 评价被撤回后评分与条数同步重算；该服务者
//     的 approved 评价被删光时评分显式清零——评分必须来自真实存在的
//     评价，不能残留删除前的旧值（这是 recomputeRating 空分支 return
//     语义对删除场景的缺陷，此处单独补齐）；
//   - **幂等**：重复删除返回 200 already=true——删除按钮被点两次不该
//     变成一次报错。
// ---------------------------------------------------------------------------

func (s *Service) withdrawReview(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	id := r.PathValue("id")
	rv, ok := s.reviews.Get(id)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "评价不存在")
		return
	}
	if rv.UserID != uid {
		shared.Fail(w, r, http.StatusForbidden, "只能删除本人发表的评价")
		return
	}
	if rv.State == "withdrawn" {
		shared.OK(w, r, map[string]any{"withdrawn": true, "already": true})
		return
	}
	wasApproved := rv.State == "approved"
	prevState := rv.State
	updated, _, err := s.reviews.Mutate(id, func(v *shared.Review) error {
		v.State = "withdrawn"
		v.WithdrawnAt = shared.Now()
		return nil
	})
	if err != nil || !ok {
		log.Printf("[provider] review withdraw failed id=%s: %v", id, err)
		shared.Fail(w, r, http.StatusInternalServerError, "删除失败，请稍后重试")
		return
	}
	if wasApproved {
		// 评分重算；若该服务者的 approved 评价被删光，显式清零——
		// 评分必须来自真实存在的评价，不能残留删除前的旧值。
		remaining := s.reviews.Find(func(v shared.Review) bool {
			return v.ProviderID == rv.ProviderID && v.State == "approved"
		})
		if len(remaining) == 0 {
			_, _, _ = s.providers.Mutate(rv.ProviderID, func(pv *shared.Provider) error {
				pv.Rating, pv.RatingCount = 0, 0
				return nil
			})
		} else {
			s.recomputeRating(rv.ProviderID)
		}
	}
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "review.withdraw", "target": id,
		"payload": "prev_state=" + prevState + " was_public=" + boolStr(wasApproved),
	}, nil)
	shared.OK(w, r, map[string]any{"withdrawn": true, "already": false, "review": updated})
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
