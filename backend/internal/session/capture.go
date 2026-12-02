package session

import (
	"fmt"
	"net/http"
	"time"

	"liveplatform/internal/shared"
)

// resolveCaptureJobs 轮询「请款中」邀请对应的 billing 重试任务，推进终态。
//
// createInvitation 在机构瞬时故障时不会因为一次抖动就废掉邀请，而是建立
// PayState=retrying 的邀请并记下 CaptureJobID。这里在 sweeper 中确认结果：
//   - done：请款成功、订单已 paid → 邀请转 paid，主播可以接麦；
//   - dead：机构拒绝或重试耗尽、预授权已 void → 邀请转 failed/cancelled，
//     通知用户重新发起（钱未扣，无需退款）；
//   - pending：保持 retrying，等下一轮；超过邀请 TTL（10 分钟）仍未成功
//     则主动取消 billing 侧重试任务并撤销预授权——重试最长 30 分钟，
//     不取消的话晚到的成功会把订单置 paid，用户付了钱却没有服务。
//
// 幂等：只有 PayState=retrying 的邀请会被处理，终态后 CaptureJobID 清空。
func (s *Service) resolveCaptureJobs(req *http.Request) {
	pending := s.invitations.Find(func(inv shared.Invitation) bool {
		return inv.PayState == "retrying" && inv.CaptureJobID != ""
	})
	for _, inv := range pending {
		var resp struct {
			Job shared.CaptureJob `json:"job"`
		}
		err := shared.Get(req.Context(), "billing",
			"/internal/payments/capture-jobs/"+inv.CaptureJobID, &resp)
		if err != nil {
			// billing 暂不可达：保持 retrying，下一轮再查。
			continue
		}
		jobID := inv.CaptureJobID
		switch resp.Job.State {
		case "done":
			_, _, _ = s.invitations.Mutate(inv.ID, func(v *shared.Invitation) error {
				if v.PayState == "retrying" {
					v.PayState, v.CaptureJobID = "paid", ""
				}
				return nil
			})
			s.audit(req, "capture-svc", "invitation.capture.paid", inv.ID,
				fmt.Sprintf("job=%s order=%s", jobID, inv.OrderID))
		case "dead":
			_, _, _ = s.invitations.Mutate(inv.ID, func(v *shared.Invitation) error {
				if v.PayState == "retrying" {
					v.PayState, v.CaptureJobID = "failed", ""
					if v.State == "pending" {
						v.State = "cancelled"
					}
				}
				return nil
			})
			s.notify(req, inv.UserID, "请款未成功，邀请已取消",
				"支付机构未能完成本次扣款，冻结额度已撤销，未产生任何扣费。请重新发起邀请。")
			s.audit(req, "capture-svc", "invitation.capture.dead", inv.ID,
				fmt.Sprintf("job=%s order=%s", jobID, inv.OrderID))
		default:
			// pending：检查是否超过邀请有效期，超时则取消任务并撤销预授权。
			if t, err := time.Parse(time.RFC3339, inv.ExpiresAt); err == nil && time.Now().After(t) {
				// 主动取消 billing 侧重试：晚到的成功会在邀请取消后把订单置 paid，
				// 那才是真正的资金事故。cancel 幂等，重复调用只返回既有状态。
				_ = shared.Post(req.Context(), "billing",
					"/internal/payments/capture-jobs/"+jobID+"/cancel", map[string]any{}, nil)
				_, _, _ = s.invitations.Mutate(inv.ID, func(v *shared.Invitation) error {
					if v.PayState == "retrying" {
						v.PayState, v.CaptureJobID = "failed", ""
						if v.State == "pending" {
							v.State = "expired"
						}
					}
					return nil
				})
				s.notify(req, inv.UserID, "请款超时，邀请已取消",
					"支付机构请款超时，冻结额度已撤销，未产生任何扣费。请重新发起邀请。")
				s.audit(req, "capture-svc", "invitation.capture.expired", inv.ID,
					fmt.Sprintf("job=%s order=%s", jobID, inv.OrderID))
			}
		}
	}
}
