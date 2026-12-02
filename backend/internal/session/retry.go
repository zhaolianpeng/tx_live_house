package session

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.39 代扣失败后的一键重试
//
// v3.38 让机构瞬时故障不再废单，但任务最终 dead（或邀请超时）时用户只能
// 「重新发起邀请」——重新排队、重新选主播、重新绑定信息。这里给一条自助路径：
// 从失败的邀请直接复用原场次、时长与已绑定的支付方式重建一次邀请。
//
// 安全立场（任何一个都不省）：
//   - 只有 pay_with=preauth 且 pay_state=failed 的邀请能重试：普通金币/直付
//     邀请本来就没走预授权，不存在「代扣失败」；
//   - 原邀请必须先被 v3.38 sweeper 确认失败（CaptureJobID 已清空），不能
//     对还在 retrying 或已 done 的订单重复扣款；
//   - 同一邀请最多重试一次：用 CAS 抢占 RetriedAt（不是先查后写），并发下
//     也只有一个请求能进入建单；建单失败则回滚标记，用户仍可再试；
//   - 新邀请的 idem key 由「原邀请 ID + 客户端 Idempotency-Key」派生，与
//     首次邀请不同；同键重放由网关幂等中间件挡住，不产生第二笔扣款；
//   - feature flag 必须开启：能力关闭时连重试入口也不可用（不是前端藏按钮
//     就算数，服务端独立校验）。
//
// 复用方式：与 instant 匹配一样，合成内部请求调 createInvitation，完整继承
// 风控、券、订单、审计、通知与 preauth/capture 的全部闸门——重试不走捷径。
// ---------------------------------------------------------------------------

var errRetryClaimed = errors.New("该邀请已发起重试")

func (s *Service) retryInvitation(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "user")
	if !ok {
		return
	}
	id := r.PathValue("id")
	inv, exists := s.invitations.Get(id)
	if !exists || inv.UserID != uid {
		shared.Fail(w, r, http.StatusNotFound, "邀请不存在")
		return
	}
	// 仅预授权失败可重试：金币/直付邀请不存在「代扣失败」。
	if inv.PayWith != "preauth" || inv.PayState != "failed" {
		shared.Fail(w, r, http.StatusBadRequest, "仅人民币预授权请款失败的邀请支持一键重试")
		return
	}
	if !shared.InstantRmbEnabled() {
		shared.Fail(w, r, http.StatusBadRequest, "即时人民币支付未开放，无法重试")
		return
	}
	var in struct {
		MethodID string `json:"method_id"`
	}
	if err := shared.Decode(r, &in); err != nil || strings.TrimSpace(in.MethodID) == "" {
		shared.Fail(w, r, http.StatusBadRequest, "缺少有效的支付方式引用")
		return
	}
	methodID := strings.TrimSpace(in.MethodID)

	// 同一邀请只能重试一次：CAS 抢占，先查后写在这里会被并发穿过。
	claimedAt := shared.Now()
	claimed, claimedOK, mutErr := s.invitations.Mutate(id, func(v *shared.Invitation) error {
		if v.RetriedAt != "" || v.PayState != "failed" {
			return errRetryClaimed
		}
		v.RetriedAt = claimedAt
		return nil
	})
	if !claimedOK || mutErr != nil {
		shared.Fail(w, r, http.StatusConflict, errRetryClaimed.Error())
		return
	}
	claimedAt = claimed.RetriedAt // 用实际写入值做回滚比对

	// 合成内部请求重走 createInvitation 的所有闸门。用新的 idem key：
	// 这是「一次新的建单」，不能回放首次邀请的响应。
	rawBody, _ := json.Marshal(map[string]any{
		"broadcast_id": inv.BroadcastID, "minutes": inv.Minutes,
		"note": inv.Note, "pay_with": "preauth", "method_id": methodID,
	})
	idem := "retry:" + id + ":" + strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	q := synthRequest(r, "user", uid, string(rawBody), map[string]string{
		"Idempotency-Key": idem, "X-Internal-Call": "instant",
	})
	rr := httptest.NewRecorder()
	s.createInvitation(rr, q)
	data, err := decodeData(rr)
	if err != nil {
		// 建单失败：释放抢占标记，用户仍可再次尝试（没有产生扣款）。
		_, _, _ = s.invitations.Mutate(id, func(v *shared.Invitation) error {
			if v.RetriedAt == claimedAt {
				v.RetriedAt = ""
			}
			return nil
		})
		shared.Fail(w, r, http.StatusBadGateway, "重试建单失败："+err.Error())
		return
	}

	newID := stringField(data, "invitation")
	if newID != "" {
		_, _, _ = s.invitations.Mutate(newID, func(v *shared.Invitation) error {
			if v.RetryOfID == "" {
				v.RetryOfID = id
			}
			return nil
		})
	}
	s.audit(r, uid, "invitation.retry", id,
		"new="+newID+" order="+inv.OrderID+" method="+methodID)
	s.notify(r, uid, "已重新发起连麦邀请",
		"已使用你选择的支付方式重新发起邀请；请款结果确认后主播才能接麦。")
	shared.OK(w, r, map[string]any{
		"invitation": data["invitation"], "order": data["order"],
		"retried_from": id, "paid_with": "preauth",
		"compliance": map[string]any{
			"charge": "仅匹配成功且请款确认后才扣款；请款失败自动撤销预授权，不产生扣费",
			"retry":  "同一失败邀请最多自动重试一次，避免重复扣款",
		},
	})
}
