package session

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

func retrySeed(t *testing.T) *Service {
	t.Helper()
	newInstantEnv(t)
	t.Setenv("INSTANT_RMB_ENABLED", "true")
	t.Setenv("PAY_PROVIDER", "mock")
	s := New()
	s.broadcasts.Put(shared.Broadcast{
		ID: "brd_retry", UserID: "usr_p", ProviderID: "prv_1", State: "live",
		Category: "emotion", RatePerMinFen: 200, StartedAt: shared.Now(), CreatedAt: shared.Now(),
		InstantEnabled: true, InstantMaxMinutes: 30,
	})
	s.invitations.Put(shared.Invitation{
		ID: "inv_fail", UserID: "usr_u", ProviderUserID: "usr_p", BroadcastID: "brd_retry",
		OrderID: "ord_old", Minutes: 10, AmountFen: 2000, State: "cancelled",
		PayWith: "preauth", PayState: "failed", CreatedAt: shared.Now(),
	})
	return s
}

func retryReq(uid, body, idem string) *http.Request {
	r := asRole(http.MethodPost, "/api/v1/invitations/inv_fail/retry", uid, "user", body)
	r.SetPathValue("id", "inv_fail")
	if idem != "" {
		r.Header.Set("Idempotency-Key", idem)
	}
	return r
}

func TestRetryInvitationCreatesNewOrderOnce(t *testing.T) {
	s := retrySeed(t)
	rec := httptest.NewRecorder()
	s.retryInvitation(rec, retryReq("usr_u", `{"method_id":"pm_1"}`, "retry-1"))
	if rec.Code != http.StatusOK {
		t.Fatalf("重试应成功，实际 %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"retried_from":"inv_fail"`) {
		t.Fatalf("响应应标明来源邀请：%s", rec.Body.String())
	}
	old, _ := s.invitations.Get("inv_fail")
	if old.RetriedAt == "" {
		t.Fatal("原邀请应标记已重试")
	}
	newOnes := s.invitations.Find(func(v shared.Invitation) bool { return v.RetryOfID == "inv_fail" })
	if len(newOnes) != 1 || newOnes[0].State != "pending" || newOnes[0].PayWith != "preauth" {
		t.Fatalf("应新建一条 pending 的预授权邀请：%+v", newOnes)
	}
	if newOnes[0].OrderID == old.OrderID {
		t.Fatal("重试必须新建订单，不能复用失败订单")
	}

	// 再点一次 → 409（CAS 闸门），不得产生第二笔订单。
	rec2 := httptest.NewRecorder()
	s.retryInvitation(rec2, retryReq("usr_u", `{"method_id":"pm_1"}`, "retry-2"))
	if rec2.Code != http.StatusConflict {
		t.Fatalf("重复重试应 409，实际 %d %s", rec2.Code, rec2.Body.String())
	}
	newOnes = s.invitations.Find(func(v shared.Invitation) bool { return v.RetryOfID == "inv_fail" })
	if len(newOnes) != 1 {
		t.Fatalf("重复重试不得再建单，实际 %d 条", len(newOnes))
	}
}

func TestRetryInvitationGatekeeper(t *testing.T) {
	t.Run("flag 关闭", func(t *testing.T) {
		env := newInstantEnv(t)
		_ = env
		s := New()
		s.invitations.Put(shared.Invitation{ID: "inv_fail", UserID: "usr_u", PayWith: "preauth", PayState: "failed"})
		rec := httptest.NewRecorder()
		s.retryInvitation(rec, retryReq("usr_u", `{"method_id":"pm_1"}`, ""))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "未开放") {
			t.Fatalf("flag 关闭应 400，实际 %d %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("非预授权邀请", func(t *testing.T) {
		s := retrySeed(t)
		_, _, _ = s.invitations.Mutate("inv_fail", func(v *shared.Invitation) error {
			v.PayWith = "coins"
			return nil
		})
		rec := httptest.NewRecorder()
		s.retryInvitation(rec, retryReq("usr_u", `{"method_id":"pm_1"}`, ""))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("金币邀请不应重试，实际 %d", rec.Code)
		}
	})
	t.Run("非失败状态", func(t *testing.T) {
		s := retrySeed(t)
		_, _, _ = s.invitations.Mutate("inv_fail", func(v *shared.Invitation) error {
			v.PayState = "retrying"
			return nil
		})
		rec := httptest.NewRecorder()
		s.retryInvitation(rec, retryReq("usr_u", `{"method_id":"pm_1"}`, ""))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("请款中不应重试，实际 %d", rec.Code)
		}
	})
	t.Run("他人邀请不可重试", func(t *testing.T) {
		s := retrySeed(t)
		rec := httptest.NewRecorder()
		s.retryInvitation(rec, retryReq("usr_other", `{"method_id":"pm_1"}`, ""))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("他人邀请应 404，实际 %d", rec.Code)
		}
	})
	t.Run("缺少支付方式", func(t *testing.T) {
		s := retrySeed(t)
		rec := httptest.NewRecorder()
		s.retryInvitation(rec, retryReq("usr_u", `{}`, ""))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("缺 method_id 应 400，实际 %d", rec.Code)
		}
	})
}

func TestRetryInvitationRollsBackClaimOnFailure(t *testing.T) {
	s := retrySeed(t)
	// 主播已关播 → createInvitation 会被拒，重试应释放抢占标记。
	_, _, _ = s.broadcasts.Mutate("brd_retry", func(v *shared.Broadcast) error {
		v.State = "closed"
		return nil
	})
	rec := httptest.NewRecorder()
	s.retryInvitation(rec, retryReq("usr_u", `{"method_id":"pm_1"}`, ""))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("建单失败应 502，实际 %d %s", rec.Code, rec.Body.String())
	}
	inv, _ := s.invitations.Get("inv_fail")
	if inv.RetriedAt != "" {
		t.Fatal("建单失败应回滚重试标记，允许用户再次尝试")
	}
	if len(s.invitations.Find(func(v shared.Invitation) bool { return v.RetryOfID == "inv_fail" })) != 0 {
		t.Fatal("建单失败不应留下新邀请")
	}
}
