package session

import (
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.0 振铃呼叫的会话级单写者凭证
//
// 「同一会话同时只有一条振铃呼叫」原本由进程内 flowMu + 「先查有没有 ringing」
// 保证，多实例部署时该不变量失效（两个实例各查到「没有」，各插一条）。
// 现在由存储层主键 gate:<session_id> 上的幂等创建保证。
// ---------------------------------------------------------------------------

func TestClaimCallGateOnlyOneWriterWins(t *testing.T) {
	s := New()
	const workers = 50
	var won int32
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			if _, ok := s.claimCallGate("ses_race", "call_"+string(rune('a'+n%26)), 45*time.Second); ok {
				atomic.AddInt32(&won, 1)
			}
		}(i)
	}
	wg.Wait()
	if won != 1 {
		t.Fatalf("同一会话同时只能有一个呼叫持有凭证，实际 %d 次", won)
	}
}

func TestClaimCallGateRejectsWhileHeld(t *testing.T) {
	s := New()
	if _, ok := s.claimCallGate("ses_1", "call_1", time.Minute); !ok {
		t.Fatal("首次呼叫应取得凭证")
	}
	if got, ok := s.claimCallGate("ses_1", "call_2", time.Minute); ok {
		t.Fatalf("持有期内第二次呼叫应被拒，实际 %+v", got)
	}
	cur, _ := s.callGates.Get(callGateID("ses_1"))
	if cur.CallID != "call_1" {
		t.Fatalf("被拒的呼叫不得改动凭证，实际 %+v", cur)
	}
}

func TestReleaseCallGateAllowsNextCallImmediately(t *testing.T) {
	s := New()
	s.claimCallGate("ses_1", "call_1", time.Minute)
	s.releaseCallGate("ses_1", "call_1")

	cur, _ := s.callGates.Get(callGateID("ses_1"))
	if cur.CallID != "" {
		t.Fatalf("释放后应清空持有者，实际 %+v", cur)
	}
	if _, ok := s.claimCallGate("ses_1", "call_2", time.Minute); !ok {
		t.Fatal("释放后新呼叫应立刻可取得凭证")
	}
}

func TestReleaseCallGateDoesNotStealNewerCall(t *testing.T) {
	s := New()
	s.claimCallGate("ses_1", "call_2", time.Minute)
	// 迟到的收尾（属于 old 呼叫）不得把新呼叫的凭证放掉。
	s.releaseCallGate("ses_1", "call_old")
	cur, _ := s.callGates.Get(callGateID("ses_1"))
	if cur.CallID != "call_2" {
		t.Fatalf("迟到释放不得影响新持有者，实际 %+v", cur)
	}
}

func TestClaimCallGateTakesOverExpiredLease(t *testing.T) {
	s := New()
	s.callGates.Put(shared.CallGate{
		ID: callGateID("ses_stale"), SessionID: "ses_stale", CallID: "call_dead",
		ExpiresAt: time.Now().Add(-time.Minute).Format(time.RFC3339), CreatedAt: shared.Now(),
	})
	got, ok := s.claimCallGate("ses_stale", "call_new", time.Minute)
	if !ok || got.CallID != "call_new" {
		t.Fatalf("租约到期后应可被接管，实际 ok=%v gate=%+v", ok, got)
	}
}

func TestReclaimCallGateWhenCallNoLongerRinging(t *testing.T) {
	newAuditStub(t)
	s := New()
	s.callGates.Put(shared.CallGate{
		ID: callGateID("ses_settled"), SessionID: "ses_settled", CallID: "call_settled",
		ExpiresAt: time.Now().Add(time.Minute).Format(time.RFC3339), CreatedAt: shared.Now(),
	})
	s.calls.Put(shared.CallRecord{ID: "call_settled", SessionID: "ses_settled",
		State: "missed", CreatedAt: shared.Now()})

	s.sweep(backgroundRequest())

	cur, _ := s.callGates.Get(callGateID("ses_settled"))
	if cur.CallID != "" {
		t.Fatalf("呼叫已非振铃态，凭证应被回收，实际 %+v", cur)
	}
}

func TestReclaimCallGateWhenCallRecordMissing(t *testing.T) {
	newAuditStub(t)
	s := New()
	s.callGates.Put(shared.CallGate{
		ID: callGateID("ses_ghost"), SessionID: "ses_ghost", CallID: "call_ghost",
		ExpiresAt: time.Now().Add(time.Minute).Format(time.RFC3339), CreatedAt: shared.Now(),
	})

	s.sweep(backgroundRequest())

	cur, _ := s.callGates.Get(callGateID("ses_ghost"))
	if cur.CallID != "" {
		t.Fatalf("呼叫记录不存在的残留凭证应被回收，实际 %+v", cur)
	}
}

func TestReclaimKeepsRingingCallGate(t *testing.T) {
	newAuditStub(t)
	s := New()
	s.callGates.Put(shared.CallGate{
		ID: callGateID("ses_ring"), SessionID: "ses_ring", CallID: "call_ring",
		ExpiresAt: time.Now().Add(time.Minute).Format(time.RFC3339), CreatedAt: shared.Now(),
	})
	s.calls.Put(shared.CallRecord{ID: "call_ring", SessionID: "ses_ring",
		State: "ringing", ExpiresAt: time.Now().Add(time.Minute).Format(time.RFC3339),
		CreatedAt: shared.Now()})

	s.sweep(backgroundRequest())

	cur, _ := s.callGates.Get(callGateID("ses_ring"))
	if cur.CallID != "call_ring" {
		t.Fatalf("仍在振铃的凭证不得被回收，实际 %+v", cur)
	}
}

func TestSecondCallRejectedThenAllowedAfterSettle(t *testing.T) {
	newBillingStub(t, 200)
	newAuditStub(t)
	s := New()
	s.sessions.Put(createdSession("ses_two"))
	s.calls.Put(shared.CallRecord{
		ID: "call_two", SessionID: "ses_two", CallerID: "usr_p", CalleeID: "usr_u",
		State: "ringing", ExpiresAt: time.Now().Add(time.Minute).Format(time.RFC3339),
		CreatedAt: shared.Now(),
	})
	s.callGates.Put(shared.CallGate{
		ID: callGateID("ses_two"), SessionID: "ses_two", CallID: "call_two",
		ExpiresAt: time.Now().Add(time.Minute).Format(time.RFC3339), CreatedAt: shared.Now(),
	})

	rec, _ := doJSON(t, s.createCall, http.MethodPost, "/api/v1/sessions/ses_two/call",
		"usr_p", "provider", `{"ring_seconds":45}`, "ses_two")
	if rec.Code != http.StatusConflict {
		t.Fatalf("已有振铃呼叫时应 409，实际 %d: %s", rec.Code, rec.Body.String())
	}

	// 用户拒接 → settleCall → 凭证让出 → 主播可再次呼叫。
	rec, _ = doJSON(t, s.declineCall, http.MethodPost, "/api/v1/sessions/ses_two/call/decline",
		"usr_u", "user", `{"reason":"暂不方便"}`, "ses_two")
	if rec.Code != http.StatusOK {
		t.Fatalf("拒接应成功，实际 %d: %s", rec.Code, rec.Body.String())
	}
	gate, _ := s.callGates.Get(callGateID("ses_two"))
	if gate.CallID != "" {
		t.Fatalf("收尾后应让出凭证，实际 %+v", gate)
	}
	rec, _ = doJSON(t, s.createCall, http.MethodPost, "/api/v1/sessions/ses_two/call",
		"usr_p", "provider", `{"ring_seconds":45}`, "ses_two")
	if rec.Code != http.StatusCreated {
		t.Fatalf("凭证让出后应可再次呼叫，实际 %d: %s", rec.Code, rec.Body.String())
	}
}
