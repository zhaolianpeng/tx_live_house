package session

import (
	"net/http"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 振铃呼叫的跨实例单写者凭证（v3.0）
//
// 原实现靠 `s.flowMu` + 「遍历本会话的呼叫，发现 ringing 就拒绝」来保证
// 「一个会话同时只有一条振铃呼叫」。进程内 mutex 在多实例下无效：两个实例
// 各自读到「没有 ringing」，就会各插一条 —— 用户被呼叫两次，其中一条永远
// 没人应答，最后靠退款收尾，体验与资金都受损。
//
// 现在把这条不变量落到存储层：主键固定为 `gate:<session_id>`，用 Create 的
// 「不存在才插入」语义当互斥锁。跨实例只可能有一个创建成功；持有时长等于
// 振铃时限（租约），持有者崩溃后到期可被接管，不会永久卡住。
// ---------------------------------------------------------------------------

func callGateID(sessionID string) string { return "gate:" + sessionID }

// claimCallGate 尝试为本次呼叫取得会话级凭证。
// 返回 false 表示已有未过期的持有者（正常并发场景），或接管竞争失败。
func (s *Service) claimCallGate(sessionID, callID string, ttl time.Duration) (shared.CallGate, bool) {
	now := time.Now()
	candidate := shared.CallGate{
		ID: callGateID(sessionID), SessionID: sessionID, CallID: callID,
		ExpiresAt: now.Add(ttl).Format(time.RFC3339), CreatedAt: shared.Now(),
	}
	got, created := s.callGates.Create(candidate)
	if created {
		return got, true
	}
	// 已有凭证：只有「已释放」或「租约到期」才允许接管。
	if t, err := time.Parse(time.RFC3339, got.ExpiresAt); err == nil && now.Before(t) {
		return got, false
	}
	taken, ok, err := s.callGates.Mutate(candidate.ID, func(v *shared.CallGate) error {
		// CAS：期间可能已有别的实例接管，只有仍是我们读到的那一版才能改。
		if v.ExpiresAt != got.ExpiresAt {
			return shared.ErrBadRequest
		}
		v.CallID, v.ExpiresAt, v.CreatedAt = callID, candidate.ExpiresAt, shared.Now()
		return nil
	})
	if !ok || err != nil {
		return taken, false
	}
	return taken, true
}

// releaseCallGate 释放凭证。只清自己那一版（CallID 匹配），
// 把到期时间设为当前，使下一次呼叫能立刻接管；不删除记录，释放因此幂等。
func (s *Service) releaseCallGate(sessionID, callID string) {
	if sessionID == "" {
		return
	}
	_, _, _ = s.callGates.Mutate(callGateID(sessionID), func(v *shared.CallGate) error {
		if callID != "" && v.CallID != "" && v.CallID != callID {
			return shared.ErrBadRequest // 已被更新的呼叫接管，别动它
		}
		v.CallID, v.ExpiresAt = "", time.Now().Format(time.RFC3339)
		return nil
	})
}

// reclaimCallGates 回收「持有者早已不在振铃」的凭证。
// 覆盖两种残留：settle 成功但释放失败、呼叫记录根本没落库（占位后崩溃）。
func (s *Service) reclaimCallGates(req *http.Request) {
	for _, g := range s.callGates.List() {
		if g.CallID == "" {
			continue
		}
		if c, ok := s.calls.Get(g.CallID); ok && c.State == "ringing" {
			continue
		}
		if _, _, err := s.callGates.Mutate(g.ID, func(v *shared.CallGate) error {
			if v.CallID != g.CallID {
				return shared.ErrBadRequest
			}
			v.CallID, v.ExpiresAt = "", time.Now().Format(time.RFC3339)
			return nil
		}); err == nil {
			s.audit(req, "call-gate-reclaimer", "call_gate.reclaim", g.ID, "持有者已不在振铃")
		}
	}
}
