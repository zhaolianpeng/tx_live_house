package safety

import (
	"net/http"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 危机干预（v2 情感垂类）
//
// 与违规处置的方向完全相反：命中自伤 / 自杀风险表达时，
//   - 消息照常投递（求助表达必须送达，不能因「命中规则」拦截）；
//   - 生成 Source=crisis 的高优先级工单，交人工介入；
//   - 不触发 enforce（绝不自动断流），由人工判断是否需要联系紧急服务；
//   - 风控只做标记升级，不做封禁。
// ---------------------------------------------------------------------------

// crisisIntake 只供 session-svc 内部调用，为危机消息建立人工介入工单。
func (s *Service) crisisIntake(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内部服务可调用")
		return
	}
	var in struct {
		SessionID string `json:"session_id"`
		UserID    string `json:"user_id"`
		Reason    string `json:"reason"`
		Digest    string `json:"evidence_sha256"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if in.SessionID == "" || in.Reason == "" {
		shared.Fail(w, r, http.StatusBadRequest, "缺少会话与命中原因")
		return
	}
	if in.Digest == "" {
		in.Digest = shared.HashChain("", in.SessionID+in.Reason+shared.Now())
	}
	c := shared.SafetyCase{
		ID: shared.NewID("cas"), SessionID: in.SessionID, Source: "crisis",
		Category: "危机干预", Severity: "high", Detail: "危机关键词命中：" + in.Reason + "（原文仅存哈希摘要）",
		Decision: "pending", EvidenceHash: in.Digest, ReporterID: in.UserID, CreatedAt: shared.Now(),
	}
	s.cases.Put(c)
	s.addEvidence(c.ID, in.SessionID, in.Digest, "crisis-intake")
	// 风控标记：升级人工关注，但不封禁 —— 危机中的用户需要的是帮助而非隔离。
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": "safety-svc", "action": "safety.crisis.intake", "target": in.SessionID,
		"payload": "crisis/" + c.ID,
	}, nil)
	shared.Created(w, r, map[string]any{"case": c, "intervention": true, "terminated": false})
}
