package risk

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

// v3.71：风控评估只接受服务间调用。此前任何登录用户都能对任意 user_id 触发
// 评估并写入风控事件——既能替别人占满 10 分钟频次额度，也能往别人的风险档案
// 里塞伪造事件。真实调用方是 session-svc（建会话 / 下单时带内部令牌）。
func TestEvaluateInternalOnly(t *testing.T) {
	s := New()
	body := `{"user_id":"usr_victim","scene":"session.create","amount_fen":100}`

	for name, r := range map[string]*http.Request{
		"匿名":   httptest.NewRequest(http.MethodPost, "/api/v1/risk/evaluate", strings.NewReader(body)),
		"普通用户": riskUserReq("usr_attacker", "user", body),
		"管理员":  riskAdminReqWithBody(body),
	} {
		rec := httptest.NewRecorder()
		s.evaluate(rec, r)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "仅限服务间调用") {
			t.Fatalf("%s调用评估应被闸门拒绝，实际 %d %s", name, rec.Code, rec.Body.String())
		}
	}
	if n := s.events.Count(); n != 0 {
		t.Fatalf("被拒绝的评估不得写入风控事件，实际写入 %d 条", n)
	}

	r := httptest.NewRequest(http.MethodPost, "/api/v1/risk/evaluate", strings.NewReader(body))
	r.Header.Set("X-Internal-Token", shared.InternalToken())
	rec := httptest.NewRecorder()
	s.evaluate(rec, r)
	if strings.Contains(rec.Body.String(), "仅限服务间调用") {
		t.Fatalf("服务间调用不应被闸门拒绝：%d %s", rec.Code, rec.Body.String())
	}
	if n := s.events.Count(); n != 1 {
		t.Fatalf("服务间评估应写入一条风控事件，实际 %d 条", n)
	}
}

// 规则表种子与判定默认值必须取自 shared 的唯一来源：种子与回退值不一致时，
// 「规则被停用」会让上限悄悄变成另一个数字。
func TestSeededRulesMatchSharedLimits(t *testing.T) {
	s := New()
	seen := map[string]int64{}
	for _, r := range s.rules.List() {
		seen[r.ID] = int64(r.Threshold)
	}
	if seen["rule_frequency"] != shared.DefaultFrequencyLimit || defFrequencyLimit != shared.DefaultFrequencyLimit {
		t.Fatalf("频次上限的种子与默认值应一致：%d / %d / %d", seen["rule_frequency"], defFrequencyLimit, shared.DefaultFrequencyLimit)
	}
	if seen["rule_single_amount"] != shared.MaxSingleSpendFen || defSingleAmountFen != shared.MaxSingleSpendFen {
		t.Fatalf("单笔上限的种子与默认值应一致：%d / %d / %d", seen["rule_single_amount"], defSingleAmountFen, shared.MaxSingleSpendFen)
	}
}

func riskUserReq(uid, role, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/api/v1/risk/evaluate", strings.NewReader(body))
	r.Header.Set("X-Gateway", "1")
	r.Header.Set("X-User-ID", uid)
	r.Header.Set("X-User-Role", role)
	return r
}

func riskAdminReqWithBody(body string) *http.Request {
	r := riskUserReq("usr_admin", "admin", body)
	r.Header.Set("X-Internal-Token", "not-the-token")
	return r
}

// 审计链校验结论与锚定对账只对管理端有意义：普通用户能读到「审计是否被改过」
// 本身就是一条信息泄露。
func TestAuditVerifyAndAnchorAdminOnly(t *testing.T) {
	s := New()
	for path, h := range map[string]func(http.ResponseWriter, *http.Request){
		"/api/v1/risk/audit-verify":        s.verifyAudit,
		"/api/v1/risk/audit-anchor/verify": s.anchorVerify,
		"/api/v1/risk/audit-anchor":        s.anchorHandler,
		"/api/v1/risk/insider":             s.listInsider,
		"/api/v1/risk/moderation/shadow":   s.moderationShadow,
		"/api/v1/risk/audit-log":           s.listAudit,
		"/api/v1/risk/rules":               s.listRules,
		"/api/v1/risk/events":              s.listEvents,
		"/api/v1/risk/blacklist":           s.listBlacklist,
	} {
		rec := httptest.NewRecorder()
		h(rec, riskUserReq("usr_plain", "user", ""))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s 普通用户应 403，实际 %d %s", path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "user.ban") {
			t.Fatalf("%s 的拒绝响应泄露了审计内容：%s", path, rec.Body.String())
		}
		// 带内部令牌的服务间调用（admin-svc 聚合）应通过闸门。
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("X-Internal-Token", shared.InternalToken())
		rec = httptest.NewRecorder()
		h(rec, r)
		if rec.Code == http.StatusForbidden {
			t.Fatalf("%s 服务间调用不应被管理端闸门拒绝：%s", path, rec.Body.String())
		}
	}
}
