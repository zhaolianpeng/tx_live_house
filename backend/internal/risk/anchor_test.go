package risk

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"liveplatform/internal/notify"
	"liveplatform/internal/shared"
)

// v3.61 审计链锚定：防「整链重写」的跨服务对账。
//
// verifyAudit 只证明链内自洽——持库权限的内部人重写整条链（重算全部哈希）
// 后 verify 照样 valid。锚定把链尾 (seq, hash) 推到 notify 独立存储，
// 对账用真实 notify 服务（不是桩）：锚点推送 → match；篡改本地链 → mismatch；
// 链被截断 → mismatch；无锚点 → no_anchor 显式告知。
func newAnchorEnv(t *testing.T) (*httptest.Server, *Service) {
	t.Helper()
	notifySvc := notify.New()
	notifyMux := http.NewServeMux()
	notifySvc.Register(notifyMux)
	notifySrv := httptest.NewServer(notifyMux)
	t.Cleanup(notifySrv.Close)
	t.Setenv("SERVICE_NOTIFY_URL", notifySrv.URL)
	t.Setenv("AUDIT_ANCHOR_INTERVAL", "0") // 测试不跑定时器，手动锚定
	s := New()
	return notifySrv, s
}

func riskAdminReq(method, path string) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	r.Header.Set("X-Gateway", "1")
	r.Header.Set("X-User-ID", "usr_admin")
	r.Header.Set("X-User-Role", "admin")
	return r
}

func decodeEnv(t *testing.T, rec *httptest.ResponseRecorder) (int, map[string]any) {
	t.Helper()
	var env struct {
		Code int            `json:"code"`
		Data map[string]any `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	return rec.Code, env.Data
}

// 端到端：写链 → 手动锚定 → 对账 match → 继续写链仍 match（锚点 seq 落后于链头是常态）。
func TestAuditAnchorMatchLifecycle(t *testing.T) {
	_, s := newAnchorEnv(t)
	s.writeAudit("admin", "provider.review", "prv_1", "approve")
	s.writeAudit("admin", "user.ban", "usr_9", "spam")

	// 普通用户拒绝（锚定与对账都是管理员能力）。
	userReq := httptest.NewRequest(http.MethodPost, "/api/v1/risk/audit-anchor", nil)
	userReq.Header.Set("X-Gateway", "1")
	userReq.Header.Set("X-User-ID", "usr_u")
	userReq.Header.Set("X-User-Role", "user")
	rec := httptest.NewRecorder()
	s.anchorHandler(rec, userReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("非管理员锚定应 403，实际 %d", rec.Code)
	}
	// 无登录态对账同样 403。
	rec = httptest.NewRecorder()
	s.anchorVerify(rec, httptest.NewRequest(http.MethodGet, "/api/v1/risk/audit-anchor/verify", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("匿名对账应 403，实际 %d", rec.Code)
	}

	// 管理员手动锚定：锚点 = 链尾 seq=2。
	rec = httptest.NewRecorder()
	s.anchorHandler(rec, riskAdminReq(http.MethodPost, "/api/v1/risk/audit-anchor"))
	code, d := decodeEnv(t, rec)
	if code != http.StatusOK {
		t.Fatalf("锚定应 200，实际 %d：%v", code, d)
	}
	anchor, _ := d["anchor"].(map[string]any)
	if anchor == nil || anchor["seq"].(float64) != 2 {
		t.Fatalf("锚点应对准链尾 seq=2：%v", anchor)
	}
	// 锚定动作本身入链（谁在什么时候锚定过同样可追责）。
	if tail, _ := s.chainTail(); tail.Seq != 3 {
		t.Fatalf("锚定动作应写审计链（链尾 seq=3），实际 %d", tail.Seq)
	}

	// 继续写链后对账：锚点 seq=2 的哈希与本地一致 → match，链头已前进。
	s.writeAudit("user", "session.create", "ses_1", "minutes=15")
	rec = httptest.NewRecorder()
	s.anchorVerify(rec, riskAdminReq(http.MethodGet, "/api/v1/risk/audit-anchor/verify"))
	code, d = decodeEnv(t, rec)
	if code != http.StatusOK || d["status"] != "match" {
		t.Fatalf("锚点后新增条目应仍 match，实际 %d %v", code, d)
	}
}

// 整链重写检测：重写 seq=1 的内容并重算该条 hash（模拟持库内部人），
// verifyAudit 无法发现（重算后链内自洽），锚点对账立即 mismatch。
func TestAuditAnchorDetectsFullChainRewrite(t *testing.T) {
	_, s := newAnchorEnv(t)
	s.writeAudit("admin", "user.ban", "usr_1", "real-reason")
	s.writeAudit("admin", "provider.review", "prv_1", "approve")

	rec := httptest.NewRecorder()
	s.anchorHandler(rec, riskAdminReq(http.MethodPost, "/api/v1/risk/audit-anchor"))
	if rec.Code != http.StatusOK {
		t.Fatalf("锚定应 200")
	}

	// 模拟整链重写：改写 seq=1 并重算整条链的哈希（重算后 verifyAudit 照样 valid）。
	logs := s.audits.List()
	prev := ""
	for i := 1; i <= len(logs); i++ {
		for _, l := range logs {
			if int(l.Seq) == i {
				if l.Seq == 1 {
					l.Payload = "forged-reason"
				}
				raw := l.Actor + "|" + l.Action + "|" + l.Target + "|" + l.Payload + "|" + l.CreatedAt
				l.PrevHash = prev
				l.Hash = shared.HashChain(prev, raw)
				prev = l.Hash
				s.audits.Put(l)
			}
		}
	}
	if v := verifyChain(t, s); v["valid"] != true {
		t.Fatal("前置：重算哈希后链内 verify 应仍然通过（这正是锚定要补的洞）")
	}

	rec = httptest.NewRecorder()
	s.anchorVerify(rec, riskAdminReq(http.MethodGet, "/api/v1/risk/audit-anchor/verify"))
	code, d := decodeEnv(t, rec)
	if code != http.StatusOK || d["status"] != "mismatch" {
		t.Fatalf("整链重写应被锚点对账检出（mismatch），实际 %d %v", code, d)
	}
}

// 链被截断（锚点 seq 在本地链中不存在）同样 mismatch。
func TestAuditAnchorDetectsTruncation(t *testing.T) {
	_, s := newAnchorEnv(t)
	s.writeAudit("admin", "a1", "t1", "p1")
	s.writeAudit("admin", "a2", "t2", "p2")
	rec := httptest.NewRecorder()
	s.anchorHandler(rec, riskAdminReq(http.MethodPost, "/api/v1/risk/audit-anchor"))
	if rec.Code != http.StatusOK {
		t.Fatal("锚定失败")
	}
	// 模拟「抹掉历史」：删掉 seq=1、把 seq=2 的条目整体移除，只留锚点之后不存在的内容。
	for _, l := range s.audits.List() {
		s.audits.Delete(l.ID)
	}
	s.writeAudit("admin", "a9", "t9", "p9") // 重建一条全新的短链

	rec = httptest.NewRecorder()
	s.anchorVerify(rec, riskAdminReq(http.MethodGet, "/api/v1/risk/audit-anchor/verify"))
	code, d := decodeEnv(t, rec)
	if code != http.StatusOK || d["status"] != "mismatch" {
		t.Fatalf("链被截断/重建应对账 mismatch，实际 %d %v", code, d)
	}
}

// 冷启动（notify 无锚点）：显式 no_anchor，不算失败但如实告知。
func TestAuditAnchorNoAnchorYet(t *testing.T) {
	_, s := newAnchorEnv(t)
	s.writeAudit("admin", "a1", "t1", "p1")
	rec := httptest.NewRecorder()
	s.anchorVerify(rec, riskAdminReq(http.MethodGet, "/api/v1/risk/audit-anchor/verify"))
	code, d := decodeEnv(t, rec)
	if code != http.StatusOK || d["status"] != "no_anchor" {
		t.Fatalf("无锚点应 no_anchor，实际 %d %v", code, d)
	}
	// 空链锚定：明确失败（无可锚定链尾），不伪造空锚点。
	rec = httptest.NewRecorder()
	empty := New()
	empty.anchorHandler(rec, riskAdminReq(http.MethodPost, "/api/v1/risk/audit-anchor"))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("空链锚定应 502 明确失败，实际 %d", rec.Code)
	}
}
