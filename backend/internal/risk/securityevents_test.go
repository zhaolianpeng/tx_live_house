package risk

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.51 账号安全活动时间线（数据主体透明权）。
//
// 钉住四件事：
//  1. **白名单**——只有安全相关动作出现在时间线里，业务事件与内部事件
//     （insider.alert、insider.anomaly 这类风控管道噪音）不可见；
//  2. **主体过滤**——actor 或 target 是本人才可见；管理员动作
//     （admin.mfa.disable）按 target 口径可见——本人应该知道谁动过
//     自己的第二因子；管理员自己的其他动作不会因为「他是 actor」漏进来；
//  3. **脱敏**——哈希字段（prev_hash / hash）与链序号不透传；
//  4. **排序与上限**——最新在前；limit 夹紧到白名单上限。
// ---------------------------------------------------------------------------

func postSecurityAudit(t *testing.T, s *Service, actor, action, target, payload string) {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/internal/audit",
		strings.NewReader(`{"actor":"`+actor+`","action":"`+action+`","target":"`+target+`","payload":"`+payload+`"}`))
	req.Header.Set("X-Internal-Token", shared.InternalToken())
	s.appendAudit(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("写审计应 201，实际 %d %s", rec.Code, rec.Body.String())
	}
}

func listMineEvents(t *testing.T, s *Service, uid, query string) (int, []map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	path := "/api/v1/risk/audit/mine"
	if query != "" {
		path += "?" + query
	}
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("X-Gateway", "1")
	req.Header.Set("X-User-ID", uid)
	req.Header.Set("X-User-Role", "user")
	s.listMySecurityEvents(rec, req)
	if rec.Code != 200 {
		return rec.Code, nil
	}
	data := decodeEnvelope(t, rec)
	items, _ := data["items"].([]any)
	out := make([]map[string]any, 0, len(items))
	for _, it := range items {
		out = append(out, it.(map[string]any))
	}
	return rec.Code, out
}

func TestSecurityEventsWhitelistAndScope(t *testing.T) {
	s := New()
	const uid = "usr_me"
	// 本人安全事件：口令变更、管理员停用 MFA（做在我身上的）、设备吊销（我做的）。
	postSecurityAudit(t, s, uid, "auth.password.change", uid, "scheme=argon2id")
	postSecurityAudit(t, s, "usr_admin", "admin.mfa.disable", uid, "reason=身份核实")
	postSecurityAudit(t, s, uid, "auth.session.revoke", "sid_1", "Windows 10 192.168.0.0/16")
	// 不应出现的：本人业务事件、他人事件、内部事件、非白名单动作。
	postSecurityAudit(t, s, uid, "session.create", "ses_1", "minutes=15")
	postSecurityAudit(t, s, "usr_other", "auth.password.change", "usr_other", "scheme=argon2id")
	postSecurityAudit(t, s, "risk-svc", "insider.alert", uid, "evidence.access=10")
	postSecurityAudit(t, s, "auth", "auth.login.locked", "lg_1", "fails=5")

	code, items := listMineEvents(t, s, uid, "")
	if code != 200 || len(items) != 3 {
		t.Fatalf("应只见 3 条本人安全事件，实际 %d 条：%v", len(items), items)
	}
	got := map[string]bool{}
	for _, it := range items {
		got[it["action"].(string)] = true
		if it["prev_hash"] != nil || it["hash"] != nil || it["seq"] != nil {
			t.Fatalf("哈希与链序号不应透传：%v", it)
		}
		if it["payload"] == nil || it["created_at"] == nil || it["id"] == nil {
			t.Fatalf("事件应带 id/action/payload/created_at：%v", it)
		}
	}
	if !got["auth.password.change"] || !got["admin.mfa.disable"] || !got["auth.session.revoke"] {
		t.Fatalf("白名单三条应齐全：%v", got)
	}
	// 最新在前（session.revoke 最后写入，应排最前）。
	if items[0]["action"] != "auth.session.revoke" {
		t.Fatalf("应按链序倒序（最新在前），实际首条 %v", items[0]["action"])
	}
}

func TestSecurityEventsAdminActionOnlyByTarget(t *testing.T) {
	s := New()
	postSecurityAudit(t, s, "usr_admin", "admin.mfa.disable", "usr_victim", "reason=x")
	postSecurityAudit(t, s, "usr_admin", "auth.session.revoke", "sid_2", "self revoke")

	// 管理员动作按 target 口径：只有当事人可见；管理员本人看不到别人的记录，
	// 自己执行的 admin.mfa.disable 也不会出现在自己的时间线里。
	code, items := listMineEvents(t, s, "usr_admin", "")
	if code != 200 || len(items) != 1 || items[0]["action"] != "auth.session.revoke" {
		t.Fatalf("管理员应只见自己的吊销动作，实际 %d 条：%v", len(items), items)
	}
	code, items = listMineEvents(t, s, "usr_victim", "")
	if code != 200 || len(items) != 1 || items[0]["action"] != "admin.mfa.disable" {
		t.Fatalf("当事人应见到管理员停用 MFA 记录，实际 %d 条：%v", len(items), items)
	}
}

func TestSecurityEventsAuthAndLimit(t *testing.T) {
	s := New()
	// 未登录不可见——透明权属于数据主体本人，不属于匿名访问者。
	rec := httptest.NewRecorder()
	s.listMySecurityEvents(rec, httptest.NewRequest(http.MethodGet, "/api/v1/risk/audit/mine", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("未登录应 401，实际 %d", rec.Code)
	}

	for i := 0; i < 8; i++ {
		postSecurityAudit(t, s, "usr_u", "auth.token.revoke", "usr_u", "batch")
	}
	code, items := listMineEvents(t, s, "usr_u", "limit=5")
	if code != 200 || len(items) != 5 {
		t.Fatalf("limit=5 应只回 5 条，实际 %d", len(items))
	}
	// limit 超上限夹紧（存量不足时以存量为准）；非法 limit 回默认值而非报错。
	code, items = listMineEvents(t, s, "usr_u", "limit=99999")
	if code != 200 || len(items) != 8 {
		t.Fatalf("limit 超上限应夹紧且不超存量，实际 %d", len(items))
	}
	code, items = listMineEvents(t, s, "usr_u", "limit=abc")
	if code != 200 || len(items) != 8 {
		t.Fatalf("非法 limit 应回默认（存量 8 条全见），实际 %d 条 code=%d", len(items), code)
	}
}
