package safety

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.48 证据调阅的权限隔离与调阅审计。
//
// v1.4 建证据链时防的是「证据被改」（哈希链 + WORM 保留期），却把
// 「证据被看」留成了敞口：listEvidence 不验身份、不留痕、一次倒出全量。
// 本组测试钉住三道闸门与两个收口：
//  1. 身份闸门：匿名与普通用户一律 403（证据是工单里最敏感的内容）；
//  2. 范围闸门：必须指定 case_id，全量倒出被拒绝（最小化原则）；
//  3. 理由闸门：无理由或理由不足 8 字被拒——「看得有据」随审计入链；
//  4. 调阅留痕：每次成功调阅恰写一条 evidence.access 审计，失败尝试不留；
//  5. 工单列表默认收窄：非管理员不传 scope 参数也只能看到自己发起的举报
//     （旧写法「默认全量、scope=mine 才收窄」在鉴权疏漏时等于全量泄露）。
// ---------------------------------------------------------------------------

// syncBuf 收集 stub 收到的审计载荷，供断言调阅留痕。
type syncBuf struct {
	mu    sync.Mutex
	audit []string
}

func (b *syncBuf) add(s string) {
	b.mu.Lock()
	b.audit = append(b.audit, s)
	b.mu.Unlock()
}

func (b *syncBuf) countAction(action string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, s := range b.audit {
		if strings.Contains(s, `"action":"`+action+`"`) {
			n++
		}
	}
	return n
}

func newEvidenceStub(t *testing.T) *syncBuf {
	t.Helper()
	buf := &syncBuf{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok := func(data any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "message": "ok", "data": data})
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/internal/sessions/"):
			ok(map[string]any{"id": "x", "user_id": "usr_u", "provider_user_id": "usr_p", "state": "terminated"})
		case r.URL.Path == "/internal/users/admins":
			ok(map[string]any{"items": []map[string]any{{"id": "usr_admin"}}})
		case r.URL.Path == "/internal/notifications":
			ok(map[string]any{"id": "ntf_x"})
		case r.URL.Path == "/internal/audit":
			raw, _ := io.ReadAll(r.Body)
			buf.add(string(raw))
			ok(map[string]any{"ok": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	st := httptest.NewServer(handler)
	t.Cleanup(st.Close)
	for _, name := range []string{"session", "user", "notify", "risk"} {
		t.Setenv("SERVICE_"+strings.ToUpper(name)+"_URL", st.URL)
	}
	return buf
}

func callEvidence(t *testing.T, s *Service, uid, role, query string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/safety/evidence?"+query, nil)
	if uid != "" {
		req.Header.Set("X-Gateway", "1")
		req.Header.Set("X-User-ID", uid)
		req.Header.Set("X-User-Role", role)
	}
	rec := httptest.NewRecorder()
	s.listEvidence(rec, req)
	var env struct {
		Code    int            `json:"code"`
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&env)
	if env.Data == nil {
		env.Data = map[string]any{}
	}
	return rec.Code, map[string]any{"code": env.Code, "message": env.Message, "data": env.Data}
}

func TestEvidenceAccessGate(t *testing.T) {
	newEvidenceStub(t)
	s := New()
	c := shared.SafetyCase{ID: "cas_e1", SessionID: "ses_e1", Category: "辱骂攻击",
		Source: "report", ReporterID: "usr_reporter", Decision: "pending", CreatedAt: shared.Now()}
	s.cases.Put(c)
	s.addEvidence(c.ID, c.SessionID, "digest1", "user-report")
	s.addEvidence(c.ID, c.SessionID, "digest2", "user-report")
	// 另一案的证据：范围闸门不得把它带出来。
	s.cases.Put(shared.SafetyCase{ID: "cas_e2", SessionID: "ses_e2", Category: "辱骂攻击",
		Source: "machine", Decision: "pending", CreatedAt: shared.Now()})
	s.addEvidence("cas_e2", "ses_e2", "digest3", "machine-callback")

	// ① 匿名：403。
	if code, _ := callEvidence(t, s, "", "", ""); code != http.StatusForbidden {
		t.Fatalf("匿名调阅证据应 403，实际 %d", code)
	}
	// ② 普通用户：403（举报人也不能直接翻证据库——证据由管理员调阅）。
	if code, _ := callEvidence(t, s, "usr_reporter", "user", "case_id=cas_e1&reason=我是当事人想看看"); code != http.StatusForbidden {
		t.Fatalf("普通用户调阅证据应 403，实际 %d", code)
	}
	// ③ 全量倒出：400（不指定 case_id 不给证据）。
	if code, _ := callEvidence(t, s, "usr_admin", "admin", ""); code != http.StatusBadRequest {
		t.Fatalf("全量调阅应 400，实际 %d", code)
	}
	// ④ 无理由 / 理由不足：400。
	if code, _ := callEvidence(t, s, "usr_admin", "admin", "case_id=cas_e1"); code != http.StatusBadRequest {
		t.Fatalf("无理由调阅应 400，实际 %d", code)
	}
	if code, _ := callEvidence(t, s, "usr_admin", "admin", "case_id=cas_e1&reason=看看"); code != http.StatusBadRequest {
		t.Fatalf("理由不足 8 字应 400，实际 %d", code)
	}
	// ⑤ 工单不存在：404。
	if code, _ := callEvidence(t, s, "usr_admin", "admin", "case_id=cas_ghost&reason=核对不存在的工单"); code != http.StatusNotFound {
		t.Fatalf("工单不存在应 404，实际 %d", code)
	}

	// ⑥ 合法调阅：只含该案证据，理由回显。
	code, out := callEvidence(t, s, "usr_admin", "admin", "case_id=cas_e1&reason=复核该工单的申诉需核对凭据")
	if code != 200 {
		t.Fatalf("合法调阅应 200，实际 %d（%v）", code, out["message"])
	}
	items, _ := out["data"].(map[string]any)["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("应只返回该案 2 条证据，实际 %d", len(items))
	}
	if out["data"].(map[string]any)["reason"] == "" {
		t.Fatal("响应应回显调阅理由")
	}
}

func TestEvidenceAuditWritten(t *testing.T) {
	buf := newEvidenceStub(t)
	s := New()
	c := shared.SafetyCase{ID: "cas_a1", SessionID: "ses_a1", Category: "辱骂攻击",
		Source: "report", ReporterID: "usr_r", Decision: "pending", CreatedAt: shared.Now()}
	s.cases.Put(c)
	s.addEvidence(c.ID, c.SessionID, "d1", "user-report")

	if code, _ := callEvidence(t, s, "usr_admin", "admin", "case_id=cas_a1&reason=复核申诉需要核对举报凭据"); code != 200 {
		t.Fatalf("合法调阅应 200，实际 %d", code)
	}
	if n := buf.countAction("evidence.access"); n != 1 {
		t.Fatalf("每次成功调阅应恰写 1 条 evidence.access 审计，实际 %d", n)
	}
	// 失败尝试（无理由）不得写审计——只记成功的调阅行为。
	_, _ = callEvidence(t, s, "usr_admin", "admin", "case_id=cas_a1")
	if n := buf.countAction("evidence.access"); n != 1 {
		t.Fatalf("失败尝试不应写调阅审计，实际 %d", n)
	}
}

func TestCasesDefaultScopeIsMine(t *testing.T) {
	s := New()
	s.cases.Put(shared.SafetyCase{ID: "cas_m1", SessionID: "s1", ReporterID: "usr_me",
		Category: "辱骂攻击", Decision: "pending", CreatedAt: shared.Now()})
	s.cases.Put(shared.SafetyCase{ID: "cas_o1", SessionID: "s2", ReporterID: "usr_other",
		Category: "辱骂攻击", Decision: "pending", CreatedAt: shared.Now()})

	// 非管理员不带 scope 参数：默认只能看自己的举报（旧默认全量是泄露敞口）。
	req := httptest.NewRequest(http.MethodGet, "/api/v1/safety/cases", nil)
	req.Header.Set("X-Gateway", "1")
	req.Header.Set("X-User-ID", "usr_me")
	req.Header.Set("X-User-Role", "user")
	rec := httptest.NewRecorder()
	s.listCases(rec, req)
	var env struct {
		Data struct {
			Items []shared.SafetyCase `json:"items"`
		} `json:"data"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&env)
	if len(env.Data.Items) != 1 || env.Data.Items[0].ID != "cas_m1" {
		t.Fatalf("非管理员默认只能看自己的举报，实际 %v", env.Data.Items)
	}

	// 管理员仍默认全量。
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/safety/cases", nil)
	req2.Header.Set("X-Gateway", "1")
	req2.Header.Set("X-User-ID", "usr_admin")
	req2.Header.Set("X-User-Role", "admin")
	rec2 := httptest.NewRecorder()
	s.listCases(rec2, req2)
	var env2 struct {
		Data struct {
			Total int `json:"total"`
		} `json:"data"`
	}
	_ = json.NewDecoder(rec2.Body).Decode(&env2)
	if env2.Data.Total != 2 {
		t.Fatalf("管理员应默认可见全部工单，实际 %d", env2.Data.Total)
	}
}
