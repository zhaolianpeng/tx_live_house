package billing

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// v3.28 差异处置台账。对账负责「发现」，台账负责「留痕」：
//   · 同一条差异永远命中同一条台账（确定性主键 kind|code|ref）；
//   · 处置必须署名 + 写明依据，空结论不是处置；
//   · resolved 后复发自动重开，上次结论不丢；
//   · 差异消失自动收口为 resolved_stale——消失 ≠ 有人签字。
//
// 同时固定一条立场：GET /internal/reconcile 必须纯读，写台账只能走 POST。

func findingsSetup(t *testing.T, jobs []shared.MoneyJob) (*Service, *http.ServeMux) {
	t.Helper()
	stubEnv(t, stubSessionMoneyJobs(t, jobs).URL)
	t.Setenv("PAY_SECRET", "pay-test-secret")
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	return s, mux
}

func deadAndStaleJobs() []shared.MoneyJob {
	return []shared.MoneyJob{
		{ID: "mj_dead_x", Kind: "refund", OrderID: "ord_x", State: "dead",
			Attempts: 3, LastError: "billing 5xx", CreatedAt: shared.Now(), NextAt: shared.Now()},
		{ID: "mj_stale_y", Kind: "settle", OrderID: "ord_y", AmountFen: 3000, State: "pending",
			Attempts: 1, CreatedAt: time.Now().Add(-20 * time.Minute).Format(time.RFC3339), NextAt: shared.Now()},
	}
}

func findingsByRef(t *testing.T, s *Service, ref string) shared.ReconcileFinding {
	t.Helper()
	for _, f := range s.findings.List() {
		if f.Ref == ref {
			return f
		}
	}
	t.Fatalf("台账里找不到 ref=%s", ref)
	return shared.ReconcileFinding{}
}

// GET 对账必须纯读（查看不该写库）；POST 才同步台账。
func TestReconcileGetIsReadOnlyButSyncCreatesFindings(t *testing.T) {
	s, mux := findingsSetup(t, deadAndStaleJobs())
	internal := internalHdr()

	call(t, mux, http.MethodGet, "/internal/reconcile", "", internal)
	if s.findings.Count() != 0 {
		t.Fatalf("GET 对账不应写台账（纯读立场）: %d 条", s.findings.Count())
	}

	code, out := call(t, mux, http.MethodPost, "/internal/reconcile", `{}`, internal)
	if code != http.StatusOK {
		t.Fatalf("同步失败 %d", code)
	}
	syncStats, _ := out["sync"].(map[string]any)
	if syncStats == nil || int(syncStats["created"].(float64)) != 2 {
		t.Fatalf("应新建 2 条台账（1 issue + 1 advisory）: %+v", out["sync"])
	}
	if s.findings.Count() != 2 {
		t.Fatalf("台账应有 2 条，实际 %d", s.findings.Count())
	}

	dead := findingsByRef(t, s, "mj_dead_x")
	if dead.Kind != "issue" || dead.State != "open" || dead.Code != "money_job_dead" {
		t.Fatalf("死信台账条目不正确: %+v", dead)
	}
	stale := findingsByRef(t, s, "mj_stale_y")
	if stale.Kind != "advisory" || stale.State != "open" || stale.Code != "money_job_backlog" {
		t.Fatalf("滞留台账条目不正确: %+v", stale)
	}
}

// 幂等：重复同步不产生第二条；resolved 后复发自动重开且上次结论不丢。
func TestFindingsSyncIsIdempotentAndReopens(t *testing.T) {
	s, mux := findingsSetup(t, deadAndStaleJobs())
	internal := internalHdr()

	call(t, mux, http.MethodPost, "/internal/reconcile", `{}`, internal)
	code, out2 := call(t, mux, http.MethodPost, "/internal/reconcile", `{}`, internal)
	if code != http.StatusOK {
		t.Fatalf("二次同步失败 %d", code)
	}
	stats := out2["sync"].(map[string]any)
	if int(stats["created"].(float64)) != 0 || int(stats["updated"].(float64)) != 2 {
		t.Fatalf("重复同步应只累加 seen_count: %+v", stats)
	}
	if s.findings.Count() != 2 {
		t.Fatalf("重复同步不应新增台账条目: %d", s.findings.Count())
	}
	dead := findingsByRef(t, s, "mj_dead_x")
	if dead.SeenCount != 2 {
		t.Fatalf("seen_count 应为 2: %+v", dead)
	}

	// 人工处置后复发：重开、计数 +1、上次结论进描述。
	fid := dead.ID
	code, _ = call(t, mux, http.MethodPost, "/internal/findings/"+fid+"/resolve",
		`{"note":"已重放任务并冲正（冲正单 rz_001）","by":" ops_zhang "}`, internal)
	if code != http.StatusOK {
		t.Fatalf("处置失败 %d", code)
	}
	if f, _ := s.findings.Get(fid); f.State != "resolved" || f.ResolvedBy != "ops_zhang" {
		t.Fatalf("处置留痕不正确: %+v", f)
	}
	// 署名要去空白：签字栏里塞空格是钻空子。
	_, out3 := call(t, mux, http.MethodPost, "/internal/reconcile", `{}`, internal)
	if int(out3["sync"].(map[string]any)["reopened"].(float64)) != 1 {
		t.Fatalf("复发应重开: %+v", out3["sync"])
	}
	f, _ := s.findings.Get(fid)
	if f.State != "open" || f.ReopenCount != 1 || !strings.Contains(f.Detail, "冲正单 rz_001") {
		t.Fatalf("复发重开丢失上次结论: %+v", f)
	}
}

// 处置的门禁：不署名、不写依据一律拒绝；重复关闭 409。
func TestFindingResolveRequiresNoteAndSignature(t *testing.T) {
	s, mux := findingsSetup(t, deadAndStaleJobs())
	internal := internalHdr()
	call(t, mux, http.MethodPost, "/internal/reconcile", `{}`, internal)
	fid := findingsByRef(t, s, "mj_dead_x").ID

	code, _ := call(t, mux, http.MethodPost, "/internal/findings/"+fid+"/resolve", `{"by":"ops"}`, internal)
	if code != http.StatusBadRequest {
		t.Fatalf("无依据应 400，got %d", code)
	}
	code, _ = call(t, mux, http.MethodPost, "/internal/findings/"+fid+"/resolve", `{"note":"核过账了"}`, internal)
	if code != http.StatusBadRequest {
		t.Fatalf("无署名应 400（「核过账了」不是结论），got %d", code)
	}
	code, _ = call(t, mux, http.MethodPost, "/internal/findings/"+fid+"/resolve",
		`{"note":"冲正单 rz_001，任务已重放","by":"ops_zhang"}`, internal)
	if code != http.StatusOK {
		t.Fatalf("合法处置失败 %d", code)
	}
	code, _ = call(t, mux, http.MethodPost, "/internal/findings/"+fid+"/resolve",
		`{"note":"再关一次","by":"ops_li"}`, internal)
	if code != http.StatusConflict {
		t.Fatalf("重复关闭应 409（覆盖历史不可行），got %d", code)
	}
}

// 差异消失 → 自动收口 resolved_stale（区别于人工 resolved，消失 ≠ 有人签字）。
func TestFindingsAutoCloseWhenIssueDisappears(t *testing.T) {
	s, mux := findingsSetup(t, deadAndStaleJobs())
	internal := internalHdr()
	call(t, mux, http.MethodPost, "/internal/reconcile", `{}`, internal)
	if s.findings.Count() != 2 {
		t.Fatalf("前置台账缺失")
	}

	// 换成空队列的 session：死信被人工重放掉了，滞留任务投递成功。
	stubEnv(t, stubSessionMoneyJobs(t, nil).URL)
	_, out := call(t, mux, http.MethodPost, "/internal/reconcile", `{}`, internal)
	stats := out["sync"].(map[string]any)
	if int(stats["resolved"].(float64)) != 2 {
		t.Fatalf("消失的差异应自动收口: %+v", stats)
	}
	for _, f := range s.findings.List() {
		if f.State != "resolved_stale" {
			t.Fatalf("自动收口状态不正确: %+v", f)
		}
	}
}

// 台账是全量差异视图，公网可达等于把资金问题清单暴露出去。
func TestFindingsRejectNonInternalCaller(t *testing.T) {
	_, mux := findingsSetup(t, deadAndStaleJobs())
	admin := map[string]string{"X-Gateway": "1", "X-User-ID": "usr_x", "X-User-Role": "admin"}
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPost, "/internal/reconcile", `{}`},
		{http.MethodGet, "/internal/findings", ""},
		{http.MethodPost, "/internal/findings/fd_x/resolve", `{"note":"n","by":"b"}`},
	} {
		code, _ := call(t, mux, c.method, c.path, c.body, admin)
		if code != http.StatusForbidden {
			t.Fatalf("%s %s 非内网应 403，实际 %d", c.method, c.path, code)
		}
	}
}
