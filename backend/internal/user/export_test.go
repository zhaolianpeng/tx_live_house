package user

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// v2.7：个人数据导出。
// 全部下游都用 httptest 桩掉，测试不依赖本机是否跑着 9 个服务。

// stubDownstream 模拟各域服务，并记录收到的身份头 —— 「导出恒以本人视角聚合」
// 这件事只能靠在桩里检查 X-User-ID / X-User-Role 来证明。
type stubDownstream struct {
	srv        *httptest.Server
	mu         sync.Mutex
	roles      []string
	uids       []string
	paths      []string
	internal   []string
	bodies     []string
	billsFail  atomic.Bool
	sawLedger  []string
	lastTicket string
	pushed     []string
}

func newStub(t *testing.T) *stubDownstream {
	t.Helper()
	st := &stubDownstream{}
	st.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// v3.13：同时记下请求体——「审计写的是哪条 action、通知标题是什么」
		// 只能靠桩里的原文断言，只看路径分不清 auth.login.new_net 与 auth.mfa.pass。
		raw, _ := io.ReadAll(r.Body)
		st.mu.Lock()
		st.roles = append(st.roles, r.Header.Get("X-User-Role"))
		st.uids = append(st.uids, r.Header.Get("X-User-ID"))
		st.paths = append(st.paths, r.URL.Path)
		st.internal = append(st.internal, r.Header.Get("X-Internal-Token"))
		st.bodies = append(st.bodies, string(raw))
		st.mu.Unlock()

		ok := func(data any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "message": "ok", "data": data})
		}
		uid := r.Header.Get("X-User-ID")
		switch r.URL.Path {
		case "/api/v1/bills":
			if st.billsFail.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 500, "message": "billing down"})
				return
			}
			ok(map[string]any{
				"orders": []map[string]any{
					{"id": "ord_mine", "user_id": uid, "amount_fen": 300, "state": "settled"},
				},
				// 复式流水是全量结构：其中一条属于别人的订单，导出必须裁掉。
				"ledger": []map[string]any{
					{"id": "ldg_mine", "order_id": "ord_mine", "amount_fen": 300, "direction": "settle"},
					{"id": "ldg_other", "order_id": "ord_other_user", "amount_fen": 999, "direction": "settle"},
				},
			})
		case "/api/v1/sessions":
			ok(map[string]any{"items": []map[string]any{{"id": "ses_1", "user_id": uid}}})
		case "/api/v1/reviews/mine":
			ok(map[string]any{"items": []map[string]any{{"id": "rev_1", "user_id": uid, "rating": 5}}})
		case "/api/v1/bookings":
			ok(map[string]any{"items": []map[string]any{{"id": "bkg_1", "user_id": uid}}})
		case "/api/v1/favorites":
			ok(map[string]any{"items": []map[string]any{}})
		case "/api/v1/appeals":
			ok(map[string]any{"items": []map[string]any{{"id": "apl_1", "user_id": uid}}})
		case "/internal/audit":
			ok(map[string]any{"ok": true})
		case "/internal/notifications":
			// v3.55：GET（导出聚合按 uid 拉取本人通知域）与 POST（站内信推送）
			// 同路径不同方法，分开响应。
			if r.Method == http.MethodGet {
				ok(map[string]any{"items": []map[string]any{
					{"id": "ntf_1", "user_id": uid, "title": "测试通知", "read": false},
				}, "total": 1})
				return
			}
			ok(map[string]any{"id": "ntf_1", "user_id": uid})
		case "/internal/messages":
			// v3.56：本人参与会话的消息（blocked 对端脱敏由 session 侧同源口径处理）。
			ok(map[string]any{"items": []map[string]any{
				{"id": "msg_1", "session_id": "ses_1", "from_user_id": uid,
					"content": "你好，我们开始吧", "state": "approved"},
				{"id": "msg_2", "session_id": "ses_1", "from_user_id": "usr_peer",
					"content": "[消息已被内容安全策略拦截]", "state": "blocked"},
			}, "total": 2})
		case "/internal/auth/token-version", "/internal/auth/session-revoked":
			// v3.10/v3.14：user-svc 在吊销后把新版本 / 被踢的 sid 推给网关；
			// 记录推来的内容才能断言即时生效。
			st.mu.Lock()
			st.pushed = append(st.pushed, r.URL.Path)
			st.mu.Unlock()
			ok(map[string]any{"user_id": "usr_x", "ver": 1})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(st.srv.Close)
	for _, name := range []string{"billing", "session", "provider", "safety", "risk", "gateway", "notify"} {
		t.Setenv("SERVICE_"+strings.ToUpper(name)+"_URL", st.srv.URL)
	}
	return st
}

func newTestServer(t *testing.T) (*httptest.Server, *stubDownstream) {
	t.Helper()
	st := newStub(t)
	// v3.3：种子账号要用 argon2id 算三遍密码，默认 64MiB/3 轮在 -race 下会把
	// 每个用例拖到秒级；测试只关心行为，参数压到最小即可（生产默认值由 shared 包覆盖）。
	t.Setenv("PASSWORD_ARGON2_MEMORY", "8192")
	t.Setenv("PASSWORD_ARGON2_ITERATIONS", "1")
	t.Setenv("PASSWORD_ARGON2_PARALLELISM", "1")
	svc := New()
	mux := http.NewServeMux()
	svc.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, st
}

// call 直接打 user-svc，用 Gateway 身份头模拟网关注入（外部请求无法伪造这组头）。
func call(t *testing.T, srv *httptest.Server, method, path, uid, role string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if uid != "" {
		req.Header.Set("X-Gateway", "1")
		req.Header.Set("X-User-ID", uid)
		req.Header.Set("X-User-Role", role)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer resp.Body.Close()
	var env struct {
		Code    int            `json:"code"`
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&env)
	return resp.StatusCode, map[string]any{"code": env.Code, "message": env.Message, "data": env.Data}
}

func dataOf(res map[string]any) map[string]any {
	d, _ := res["data"].(map[string]any)
	if d == nil {
		return map[string]any{}
	}
	return d
}

func TestExportFlowEndToEnd(t *testing.T) {
	srv, st := newTestServer(t)

	code, res := call(t, srv, http.MethodPost, "/api/v1/account/export", "usr_demo", "user")
	if code != http.StatusCreated {
		t.Fatalf("申领应返回 201，实际 %d：%v", code, res["message"])
	}
	issued := dataOf(res)
	token, _ := issued["token"].(string)
	if token == "" || strings.Count(token, ".") != 2 {
		t.Fatalf("应返回三段式凭据，实际 %q", token)
	}
	if issued["remaining"].(float64) != 2 {
		t.Fatalf("首次申领后应剩 2 次，实际 %v", issued["remaining"])
	}
	if scope, _ := issued["scope"].([]any); len(scope) != 12 {
		t.Fatalf("导出清单应为 12 个域（v3.55/3.56 补齐网段/设备/通知/消息），实际 %v", issued["scope"])
	}

	code, res = call(t, srv, http.MethodGet, "/api/v1/account/export/"+token, "usr_demo", "user")
	if code != http.StatusOK {
		t.Fatalf("凭据换取应返回 200，实际 %d：%v", code, res["message"])
	}
	out := dataOf(res)

	// ① 聚合内容完整（v3.55/3.56：网段/设备/通知/消息四域入副本）
	data, _ := out["data"].(map[string]any)
	for _, k := range []string{"profile", "orders", "ledger", "sessions", "reviews", "bookings", "favorites", "appeals", "login_nets", "devices", "notifications", "messages"} {
		if _, ok := data[k]; !ok {
			t.Fatalf("导出缺少域 %q", k)
		}
	}
	// v3.55：通知域来自本人视角的过滤；sid 打码由 TestMaskSid 单独钉住。
	if _, ok := data["notifications"].([]any); !ok {
		t.Fatalf("通知域应存在（站内信入副本）")
	}
	if nts, _ := data["notifications"].([]any); len(nts) == 0 {
		t.Fatalf("通知域应有本人通知（stub 投递了一条）：%v", data["notifications"])
	} else if first, _ := nts[0].(map[string]any); first["user_id"] != "usr_demo" {
		t.Fatalf("通知域应只含本人通知：%v", first["user_id"])
	}
	// ② profile 不含凭证
	profile, _ := data["profile"].(map[string]any)
	if _, ok := profile["password_hash"]; ok {
		t.Fatal("导出不应包含密码摘要")
	}
	if profile["phone"] != "13900000001" {
		t.Fatalf("本人副本应给出完整手机号，实际 %v", profile["phone"])
	}
	// ③ 流水已按本人订单裁剪
	ledger, _ := data["ledger"].([]any)
	if len(ledger) != 1 {
		t.Fatalf("流水应只剩本人订单的 1 条，实际 %d 条", len(ledger))
	}
	if id, _ := ledger[0].(map[string]any)["id"].(string); id != "ldg_mine" {
		t.Fatalf("裁剪后应保留 ldg_mine，实际 %q", id)
	}
	// ④ 摘要与凭据状态
	integrity, _ := out["integrity"].(map[string]any)
	if d, _ := integrity["digest"].(string); len(d) != 64 {
		t.Fatalf("应按 sha256 给出 64 位摘要，实际 %q", d)
	}
	ticket, _ := out["ticket"].(map[string]any)
	if u, _ := ticket["used_at"].(string); u == "" {
		t.Fatal("换取成功后凭据应标记为已用")
	}

	// ⑤ 下游身份头：必须带内网令牌与可信身份，且角色固定为 user
	//    审计是内部动作（actor 在请求体里），不携带用户身份头，单独排除。
	st.mu.Lock()
	defer st.mu.Unlock()
	aggregated := 0
	for i, path := range st.paths {
		if path == "/internal/audit" {
			continue
		}
		aggregated++
		if st.uids[i] != "usr_demo" {
			t.Fatalf("聚合请求应携带本人身份，实际 %q（%s）", st.uids[i], path)
		}
		if st.roles[i] != "user" {
			t.Fatalf("聚合请求角色必须是 user，实际 %q（%s）", st.roles[i], path)
		}
		if st.internal[i] == "" {
			t.Fatalf("聚合请求必须携带内网令牌（%s）", path)
		}
	}
	if aggregated != 8 {
		t.Fatalf("应聚合 8 个远端域（账单/会话/评价/预约/收藏/申诉/站内信/消息），实际 %d", aggregated)
	}
}

func TestExportTicketIsSingleUse(t *testing.T) {
	srv, _ := newTestServer(t)
	_, res := call(t, srv, http.MethodPost, "/api/v1/account/export", "usr_demo", "user")
	token, _ := dataOf(res)["token"].(string)

	if code, _ := call(t, srv, http.MethodGet, "/api/v1/account/export/"+token, "usr_demo", "user"); code != http.StatusOK {
		t.Fatalf("首次换取应成功，实际 %d", code)
	}
	code, again := call(t, srv, http.MethodGet, "/api/v1/account/export/"+token, "usr_demo", "user")
	if code != http.StatusConflict {
		t.Fatalf("重放同一凭据应返回 409，实际 %d", code)
	}
	if msg, _ := again["message"].(string); !strings.Contains(msg, "已使用") {
		t.Fatalf("错误信息应提示已使用，实际 %q", msg)
	}
}

func TestExportRequiresLogin(t *testing.T) {
	srv, _ := newTestServer(t)
	if code, _ := call(t, srv, http.MethodPost, "/api/v1/account/export", "", ""); code != http.StatusUnauthorized {
		t.Fatalf("未登录申领应 401，实际 %d", code)
	}
	if code, _ := call(t, srv, http.MethodGet, "/api/v1/account/export/x.y.z", "", ""); code != http.StatusUnauthorized {
		t.Fatalf("未登录换取应 401，实际 %d", code)
	}
}

func TestExportRejectsOtherUsersTicket(t *testing.T) {
	srv, _ := newTestServer(t)
	_, res := call(t, srv, http.MethodPost, "/api/v1/account/export", "usr_demo", "user")
	token, _ := dataOf(res)["token"].(string)

	// 换一个账号（即使是管理员）拿这枚凭据：签名里绑定的是签发者 uid，直接拒绝。
	code, out := call(t, srv, http.MethodGet, "/api/v1/account/export/"+token, "usr_admin", "admin")
	if code != http.StatusUnauthorized {
		t.Fatalf("他人凭据应被拒绝（401），实际 %d：%v", code, out["message"])
	}
	// 且凭据没有被这次失败消耗掉：本人仍可使用。
	if code, _ := call(t, srv, http.MethodGet, "/api/v1/account/export/"+token, "usr_demo", "user"); code != http.StatusOK {
		t.Fatalf("他人尝试不应消耗凭据，本人应仍可换取，实际 %d", code)
	}
}

func TestExportRejectsTamperedToken(t *testing.T) {
	srv, _ := newTestServer(t)
	_, res := call(t, srv, http.MethodPost, "/api/v1/account/export", "usr_demo", "user")
	token, _ := dataOf(res)["token"].(string)
	parts := strings.Split(token, ".")

	for name, bad := range map[string]string{
		"改工单":  "exp_forged." + parts[1] + "." + parts[2],
		"改签名":  parts[0] + "." + parts[1] + ".AAAA",
		"只留两段": parts[0] + "." + parts[1],
	} {
		if code, _ := call(t, srv, http.MethodGet, "/api/v1/account/export/"+bad, "usr_demo", "user"); code != http.StatusUnauthorized {
			t.Fatalf("%s 后应 401，实际 %d", name, code)
		}
	}
}

func TestExportDailyLimit(t *testing.T) {
	srv, st := newTestServer(t)
	limit := 3 // EXPORT_DAILY_LIMIT 默认值
	for i := 0; i < limit; i++ {
		if code, res := call(t, srv, http.MethodPost, "/api/v1/account/export", "usr_demo", "user"); code != http.StatusCreated {
			t.Fatalf("第 %d 次申领应成功，实际 %d：%v", i+1, code, res["message"])
		}
	}
	code, res := call(t, srv, http.MethodPost, "/api/v1/account/export", "usr_demo", "user")
	if code != http.StatusTooManyRequests {
		t.Fatalf("超过上限应 429，实际 %d", code)
	}
	if msg, _ := res["message"].(string); !strings.Contains(msg, "最多 3 次") {
		t.Fatalf("应说明上限，实际 %q", msg)
	}
	// 频次按人统计：别人不受影响。
	if code, _ := call(t, srv, http.MethodPost, "/api/v1/account/export", "usr_provider_demo", "provider"); code != http.StatusCreated {
		t.Fatalf("频次应按用户隔离，其他账号仍可申领，实际 %d", code)
	}
	// 频次闸门不应产生任何业务侧下游调用（审计调用除外）。
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, path := range st.paths {
		if path != "/internal/audit" {
			t.Fatalf("被频次拦下时不应聚合数据，实际调了 %s", path)
		}
	}
}

// 聚合失败时凭据必须回滚：数据可携带要的是完整副本，
// 不能给用户一份残缺却已作废的导出，也不该让一次下游故障吃掉申领配额。
func TestExportAggregationFailureKeepsTicketUsable(t *testing.T) {
	srv, st := newTestServer(t)
	_, res := call(t, srv, http.MethodPost, "/api/v1/account/export", "usr_demo", "user")
	token, _ := dataOf(res)["token"].(string)

	st.billsFail.Store(true)
	code, out := call(t, srv, http.MethodGet, "/api/v1/account/export/"+token, "usr_demo", "user")
	if code != http.StatusBadGateway {
		t.Fatalf("下游失败应返回 502，实际 %d", code)
	}
	if msg, _ := out["message"].(string); !strings.Contains(msg, "凭据未消耗") || !strings.Contains(msg, "订单与流水") {
		t.Fatalf("错误信息应指明失败域且说明凭据未消耗，实际 %q", msg)
	}

	st.billsFail.Store(false)
	if code, _ := call(t, srv, http.MethodGet, "/api/v1/account/export/"+token, "usr_demo", "user"); code != http.StatusOK {
		t.Fatalf("下游恢复后同一凭据应可重试成功，实际 %d", code)
	}
}

// 管理员导出也必须是「本人视角」：多个域的列表接口对 admin 返回全平台数据，
// 一旦透传 role=admin，个人副本就变成平台数据导出。
func TestExportAsAdminStillUsesUserScope(t *testing.T) {
	srv, st := newTestServer(t)
	code, res := call(t, srv, http.MethodPost, "/api/v1/account/export", "usr_admin", "admin")
	if code != http.StatusCreated {
		t.Fatalf("管理员申领应成功，实际 %d：%v", code, res["message"])
	}
	token, _ := dataOf(res)["token"].(string)
	if code, out := call(t, srv, http.MethodGet, "/api/v1/account/export/"+token, "usr_admin", "admin"); code != http.StatusOK {
		t.Fatalf("管理员换取应成功，实际 %d：%v", code, out["message"])
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	aggregated := 0
	for i, path := range st.paths {
		if path == "/internal/audit" {
			continue
		}
		aggregated++
		if st.roles[i] != "user" {
			t.Fatalf("管理员导出时下游角色必须降为 user，实际 %q（%s）", st.roles[i], path)
		}
		if st.uids[i] != "usr_admin" {
			t.Fatalf("身份仍应是管理员本人，实际 %q", st.uids[i])
		}
	}
	if aggregated == 0 {
		t.Fatal("应有业务侧聚合调用")
	}
}
