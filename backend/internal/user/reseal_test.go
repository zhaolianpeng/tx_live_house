package user

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

// v3.15：摘要重封批处理。
//
// v3.11 的迁移与轮换都靠「登录时惰性重封」推进，长期不登录的账号会永远停在
// 旧 key——旧密钥因此永远不能从环里删掉，轮换没有终点。这一组要证明的是：
//  ① 批处理能把 plain 与 stale 两类记录**一次性**收敛到活跃密钥（重封不需要
//     明文口令——信封里包的是摘要字符串）；
//  ② 已是活跃密钥的记录**原样跳过**（幂等，且重复调用不会重新加密出不同 nonce）；
//  ③ 解不开的记录（旧密钥已删）**保留现场**、计数失败，绝不改写坏记录；
//  ④ 未启用加密时拒绝执行（重封只会把明文原样写回，不能给运营「已处理」的错觉）。

// newResealServer 与 newTestServer 相同，但把 Service 一并返回（批处理断言要读库里的原始摘要）。
func newResealServer(t *testing.T) (*httptest.Server, *Service) {
	t.Helper()
	newStub(t)
	t.Setenv("PASSWORD_ARGON2_MEMORY", "8192")
	t.Setenv("PASSWORD_ARGON2_ITERATIONS", "1")
	t.Setenv("PASSWORD_ARGON2_PARALLELISM", "1")
	svc := New()
	mux := http.NewServeMux()
	svc.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, svc
}

func resealCall(t *testing.T, srv *httptest.Server) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/internal/auth/password-reseal", nil)
	req.Header.Set("X-Internal-Token", shared.InternalToken())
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
	if env.Data == nil {
		env.Data = map[string]any{}
	}
	return resp.StatusCode, env.Data
}

func storedHashOf(t *testing.T, svc *Service, uid string) string {
	t.Helper()
	u, ok := svc.users.Get(uid)
	if !ok {
		t.Fatalf("用户 %s 不存在", uid)
	}
	return u.PasswordHash
}

// 明文 + 旧密钥两类记录一次批处理全部收敛到活跃密钥，且口令照常可登录。
func TestResealCoversPlainAndStale(t *testing.T) {
	// 先在未启用加密的实例上造存量数据（等价 v3.10 及之前的库）。
	t.Setenv("SECRET_BOX_KEYS", "")
	t.Setenv("SECRET_BOX_KEY_ID", "")
	srv, _ := newResealServer(t)
	legacyPhone := "13875931681"
	if code, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/register", "", "",
		map[string]any{"phone": legacyPhone, "password": "Legacy@42Qm", "nickname": "存量"}, ""); code != http.StatusCreated {
		t.Fatalf("注册应 201，实际 %d", code)
	}
	if st := sealingStatus(t, srv); shared.SecretBoxEnabled() || numOf(st, "plain") == 0 {
		t.Fatalf("前置条件：未启用加密且存在明文摘要，实际 %v", st)
	}

	// 启用 k1（此刻种子与新注册都还是明文）→ 注册一枚 k1 密文 → 轮换到 k2。
	enableSealing(t)
	freshPhone := "13875931682"
	if code, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/register", "", "",
		map[string]any{"phone": freshPhone, "password": "Fresh@42Qm", "nickname": "新密"}, ""); code != http.StatusCreated {
		t.Fatalf("注册应 201，实际 %d", code)
	}
	t.Setenv("SECRET_BOX_KEYS", "k1:"+boxKey(3)+",k2:"+boxKey(5))
	t.Setenv("SECRET_BOX_KEY_ID", "k2")

	code, out := resealCall(t, srv)
	if code != http.StatusOK {
		t.Fatalf("批处理应 200，实际 %d", code)
	}
	if out["key_id"] != "k2" {
		t.Fatalf("应重封到活跃密钥 k2，实际 %v", out["key_id"])
	}
	if numOf(out, "resealed") != numOf(out, "total") || numOf(out, "failed") != 0 {
		t.Fatalf("全部记录（明文 + 旧密钥）都应被重封，实际 %v", out)
	}
	if st := sealingStatus(t, srv); numOf(st, "plain") != 0 || numOf(st, "stale") != 0 {
		t.Fatalf("批处理后两个进度条都应清零，实际 %v", st)
	}

	// 重封后的密文必须可解：两类账号的口令照常可登录（这就是「不需要明文口令」的证明）。
	for _, tc := range []struct{ phone, pass string }{
		{legacyPhone, "Legacy@42Qm"},
		{freshPhone, "Fresh@42Qm"},
	} {
		if c, out2, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
			map[string]any{"phone": tc.phone, "password": tc.pass}, ""); c != http.StatusOK {
			t.Fatalf("重封后 %s 应可登录，实际 %d（%v）", tc.phone, c, out2["message"])
		}
	}
}

// 已是活跃密钥的记录原样跳过：字节级不变（重新加密会换 nonce）。
func TestResealFreshRecordsUntouched(t *testing.T) {
	enableSealing(t)
	srv, svc := newResealServer(t)
	uid, _ := registerAndLogin(t, srv)
	before := storedHashOf(t, svc, uid)

	code, out := resealCall(t, srv)
	if code != http.StatusOK {
		t.Fatalf("批处理应 200，实际 %d", code)
	}
	if numOf(out, "resealed") != 0 || numOf(out, "skipped") != numOf(out, "total") {
		t.Fatalf("活跃密钥记录应全部跳过，实际 %v", out)
	}
	if after := storedHashOf(t, svc, uid); after != before {
		t.Fatal("已是活跃密钥的记录不应被重写（否则幂等性是假的）")
	}
}

// 旧密钥已从环里删除的记录解不开：保留现场、如实计数，绝不改写成坏数据。
func TestResealMissingOldKeyKeepsScene(t *testing.T) {
	enableSealing(t)
	srv, svc := newResealServer(t)
	uid, phone := registerAndLogin(t, srv)
	before := storedHashOf(t, svc, uid)

	// 轮换且把 k1 从环里删掉（运维会犯的错——这正是保留密钥环的意义）。
	t.Setenv("SECRET_BOX_KEYS", "k2:"+boxKey(5))
	t.Setenv("SECRET_BOX_KEY_ID", "k2")

	code, out := resealCall(t, srv)
	if code != http.StatusOK {
		t.Fatalf("批处理应 200（部分失败不是请求失败），实际 %d", code)
	}
	if numOf(out, "failed") == 0 {
		t.Fatalf("解不开的记录应计数为失败，实际 %v", out)
	}
	if fe, _ := out["first_error"].(string); !strings.Contains(fe, "key id") {
		t.Fatalf("失败原因应指明缺失的 key id（而不是笼统报错），实际 %q", fe)
	}
	if after := storedHashOf(t, svc, uid); after != before {
		t.Fatal("解不开的记录必须保留现场，不得改写")
	}
	// 该账号此刻确实登不上（旧密钥丢失的既成事实），批处理不能掩盖也不能加剧。
	if c, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345"}, ""); c != http.StatusUnauthorized {
		t.Fatalf("旧密钥丢失后登录本应失败（密文解不开），实际 %d", c)
	}
}

// 重复调用幂等：第二轮全部跳过、不产生任何新密文。
func TestResealIsIdempotent(t *testing.T) {
	t.Setenv("SECRET_BOX_KEYS", "")
	t.Setenv("SECRET_BOX_KEY_ID", "")
	srv, _ := newResealServer(t)
	if code, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/register", "", "",
		map[string]any{"phone": "13875931683", "password": "Idem@42Qm", "nickname": "幂等"}, ""); code != http.StatusCreated {
		t.Fatalf("注册应 201，实际 %d", code)
	}
	enableSealing(t)

	if _, out := resealCall(t, srv); numOf(out, "resealed") == 0 {
		t.Fatalf("第一轮应重封明文记录，实际 %v", out)
	}
	code, out := resealCall(t, srv)
	if code != http.StatusOK || numOf(out, "resealed") != 0 || numOf(out, "skipped") != numOf(out, "total") {
		t.Fatalf("第二轮应全部跳过（幂等），实际 %d %v", code, out)
	}
}

// 未启用信封加密时拒绝执行：重封只会把明文原样写回，不能给运营「已处理」的错觉。
func TestResealWithoutSealingRejected(t *testing.T) {
	t.Setenv("SECRET_BOX_KEYS", "")
	t.Setenv("SECRET_BOX_KEY_ID", "")
	srv, _ := newResealServer(t)
	code, out := resealCall(t, srv)
	if code != http.StatusBadRequest {
		t.Fatalf("未启用加密应 400，实际 %d（%v）", code, out)
	}
}

// 外部无内部令牌 403；响应不携带任何摘要或手机号。
func TestResealRequiresInternalTokenAndLeaksNothing(t *testing.T) {
	enableSealing(t)
	srv, _ := newResealServer(t)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/internal/auth/password-reseal", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("无内部令牌应 403，实际 %d", resp.StatusCode)
	}
	_, out := resealCall(t, srv)
	raw, _ := json.Marshal(out)
	for _, leak := range []string{"password", "hash", "phone", "argon"} {
		if strings.Contains(strings.ToLower(string(raw)), leak) {
			t.Fatalf("批处理响应不应携带 %s：%s", leak, raw)
		}
	}
}

// mustUIDByPhone 通过注册响应之外的途径拿 uid：这里直接查内存表（测试专用）。
