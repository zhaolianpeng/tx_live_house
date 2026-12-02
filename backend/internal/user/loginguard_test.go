package user

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// 冻结时钟：锁定与窗口都基于时间，靠 sleep 验证会让测试又慢又飘。
func freezeClock(t *testing.T) *time.Time {
	t.Helper()
	cur := time.Date(2026, 11, 12, 10, 0, 0, 0, time.UTC)
	nowForGuard = func() time.Time { return cur }
	t.Cleanup(func() { nowForGuard = time.Now })
	return &cur
}

// advanceClock 在已冻结的时钟上推进一段时长：窗口/冷却类断言靠它，
// 而不是 sleep（测试又慢又飘，还容易把 CI 拖垮）。
func advanceClock(cur *time.Time, d time.Duration) {
	*cur = cur.Add(d)
}

func guardLogin(t *testing.T, mux *http.ServeMux, phone, password string) (int, map[string]any, http.Header) {
	t.Helper()
	raw, _ := json.Marshal(map[string]string{"phone": phone, "password": password})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(string(raw)))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	var env struct {
		Code    int            `json:"code"`
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	if env.Data == nil {
		env.Data = map[string]any{"message": env.Message}
	}
	return rec.Code, env.Data, rec.Header()
}

// 阈值内是 401（不泄露剩余次数），达阈值那一次直接 429 并带 Retry-After，
// 锁定期内**即使密码正确也拒绝**——否则一次正确口令就能绕过锁定。
func TestLoginLocksAfterThresholdFailures(t *testing.T) {
	freezeClock(t)
	t.Setenv("LOGIN_FAIL_LIMIT", "5")
	t.Setenv("LOGIN_LOCK_SECONDS", "900")
	_, mux := testService(t)

	for i := 1; i <= 4; i++ {
		code, out, _ := guardLogin(t, mux, "13900000001", "Wrong@99999")
		if code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次失败应为 401，实际 %d（%v）", i, code, out["message"])
		}
		if _, leaked := out["remaining"]; leaked {
			t.Fatal("响应不应泄露剩余尝试次数")
		}
	}
	code, out, hdr := guardLogin(t, mux, "13900000001", "Wrong@99999")
	if code != http.StatusTooManyRequests {
		t.Fatalf("第 5 次失败应触发锁定（429），实际 %d", code)
	}
	if hdr.Get("Retry-After") == "" {
		t.Fatal("锁定响应缺少 Retry-After")
	}
	if !strings.Contains(out["message"].(string), "锁定") {
		t.Fatalf("锁定文案未说明原因：%v", out["message"])
	}

	// 锁定期间用正确密码：仍拒绝（这是这条策略最关键的一条断言）
	code, out, _ = guardLogin(t, mux, "13900000001", "Demo@12345")
	if code != http.StatusTooManyRequests {
		t.Fatalf("锁定期内正确密码仍应被拒绝，实际 %d（%v）", code, out["message"])
	}
}

// 成功登录即清零：不能把几个月前的失败一直攒着，否则正常用户偶尔输错几次就被锁。
func TestSuccessfulLoginClearsFailures(t *testing.T) {
	freezeClock(t)
	t.Setenv("LOGIN_FAIL_LIMIT", "5")
	_, mux := testService(t)

	for i := 0; i < 4; i++ {
		guardLogin(t, mux, "13900000001", "Wrong@99999")
	}
	if code, _, _ := guardLogin(t, mux, "13900000001", "Demo@12345"); code != http.StatusOK {
		t.Fatalf("未达阈值时正确密码应登录成功，实际 %d", code)
	}
	// 清零后再错 4 次仍不该锁
	for i := 0; i < 4; i++ {
		if code, _, _ := guardLogin(t, mux, "13900000001", "Wrong@99999"); code != http.StatusUnauthorized {
			t.Fatalf("清零后第 %d 次失败应为 401，实际 %d", i+1, code)
		}
	}
}

// 账号不存在也必须被锁：否则「这个号会不会被锁」本身就是账号存在性探针，
// 攻击者拿 5 次试探就能批量筛出平台上有哪些手机号。
func TestUnknownPhoneAlsoGetsLocked(t *testing.T) {
	freezeClock(t)
	t.Setenv("LOGIN_FAIL_LIMIT", "3")
	_, mux := testService(t)

	for i := 0; i < 2; i++ {
		if code, _, _ := guardLogin(t, mux, "13011112222", "Whatever@1"); code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次应为 401，实际 %d", i+1, code)
		}
	}
	if code, _, _ := guardLogin(t, mux, "13011112222", "Whatever@1"); code != http.StatusTooManyRequests {
		t.Fatalf("不存在的手机号也应在达阈值时锁定，实际 %d", code)
	}
}

// 锁定时长到期后自动恢复（不需要人工解锁）。
func TestLockExpiresAfterTTL(t *testing.T) {
	cur := freezeClock(t)
	t.Setenv("LOGIN_FAIL_LIMIT", "2")
	t.Setenv("LOGIN_LOCK_SECONDS", "600")
	_, mux := testService(t)

	guardLogin(t, mux, "13900000001", "Wrong@99999")
	if code, _, _ := guardLogin(t, mux, "13900000001", "Wrong@99999"); code != http.StatusTooManyRequests {
		t.Fatalf("达到阈值应锁定，实际 %d", code)
	}
	*cur = cur.Add(11 * time.Minute)
	if code, out, _ := guardLogin(t, mux, "13900000001", "Demo@12345"); code != http.StatusOK {
		t.Fatalf("锁定期结束后应可正常登录，实际 %d（%v）", code, out["message"])
	}
}

// 窗口外的旧失败不计入：上个月的 4 次失败不该让今天的一次输错就锁定。
func TestFailuresOutsideWindowDoNotCount(t *testing.T) {
	cur := freezeClock(t)
	t.Setenv("LOGIN_FAIL_LIMIT", "5")
	t.Setenv("LOGIN_FAIL_WINDOW", "10m")
	t.Setenv("LOGIN_LOCK_SECONDS", "600")
	_, mux := testService(t)

	for i := 0; i < 4; i++ {
		guardLogin(t, mux, "13900000001", "Wrong@99999")
	}
	*cur = cur.Add(11 * time.Minute)
	if code, _, _ := guardLogin(t, mux, "13900000001", "Wrong@99999"); code != http.StatusUnauthorized {
		t.Fatalf("窗口外的旧失败不应计入本轮，实际 %d", code)
	}
}

// 管理员可人工解锁（有人恶意拿错口令锁别人的号，或运营自己输错被锁）。
func TestAdminCanUnlock(t *testing.T) {
	freezeClock(t)
	t.Setenv("LOGIN_FAIL_LIMIT", "2")
	_, mux := testService(t)

	guardLogin(t, mux, "13900000001", "Wrong@99999")
	guardLogin(t, mux, "13900000001", "Wrong@99999")
	if code, _, _ := guardLogin(t, mux, "13900000001", "Demo@12345"); code != http.StatusTooManyRequests {
		t.Fatal("应处于锁定状态")
	}

	body := strings.NewReader(`{"phone":"13900000001"}`)
	req := httptest.NewRequest(http.MethodPost, "/internal/login-guard/unlock", body)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("无内部令牌不得解锁，实际 %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/internal/login-guard/unlock", strings.NewReader(`{"phone":"13900000001"}`))
	req.Header.Set("X-Internal-Token", shared.InternalToken())
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("内部解锁应成功，实际 %d：%s", rec.Code, rec.Body.String())
	}
	if code, out, _ := guardLogin(t, mux, "13900000001", "Demo@12345"); code != http.StatusOK {
		t.Fatalf("解锁后应可登录，实际 %d（%v）", code, out["message"])
	}

	// 空 body 不得变成「解锁一切」
	req = httptest.NewRequest(http.MethodPost, "/internal/login-guard/unlock", strings.NewReader(`{}`))
	req.Header.Set("X-Internal-Token", shared.InternalToken())
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("缺 phone/id 应 400，实际 %d", rec.Code)
	}
}

// 管理端视图只能看到脱敏号：运营需要判断「哪些号在被撞」，不需要再拿一份明文手机号。
func TestLoginGuardSnapshotMasksPhone(t *testing.T) {
	freezeClock(t)
	t.Setenv("LOGIN_FAIL_LIMIT", "2")
	_, mux := testService(t)

	guardLogin(t, mux, "13900000001", "Wrong@99999")
	guardLogin(t, mux, "13900000001", "Wrong@99999")

	req := httptest.NewRequest(http.MethodGet, "/internal/login-guard", nil)
	req.Header.Set("X-Internal-Token", shared.InternalToken())
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("查询失败：%d", rec.Code)
	}
	raw := rec.Body.String()
	if strings.Contains(raw, "13900000001") {
		t.Fatalf("快照泄露明文手机号：%s", raw)
	}
	var env struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		t.Fatalf("响应不是合法 JSON：%v", err)
	}
	if locked, _ := env.Data["locked"].(float64); locked < 1 {
		t.Fatalf("locked 计数应 ≥1，实际 %v", env.Data["locked"])
	}
	recent, _ := env.Data["recent"].([]any)
	if len(recent) == 0 {
		t.Fatal("最近锁定列表不应为空")
	}
	first, _ := recent[0].(map[string]any)
	if !strings.HasPrefix(first["id"].(string), "lg_") {
		t.Fatalf("id 应为 lg_ 前缀的派生键，实际 %v", first["id"])
	}
	if first["phone"] != "139****0001" {
		t.Fatalf("手机号未按预期脱敏：%v", first["phone"])
	}
	pol, _ := env.Data["policy"].(map[string]any)
	if pol["fail_limit"] != float64(2) {
		t.Fatalf("策略未随环境变量生效：%v", pol)
	}
}

// 审计载荷不能含明文手机号：锁定事件量大且要长期留存，它不该变成第二份通讯录。
func TestLockAuditPayloadIsMasked(t *testing.T) {
	freezeClock(t)
	t.Setenv("LOGIN_FAIL_LIMIT", "2")

	var mu sync.Mutex
	var bodies []string
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(raw))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer stub.Close()

	t.Setenv("PASSWORD_ARGON2_MEMORY", "8192")
	t.Setenv("PASSWORD_ARGON2_ITERATIONS", "1")
	t.Setenv("PASSWORD_ARGON2_PARALLELISM", "1")
	t.Setenv("SERVICE_RISK_URL", stub.URL)
	svc := New()
	mux := http.NewServeMux()
	svc.Register(mux)

	guardLogin(t, mux, "13900000001", "Wrong@99999")
	guardLogin(t, mux, "13900000001", "Wrong@99999")

	mu.Lock()
	defer mu.Unlock()
	if len(bodies) == 0 {
		t.Fatal("锁定未产生审计上报")
	}
	joined := strings.Join(bodies, "\n")
	if strings.Contains(joined, "13900000001") {
		t.Fatalf("审计载荷泄露明文手机号：%s", joined)
	}
	if !strings.Contains(joined, "auth.login.locked") {
		t.Fatalf("审计载荷缺少锁定动作：%s", joined)
	}
	if !strings.Contains(joined, "139****0001") {
		t.Fatalf("审计载荷应含脱敏手机号便于定位：%s", joined)
	}
	// 错误口令绝不能出现在审计里
	if strings.Contains(joined, "Wrong@99999") {
		t.Fatalf("审计载荷泄露了提交的口令：%s", joined)
	}
}

// 并发撞库：计数不能因并发丢（丢了就等于白送攻击者额外尝试次数）。
// 断言方式是把阈值设成 11：10 个并发失败 + 第 11 次若不锁，说明前面有失败被吞掉了。
func TestConcurrentFailuresAreCounted(t *testing.T) {
	freezeClock(t)
	t.Setenv("LOGIN_FAIL_LIMIT", "11")
	_, mux := testService(t)

	var wg sync.WaitGroup
	codes := make([]int, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			codes[idx], _, _ = guardLogin(t, mux, "13900000003", "Wrong@99999")
		}(i)
	}
	wg.Wait()
	for i, code := range codes {
		if code != http.StatusUnauthorized {
			t.Fatalf("第 %d 个并发失败应为 401，实际 %d", i+1, code)
		}
	}
	if code, _, _ := guardLogin(t, mux, "13900000003", "Wrong@99999"); code != http.StatusTooManyRequests {
		t.Fatalf("10 个并发失败未被完整计数（第 11 次未触发锁定），实际 %d", code)
	}
}

func TestGuardIDIsDerivedNotPlaintext(t *testing.T) {
	a := guardID("13900000001")
	if a != guardID("13900000001") {
		t.Fatal("同一手机号必须得到同一个派生键（否则解锁与计数对不上）")
	}
	if a == guardID("13900000002") {
		t.Fatal("不同手机号派生键相同")
	}
	if strings.Contains(a, "139") || len(a) != 19 || !strings.HasPrefix(a, "lg_") {
		t.Fatalf("派生键形态不符：%s", a)
	}
	if guardID(" 13900000001 ") != a {
		t.Fatal("手机号前后空格应被归一化")
	}
}

// 策略参数可调，但非法/越界值必须回退或夹紧，不能让「省事」把防护关掉。
func TestLoginPolicyEnvHandling(t *testing.T) {
	t.Setenv("LOGIN_FAIL_LIMIT", "abc")
	t.Setenv("LOGIN_FAIL_WINDOW", "nonsense")
	t.Setenv("LOGIN_LOCK_SECONDS", "")
	pol := loginGuardPolicy()
	if pol.limit != defLoginFailLimit || pol.window != defLoginFailWin || pol.lock != defLoginLockTTL {
		t.Fatalf("非法值未回退默认：%+v", pol)
	}
	t.Setenv("LOGIN_FAIL_LIMIT", "1")
	if got := loginGuardPolicy().limit; got != 2 {
		t.Fatalf("低于下限的阈值应夹紧到 2，实际 %d（阈值 1 等于任何一次输错就锁）", got)
	}
	t.Setenv("LOGIN_FAIL_LIMIT", "7")
	t.Setenv("LOGIN_FAIL_WINDOW", "900") // 纯秒数也接受
	t.Setenv("LOGIN_LOCK_SECONDS", "20m")
	pol = loginGuardPolicy()
	if pol.limit != 7 || pol.window != 15*time.Minute || pol.lock != 20*time.Minute {
		t.Fatalf("参数解析不正确：%+v", pol)
	}
}
