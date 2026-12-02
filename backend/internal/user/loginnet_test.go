package user

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// v3.13：异地登录告警（面向用户本人）。
//
// 这一组要证明的不是「能不能记一行」，而是四件事：
//  1. 首次登录只建立基线、不通知（否则每个新账号都收到一条「新网段登录」，
//     真正的信号会被埋掉，而且新用户无从判断要不要慌）；
//  2. 新网段 → 本人收到站内信 + 审计链留痕，且**只含网段不含完整 IP**；
//  3. 同一个网段不重复通知，且窗口内有条数上限（凭证泄露 + 代理池时，
//     不设上限等于送攻击者一个「把用户通知刷爆」的开关）；
//  4. 第二因子通过同样登记网段（用户在另一个网段上输动态码，正是最该被看见的）。

func newNetService(t *testing.T) (*httptest.Server, *stubDownstream, *Service) {
	t.Helper()
	st := newStub(t)
	t.Setenv("SERVICE_NOTIFY_URL", st.srv.URL)
	t.Setenv("PASSWORD_ARGON2_MEMORY", "8192")
	t.Setenv("PASSWORD_ARGON2_ITERATIONS", "1")
	t.Setenv("PASSWORD_ARGON2_PARALLELISM", "1")
	svc := New()
	mux := http.NewServeMux()
	svc.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, st, svc
}

// loginFromNet 带 X-Forwarded-For 登录：网段判据完全来自这个头
// （与 v3.9 撞库告警同一条取号逻辑，测的也是同一个口径）。
func loginFromNet(t *testing.T, srv *httptest.Server, phone, pass, ip string) int {
	t.Helper()
	raw, _ := json.Marshal(map[string]string{"phone": phone, "password": pass})
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/auth/login", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if ip != "" {
		req.Header.Set("X-Forwarded-For", ip)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

// verifyFromNet 带 X-Forwarded-For 走第二步（动态码换 token）。
func verifyFromNet(t *testing.T, srv *httptest.Server, body map[string]any, ip string) int {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/auth/mfa/verify", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if ip != "" {
		req.Header.Set("X-Forwarded-For", ip)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func stubBodies(st *stubDownstream) []string {
	st.mu.Lock()
	defer st.mu.Unlock()
	return append([]string(nil), st.bodies...)
}

func countContaining(st *stubDownstream, want string) int {
	n := 0
	for _, b := range stubBodies(st) {
		if strings.Contains(b, want) {
			n++
		}
	}
	return n
}

// 首次登录只登记基线：不通知、不写 auth.login.new_net，但记录已经在了。
func TestLoginNetFirstSeenIsSilentBaseline(t *testing.T) {
	srv, st, svc := newNetService(t)
	uid, phone := registerAndLogin(t, srv)

	if code := loginFromNet(t, srv, phone, "Guard@12345", "203.0.113.5"); code != http.StatusOK {
		t.Fatalf("登录应 200，实际 %d", code)
	}
	recs := svc.netsOf(uid)
	if len(recs) != 1 {
		t.Fatalf("应建立 1 条网段记录，实际 %d", len(recs))
	}
	if recs[0].Net != "203.0.x.x" || recs[0].Alerted || recs[0].LoginCount != 1 {
		t.Fatalf("基线记录形态不符：%+v", recs[0])
	}
	if n := countContaining(st, `"action":"auth.login.new_net"`); n != 0 {
		t.Fatalf("首次登录不应写 new_net 审计，实际 %d 次", n)
	}
	if n := countContaining(st, "新网段登录提醒"); n != 0 {
		t.Fatalf("首次登录不应通知本人，实际 %d 次", n)
	}
}

// 第二个网段才告警：本人收到站内信，审计链留痕，记录标记已通知。
func TestLoginNetNewNetAlertsOwner(t *testing.T) {
	srv, st, svc := newNetService(t)
	uid, phone := registerAndLogin(t, srv)

	loginFromNet(t, srv, phone, "Guard@12345", "203.0.113.5")
	if code := loginFromNet(t, srv, phone, "Guard@12345", "198.51.100.7"); code != http.StatusOK {
		t.Fatalf("换网段登录应 200，实际 %d", code)
	}
	recs := svc.netsOf(uid)
	if len(recs) != 2 {
		t.Fatalf("应有 2 条网段记录，实际 %d", len(recs))
	}
	var alerted *loginNet
	for i := range recs {
		if recs[i].Net == "198.51.x.x" {
			alerted = &recs[i]
		}
	}
	if alerted == nil || !alerted.Alerted || alerted.AlertedAt.IsZero() {
		t.Fatalf("新网段应被标记为已通知：%+v", recs)
	}
	if n := countContaining(st, `"action":"auth.login.new_net"`); n != 1 {
		t.Fatalf("应恰好 1 条 new_net 审计，实际 %d", n)
	}
	if n := countContaining(st, "新网段登录提醒"); n != 1 {
		t.Fatalf("应恰好 1 条本人通知，实际 %d", n)
	}
	// 通知是发给本人的（body 里带 user_id），不是发给管理员的（v3.9 才是管理员）。
	notified := false
	for _, b := range stubBodies(st) {
		if strings.Contains(b, `"user_id":"`+uid+`"`) && strings.Contains(b, "新网段登录提醒") {
			notified = true
		}
	}
	if !notified {
		t.Fatal("新网段提醒应发给账号本人")
	}
}

// 已知网段只累加次数，不再通知（每天从公司网段登录都收一条，用户就会开始忽略它）。
func TestLoginNetKnownNetDoesNotRepeat(t *testing.T) {
	srv, st, svc := newNetService(t)
	uid, phone := registerAndLogin(t, srv)

	loginFromNet(t, srv, phone, "Guard@12345", "203.0.113.5")
	loginFromNet(t, srv, phone, "Guard@12345", "198.51.100.7")
	if n := countContaining(st, "新网段登录提醒"); n != 1 {
		t.Fatalf("两个网段应只通知 1 次，实际 %d", n)
	}
	if code := loginFromNet(t, srv, phone, "Guard@12345", "203.0.113.9"); code != http.StatusOK {
		t.Fatalf("回到已知网段应 200，实际 %d", code)
	}
	if n := countContaining(st, "新网段登录提醒"); n != 1 {
		t.Fatalf("已知网段不应重复通知，实际 %d", n)
	}
	recs := svc.netsOf(uid)
	for _, r := range recs {
		if r.Net == "203.0.x.x" && r.LoginCount != 2 {
			t.Fatalf("已知网段登录次数应累加为 2，实际 %d", r.LoginCount)
		}
	}
}

// 网段无从判断时不记录也不通知（与 v3.9 的 unknown 不聚合同源）。
func TestLoginNetIgnoresUnknownNet(t *testing.T) {
	srv, _, svc := newNetService(t)
	_, phone := registerAndLogin(t, srv)
	if code := loginFromNet(t, srv, phone, "Guard@12345", "not-an-ip"); code != http.StatusOK {
		t.Fatalf("登录应 200，实际 %d", code)
	}
	if n := svc.loginNets.Count(); n != 0 {
		t.Fatalf("未知网段不应留下记录，实际 %d 条", n)
	}
}

// 通知有窗口上限：默认 5 条/24h，超限后新网段只登记不通知；
// 跨过窗口后恢复（用注入时钟推进 25 小时，不 sleep）。
func TestLoginNetAlertWindowLimit(t *testing.T) {
	cur := freezeClock(t)
	t.Setenv("LOGIN_NET_ALERT_MAX_PER_DAY", "2")
	srv, st, svc := newNetService(t)
	uid, phone := registerAndLogin(t, srv)

	nets := []string{"203.0.113.5", "198.51.100.7", "192.0.2.11", "198.18.0.3"}
	for _, ip := range nets {
		if code := loginFromNet(t, srv, phone, "Guard@12345", ip); code != http.StatusOK {
			t.Fatalf("登录 %s 应 200，实际 %d", ip, code)
		}
	}
	// 第 1 个是基线，后 3 个里只有前 2 个触发通知。
	if n := countContaining(st, "新网段登录提醒"); n != 2 {
		t.Fatalf("窗口内应只通知 2 次，实际 %d", n)
	}
	alerted := 0
	for _, r := range svc.netsOf(uid) {
		if r.Alerted {
			alerted++
		}
	}
	if alerted != 2 {
		t.Fatalf("应只有 2 条记录被标记已通知，实际 %d", alerted)
	}

	// 推进 25 小时：窗口滚过，再来一个**没见过的新网段**又能通知一次。
	// （不能复用 203.0.113.x —— 网段判据是 /16，同一网段不会二次通知。）
	advanceClock(cur, 25*time.Hour)
	if code := loginFromNet(t, srv, phone, "Guard@12345", "45.60.12.34"); code != http.StatusOK {
		t.Fatalf("跨窗口登录应 200，实际 %d", code)
	}
	if n := countContaining(st, "新网段登录提醒"); n != 3 {
		t.Fatalf("跨窗口后应再通知 1 次（共 3），实际 %d", n)
	}
}

// 自查端点：未登录 401、只看得到自己的网段、有界、不含完整 IP。
func TestLoginNetsMineRequiresLoginAndBounds(t *testing.T) {
	srv, _, _ := newNetService(t)
	uid, phone := registerAndLogin(t, srv)

	if code, _, _ := callWith(t, srv, http.MethodGet, "/api/v1/auth/login-nets", "", "", nil, ""); code != http.StatusUnauthorized {
		t.Fatalf("未登录应 401，实际 %d", code)
	}
	loginFromNet(t, srv, phone, "Guard@12345", "203.0.113.5")
	loginFromNet(t, srv, phone, "Guard@12345", "198.51.100.7")

	code, out, raw := callWith(t, srv, http.MethodGet, "/api/v1/auth/login-nets", uid, "user", nil, "")
	if code != http.StatusOK {
		t.Fatalf("自查应 200，实际 %d（%v）", code, out["message"])
	}
	data, _ := out["data"].(map[string]any)
	// 响应经 JSON 解码，数组是 []any 而不是 []map[string]any。
	nets, _ := data["nets"].([]any)
	if len(nets) != 2 {
		t.Fatalf("应返回 2 条网段，实际 %d", len(nets))
	}
	if data["alert_limit"] == nil || data["alert_window"] == nil {
		t.Fatalf("应暴露告警口径，实际 %v", data)
	}
	for _, ip := range []string{"203.0.113.5", "198.51.100.7", phone} {
		if strings.Contains(raw, ip) {
			t.Fatalf("响应不得包含完整 IP 或明文手机号 %s：%s", ip, raw)
		}
	}
}

// 第二因子通过也算一次成功登录：用户在另一个网段上输动态码，本人应当看见。
func TestMFAStepAlsoRecordsLoginNet(t *testing.T) {
	_, srv, st := newMFAService(t)
	uid, phone := registerAndLogin(t, srv)
	secret, _ := enrollMFA(t, srv, uid)

	// 第一步不带 X-Forwarded-For（走回环地址，建立基线），第二步带 198.51 网段。
	ticket := ticketOf(t, srv, phone, "Guard@12345")
	if code := verifyFromNet(t, srv, map[string]any{
		"ticket": ticket,
		"code":   indepTOTP(t, secret, nextTOTPStep()),
	}, "198.51.100.7"); code != http.StatusOK {
		t.Fatalf("两步登录应 200，实际 %d", code)
	}
	if n := countContaining(st, "新网段登录提醒"); n != 1 {
		t.Fatalf("第二因子所在的新网段应通知本人 1 次，实际 %d", n)
	}
	if n := countContaining(st, `"action":"auth.login.new_net"`); n != 1 {
		t.Fatalf("应写 1 条 new_net 审计，实际 %d", n)
	}
}

// 审计与通知的载荷都不得出现完整 IP 与明文手机号。
func TestLoginNetAlertPayloadHidesPhoneAndIP(t *testing.T) {
	srv, st, svc := newNetService(t)
	_, phone := registerAndLogin(t, srv)
	loginFromNet(t, srv, phone, "Guard@12345", "203.0.113.5")
	loginFromNet(t, srv, phone, "Guard@12345", "198.51.100.7")

	raw := strings.Join(stubBodies(st), "\n")
	for _, secret := range []string{"198.51.100.7", phone} {
		if strings.Contains(raw, secret) {
			t.Fatalf("下游载荷不得包含 %s：%s", secret, raw)
		}
	}
	if !strings.Contains(raw, "198.51.x.x") {
		t.Fatalf("载荷应保留网段供用户判断：%s", raw)
	}
	if n := svc.loginNets.Count(); n != 2 {
		t.Fatalf("应有 2 条网段记录，实际 %d", n)
	}
}
