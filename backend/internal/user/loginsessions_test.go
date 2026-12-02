package user

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// v3.14：在线设备列表与精确吊销。
//
// 这一组要证明的不是「能记一行」，而是六件事：
//  1. 每次签发 token（注册 / 登录 / 换新）都登记一行会话——issueToken 是唯一入口，
//     漏一处就少登记一台设备，列表会谎报；
//  2. 列表把「哪台是本机」标对（current 来自 token 签名里的 sid，伪造不了）；
//  3. 精确吊销只踢目标设备：目标会话立即 revoked、审计留痕、网关收到推送，
//     而本机与别人的会话都不受影响；
//  4. 踢不了当前设备（退出本机该用登出）、踢不了别人的（归属校验统一 404）；
//  5. 全集事件（退出所有设备 / 改密）把旧会话行如实标记 revoked，而不是留下
//     一堆实际已失效的「幽灵设备」；
//  6. 记录有上限（50 行），淘汰只动「最旧的已退出会话」，绝不挤掉活跃行。

const (
	uaWindowsChrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
	uaIPhoneSafari  = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"
)

func newSessionSvc(t *testing.T) (*httptest.Server, *stubDownstream, *Service) {
	t.Helper()
	st := newStub(t)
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

// registerUnique 用不重复的手机号注册一个新账号（registerAndLogin 固定手机号，
// 同一用例里出现第二个账号会撞 409）。
func registerUnique(t *testing.T, srv *httptest.Server) (uid, phone string) {
	t.Helper()
	// 随机串里抽 8 位数字拼手机号（NewID 带前缀和下划线，过滤出纯数字）。
	rnd := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, shared.NewID("p"))
	phone = "139" + ("00000000" + rnd)[len(("00000000"+rnd))-8:]
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/register", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345", "nickname": "设备测试"}, "")
	if code != http.StatusCreated {
		t.Fatalf("注册应 201，实际 %d（%v）", code, out["message"])
	}
	data, _ := out["data"].(map[string]any)
	user, _ := data["user"].(map[string]any)
	uid, _ = user["id"].(string)
	return uid, phone
}

// loginDevice 以指定 UA / 来源 IP 登录，返回下发的 token（ sid 就在签名里）。
func loginDevice(t *testing.T, srv *httptest.Server, phone, pass, ip, ua string) (string, int) {
	t.Helper()
	raw, _ := json.Marshal(map[string]string{"phone": phone, "password": pass})
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/auth/login", strings.NewReader(string(raw)))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	if ip != "" {
		req.Header.Set("X-Forwarded-For", ip)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer resp.Body.Close()
	var env struct {
		Code int `json:"code"`
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&env)
	if env.Data.Token == "" && resp.StatusCode != http.StatusOK {
		return "", resp.StatusCode
	}
	return env.Data.Token, resp.StatusCode
}

// callAuth 同时带网关身份头与 Bearer token：会话端点既要求登录身份（Identity），
// 又要从 token claims 里读 sid 判断「哪台是本机」——缺一不可。
func callAuth(t *testing.T, srv *httptest.Server, method, path, token, uid string) (int, map[string]any, string) {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("X-Gateway", "1")
	req.Header.Set("X-User-ID", uid)
	req.Header.Set("X-User-Role", "user")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer resp.Body.Close()
	raw := readAllBody(t, resp)
	var env struct {
		Code    int            `json:"code"`
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	}
	_ = json.Unmarshal(raw, &env)
	if env.Data == nil {
		env.Data = map[string]any{}
	}
	return resp.StatusCode, map[string]any{"code": env.Code, "message": env.Message, "data": env.Data}, string(raw)
}

func readAllBody(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 2048)
	for {
		n, err := resp.Body.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			break
		}
	}
	return buf
}

// listSessions 拉取设备列表并解码为好用的结构。
type sessionRow struct {
	SID      string `json:"sid"`
	Device   string `json:"device"`
	Net      string `json:"net"`
	Revoked  bool   `json:"revoked"`
	Current  bool   `json:"current"`
	LastSeen string `json:"last_seen_at"`
}

func listSessions(t *testing.T, srv *httptest.Server, token, uid string) []sessionRow {
	t.Helper()
	code, out, _ := callAuth(t, srv, http.MethodGet, "/api/v1/auth/sessions", token, uid)
	if code != http.StatusOK {
		t.Fatalf("设备列表应 200，实际 %d（%v）", code, out["message"])
	}
	raw, _ := json.Marshal(out["data"])
	var data struct {
		Sessions []sessionRow `json:"sessions"`
	}
	_ = json.Unmarshal(raw, &data)
	return data.Sessions
}

// 注册自带一行会话（注册即签发 token），随后每登录一次再加一行。
func TestLoginRecordsSessionRows(t *testing.T) {
	srv, _, svc := newSessionSvc(t)
	uid, phone := registerAndLogin(t, srv)

	if n := len(svc.sessionsOf(uid)); n != 1 {
		t.Fatalf("注册应登记 1 行会话，实际 %d", n)
	}
	if _, code := loginDevice(t, srv, phone, "Guard@12345", "203.0.113.5", uaWindowsChrome); code != http.StatusOK {
		t.Fatalf("登录应 200，实际 %d", code)
	}
	rows := svc.sessionsOf(uid)
	if len(rows) != 2 {
		t.Fatalf("注册+登录应共 2 行会话，实际 %d", len(rows))
	}
	for _, r := range rows {
		if !strings.HasPrefix(r.ID, "dev_") {
			t.Fatalf("会话 id 应为 dev_ 前缀，实际 %q", r.ID)
		}
		if r.Net == "" || r.Device == "" || r.LastSeenAt.IsZero() {
			t.Fatalf("会话行缺关键字段：%+v", r)
		}
	}
	// XFF 登记的网段是掩码，不是完整 IP（store 迭代无序，按值断言而不是按下标）。
	found := false
	for _, r := range rows {
		if r.Net == "203.0.x.x" {
			found = true
		}
		if r.Net == "203.0.113.5" {
			t.Fatal("会话行不得包含完整 IP")
		}
	}
	if !found {
		t.Fatalf("登录会话应记录掩码网段 203.0.x.x，实际 %v", rows)
	}
}

// 设备形态来自 UA 的精简解析：能认出「哪台是我的」，但不留完整 UA。
func TestSessionsListMarksCurrentDevice(t *testing.T) {
	srv, _, _ := newSessionSvc(t)
	uid, phone := registerAndLogin(t, srv)

	tok1, _ := loginDevice(t, srv, phone, "Guard@12345", "203.0.113.5", uaWindowsChrome)
	tok2, _ := loginDevice(t, srv, phone, "Guard@12345", "198.51.100.7", uaIPhoneSafari)

	rows := listSessions(t, srv, tok2, uid)
	if len(rows) != 3 {
		t.Fatalf("注册+两次登录应共 3 行，实际 %d", len(rows))
	}
	current := 0
	for _, r := range rows {
		if r.Current {
			current++
			if r.Device != "Safari · iOS" {
				t.Fatalf("current 行应是 iPhone Safari，实际 %q", r.Device)
			}
			if r.Net != "198.51.x.x" {
				t.Fatalf("current 行网段应为 198.51.x.x，实际 %q", r.Net)
			}
		}
		if r.Device == uaWindowsChrome || r.Device == uaIPhoneSafari {
			t.Fatalf("列表不得回显完整 UA：%q", r.Device)
		}
	}
	if current != 1 {
		t.Fatalf("应恰好标记 1 台本机，实际 %d", current)
	}
	// 换 token1 再看：本机标记跟着 sid 走。
	rows1 := listSessions(t, srv, tok1, uid)
	cur1 := 0
	for _, r := range rows1 {
		if r.Current && r.Device == "Chrome · Windows" {
			cur1++
		}
	}
	if cur1 != 1 {
		t.Fatalf("从 Chrome 设备看，本机应标记为 Chrome · Windows，实际 %d", cur1)
	}
}

// 精确吊销：目标会话立即 revoked、审计留痕、网关收到推送；本机与他人不受影响。
func TestRevokeSessionKicksTargetAndAudits(t *testing.T) {
	srv, st, svc := newSessionSvc(t)
	uid, phone := registerAndLogin(t, srv)

	tok1, _ := loginDevice(t, srv, phone, "Guard@12345", "203.0.113.5", uaWindowsChrome)
	tok2, _ := loginDevice(t, srv, phone, "Guard@12345", "198.51.100.7", uaIPhoneSafari)

	sid1 := svc.sessionsOf(uid)[len(svc.sessionsOf(uid))-1].ID // tok1 的会话（倒数第二行是注册，最后是 tok1? 不确定顺序，下面改用列表定位）
	rows := listSessions(t, srv, tok1, uid)
	for _, r := range rows {
		if r.Device == "Chrome · Windows" {
			sid1 = r.SID
		}
	}

	code, out, _ := callAuth(t, srv, http.MethodPost, "/api/v1/auth/sessions/"+sid1+"/revoke", tok2, uid)
	if code != http.StatusOK {
		t.Fatalf("吊销应 200，实际 %d（%v）", code, out["message"])
	}
	if data := out["data"]; data.(map[string]any)["revoked"] != true {
		t.Fatalf("应返回 revoked=true：%v", out["data"])
	}

	// 内部状态端点确认目标会话已吊销；本机会话（tok2）不受影响。
	if code, body := internalSessionStatus(t, srv, sid1); code != http.StatusOK || !strings.Contains(body, `"revoked":true`) {
		t.Fatalf("被踢会话应返回 revoked=true，实际 %d %s", code, body)
	}
	rows = listSessions(t, srv, tok2, uid)
	for _, r := range rows {
		if r.SID == sid1 && !r.Revoked {
			t.Fatal("列表应显示目标会话已吊销")
		}
		if !r.Revoked && r.Device == "Safari · iOS" {
			// tok2 自己的会话必须还活着——用内部端点再确认一次。
			if code, body := internalSessionStatus(t, srv, r.SID); !strings.Contains(body, `"revoked":false`) {
				t.Fatalf("本机会话不应被波及，实际 %d %s", code, body)
			}
		}
	}

	// 审计与推送。
	if n := countContaining(st, `"action":"auth.session.revoke"`); n != 1 {
		t.Fatalf("应恰好 1 条吊销审计，实际 %d", n)
	}
	if n := countContaining(st, `"target":"`+sid1+`"`); n != 1 {
		t.Fatalf("审计 target 应指向被踢 sid，实际 %d", n)
	}
	raw := strings.Join(stubBodies(st), "\n")
	if strings.Contains(raw, "198.51.100.7") {
		t.Fatal("审计载荷不得包含完整 IP")
	}
	pushes := 0
	st.mu.Lock()
	for _, p := range st.pushed {
		if p == "/internal/auth/session-revoked" {
			pushes++
		}
	}
	st.mu.Unlock()
	if pushes < 1 {
		t.Fatal("吊销后应向网关推送 session-revoked")
	}
	_ = tok1 // tok1 的有效性由网关侧测试覆盖（gateway sessions_test.go）。
}

// 踢不了当前设备：退出本机的语义属于「退出登录」，不归「移除设备」。
func TestRevokeCurrentSessionRejected(t *testing.T) {
	srv, _, svc := newSessionSvc(t)
	uid, phone := registerAndLogin(t, srv)
	tok, _ := loginDevice(t, srv, phone, "Guard@12345", "", uaWindowsChrome)

	rows := listSessions(t, srv, tok, uid)
	var sid string
	for _, r := range rows {
		if r.Current {
			sid = r.SID
		}
	}
	if sid == "" {
		t.Fatal("应能定位本机会话")
	}
	code, out, _ := callAuth(t, srv, http.MethodPost, "/api/v1/auth/sessions/"+sid+"/revoke", tok, uid)
	if code != http.StatusBadRequest {
		t.Fatalf("踢当前设备应 400，实际 %d（%v）", code, out["message"])
	}
	if _, body := internalSessionStatus(t, srv, sid); strings.Contains(body, `"revoked":true`) {
		t.Fatal("被拒绝的吊销不应改变会话状态")
	}
	if n := len(svc.sessionsOf(uid)); n < 2 {
		t.Fatalf("会话行不应被误删，实际 %d", n)
	}
}

// 归属校验统一 404：不区分「不存在」与「不是你的」，猜 sid 探测不到别人的会话。
func TestRevokeForeignOrMissingSession404(t *testing.T) {
	srv, st, _ := newSessionSvc(t)
	uid, phone := registerAndLogin(t, srv)
	tok, _ := loginDevice(t, srv, phone, "Guard@12345", "", uaWindowsChrome)
	rows := listSessions(t, srv, tok, uid)
	var sid string
	for _, r := range rows {
		if !r.Revoked {
			sid = r.SID
		}
	}

	// 另一个账号来踢：404（归属校验统一 404，不区分「不存在」与「不是你的」）。
	uid2, phone2 := registerUnique(t, srv)
	tok2, _ := loginDevice(t, srv, phone2, "Guard@12345", "", "")
	code, out, _ := callAuth(t, srv, http.MethodPost, "/api/v1/auth/sessions/"+sid+"/revoke", tok2, uid2)
	if code != http.StatusNotFound {
		t.Fatalf("踢别人的会话应 404，实际 %d（%v）", code, out["message"])
	}
	// 随便编一个 sid：同样 404。
	if code, _, _ := callAuth(t, srv, http.MethodPost, "/api/v1/auth/sessions/dev_nonexistent/revoke", tok, uid); code != http.StatusNotFound {
		t.Fatalf("不存在的会话应 404，实际 %d", code)
	}
	// 两次失败都不产生审计。
	if n := countContaining(st, `"action":"auth.session.revoke"`); n != 0 {
		t.Fatalf("失败的吊销不应写审计，实际 %d 条", n)
	}
	_ = uid
}

// 已吊销的会话重复吊销幂等返回 200，且不重复写审计。
func TestRevokeSessionIdempotent(t *testing.T) {
	srv, st, svc := newSessionSvc(t)
	uid, phone := registerAndLogin(t, srv)
	tok, _ := loginDevice(t, srv, phone, "Guard@12345", "", uaWindowsChrome)
	rows := listSessions(t, srv, tok, uid)
	sid := ""
	for _, r := range rows {
		if r.Device == "Chrome · Windows" {
			sid = r.SID
		}
	}

	// 本机不能直接踢，改从另一台设备视角：再登录一台拿 token。
	tok2, _ := loginDevice(t, srv, phone, "Guard@12345", "198.51.100.7", "")
	if code, out, _ := callAuth(t, srv, http.MethodPost, "/api/v1/auth/sessions/"+sid+"/revoke", tok2, uid); code != http.StatusOK {
		t.Fatalf("首次吊销应 200，实际 %d（%v）", code, out["message"])
	}
	code, out, _ := callAuth(t, srv, http.MethodPost, "/api/v1/auth/sessions/"+sid+"/revoke", tok2, uid)
	if code != http.StatusOK {
		t.Fatalf("重复吊销应幂等 200，实际 %d（%v）", code, out["message"])
	}
	if data, _ := out["data"].(map[string]any); data["already"] != true {
		t.Fatalf("重复吊销应标记 already=true：%v", data)
	}
	if n := countContaining(st, `"action":"auth.session.revoke"`); n != 1 {
		t.Fatalf("审计只应有 1 条，实际 %d", n)
	}
	if row, ok := svc.sessions.Get(sid); !ok || !row.Revoked || row.Reason != "user_revoke" {
		t.Fatalf("会话行应为 user_revoke 吊销状态：%+v", row)
	}
}

// 退出所有设备：全部旧行标记 revoked（reason=logout_all）、网关收到逐 sid 推送，
// 响应里的新 token 自成一行活跃会话——列表如实反映事实。
func TestLogoutAllRevokesAllSessionsButReissuesCurrent(t *testing.T) {
	srv, st, svc := newSessionSvc(t)
	uid, phone := registerAndLogin(t, srv)
	tok1, _ := loginDevice(t, srv, phone, "Guard@12345", "203.0.113.5", uaWindowsChrome)
	tok2, _ := loginDevice(t, srv, phone, "Guard@12345", "198.51.100.7", uaIPhoneSafari)

	code, out, _ := callAuth(t, srv, http.MethodPost, "/api/v1/auth/logout-all", tok2, uid)
	if code != http.StatusOK {
		t.Fatalf("退出所有设备应 200，实际 %d（%v）", code, out["message"])
	}
	newTok, _ := out["data"].(map[string]any)["token"].(string)
	if newTok == "" {
		t.Fatal("logout-all 应返回新 token")
	}

	rows := svc.sessionsOf(uid)
	revokedRows := 0
	active := 0
	for _, r := range rows {
		if r.Revoked {
			revokedRows++
			if r.Reason != "logout_all" {
				t.Fatalf("旧行 reason 应为 logout_all，实际 %q", r.Reason)
			}
		} else {
			active++
		}
	}
	if revokedRows != 3 {
		t.Fatalf("注册+两次登录共 3 行旧会话应全部标记 revoked，实际 %d", revokedRows)
	}
	if active != 1 {
		t.Fatalf("应只剩新 token 的 1 行活跃会话，实际 %d", active)
	}
	// 新 token 能看到自己且其它行都已吊销。
	list := listSessions(t, srv, newTok, uid)
	cur := 0
	for _, r := range list {
		if r.Current && !r.Revoked {
			cur++
		}
	}
	if cur != 1 {
		t.Fatalf("logout-all 后列表应恰好 1 台活跃本机，实际 %d", cur)
	}
	_ = tok1
	pushes := 0
	st.mu.Lock()
	for _, p := range st.pushed {
		if p == "/internal/auth/session-revoked" {
			pushes++
		}
	}
	st.mu.Unlock()
	if pushes < 3 {
		t.Fatalf("3 行旧会话应各推送一次（至少 3 次，另有 token-version），实际 %d", pushes)
	}
}

// 改密同样把全部旧会话标记 revoked（reason=password_change）。
func TestPasswordChangeRevokesSessions(t *testing.T) {
	srv, _, svc := newSessionSvc(t)
	uid, phone := registerAndLogin(t, srv)
	if _, code := loginDevice(t, srv, phone, "Guard@12345", "203.0.113.5", uaWindowsChrome); code != http.StatusOK {
		t.Fatalf("登录应 200，实际 %d", code)
	}

	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/change-password", uid, "user",
		map[string]any{"old_password": "Guard@12345", "new_password": "Solid@42Qm!"}, "")
	if code != http.StatusOK {
		t.Fatalf("改密应 200，实际 %d（%v）", code, out["message"])
	}

	revoked := 0
	for _, r := range svc.sessionsOf(uid) {
		if r.Revoked {
			revoked++
			if r.Reason != "password_change" {
				t.Fatalf("旧行 reason 应为 password_change，实际 %q", r.Reason)
			}
		}
	}
	if revoked != 2 {
		t.Fatalf("改密前共 2 行旧会话应全部 revoked，实际 %d", revoked)
	}
	// 响应里的新 token 对应一行活跃会话（issueToken 在吊销之后调用）。
	if n := len(svc.sessionsOf(uid)); n != 3 {
		t.Fatalf("改密后应共 3 行（2 旧 1 新），实际 %d", n)
	}
}

// 记录上限：只淘汰「最旧的已退出会话」，活跃行一个都不能少。
func TestSessionRowsTrimKeepsActive(t *testing.T) {
	srv, _, svc := newSessionSvc(t)
	registerAndLogin(t, srv)

	// 用一个未注册的合成账号，避免注册行（活跃且最旧）占住淘汰名额：
	// 25 行已退出 + 30 行活跃 = 55 行 > 上限 50，淘汰应只动最旧的已退出行。
	const uidTrim = "usr_trim_target"
	for i := 0; i < 25; i++ {
		sid := "dev_trim_rev_" + shared.NewID("x")
		svc.recordSession(sid, uidTrim, "旧设备", "10.0.x.x")
		_, _, _ = svc.sessions.Mutate(sid, func(v *loginSession) error {
			v.Revoked, v.Reason = true, "test"
			return nil
		})
	}
	for i := 0; i < 30; i++ {
		svc.recordSession("dev_trim_act_"+shared.NewID("x"), uidTrim, "活跃设备", "10.1.x.x")
	}

	rows := svc.sessionsOf(uidTrim)
	if len(rows) != sessionRowsMax {
		t.Fatalf("超限后应收敛到 %d 行，实际 %d", sessionRowsMax, len(rows))
	}
	active := 0
	for _, r := range rows {
		if !r.Revoked {
			active++
		}
	}
	if active != 30 {
		t.Fatalf("30 行活跃会话必须全部保留，实际 %d", active)
	}
}

// uaHint 表驱动：认得出主流家族，认不出就如实写「未知设备」。
func TestUaHintTable(t *testing.T) {
	cases := []struct{ ua, want string }{
		{"", "未知设备"},
		{"   ", "未知设备"},
		{"Go-http-client/1.1", "未知设备"},
		{uaWindowsChrome, "Chrome · Windows"},
		{uaIPhoneSafari, "Safari · iOS"},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15) Firefox/121.0", "Firefox · macOS"},
		{"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36", "Chrome · Android"},
		{"Mozilla/5.0 (Linux; Android 14) MicroMessenger/8.0.47", "微信内置 · Android"},
		{"okhttp/4.12.0", "安卓客户端"},
		{"curl/8.4.0", "命令行客户端"},
		{"SomeObscureBot/1.0", "未知设备"},
	}
	for _, c := range cases {
		if got := uaHint(c.ua); got != c.want {
			t.Fatalf("uaHint(%q) = %q, want %q", c.ua, got, c.want)
		}
	}
}

// 内部状态端点：外部 403；回源顺带推进 last_seen（网关 5 秒缓存粒度）；
// 记录不存在按未吊销返回（版本号机制兜底，不把正常用户挡在门外）。
func TestSessionStatusInternalAndHeartbeat(t *testing.T) {
	cur := freezeClock(t)
	srv, _, svc := newSessionSvc(t)
	uid, phone := registerAndLogin(t, srv)
	tok, _ := loginDevice(t, srv, phone, "Guard@12345", "", uaWindowsChrome)

	// 外部无内网令牌：403。
	if code, _, _ := callAuth(t, srv, http.MethodGet, "/internal/auth/session-status/dev_x", tok, uid); code != http.StatusForbidden {
		t.Fatalf("外部调用内部端点应 403，实际 %d", code)
	}
	// 不存在的 sid：exists=false 且 revoked=false。
	if code, body := internalSessionStatus(t, srv, "dev_missing"); code != http.StatusOK ||
		!strings.Contains(body, `"exists":false`) || !strings.Contains(body, `"revoked":false`) {
		t.Fatalf("未知 sid 应按未吊销返回，实际 %d %s", code, body)
	}

	rows := listSessions(t, srv, tok, uid)
	sid := ""
	for _, r := range rows {
		if r.Current {
			sid = r.SID
		}
	}
	// 推进时钟再回源：last_seen_at 应被推进到当前时刻（心跳可见）。
	advanceClock(cur, 2*time.Hour)
	if code, body := internalSessionStatus(t, srv, sid); code != http.StatusOK || !strings.Contains(body, `"revoked":false`) {
		t.Fatalf("活跃会话应返回 revoked=false，实际 %d %s", code, body)
	}
	row, _ := svc.sessions.Get(sid)
	if !row.LastSeenAt.After(row.CreatedAt) {
		t.Fatalf("回源应推进 last_seen_at：created=%v seen=%v", row.CreatedAt, row.LastSeenAt)
	}
	_ = uid
	_ = svc
}

// internalSessionStatus 带内网令牌调用网关回源端点。
func internalSessionStatus(t *testing.T, srv *httptest.Server, sid string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/internal/auth/session-status/"+sid, nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("X-Internal-Token", shared.InternalToken())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer resp.Body.Close()
	raw := readAllBody(t, resp)
	return resp.StatusCode, string(raw)
}
