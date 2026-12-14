package user

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// v3.64 新设备冷却窗：账号被盗后的「数据外流」止损窗口。
//
// step-up 闸门管住了 token 新鲜度，但漏了设备年龄维度——盗号者拿到口令后
// 在自己的设备上登录，token 是刚签发的（新鲜），可以立即导出全量数据或
// 绑定自己的通行密钥固化访问。冷却窗堵住这两条外流通道：
//  1. 陌生设备 24h 内：导出 begin 403（device_cooldown）、passkey 绑定 403；
//  2. 首见时间满 24h：自动解除（无需人工操作）；
//  3. 重复登录不重置冷却（盗号者每天登录一次不能续期自己的冷却）；
//  4. UA 一字之差即视为新设备（照抄真实 UA 的残余风险由 step-up 与
//     登录守卫兜底，见用例内注释）；
//  5. MFA 用户导出豁免设备冷却（step-up 已覆盖，更强信号）；
//  6. 冷却默认关闭（本地演示零负担），生产守卫强制 >= 24h。
func newDeviceEnv(t *testing.T) (*httptest.Server, *Service) {
	t.Helper()
	st := newStub(t)
	t.Setenv("SERVICE_NOTIFY_URL", st.srv.URL)
	t.Setenv("PASSWORD_ARGON2_MEMORY", "8192")
	t.Setenv("PASSWORD_ARGON2_ITERATIONS", "1")
	t.Setenv("PASSWORD_ARGON2_PARALLELISM", "1")
	t.Setenv("DEVICE_TRUST_COOLDOWN_HOURS", "24")
	svc := New()
	mux := http.NewServeMux()
	svc.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, svc
}

// loginWithUA 用指定 User-Agent 登录，返回 token（登录即登记设备首见时间）。
func loginWithUA(t *testing.T, srv *httptest.Server, phone, pass, ua string) string {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/auth/login",
		strings.NewReader(`{"phone":"`+phone+`","password":"`+pass+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Gateway", "1")
	req.Header.Set("User-Agent", ua)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	defer resp.Body.Close()
	var out struct {
		Code int `json:"code"`
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != http.StatusOK || out.Data.Token == "" {
		t.Fatalf("登录应 200 拿到 token，实际 %d", resp.StatusCode)
	}
	return out.Data.Token
}

// exportReqWithUA 带指定 UA 与身份头调导出申领（模拟网关注入身份）。
func exportReqWithUA(t *testing.T, srv *httptest.Server, uid, ua string) (int, string, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/account/export", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Gateway", "1")
	req.Header.Set("X-User-ID", uid)
	req.Header.Set("X-User-Role", "user")
	req.Header.Set("User-Agent", ua)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	defer resp.Body.Close()
	var env struct {
		Code    int            `json:"code"`
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&env)
	return resp.StatusCode, env.Message, env.Data
}

// 陌生设备 24h 内：导出与 passkey 绑定都被拒；首见满 24h 自动解除。
func TestDeviceCooldownBlocksDataEgress(t *testing.T) {
	srv, svc := newDeviceEnv(t)
	uid, phone := registerAndLogin(t, srv)
	pass := "Guard@12345"

	// 陌生设备（攻击者 UA）登录成功——登录本身不被拦（否则本人换机也被锁在门外）。
	loginWithUA(t, srv, phone, pass, "EvilBrowser/1.0 (attacker-os)")

	// 导出被冷却闸门拒绝，带 device_cooldown 标记供前端定制提示。
	code, msg, data := exportReqWithUA(t, srv, uid, "EvilBrowser/1.0 (attacker-os)")
	if code != http.StatusForbidden || data["device_cooldown"] != true {
		t.Fatalf("陌生设备导出应 403 device_cooldown，实际 %d %v", code, data)
	}
	if !strings.Contains(msg, "24") {
		t.Fatalf("拒绝文案应说明冷却时长：%s", msg)
	}

	// passkey 绑定 begin 同样被拒（固化访问的动作统一冷却，不豁免 MFA 用户）。
	waCode, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/register/begin",
		uid, "user", nil, "")
	if waCode != http.StatusForbidden {
		t.Fatalf("冷却内绑定 passkey 应 403，实际 %d（%v）", waCode, out["message"])
	}

	// 首见时间回拨 25 小时：冷却自动解除，导出放行（频次等既有闸门照常生效）。
	svc.devTrust.Mutate(deviceTrustID(uid, uaHint("EvilBrowser/1.0 (attacker-os)")),
		func(v *deviceTrust) error {
			v.FirstSeen = time.Now().Add(-25 * time.Hour)
			return nil
		})
	code, _, _ = exportReqWithUA(t, srv, uid, "EvilBrowser/1.0 (attacker-os)")
	if code != http.StatusOK {
		if code != http.StatusCreated {
			t.Fatalf("冷却过期后导出应放行，实际 %d", code)
		}
	}
}

// 重复登录不重置冷却：盗号者每天登录一次不能把冷却窗永远续期。
func TestDeviceCooldownNotResetByRelogin(t *testing.T) {
	srv, svc := newDeviceEnv(t)
	uid, phone := registerAndLogin(t, srv)
	pass := "Guard@12345"
	ua := "EvilBrowser/2.0 (attacker-os)"

	// 第一次陌生设备登录：登记首见。
	loginWithUA(t, srv, phone, pass, ua)
	// 回拨 23 小时（冷却还剩 1 小时），再登录一次。
	dev := deviceTrustID(uid, uaHint(ua))
	svc.devTrust.Mutate(dev, func(v *deviceTrust) error {
		v.FirstSeen = time.Now().Add(-23 * time.Hour)
		return nil
	})
	loginWithUA(t, srv, phone, pass, ua)
	// 首见时间应保持 23h 前而不是被刷新为 now。
	rec, _ := svc.devTrust.Get(dev)
	if elapsed := time.Since(rec.FirstSeen); elapsed < 22*time.Hour {
		t.Fatalf("重复登录不应重置设备首见时间，实际 elapsed=%v", elapsed)
	}
	// 冷却仍在：导出依旧被拒。
	code, _, data := exportReqWithUA(t, srv, uid, ua)
	if code != http.StatusForbidden || data["device_cooldown"] != true {
		t.Fatalf("冷却期内重复登录不应获得导出资格，实际 %d %v", code, data)
	}
}

// UA 家族变化即视为新设备：伪造 UA 只能「照抄」本人真实 UA（含浏览器家族），
// 换一个家族立刻退回冷却窗；uaHint 的归一化（尾空格等）不会产生假阳性。
// 照抄真实 UA 的残余风险由 step-up 与登录守卫兜底（见 docs/compliance.md）。
func TestDeviceCooldownForgedUAIsNewDevice(t *testing.T) {
	srv, svc := newDeviceEnv(t)
	uid, phone := registerAndLogin(t, srv)
	pass := "Guard@12345"
	realUA := "Mozilla/5.0 (Macintosh) Chrome/120.0 Safari/537"

	// 本人在老设备上已使用很久：先登录登记（Mutate 不能作用于不存在的记录），
	// 再把首见回拨 30 天。
	loginWithUA(t, srv, phone, pass, realUA)
	svc.devTrust.Mutate(deviceTrustID(uid, uaHint(realUA)), func(v *deviceTrust) error {
		v.FirstSeen = time.Now().Add(-30 * 24 * time.Hour)
		return nil
	})

	code, _, _ := exportReqWithUA(t, srv, uid, realUA)
	if code != http.StatusCreated {
		t.Fatalf("照抄真实 UA 视为同一设备（应放行导出），实际 %d", code)
	}
	// 换浏览器家族（Firefox/120）：立即退回冷却窗。
	forgedUA := "Mozilla/5.0 (Macintosh) Firefox/120.0"
	loginWithUA(t, srv, phone, pass, forgedUA)
	code, _, data := exportReqWithUA(t, srv, uid, forgedUA)
	if code != http.StatusForbidden || data["device_cooldown"] != true {
		t.Fatalf("UA 家族变化应视为新设备并进入冷却，实际 %d %v", code, data)
	}
}

// MFA 用户导出豁免设备冷却：step-up 票据闸门已覆盖（动态码是攻击者
// 拿不到的第二因子，强于设备年龄），叠加只会惩罚正常换机用户。
func TestDeviceCooldownMFAExemptFromExport(t *testing.T) {
	srv, _ := newDeviceEnv(t)
	uid, phone := registerAndLogin(t, srv)
	pass := "Guard@12345"

	secret, _ := enrollMFA(t, srv, uid)
	code, d, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": pass}, "")
	if code != http.StatusOK {
		t.Fatalf("两步登录第一步应 200，实际 %d", code)
	}
	ticket, _ := d["data"].(map[string]any)["ticket"].(string)
	code, d, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/verify", "", "",
		// enable 已消耗当前时间步的码，verify 用下一个时间步的码（防重放）。
		// 必须按时间步取窗口起点，不能用 now+31s：运行时刻若落在窗口最后
		// 一秒，+31s 会跨两个时间步，超出服务端 ±1 的容忍而偶发 401。
		map[string]any{"ticket": ticket, "code": indepTOTP(t, secret, nextTOTPStep())}, "")
	if code != http.StatusOK {
		t.Fatalf("两步登录第二步应 200，实际 %d", code)
	}
	// 重新登录拿到的会话设备（Go 默认 UA）此时已是「首见冷却中」——
	// 但 MFA 用户的导出走 step-up 闸门而不是设备冷却。
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/account/export", uid, "user",
		map[string]any{}, "")
	if code != http.StatusForbidden {
		t.Fatalf("MFA 用户导出无票据应 403，实际 %d", code)
	}
	if out["data"].(map[string]any)["mfa_stepup_required"] != true {
		t.Fatalf("应落到 step-up 闸门（mfa_stepup_required）而非设备冷却：%v", out["data"])
	}
	// 带有效 step-up 票据的导出放行（callWithStepUp 已在 mfa_stepup_test 覆盖
	// step-up 通路本身，此处不重复）。
}
