package user

import (
	"net/http"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// v3.55 导出覆盖面收口：登录网段、设备列表（sid 打码）、站内信入副本。
//
// 可携带权（个保法第 45 条）要求「带走平台持有的全部个人数据」——
// v3.13/3.14/站内信之后平台持有的数据早已超出 v2.7 的 8 个域，
// 用户实际能带走的只是子集。本组测试钉住：
//  1. **sid 打码**——副本会离开服务器，会话标识不给完整值
//     （它不是登录凭证，但没必要跟着副本出门）；
//  2. **设备/网段域**来自本服务真实存储（含吊销状态）；
//  3. **通知域**经内网读口按 uid 过滤，只含本人；
//  4. **scope 声明与实际数据一致**——清单是给用户核对完整性的，
//     多声明少交付等于虚假承诺。
// ---------------------------------------------------------------------------

func TestMaskSid(t *testing.T) {
	if got := maskSid("dev_1796198614030504bc4b"); !strings.HasPrefix(got, "dev_17") || strings.HasSuffix(got, "***") == false {
		t.Fatalf("长 sid 应保留前 6 位并追加 ***，实际 %q", got)
	}
	if got := maskSid("abc"); got != "abc***" {
		t.Fatalf("短 sid 直接追加 ***，实际 %q", got)
	}
	full := "dev_1796198614030504bc4b"
	if got := maskSid(full); strings.Contains(got, full[6:]) {
		t.Fatalf("打码后不应残留完整 sid：%q", got)
	}
}

func TestExportCoversDeviceAndNetDomains(t *testing.T) {
	srv, st := newTestServer(t)
	// demo 用户先登录一次产生设备行与网段记录（走完整登录路径）。
	// call helper 不带 body，登录直接发 JSON 请求。
	loginReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/auth/login",
		strings.NewReader(`{"phone":"13900000001","password":"Demo@12345"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRes, err := http.DefaultClient.Do(loginReq)
	if err != nil {
		t.Fatalf("登录请求失败：%v", err)
	}
	loginRes.Body.Close()
	if loginRes.StatusCode != http.StatusOK {
		t.Fatalf("demo 登录应成功（产生设备/网段行），实际 %d", loginRes.StatusCode)
	}

	code, res := call(t, srv, http.MethodPost, "/api/v1/account/export", "usr_demo", "user")
	if code != http.StatusCreated {
		t.Fatalf("申领应 201，实际 %d：%v", code, res["message"])
	}
	token := dataOf(res)["token"].(string)
	code, res = call(t, srv, http.MethodGet, "/api/v1/account/export/"+token, "usr_demo", "user")
	_ = code
	if code != http.StatusOK {
		t.Fatalf("下载应 200，实际 %d", code)
	}
	data := dataOf(res)["data"].(map[string]any)

	// 设备域：来自真实存储，含本次登录的设备行，sid 已打码。
	devRows, ok := data["devices"].([]any)
	if !ok || len(devRows) == 0 {
		t.Fatalf("登录后 devices 域应有设备行：%v", data["devices"])
	}
	first := devRows[0].(map[string]any)
	sid, _ := first["sid"].(string)
	if !strings.HasSuffix(sid, "***") {
		t.Fatalf("副本中的 sid 应打码，实际 %q", sid)
	}
	if strings.Contains(sid, "dev_") && len(sid) > 10 {
		t.Fatalf("打码不应残留完整 sid：%q", sid)
	}

	// 网段域：本次登录的网段在内。
	netRows, ok := data["login_nets"].([]any)
	if !ok || len(netRows) == 0 {
		t.Fatalf("登录后 login_nets 域应有网段记录：%v", data["login_nets"])
	}

	// 通知域：经内网读口按 uid 过滤（stub 校验过 X-User-ID），只含本人。
	nts, ok := data["notifications"].([]any)
	if !ok || len(nts) == 0 {
		t.Fatalf("notifications 域应有本人通知：%v", data["notifications"])
	}
	// scope 声明与实际数据一致。
	scopeOK := map[string]bool{}
	if scope, _ := dataOf(res)["scope"].([]any); len(scope) > 0 {
		for _, s := range scope {
			scopeOK[s.(string)] = true
		}
	}
	for _, k := range []string{"login_nets", "devices", "notifications"} {
		if !scopeOK[k] {
			t.Fatalf("scope 清单应声明 %q", k)
		}
		if _, ok := data[k]; !ok {
			t.Fatalf("scope 声明了 %q 但副本缺少该域", k)
		}
	}
	_ = st
}
