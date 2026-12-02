package user

import (
	"net/http"
	"strings"
	"testing"
)

// v3.6 注册口令强度端到端：弱口令在注册入口被 400 拒绝且不回显原文，
// 强口令不受影响；关闭开关后行为回到「只看长度」。

func registerAttempt(t *testing.T, mux *http.ServeMux, phone, password string) (int, string) {
	t.Helper()
	code, out := postJSON(t, mux, "/api/v1/auth/register", map[string]string{
		"phone": phone, "password": password, "nickname": "强度测试",
	})
	msg, _ := out["message"].(string)
	return code, msg
}

func TestRegisterRejectsWeakPasswords(t *testing.T) {
	_, mux := testService(t)
	// 手机号选无数字游程的（否则先命中「连续数字」规则，测不到手机号分支）。
	phone := "13875931642"
	cases := []struct {
		pass string
		want string
	}{
		{"12345678", "口令强度不足"},
		{"password123", "口令强度不足"},
		{"x13875931642y", "手机号"}, // 口令包含注册手机号
		{"Password@12345", "弱词"},
		{"x123456y", "连续"},
	}
	for _, c := range cases {
		code, msg := registerAttempt(t, mux, phone, c.pass)
		if code != http.StatusBadRequest {
			t.Fatalf("%q 应 400，实际 %d（%s）", c.pass, code, msg)
		}
		if !strings.Contains(msg, c.want) {
			t.Fatalf("%q 拒绝文案应含 %q，实际 %q", c.pass, c.want, msg)
		}
		if strings.Contains(msg, c.pass) {
			t.Fatalf("响应不得回显口令原文：%q", msg)
		}
	}
}

func TestRegisterAcceptsStrongPasswords(t *testing.T) {
	_, mux := testService(t)
	code, msg := registerAttempt(t, mux, "13876543211", "Guard@12345")
	if code != http.StatusCreated {
		t.Fatalf("强口令应 201，实际 %d（%s）", code, msg)
	}
}

func TestRegisterWeakCheckCanBeDisabled(t *testing.T) {
	t.Setenv("PASSWORD_REJECT_WEAK", "off")
	_, mux := testService(t)
	// 关闭后回到「只看长度」：12345678 有 8 位，应能注册（灰度/排障用途）。
	code, msg := registerAttempt(t, mux, "13876543212", "12345678")
	if code != http.StatusCreated {
		t.Fatalf("关闭开关后弱口令应可注册，实际 %d（%s）", code, msg)
	}
}

func TestRegisterLengthStillEnforcedWhenDisabled(t *testing.T) {
	t.Setenv("PASSWORD_REJECT_WEAK", "off")
	_, mux := testService(t)
	code, _ := registerAttempt(t, mux, "13876543213", "Ab@12")
	if code != http.StatusBadRequest {
		t.Fatalf("长度下限与开关无关，短口令仍应 400，实际 %d", code)
	}
}

// 存量用户不受影响：种子账号（注册早于策略）仍可正常登录——
// 策略只在注册入口生效，登录不做强度校验。
func TestSeedAccountsStillLoginAfterPolicy(t *testing.T) {
	_, mux := testService(t)
	code, out := postJSON(t, mux, "/api/v1/auth/login", map[string]string{
		"phone": "13900000001", "password": "Demo@12345",
	})
	if code != http.StatusOK {
		t.Fatalf("种子账号登录应 200，实际 %d（%v）", code, out["message"])
	}
}
