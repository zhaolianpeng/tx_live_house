package shared

import (
	"strings"
	"testing"
)

// v3.6 弱口令策略：每条规则独立可测，且不误伤正常口令。
// 冒烟与种子里现存的口令形态（Word@12345：字母词 + 5 位数字）必须全部通过——
// 这是「不误伤」的底线断言。

func TestWeakPasswordsRejected(t *testing.T) {
	cases := []struct {
		pass string
		rule string // 期望命中的规则关键词（原因里应能找到）
	}{
		{"12345678", "纯数字"},
		{"1234567890", "纯数字"},
		{"13812345678", "纯数字"},
		{"password123", "弱口令库"},
		{"password123456", "弱口令库"},
		{"1qaz2wsx", "弱口令库"},
		{"woaini520", "弱口令库"},
		{"Aa123456", "弱口令库"},   // 归一化后 aa123456
		{"qwerty1234", "弱口令库"}, // qwerty1234
		{"123123123", "弱口令库"},  // 无长游程的重复块
		{"x123456y", "连续"},     // 6 位升序
		{"abc87654321", "连续"},  // 8 位降序
		{"Aaaaaa12", "重复"},
		{"Password@12345", "弱词"},    // 弱词根 password
		{"MyAdmin2026!", "弱词"},      // 弱词根 admin
		{"IloveYou@88", "弱词"},       // 弱词根 iloveyou
		{"Woaini@1314", "弱词"},       // 弱词根 woaini
		{"１２３４５６７８", "纯数字"},         // 全角归一化
		{"  PassWord 123 ", "弱口令库"}, // 去空白 + 小写后命中 password123
	}
	for _, c := range cases {
		if reason := CheckPasswordStrength(c.pass, ""); reason == "" {
			t.Errorf("%q 应被拒绝，实际通过", c.pass)
		} else if !strings.Contains(reason, c.rule) {
			t.Errorf("%q 拒绝原因应含 %q，实际 %q", c.pass, c.rule, reason)
		}
	}
}

// 不误伤：这批口令是冒烟/演示链路真实在用的形态，策略上线后必须仍能注册。
func TestStrongPasswordsAccepted(t *testing.T) {
	for _, pass := range []string{
		"Sealed@12345", "Argon2@12345", "Guard@12345", "Race@12345",
		"Idem@12345", "Apply@12345", "Demo@12345", "Wrong@11111",
		"Wrong@99999", "NoSuch@111", "Tr7$vQm2!plZ", "muxi-Zhan9Kuo",
	} {
		if reason := CheckPasswordStrength(pass, "13900001234"); reason != "" {
			t.Errorf("%q 不应被拒绝（误伤），原因 %q", pass, reason)
		}
	}
}

func TestPhoneDerivedPasswordsRejected(t *testing.T) {
	// 手机号选无数字游程的（否则先命中「连续数字」规则，测不到手机号分支）。
	phone := "13875931642"
	cases := []string{
		"x" + phone,              // 口令直接包含手机号
		phone + "a",              //
		"x" + phone[3:],          // 口令含手机号中段
		"phone" + phone[:6],      // 前缀 6 位
		"OK" + phone[3:11] + "!", // 手机号后 8 位
	}
	for _, pass := range cases {
		if reason := CheckPasswordStrength(pass, phone); reason == "" {
			t.Errorf("%q 与手机号 %s 相关，应被拒绝", pass, phone)
		}
	}
	// 同样的口令换一个无关手机号注册（改绑场景近似）就不该按手机号规则拒绝。
	if reason := CheckPasswordStrength("x"+phone[3:], "13999999999"); reason != "" {
		t.Errorf("与注册手机号无关的口令不应触发手机号规则，原因 %q", reason)
	}
}

func TestDisableSwitch(t *testing.T) {
	t.Setenv("PASSWORD_REJECT_WEAK", "false")
	if PasswordWeakCheckEnabled() {
		t.Fatal("false 应关闭弱口令拒绝")
	}
	t.Setenv("PASSWORD_REJECT_WEAK", "off")
	if PasswordWeakCheckEnabled() {
		t.Fatal("off 应关闭弱口令拒绝")
	}
	t.Setenv("PASSWORD_REJECT_WEAK", "0")
	if PasswordWeakCheckEnabled() {
		t.Fatal("0 应关闭弱口令拒绝")
	}
	t.Setenv("PASSWORD_REJECT_WEAK", "yes")
	if !PasswordWeakCheckEnabled() {
		t.Fatal("其它值与缺省都应保持开启")
	}
	t.Setenv("PASSWORD_REJECT_WEAK", "")
	if !PasswordWeakCheckEnabled() {
		t.Fatal("空串应回退默认开启")
	}
}

func TestReasonNeverEchoesPassword(t *testing.T) {
	for _, pass := range []string{"password123", "Aa123456", "x1381234y"} {
		reason := CheckPasswordStrength(pass, "13812345678")
		if reason == "" {
			continue
		}
		if strings.Contains(reason, pass) {
			t.Fatalf("拒绝原因 %q 不应回显口令原文 %q", reason, pass)
		}
	}
}

func TestShortPasswordRejected(t *testing.T) {
	if reason := CheckPasswordStrength("Ab@12", ""); reason == "" {
		t.Fatal("短口令应被拒绝")
	}
}

// 误伤底线：5 位数字（Word@12345 的标准形态）不触发连续数字规则；
// 手机号规则只看 ≥6 位数字片段。
func TestNearMissThresholds(t *testing.T) {
	if reason := CheckPasswordStrength("Guard@12345", "13812345678"); reason != "" {
		t.Fatalf("Guard@12345 不应触发连续数字规则（12345 是 5 位），原因 %q", reason)
	}
	if reason := CheckPasswordStrength("Wrong@11111", "13812345678"); reason != "" {
		t.Fatalf("Wrong@11111 不应触发重复规则（11111 是 5 位），原因 %q", reason)
	}
	if reason := CheckPasswordStrength("Ok12345x!", "13812345678"); reason != "" {
		t.Fatalf("数字片段 12345 不足 6 位，不应触发手机号规则，原因 %q", reason)
	}
}
