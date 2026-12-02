package user

import (
	"strings"
	"testing"
)

// v3.17：种子账号的口令不能再写死在代码里。
//
// 写死的口令等于「任何拿到仓库的人都知道公网实例的管理员口令」。演示环境可以公开，
// 但一旦这台机器能被公网访问，它就是一条真实的管理入口泄露路径——口令不该由代码决定。

func TestSeedPasswordsDefaultToDemoValues(t *testing.T) {
	t.Setenv("SEED_ADMIN_PASSWORD", "")
	t.Setenv("SEED_DEMO_PASSWORD", "")
	admin, demo, err := seedPasswords()
	if err != nil {
		t.Fatalf("默认值不应报错：%v", err)
	}
	// 默认值必须与仓库文档/冒烟一致，否则本地一键启动就登不进去。
	if admin != "Admin@12345" || demo != "Demo@12345" {
		t.Fatalf("默认口令被意外改动：admin=%q demo=%q", admin, demo)
	}
}

func TestSeedPasswordsFromEnv(t *testing.T) {
	const adminPW = "Adm1n-Str0ng-Passw0rd"
	const demoPW = "Dem0-Str0ng-Passw0rd"
	t.Setenv("SEED_ADMIN_PASSWORD", adminPW)
	t.Setenv("SEED_DEMO_PASSWORD", demoPW)
	admin, demo, err := seedPasswords()
	if err != nil {
		t.Fatalf("合法配置不应报错：%v", err)
	}
	if admin != adminPW || demo != demoPW {
		t.Fatalf("未采用环境变量：admin=%q demo=%q", admin, demo)
	}
}

// 过短必须报错而不是静默回退默认：回退会让运维以为「我改过了」，
// 实际仍在用公开口令 —— 那比启动失败危险得多。
func TestSeedPasswordRejectsTooShort(t *testing.T) {
	t.Setenv("SEED_ADMIN_PASSWORD", "short123")
	if _, _, err := seedPasswords(); err == nil {
		t.Fatal("过短的种子口令应被拒绝")
	} else if !strings.Contains(err.Error(), "SEED_ADMIN_PASSWORD") {
		t.Fatalf("错误信息应指明是哪个变量：%v", err)
	}

	t.Setenv("SEED_ADMIN_PASSWORD", "Long-Enough-Passw0rd")
	t.Setenv("SEED_DEMO_PASSWORD", "short")
	if _, _, err := seedPasswords(); err == nil {
		t.Fatal("演示账号口令过短同样应被拒绝")
	} else if !strings.Contains(err.Error(), "SEED_DEMO_PASSWORD") {
		t.Fatalf("错误信息应指明是哪个变量：%v", err)
	}
}

// 环境变量改了之后，种子账号必须真的能用新口令登录 —— 否则「可配置」只是字面功夫。
func TestSeededAdminUsesConfiguredPassword(t *testing.T) {
	const pw = "Adm1n-Str0ng-Passw0rd"
	t.Setenv("SEED_ADMIN_PASSWORD", pw)
	_, mux := testService(t) // New() 会走 seed()
	if code, _ := postJSON(t, mux, "/api/v1/auth/login", map[string]string{
		"phone": "13800000000", "password": pw,
	}); code != 200 {
		t.Fatalf("配了新口令应能用它登录，实际 code=%d", code)
	}
	if code, _ := postJSON(t, mux, "/api/v1/auth/login", map[string]string{
		"phone": "13800000000", "password": "Admin@12345",
	}); code == 200 {
		t.Fatal("默认口令不应还能登录（说明种子仍写死旧值）")
	}
}
