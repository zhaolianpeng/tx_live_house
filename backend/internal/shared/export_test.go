package shared

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// v2.7：导出凭据的签名、有效期与归属绑定。
// 重点不是「能签发」，而是「换个用户、改个字节、过一秒就都不认」。

func TestSignExportTicketRoundTrip(t *testing.T) {
	exp := time.Now().Add(10 * time.Minute)
	token := SignExportTicket("exp_abc", "usr_demo", exp)
	if strings.Count(token, ".") != 2 {
		t.Fatalf("凭据应为 tid.exp.sig 三段，实际 %q", token)
	}
	tid, gotExp, err := VerifyExportTicket(token, "usr_demo")
	if err != nil {
		t.Fatalf("本人凭据应校验通过：%v", err)
	}
	if tid != "exp_abc" || gotExp.Unix() != exp.Unix() {
		t.Fatalf("解析结果不符：tid=%q exp=%v", tid, gotExp)
	}
}

func TestVerifyExportTicketRejectsOtherUser(t *testing.T) {
	token := SignExportTicket("exp_abc", "usr_demo", time.Now().Add(time.Minute))
	// 凭据被他人拿到：签名里的 uid 不匹配，必须拒绝（不能只靠查表兜底）。
	if _, _, err := VerifyExportTicket(token, "usr_other"); err == nil {
		t.Fatal("他人使用同一凭据必须被拒绝")
	}
}

func TestVerifyExportTicketRejectsTampering(t *testing.T) {
	exp := time.Now().Add(time.Minute)
	token := SignExportTicket("exp_abc", "usr_demo", exp)
	parts := strings.Split(token, ".")
	cases := map[string]string{
		"改工单ID": parts[0] + "x." + parts[1] + "." + parts[2],
		"改过期时间": parts[0] + "." + strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10) + "." + parts[2],
		"改签名":   parts[0] + "." + parts[1] + "." + flipLast(parts[2]),
		"截断":    parts[0] + "." + parts[1],
		"加一段":   token + ".extra",
		"空工单":   "." + parts[1] + "." + parts[2],
	}
	for name, bad := range cases {
		if _, _, err := VerifyExportTicket(bad, "usr_demo"); err == nil {
			t.Fatalf("%s 后仍被接受：%q", name, bad)
		}
	}
}

func flipLast(s string) string {
	if s == "" {
		return "x"
	}
	last := s[len(s)-1]
	if last == 'A' {
		return s[:len(s)-1] + "B"
	}
	return s[:len(s)-1] + "A"
}

func TestVerifyExportTicketRejectsExpired(t *testing.T) {
	token := SignExportTicket("exp_abc", "usr_demo", time.Now().Add(-time.Second))
	if _, _, err := VerifyExportTicket(token, "usr_demo"); err == nil {
		t.Fatal("已过期凭据必须被拒绝")
	}
}

func TestExportTicketEnvDefaults(t *testing.T) {
	cases := []struct {
		ttl   string
		want  time.Duration
		limit string
		n     int
	}{
		{"", 10 * time.Minute, "", 3},
		{"5m", 5 * time.Minute, "5", 5},
		{"30s", 30 * time.Second, "1", 1},
		{"bogus", 10 * time.Minute, "bogus", 3},
		{"0s", 10 * time.Minute, "0", 3},
		{"-1m", 10 * time.Minute, "-2", 3},
	}
	for _, c := range cases {
		t.Setenv("EXPORT_TICKET_TTL", c.ttl)
		t.Setenv("EXPORT_DAILY_LIMIT", c.limit)
		if got := ExportTicketTTL(); got != c.want {
			t.Fatalf("TTL=%q -> %v, want %v", c.ttl, got, c.want)
		}
		if got := ExportDailyLimit(); got != c.n {
			t.Fatalf("LIMIT=%q -> %d, want %d", c.limit, got, c.n)
		}
	}
	if ExportLimitWindow() != 24*time.Hour {
		t.Fatalf("频次窗口应为 24h，实际 %v", ExportLimitWindow())
	}
}

func TestExportSecretFallsBackToJWTSecret(t *testing.T) {
	t.Setenv("EXPORT_SECRET", "")
	t.Setenv("JWT_SECRET", "jwt-only-secret")
	if got := ExportSecret(); got != "jwt-only-secret" {
		t.Fatalf("未单独配置时应回退 JWT_SECRET，实际 %q", got)
	}
	t.Setenv("EXPORT_SECRET", "dedicated-export-secret")
	if got := ExportSecret(); got != "dedicated-export-secret" {
		t.Fatalf("单独配置应优先，实际 %q", got)
	}
}

// User.ExportView 是「本人副本」的账户段：本人手机号与出生日期给全，
// 但密码摘要与盐绝不能出现（数据可携带不等于泄露凭证）。
func TestUserExportViewExcludesCredentials(t *testing.T) {
	u := User{ID: "usr_x", Phone: "13900000001", Salt: "s3cr3t-salt",
		PasswordHash: "hash-value", Nickname: "张三", Role: "user",
		KYCStatus: "verified", BirthDate: "1990-06-07", Adult: true, Status: "active"}
	v := u.ExportView()
	if v["phone"] != "13900000001" {
		t.Fatalf("本人副本应给出完整手机号，实际 %v", v["phone"])
	}
	for _, k := range []string{"salt", "password_hash", "password", "id_number"} {
		if _, ok := v[k]; ok {
			t.Fatalf("导出视图不应包含 %q", k)
		}
	}
	for k, val := range v {
		s, _ := val.(string)
		if strings.Contains(s, "s3cr3t-salt") || strings.Contains(s, "hash-value") {
			t.Fatalf("字段 %q 泄露了凭证内容：%v", k, val)
		}
	}
}

// 导出凭据放在 URL 路径上，访问日志必须脱敏：能读日志的人不该能换走一份副本。
func TestRedactPathHidesExportToken(t *testing.T) {
	token := "exp_abc.1799999999.c2ln"
	if got := RedactPath("/api/v1/account/export/" + token); got != "/api/v1/account/export/{token}" {
		t.Fatalf("导出路径应整体脱敏，实际 %q", got)
	}
	if strings.Contains(RedactPath("/api/v1/account/export/"+token), token) {
		t.Fatal("脱敏后不得残留 token")
	}
	// 其余路径原样记录，否则排障时看不出到底打了哪个接口。
	for _, p := range []string{"/api/v1/account/export", "/api/v1/users/me", "/api/v1/rooms/rm_1/ws"} {
		if got := RedactPath(p); got != p {
			t.Fatalf("非敏感路径不应改写：%q -> %q", p, got)
		}
	}
}
