package shared

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testEntity struct {
	ID    string `json:"id"`
	Value int    `json:"value"`
}

func (e testEntity) GetID() string { return e.ID }

func TestJWTRoundTrip(t *testing.T) {
	token := Sign(Claims{Sub: "usr_1", Role: "admin", Name: "审核员"}, time.Hour)
	c, err := ParseToken(token)
	if err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if c.Sub != "usr_1" || c.Role != "admin" || c.Name != "审核员" {
		t.Fatalf("claims mismatch: %+v", c)
	}
}

func TestJWTRejectsTamperedPayload(t *testing.T) {
	token := Sign(Claims{Sub: "usr_1", Role: "user"}, time.Hour)
	parts := strings.Split(token, ".")
	last := parts[1][len(parts[1])-1:]
	replacement := "A"
	if last == "A" {
		replacement = "B"
	}
	parts[1] = parts[1][:len(parts[1])-1] + replacement
	if _, err := ParseToken(strings.Join(parts, ".")); err == nil {
		t.Fatal("tampered token must be rejected")
	}
}

func TestJWTRejectsExpired(t *testing.T) {
	token := Sign(Claims{Sub: "usr_1"}, -time.Second)
	if _, err := ParseToken(token); err == nil {
		t.Fatal("expired token must be rejected")
	}
}

func TestHashChainIsOrderSensitive(t *testing.T) {
	a := HashChain("prev", "payload-A")
	b := HashChain("prev", "payload-B")
	if a == b || len(a) != 64 {
		t.Fatalf("hash chain collision or wrong length: %s / %s", a, b)
	}
	if HashChain("", "payload-A") == a {
		t.Fatal("previous hash must affect result")
	}
}

func TestPasswordVerification(t *testing.T) {
	h := HashPassword("Demo@12345")
	if !VerifyPassword("Demo@12345", "", h) {
		t.Fatal("correct password rejected")
	}
	if VerifyPassword("wrong-password", "", h) {
		t.Fatal("wrong password accepted")
	}
}

func TestMemTableContract(t *testing.T) {
	tb := newMemTable[testEntity]("test_entities")
	tb.Put(testEntity{ID: "a", Value: 1})
	tb.Put(testEntity{ID: "b", Value: 2})
	if tb.Count() != 2 {
		t.Fatalf("count = %d, want 2", tb.Count())
	}
	if v, ok := tb.Get("a"); !ok || v.Value != 1 {
		t.Fatalf("get a = %+v, ok=%v", v, ok)
	}
	if got := tb.Find(func(e testEntity) bool { return e.Value > 1 }); len(got) != 1 {
		t.Fatalf("find returned %d items", len(got))
	}
	updated, ok, err := tb.Mutate("a", func(e *testEntity) error { e.Value = 9; return nil })
	if err != nil || !ok || updated.Value != 9 {
		t.Fatalf("mutate failed: %+v ok=%v err=%v", updated, ok, err)
	}
	if !tb.Delete("b") || tb.Count() != 1 {
		t.Fatal("delete failed")
	}
}

func TestIdentityTrustsGatewayHeaderOnly(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/api/v1/users/me", nil)
	r.Header.Set("X-User-ID", "forged")
	if uid, _, _ := Identity(r); uid != "" {
		t.Fatal("client-supplied identity header accepted without gateway marker")
	}
	r.Header.Set("X-Gateway", "1")
	if uid, role, _ := Identity(r); uid != "forged" || role != "" {
		t.Fatalf("gateway identity not propagated: uid=%s role=%s", uid, role)
	}
}

func TestValidateProductionConfig(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("JWT_SECRET", "")
	t.Setenv("INTERNAL_TOKEN", "")
	t.Setenv("DATABASE_DSN", "")
	if err := ValidateProductionConfig(); err == nil {
		t.Fatal("production mode accepted default secrets")
	}
	t.Setenv("JWT_SECRET", "k1")
	t.Setenv("INTERNAL_TOKEN", "k2")
	t.Setenv("DATABASE_DSN", "user:pass@tcp(db:3306)/live")
	if err := ValidateProductionConfig(); err == nil {
		t.Fatal("production mode accepted missing TURN relay")
	}
	// v2.3：固定用户名/口令模式（缺 TURN_SECRET）必须被拒绝。
	t.Setenv("TURN_URL", "turn:turn.example.com:3478")
	if err := ValidateProductionConfig(); err == nil {
		t.Fatal("production mode accepted static TURN credentials")
	}
	// v2.4：仅有明文 turn: 中继同样被拒绝，必须存在 turns: TLS 中继。
	t.Setenv("TURN_SECRET", "s3")
	if err := ValidateProductionConfig(); err == nil {
		t.Fatal("production mode accepted plaintext-only TURN relay")
	}
	t.Setenv("TURN_URLS", "turn:turn.example.com:3478,turns:turn.example.com:443?transport=tcp")
	t.Setenv("TURN_URL", "")
	if err := ValidateProductionConfig(); err == nil {
		t.Fatal("production mode accepted local-only moderation")
	}
	t.Setenv("MODERATION_PROVIDER", "http")
	t.Setenv("MODERATION_ENDPOINT", "https://moderation.example.com/v1/check")
	t.Setenv("MODERATION_SECRET", "mod-secret")
	// v2.8：支付回调没有验签密钥 = 任何人都能伪造「已支付」，必须拒绝启动。
	if err := ValidateProductionConfig(); err == nil {
		t.Fatal("production mode accepted missing PAY_SECRET")
	}
	t.Setenv("PAY_SECRET", "pay-k3")
	// 演示直付未显式关闭同样拒绝（注意不能用 MockPayAllowed() 判断：
	// 它在生产恒为 false，会让守卫永远通过）。
	if err := ValidateProductionConfig(); err == nil {
		t.Fatal("production mode accepted client-side mock payment")
	}
	t.Setenv("ALLOW_MOCK_PAY", "false")
	// v3.35：预授权适配层不能停在 log/mock，生产必须指定机构端点。
	if err := ValidateProductionConfig(); err == nil || !strings.Contains(err.Error(), "PAY_PROVIDER=http") {
		t.Fatalf("production mode accepted mock preauth provider: %v", err)
	}
	t.Setenv("PAY_PROVIDER", "http")
	if err := ValidateProductionConfig(); err == nil || !strings.Contains(err.Error(), "PAY_ENDPOINT") {
		t.Fatalf("production mode accepted preauth provider without endpoint: %v", err)
	}
	t.Setenv("PAY_ENDPOINT", "https://pay.example.com/v1")
	// v3.40：对账文件源不能停在 log/mock——那意味着 T+1 核销永远靠人工导入，
	// 缺口 advisory 会一直挂着没人处理。生产必须 http 且 endpoint/secret 齐全。
	if err := ValidateProductionConfig(); err == nil || !strings.Contains(err.Error(), "RECON_PROVIDER=http") {
		t.Fatalf("production mode accepted log-only recon fetcher: %v", err)
	}
	t.Setenv("RECON_PROVIDER", "http")
	if err := ValidateProductionConfig(); err == nil || !strings.Contains(err.Error(), "RECON_ENDPOINT") {
		t.Fatalf("production mode accepted recon fetcher without endpoint: %v", err)
	}
	t.Setenv("RECON_ENDPOINT", "https://recon.example.com/v1/statements")
	if err := ValidateProductionConfig(); err == nil || !strings.Contains(err.Error(), "RECON_SECRET") {
		t.Fatalf("production mode accepted unsigned recon fetcher: %v", err)
	}
	t.Setenv("RECON_SECRET", "recon-k6")
	// v3.8：验证码不能写日志（日志会落盘并被采集），生产必须接真实短信通道。
	if err := ValidateProductionConfig(); err == nil || !strings.Contains(err.Error(), "SMS_PROVIDER=http") {
		t.Fatalf("production mode accepted log-only SMS channel: %v", err)
	}
	t.Setenv("SMS_PROVIDER", "http")
	t.Setenv("SMS_ENDPOINT", "https://sms.example.com/v1/send")
	if err := ValidateProductionConfig(); err == nil || !strings.Contains(err.Error(), "SMS_SECRET") {
		t.Fatalf("production mode accepted unsigned SMS channel: %v", err)
	}
	t.Setenv("SMS_SECRET", "sms-k4")
	// v3.11：argon2id 只让爆破变慢，摘要本身仍会随库一起泄露；
	// 生产必须启用信封加密（密钥由 KMS 下发），否则拒绝启动。
	if err := ValidateProductionConfig(); err == nil || !strings.Contains(err.Error(), "SECRET_BOX_KEYS") {
		t.Fatalf("production mode accepted unsealed password digests: %v", err)
	}
	t.Setenv("SECRET_BOX_KEYS", "k1:"+testBoxKey())
	t.Setenv("SECRET_BOX_KEY_ID", "k1")
	// v3.12：生产必须对管理员强制两步验证——管理员的口令被撞开等于整条
	// 审核 / 封禁 / 看板链路失守，而管理端入口与普通用户是同一条。
	if err := ValidateProductionConfig(); err == nil || !strings.Contains(err.Error(), "MFA_REQUIRED_ROLES") {
		t.Fatalf("production mode accepted admin without two-factor: %v", err)
	}
	// 配了但不含 admin 等于没配：最常见的误配是照着示例写成 user,provider。
	t.Setenv("MFA_REQUIRED_ROLES", "user,provider")
	if err := ValidateProductionConfig(); err == nil || !strings.Contains(err.Error(), "需包含 admin") {
		t.Fatalf("production mode accepted MFA policy without admin: %v", err)
	}
	t.Setenv("MFA_REQUIRED_ROLES", "admin")
	// v3.30：用户触达出口必须接服务商；log 通道只能用于本机联调。
	if err := ValidateProductionConfig(); err == nil || !strings.Contains(err.Error(), "NOTIFY_PROVIDER=http") {
		t.Fatalf("production mode accepted log-only user notifications: %v", err)
	}
	t.Setenv("NOTIFY_PROVIDER", "http")
	t.Setenv("NOTIFY_ENDPOINT", "https://notify.example.com/v1/send")
	if err := ValidateProductionConfig(); err == nil || !strings.Contains(err.Error(), "NOTIFY_SECRET") {
		t.Fatalf("production mode accepted unsigned user notifications: %v", err)
	}
	t.Setenv("NOTIFY_SECRET", "notify-k5")
	// v3.33：上传目录必须显式配置且不能在网关静态目录内，否则未审图片可被
	// 无鉴权的 static() 直接取走。
	if err := ValidateProductionConfig(); err == nil || !strings.Contains(err.Error(), "UPLOAD_DIR") {
		t.Fatalf("production mode accepted unseparated upload dir: %v", err)
	}
	webDir := t.TempDir()
	t.Setenv("WEB_DIST", webDir)
	t.Setenv("UPLOAD_DIR", filepath.Join(webDir, "uploads"))
	if err := ValidateProductionConfig(); err == nil || !strings.Contains(err.Error(), "UPLOAD_DIR 不能位于") {
		t.Fatalf("production mode accepted upload dir inside web root: %v", err)
	}
	t.Setenv("UPLOAD_DIR", t.TempDir())
	// v3.62：快照完整性签名密钥。生产强制 DATABASE_DSN，但 MySQL 不可用时会
	// fallback 到内存表；若配了 SNAPSHOT_DIR，无签名快照可被离线篡改后重启生效。
	if err := ValidateProductionConfig(); err == nil || !strings.Contains(err.Error(), "SNAPSHOT_HMAC_KEY") {
		t.Fatalf("production mode accepted unsigned snapshots: %v", err)
	}
	t.Setenv("SNAPSHOT_HMAC_KEY", "snap-k7")
	// v3.63：生产 HTTPS 部署必须启用 HSTS（180 天起，网关随响应下发）。
	if err := ValidateProductionConfig(); err == nil || !strings.Contains(err.Error(), "HSTS_MAX_AGE") {
		t.Fatalf("production mode accepted missing HSTS: %v", err)
	}
	t.Setenv("HSTS_MAX_AGE", "15552000")
	// v3.64：新设备冷却窗生产必须 >= 24 小时。
	if err := ValidateProductionConfig(); err == nil || !strings.Contains(err.Error(), "DEVICE_TRUST_COOLDOWN_HOURS") {
		t.Fatalf("production mode accepted missing device cooldown: %v", err)
	}
	t.Setenv("DEVICE_TRUST_COOLDOWN_HOURS", "24")
	if err := ValidateProductionConfig(); err != nil {
		t.Fatalf("valid production config rejected: %v", err)
	}
	// fail-open 属于可用性优先策略，生产不允许。
	t.Setenv("MODERATION_FAIL_MODE", "open")
	if err := ValidateProductionConfig(); err == nil {
		t.Fatal("production mode accepted fail-open moderation policy")
	}
	t.Setenv("MODERATION_FAIL_MODE", "closed")
	if err := ValidateProductionConfig(); err != nil {
		t.Fatalf("fail-closed policy rejected: %v", err)
	}
	// v3.3：密码摘要参数允许按机器规格调整，但不允许低于 OWASP 最低配置——
	// 「省 CPU」不能拿抗爆破强度去换。
	t.Setenv("PASSWORD_ARGON2_MEMORY", "8192")
	if err := ValidateProductionConfig(); err == nil || !strings.Contains(err.Error(), "密码摘要参数过弱") {
		t.Fatalf("production mode accepted weak argon2 memory: %v", err)
	}
	t.Setenv("PASSWORD_ARGON2_MEMORY", "65536")
	t.Setenv("PASSWORD_ARGON2_ITERATIONS", "1")
	if err := ValidateProductionConfig(); err == nil || !strings.Contains(err.Error(), "密码摘要参数过弱") {
		t.Fatalf("production mode accepted weak argon2 iterations: %v", err)
	}
	t.Setenv("PASSWORD_ARGON2_ITERATIONS", "3")
	if err := ValidateProductionConfig(); err != nil {
		t.Fatalf("compliant argon2 params rejected: %v", err)
	}
}
