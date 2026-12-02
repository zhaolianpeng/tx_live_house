package shared

import (
	"strconv"
	"testing"
	"time"
)

// v2.8：支付回调验签、时间窗与演示直付开关。

func payHeaders(ts, nonce string, body []byte) (string, string, string) {
	return ts, nonce, SignPayCallback(ts, nonce, body)
}

func TestPayCallbackSignatureRoundTrip(t *testing.T) {
	t.Setenv("PAY_SECRET", "pay-test-secret")
	body := []byte(`{"order_id":"ord_1","trade_no":"T1","amount_fen":100,"status":"paid"}`)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	t1, n1, sig := payHeaders(ts, "nonce-1", body)

	if err := VerifyPayCallback("", t1, n1, sig, body, time.Now()); err != nil {
		t.Fatalf("正确签名应通过：%v", err)
	}
	// 同一报文换一个 nonce：签名覆盖了 nonce，必须失效。
	if err := VerifyPayCallback("", t1, "nonce-2", sig, body, time.Now()); err == nil {
		t.Fatal("篡改 nonce 后签名必须失效")
	}
}

func TestPayCallbackRejectsTamperedBody(t *testing.T) {
	t.Setenv("PAY_SECRET", "pay-test-secret")
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	body := []byte(`{"order_id":"ord_1","amount_fen":100}`)
	t1, n1, sig := payHeaders(ts, "nonce-x", body)

	tampered := []byte(`{"order_id":"ord_1","amount_fen":1}`)
	if err := VerifyPayCallback("", t1, n1, sig, tampered, time.Now()); err == nil {
		t.Fatal("报文被改（金额从 100 改 1）后签名必须失效")
	}

	t.Setenv("PAY_SECRET", "another-secret")
	if err := VerifyPayCallback("", t1, n1, sig, body, time.Now()); err == nil {
		t.Fatal("换密钥后同一签名必须失效")
	}
}

func TestPayCallbackTimeWindow(t *testing.T) {
	t.Setenv("PAY_SECRET", "pay-test-secret")
	t.Setenv("PAY_CALLBACK_WINDOW", "5m")
	body := []byte(`{"order_id":"ord_1"}`)
	now := time.Now()

	for _, c := range []struct {
		name string
		at   time.Time
		ok   bool
	}{
		{"当前", now, true},
		{"窗口内偏旧", now.Add(-4 * time.Minute), true},
		{"窗口内偏新", now.Add(4 * time.Minute), true},
		{"过期", now.Add(-10 * time.Minute), false},
		{"未来过远", now.Add(10 * time.Minute), false},
	} {
		ts := strconv.FormatInt(c.at.Unix(), 10)
		_, n, sig := payHeaders(ts, "nonce-"+c.name, body)
		err := VerifyPayCallback("", ts, n, sig, body, now)
		if c.ok && err != nil {
			t.Fatalf("%s 应通过：%v", c.name, err)
		}
		if !c.ok && err == nil {
			t.Fatalf("%s 应被拒绝", c.name)
		}
		if !c.ok && err != nil && err != ErrPayStale {
			t.Fatalf("%s 的错误类型应为 ErrPayStale，实际 %v", c.name, err)
		}
	}
}

func TestPayCallbackRejectsMissingFields(t *testing.T) {
	t.Setenv("PAY_SECRET", "pay-test-secret")
	body := []byte(`{}`)
	if err := VerifyPayCallback("", "", "n", "sha256=00", body, time.Now()); err != ErrPayField {
		t.Fatalf("缺时间戳应报 ErrPayField，实际 %v", err)
	}
	if err := VerifyPayCallback("", "abc", "n", "sha256=00", body, time.Now()); err != ErrPayField {
		t.Fatalf("时间戳非数字应报 ErrPayField，实际 %v", err)
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	if err := VerifyPayCallback("", ts, "", "sha256=00", body, time.Now()); err != ErrPayField {
		t.Fatalf("缺 nonce 应报 ErrPayField，实际 %v", err)
	}
}

func TestPayCallbackWindowEnv(t *testing.T) {
	for _, c := range []struct {
		raw  string
		want time.Duration
	}{
		{"", 5 * time.Minute},
		{"90s", 90 * time.Second},
		{"10m", 10 * time.Minute},
		{"bogus", 5 * time.Minute},
		{"0s", 5 * time.Minute},
		{"-3m", 5 * time.Minute},
	} {
		t.Setenv("PAY_CALLBACK_WINDOW", c.raw)
		if got := PayCallbackWindow(); got != c.want {
			t.Fatalf("PAY_CALLBACK_WINDOW=%q -> %v, want %v", c.raw, got, c.want)
		}
	}
}

// ---------------------------------------------------------------------------
// v3.41 密钥轮换：多密钥并行期
// ---------------------------------------------------------------------------

func TestParseSecretKeys(t *testing.T) {
	// 裸值兼容为单密钥。
	keys, problem := ParseSecretKeys("plain-secret", "K")
	if problem != "" || len(keys) != 1 || keys[0].ID != DefaultSecretKeyID {
		t.Fatalf("裸值应解析为单密钥：%+v %s", keys, problem)
	}
	keys, problem = ParseSecretKeys("k2:new,k1:old", "K")
	if problem != "" || len(keys) != 2 || keys[0].ID != "k2" || keys[1].ID != "k1" {
		t.Fatalf("列表应按顺序解析：%+v %s", keys, problem)
	}
	for _, bad := range []string{
		"", "a:b,,c:d", ":nosecret", "noid:", "k1:a,k1:b", "a:b,onlyid",
	} {
		if _, problem := ParseSecretKeys(bad, "K"); problem == "" {
			t.Fatalf("非法格式 %q 应被拒绝", bad)
		}
	}
}

// 宽限期：机构用旧密钥签的回调仍被接受；带 key-id 头时精确选密钥。
func TestPayCallbackRotationGracePeriod(t *testing.T) {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	body := []byte(`{"order_id":"ord_1"}`)
	nonce := "nonce-rot"
	t.Setenv("PAY_SECRET", "k2:new-active,k1:old-in-grace")
	newSig := hmacHex("new-active", []byte(ts+"."+nonce+"."), body)
	oldSig := hmacHex("old-in-grace", []byte(ts+"."+nonce+"."), body)

	// 旧密钥签名（不带 key-id）：宽限期内逐一尝试，通过。
	if err := VerifyPayCallback("", ts, nonce, oldSig, body, time.Now()); err != nil {
		t.Fatalf("宽限期内旧密钥签名应被接受：%v", err)
	}
	// 新密钥签名：通过。
	if err := VerifyPayCallback("", ts, nonce, newSig, body, time.Now()); err != nil {
		t.Fatalf("活跃密钥签名应被接受：%v", err)
	}
	// 带 key-id 精确选密钥：ID 对得上才验，不逐一尝试。
	if err := VerifyPayCallback("k1", ts, nonce, oldSig, body, time.Now()); err != nil {
		t.Fatalf("带 key-id=k1 应用旧密钥验签：%v", err)
	}
	if err := VerifyPayCallback("k2", ts, nonce, oldSig, body, time.Now()); err == nil {
		t.Fatal("key-id=k2 配旧密钥签名必须失效")
	}
	if err := VerifyPayCallback("k9", ts, nonce, newSig, body, time.Now()); err == nil {
		t.Fatal("未知 key-id 必须拒绝，不得打满全部密钥")
	}
	// 列表外的密钥签名（已移除）始终拒绝。
	t.Setenv("PAY_SECRET", "k2:new-active")
	if err := VerifyPayCallback("", ts, nonce, oldSig, body, time.Now()); err == nil {
		t.Fatal("旧密钥移除后其签名必须失效")
	}
}

func TestSignPayRequestUsesActiveKey(t *testing.T) {
	t.Setenv("PAY_SECRET", "k2:new-active,k1:old")
	body := []byte(`{"action":"capture"}`)
	if got := SignPayRequest(body); got != hmacHex("new-active", body) {
		t.Fatalf("出站签名必须用活跃密钥：%s", got)
	}
	if ActivePayKeyID() != "k2" {
		t.Fatalf("活跃 key-id 应为列表第一枚：%s", ActivePayKeyID())
	}
	status := PayKeyStatus()
	if status["active_key_id"] != "k2" || status["grace_key_count"] != 1 {
		t.Fatalf("状态快照应含活跃 ID 与宽限期数量：%+v", status)
	}
	for _, k := range status["key_ids"].([]string) {
		if k == "new-active" || k == "old" {
			t.Fatal("状态快照绝不能泄露密钥本身")
		}
	}
}

// 演示直付：开发默认可用，生产恒不可用（即使误配 ALLOW_MOCK_PAY=true）。
func TestMockPayAllowed(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("ALLOW_MOCK_PAY", "")
	if !MockPayAllowed() {
		t.Fatal("开发环境默认允许演示直付")
	}
	t.Setenv("ALLOW_MOCK_PAY", "false")
	if MockPayAllowed() {
		t.Fatal("ALLOW_MOCK_PAY=false 应关闭演示直付")
	}
	t.Setenv("ALLOW_MOCK_PAY", "FALSE")
	if MockPayAllowed() {
		t.Fatal("大小写不应影响关闭")
	}

	t.Setenv("APP_ENV", "production")
	t.Setenv("ALLOW_MOCK_PAY", "true")
	if MockPayAllowed() {
		t.Fatal("生产环境即使配置 true 也必须禁用演示直付")
	}
}

func TestPayCallbackErrorMapping(t *testing.T) {
	if code, msg := PayCallbackError(ErrPaySignature); code != 401 || msg == "" {
		t.Fatalf("签名错误应映射 401，实际 %d %q", code, msg)
	}
	if code, _ := PayCallbackError(ErrPayStale); code != 401 {
		t.Fatalf("时间窗错误应映射 401，实际 %d", code)
	}
	if code, _ := PayCallbackError(ErrPayField); code != 400 {
		t.Fatalf("字段错误应映射 400，实际 %d", code)
	}
}
