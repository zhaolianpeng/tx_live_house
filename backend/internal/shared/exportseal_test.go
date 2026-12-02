package shared

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// roundTrip 验证「密封 → JSON 往返（用户拿到的就是文件里的形态）→ 解开」整条链。
func roundTrip(t *testing.T, pass string, plaintext []byte) map[string]any {
	t.Helper()
	env, err := SealExport(pass, plaintext)
	if err != nil {
		t.Fatalf("SealExport: %v", err)
	}
	// 模拟「写进文件再读回来」：信封经过一次 JSON 序列化/反序列化。
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	var reloaded map[string]any
	if err := json.Unmarshal(raw, &reloaded); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	got, err := OpenExportEnvelope(reloaded, pass)
	if err != nil {
		t.Fatalf("OpenExportEnvelope: %v", err)
	}
	if string(got) != string(plaintext) {
		t.Fatalf("round-trip 不一致：\n得  %q\n期  %q", string(got[:min(64, len(got))]), string(plaintext[:min(64, len(plaintext))]))
	}
	return reloaded
}

func TestSealExportRoundTrip(t *testing.T) {
	t.Setenv("EXPORT_PBKDF2_ITERATIONS", "100000")
	roundTrip(t, "Export@12345", []byte(`{"profile":{"phone":"13900000001"}}`))
}

// 错口令必须被 GCM 认证拒绝，且错误信息不区分「口令错」还是「文件被改」。
func TestSealExportRejectsWrongPassphrase(t *testing.T) {
	t.Setenv("EXPORT_PBKDF2_ITERATIONS", "100000")
	env, _ := SealExport("Export@12345", []byte("secret-payload"))
	raw, _ := json.Marshal(env)
	var reloaded map[string]any
	_ = json.Unmarshal(raw, &reloaded)
	if _, err := OpenExportEnvelope(reloaded, "Export@1234"); err == nil {
		t.Fatal("错误口令不应解开信封")
	}
	if _, err := OpenExportEnvelope(reloaded, ""); err == nil {
		t.Fatal("空口令不应解开信封")
	}
}

// 文件在用户手里可能被改：任何对密文 / nonce / 摘要的篡改都必须被拒绝。
func TestSealExportRejectsTampering(t *testing.T) {
	t.Setenv("EXPORT_PBKDF2_ITERATIONS", "100000")
	pass := "Export@12345"
	env := roundTrip(t, pass, []byte(`{"orders":[]}`))

	mutate := func(fn func(map[string]any)) map[string]any {
		cp := map[string]any{}
		raw, _ := json.Marshal(env)
		_ = json.Unmarshal(raw, &cp)
		fn(cp)
		return cp
	}
	cases := map[string]map[string]any{
		// 篡改必须落在**有效位**上：直接改 base64 末字符时，末字符的低位可能是
		// 解码时被忽略的填充比特（GCM 密文长度常不是 3 的倍数），改完解码结果完全一样，
		// 于是「篡改未被发现」其实是密文没变——这会让用例偶发失败（约 1/4 概率）。
		// 正确做法：先解码、翻一个字节、再编码。
		"改密文末位": mutate(func(m map[string]any) {
			ct, _ := m["ciphertext"].(string)
			raw, err := base64.RawStdEncoding.DecodeString(ct)
			if err != nil || len(raw) == 0 {
				t.Fatalf("密文无法解码：%v", err)
			}
			raw[len(raw)-1] ^= 0x01
			m["ciphertext"] = base64.RawStdEncoding.EncodeToString(raw)
		}),
		"换 nonce": mutate(func(m map[string]any) { m["nonce"] = base64.RawStdEncoding.EncodeToString(make([]byte, 12)) }),
		"改明文摘要":   mutate(func(m map[string]any) { m["plaintext_sha256"] = strings.Repeat("0", 64) }),
		"砍掉密文":    mutate(func(m map[string]any) { m["ciphertext"] = "" }),
		"空信封":     {},
	}
	for name, env := range cases {
		if _, err := OpenExportEnvelope(env, pass); err == nil {
			t.Fatalf("%s：被篡改的信封被解开", name)
		}
	}
}

// 每次密封的盐与 nonce 必须独立，否则同一口令导出两份就退化成确定性加密。
func TestSealExportUsesFreshSaltAndNonce(t *testing.T) {
	t.Setenv("EXPORT_PBKDF2_ITERATIONS", "100000")
	a, _ := SealExport("Export@12345", []byte("same"))
	b, _ := SealExport("Export@12345", []byte("same"))
	if a["salt"] == b["salt"] {
		t.Fatal("两次密封的盐相同（确定性加密：相同口令 + 相同明文 = 相同密文）")
	}
	if a["nonce"] == b["nonce"] {
		t.Fatal("两次密封的 nonce 相同")
	}
	if a["ciphertext"] == b["ciphertext"] {
		t.Fatal("相同明文两次密封得到相同密文")
	}
}

// 信封自描述：算法 / 轮数 / AAD / 摘要都在，用户侧工具不需要猜配置。
func TestSealExportEnvelopeIsSelfDescribing(t *testing.T) {
	t.Setenv("EXPORT_PBKDF2_ITERATIONS", "120000")
	env := roundTrip(t, "Export@12345", []byte("payload"))
	if env["format"] != "liveplatform-export" || env["encryption"] != "aes-256-gcm" {
		t.Fatalf("信封算法标识不正确：%v / %v", env["format"], env["encryption"])
	}
	kdf, _ := env["kdf"].(map[string]any)
	if kdf["algorithm"] != "pbkdf2-hmac-sha256" || kdf["iterations"] != float64(120000) {
		t.Fatalf("KDF 参数未写入信封：%v", kdf)
	}
	if env["aad"] != exportAAD {
		t.Fatalf("AAD 未写入信封：%v", env["aad"])
	}
	if d, _ := env["plaintext_sha256"].(string); len(d) != 64 {
		t.Fatalf("明文摘要形态不正确：%q", d)
	}
}

// 轮数参数夹紧：低于 OWASP 下界（100k）直接抬上去，高于上限压下来，非法值回默认。
func TestExportPBKDF2IterationsClamped(t *testing.T) {
	t.Setenv("EXPORT_PBKDF2_ITERATIONS", "")
	if got := ExportPBKDF2Iterations(); got != defExportIterations {
		t.Fatalf("默认轮数 = %d", got)
	}
	t.Setenv("EXPORT_PBKDF2_ITERATIONS", "1000")
	if got := ExportPBKDF2Iterations(); got != minExportIterations {
		t.Fatalf("低于下界应夹紧到 %d，实际 %d", minExportIterations, got)
	}
	t.Setenv("EXPORT_PBKDF2_ITERATIONS", "99999999")
	if got := ExportPBKDF2Iterations(); got != maxExportIterations {
		t.Fatalf("高于上限应压回 %d，实际 %d", maxExportIterations, got)
	}
	t.Setenv("EXPORT_PBKDF2_ITERATIONS", "abc")
	if got := ExportPBKDF2Iterations(); got != defExportIterations {
		t.Fatalf("非法值应回默认，实际 %d", got)
	}
}

// 口令校验值绑定 EXPORT_SECRET：换密钥后旧校验值失效（密钥轮换即口令重置），
// 且不带密钥无法从校验值反推口令。
func TestExportPassphraseCheckBindsSecret(t *testing.T) {
	t.Setenv("EXPORT_SECRET", "secret-one")
	check := ExportPassphraseCheck("Export@12345")
	if !ExportPassphraseMatches(check, "Export@12345") {
		t.Fatal("正确口令应通过校验")
	}
	if ExportPassphraseMatches(check, "Export@1234") {
		t.Fatal("错误口令不应通过校验")
	}
	t.Setenv("EXPORT_SECRET", "secret-two")
	if ExportPassphraseMatches(check, "Export@12345") {
		t.Fatal("换密钥后旧校验值不应继续有效（轮换密钥应作废在途凭据）")
	}
	// 校验值本身不含口令信息
	if strings.Contains(check, "Export") {
		t.Fatalf("校验值疑似泄露口令：%q", check)
	}
}
