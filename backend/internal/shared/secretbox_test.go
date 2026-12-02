package shared

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

// v3.11：密码摘要的信封加密。
//
// 关注四件事：能解回来、绑定用户（换行即失效）、篡改可检出、以及「未配置时
// 行为与上一版完全一致」——最后一条决定了升级不需要停机迁移。

func testBoxKey() string  { return base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)) }
func testBoxKey2() string { return base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)) }

func enableBox(t *testing.T, keys, active string) {
	t.Helper()
	t.Setenv("SECRET_BOX_KEYS", keys)
	t.Setenv("SECRET_BOX_KEY_ID", active)
}

func TestSealOpenRoundTrip(t *testing.T) {
	enableBox(t, "k1:"+testBoxKey(), "k1")
	if !SecretBoxEnabled() {
		t.Fatal("配置了密钥环却未启用")
	}
	const plain = "$argon2id$v=19$m=8192,t=1,p=1$c2FsdA$aGFzaA"
	sealed, err := SealPasswordHash("usr_1", plain)
	if err != nil {
		t.Fatalf("加密失败：%v", err)
	}
	if !SecretSealed(sealed) || !strings.HasPrefix(sealed, sealedPrefix+"k1:") {
		t.Fatalf("密文应带 key id 前缀，实际 %q", sealed[:min(24, len(sealed))])
	}
	if strings.Contains(sealed, plain) {
		t.Fatal("密文里不应出现明文摘要")
	}
	got, err := OpenPasswordHash("usr_1", sealed)
	if err != nil || got != plain {
		t.Fatalf("解密应还原原文，实际 %q err=%v", got, err)
	}
	if kid := SecretKeyIDOf(sealed); kid != "k1" {
		t.Fatalf("密文 key id 应为 k1，实际 %q", kid)
	}
}

func TestSealBindsUserID(t *testing.T) {
	enableBox(t, "k1:"+testBoxKey(), "k1")
	sealed, err := SealPasswordHash("usr_a", "hash-a")
	if err != nil {
		t.Fatalf("加密失败：%v", err)
	}
	// 把 A 的密文搬到 B 行上必须解不开：否则「换成自己知道口令的摘要」就是降级攻击。
	if _, err := OpenPasswordHash("usr_b", sealed); err == nil {
		t.Fatal("密文不应能跨用户解密（AAD 未生效）")
	}
}

func TestSealDetectsTampering(t *testing.T) {
	enableBox(t, "k1:"+testBoxKey(), "k1")
	sealed, _ := SealPasswordHash("usr_1", "hash-1")
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(sealed, sealedPrefix+"k1:"))
	if err != nil {
		t.Fatalf("密文格式不符：%v", err)
	}
	raw[len(raw)-1] ^= 0x01
	tampered := sealedPrefix + "k1:" + base64.RawURLEncoding.EncodeToString(raw)
	if _, err := OpenPasswordHash("usr_1", tampered); err == nil {
		t.Fatal("被篡改的密文应认证失败")
	}
}

func TestSealKeyRotation(t *testing.T) {
	// 轮换：k1 加密的旧记录仍能解开，新写入用 k2。
	enableBox(t, "k1:"+testBoxKey()+",k2:"+testBoxKey2(), "k1")
	old, _ := SealPasswordHash("usr_1", "old-hash")
	if SecretKeyIDOf(old) != "k1" {
		t.Fatalf("应使用活跃密钥 k1")
	}

	enableBox(t, "k1:"+testBoxKey()+",k2:"+testBoxKey2(), "k2")
	if got := SecretBoxKeyID(); got != "k2" {
		t.Fatalf("活跃 key id 应为 k2，实际 %q", got)
	}
	if plain, err := OpenPasswordHash("usr_1", old); err != nil || plain != "old-hash" {
		t.Fatalf("旧密钥加密的记录在轮换后仍应可解：%q err=%v", plain, err)
	}
	fresh, _ := SealPasswordHash("usr_1", "new-hash")
	if SecretKeyIDOf(fresh) != "k2" {
		t.Fatalf("轮换后新写入应使用 k2，实际 %q", SecretKeyIDOf(fresh))
	}

	// 直接删掉旧密钥：存量记录立即解不开——这正是必须在密钥环里保留旧密钥的原因。
	enableBox(t, "k2:"+testBoxKey2(), "k2")
	if _, err := OpenPasswordHash("usr_1", old); err == nil ||
		!strings.Contains(err.Error(), "k1") {
		t.Fatalf("缺旧密钥时应明确报出 key id，实际 %v", err)
	}
}

func TestSealDisabledKeepsPreviousBehaviour(t *testing.T) {
	enableBox(t, "", "")
	if SecretBoxEnabled() {
		t.Fatal("未配置密钥环时不应启用")
	}
	if SecretBoxKeyID() != "" {
		t.Fatal("未启用时 key id 应为空")
	}
	plain, err := SealPasswordHash("usr_1", "$argon2id$v=19$m=8192,t=1,p=1$a$b")
	if err != nil || SecretSealed(plain) {
		t.Fatalf("未启用时应原样返回，实际 %q err=%v", plain, err)
	}
	if got, err := OpenPasswordHash("usr_1", plain); err != nil || got != plain {
		t.Fatalf("未启用时读取应直通，实际 %q err=%v", got, err)
	}
	if SecretBoxProblem() == "" {
		t.Fatal("生产守卫应能发现「未启用」")
	}
}

func TestSealKeyringRejectsBadConfig(t *testing.T) {
	cases := []struct{ name, keys, active string }{
		{"没有 key id 分隔符", "justakey", "k1"},
		{"密钥不是 base64", "k1:!!!notbase64!!!", "k1"},
		{"密钥长度不对", "k1:" + base64.RawStdEncoding.EncodeToString([]byte("short")), "k1"},
		{"活跃 id 不在环里", "k1:" + testBoxKey(), "k9"},
		{"key id 含空格", "k 1:" + testBoxKey(), "k1"},
	}
	for _, tc := range cases {
		enableBox(t, tc.keys, tc.active)
		if SecretBoxEnabled() {
			t.Errorf("%s：应判定配置有误", tc.name)
		}
		if SecretBoxProblem() == "" {
			t.Errorf("%s：应返回配置问题", tc.name)
		}
	}
	// 错误信息里绝不能出现密钥本身（日志会被采集）。
	enableBox(t, "k1:"+testBoxKey()+"x", "k1")
	if strings.Contains(SecretBoxProblem(), testBoxKey()) {
		t.Fatal("错误信息不得回显密钥")
	}
}

func TestSealUsesFreshNonce(t *testing.T) {
	enableBox(t, "k1:"+testBoxKey(), "k1")
	a, _ := SealPasswordHash("usr_1", "same")
	b, _ := SealPasswordHash("usr_1", "same")
	if a == b {
		t.Fatal("同一明文两次加密应产生不同密文（nonce 必须随机）")
	}
}

func TestSealRejectsOversizedCiphertext(t *testing.T) {
	enableBox(t, "k1:"+testBoxKey(), "k1")
	huge := sealedPrefix + "k1:" + strings.Repeat("A", sealedMaxLen)
	if _, err := OpenPasswordHash("usr_1", huge); err == nil {
		t.Fatal("超长密文应在解码前被拒绝")
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
