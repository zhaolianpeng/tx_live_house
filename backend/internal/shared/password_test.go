package shared

import (
	"encoding/base64"
	"strings"
	"sync"
	"testing"
	"time"
)

// fastArgon 把参数压到最小值，让密码相关测试保持毫秒级；
// 生产默认参数（64MiB/3 轮）由 PasswordParamsProblem 与生产守卫单独覆盖。
func fastArgon(t *testing.T) {
	t.Helper()
	t.Setenv("PASSWORD_ARGON2_MEMORY", "8192")
	t.Setenv("PASSWORD_ARGON2_ITERATIONS", "1")
	t.Setenv("PASSWORD_ARGON2_PARALLELISM", "1")
}

// 摘要必须自描述：算法、版本、参数、盐全写在串里，校验只靠一列。
// 否则换算法要么改表结构，要么没法判断某条记录用的是哪套参数。
func TestArgon2DigestIsSelfDescribing(t *testing.T) {
	fastArgon(t)
	h := HashPassword("Demo@12345")
	if !strings.HasPrefix(h, "$argon2id$v=19$m=8192,t=1,p=1$") {
		t.Fatalf("摘要未带自描述前缀：%s", h)
	}
	parts := strings.Split(h, "$")
	if len(parts) != 6 || parts[0] != "" {
		t.Fatalf("摘要段数不正确：%q", h)
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) != argon2SaltLen {
		t.Fatalf("盐段无法解码或长度不对：%q err=%v", parts[4], err)
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) != argon2KeyLen {
		t.Fatalf("摘要段无法解码或长度不对：%q err=%v", parts[5], err)
	}
	// 摘要要能塞进 users.password_hash（VARCHAR(255)）：换算法/加参数时先看这条。
	if len(h) > 255 {
		t.Fatalf("摘要长度 %d 超出 password_hash 列宽", len(h))
	}
}

// 每个账号的盐必须独立：同一个密码两次哈希不能相同，否则拖库后一张彩虹表通吃。
func TestHashPasswordUsesFreshSalt(t *testing.T) {
	fastArgon(t)
	a := HashPassword("Demo@12345")
	b := HashPassword("Demo@12345")
	if a == b {
		t.Fatal("同一密码两次哈希结果相同，盐没有随机化")
	}
	if !VerifyPassword("Demo@12345", "", a) || !VerifyPassword("Demo@12345", "", b) {
		t.Fatal("随机盐导致校验失败")
	}
}

func TestVerifyPasswordRejectsWrongPassword(t *testing.T) {
	fastArgon(t)
	h := HashPassword("Demo@12345")
	for _, bad := range []string{"demo@12345", "Demo@12345 ", "", "Demo@1234", "Demo@123456"} {
		if VerifyPassword(bad, "", h) {
			t.Fatalf("错误密码 %q 被接受", bad)
		}
	}
}

// 摘要被篡改（拖库后改库、复制粘贴串行、迁移脚本写坏）必须一律拒绝，
// 不能因为「解析出参数了」就把某个变体当成合法。
func TestVerifyPasswordRejectsTamperedDigest(t *testing.T) {
	fastArgon(t)
	h := HashPassword("Demo@12345")
	parts := strings.Split(h, "$")
	if len(parts) != 6 {
		t.Fatalf("摘要格式意外：%s", h)
	}
	// 篡改必须落在"有效位"上：32 字节摘要的 base64 是 43 个字符，末位只承载
	// 2 个有效比特，直接把它换成 'A'/'B' 解码后可能得到完全相同的字节 → 摘要
	// 其实没变，校验当然通过。所以先解码、翻位、再编码，篡改才是真的。
	tamperByte := func(idx int) string {
		raw, err := base64.RawStdEncoding.DecodeString(parts[5])
		if err != nil || len(raw) == 0 {
			t.Fatalf("摘要 base64 无法解码：%s", h)
		}
		if idx < 0 {
			idx += len(raw)
		}
		raw[idx] ^= 0x01
		return strings.Join([]string{"", parts[1], parts[2], parts[3], parts[4],
			base64.RawStdEncoding.EncodeToString(raw)}, "$")
	}
	tampered := map[string]string{
		"改摘要末字节": tamperByte(-1),
		"改摘要首字节": tamperByte(0),
		"换盐": strings.Join([]string{"", parts[1], parts[2], parts[3],
			base64.RawStdEncoding.EncodeToString([]byte("0123456789abcdef")), parts[5]}, "$"),
		"改内存参数": strings.Join([]string{"", parts[1], parts[2], "m=8193,t=1,p=1", parts[4], parts[5]}, "$"),
		"改版本":   strings.Join([]string{"", parts[1], "v=16", parts[3], parts[4], parts[5]}, "$"),
		"截断":    h[:len(h)-4],
		"算法标错":  strings.Join([]string{"", "argon2i", parts[2], parts[3], parts[4], parts[5]}, "$"),
		"空摘要":   "",
		"不是摘要":  "not-a-hash",
	}
	for name, bad := range tampered {
		if VerifyPassword("Demo@12345", "", bad) {
			t.Fatalf("%s：被篡改的摘要仍通过校验（%s）", name, bad)
		}
	}
}

// 参数段来自不可信来源：m=4294967295 这种串必须在分配内存之前就被拒绝，
// 否则一条坏记录就能把登录接口打成 OOM。
func TestDecodeRejectsOutOfRangeParams(t *testing.T) {
	fastArgon(t)
	cases := []string{
		"$argon2id$v=19$m=4294967295,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$" +
			base64.RawStdEncoding.EncodeToString(make([]byte, 32)),
		"$argon2id$v=19$m=65536,t=99,p=1$MDEyMzQ1Njc4OWFiY2RlZg$" +
			base64.RawStdEncoding.EncodeToString(make([]byte, 32)),
		"$argon2id$v=19$m=65536,t=1,p=99$MDEyMzQ1Njc4OWFiY2RlZg$" +
			base64.RawStdEncoding.EncodeToString(make([]byte, 32)),
	}
	for _, bad := range cases {
		start := time.Now()
		if VerifyPassword("Demo@12345", "", bad) {
			t.Fatalf("越界参数被接受：%s", bad)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("越界参数未被提前拦截，耗时 %v", d)
		}
	}
}

// 存量迁移的关键前提：v3.2 的迭代 SHA-256 摘要必须仍能校验，
// 否则一升级就把所有老账号锁在门外。
func TestLegacyDigestStillVerifies(t *testing.T) {
	fastArgon(t)
	salt := RandomHex(8)
	legacy := hashPasswordLegacy("Demo@12345", salt)
	if PasswordSchemeOf(legacy) != LegacyScheme {
		t.Fatalf("旧摘要识别失败：%s", PasswordSchemeOf(legacy))
	}
	if !VerifyPassword("Demo@12345", salt, legacy) {
		t.Fatal("旧格式正确密码被拒绝")
	}
	if VerifyPassword("wrong-password", salt, legacy) {
		t.Fatal("旧格式错误密码被接受")
	}
	if VerifyPassword("Demo@12345", "other-salt", legacy) {
		t.Fatal("盐不匹配仍然通过（盐列必须参与校验）")
	}
	// 迁移之后应当只认新格式：旧摘要被标记为需要重算。
	if !PasswordNeedsRehash(legacy) {
		t.Fatal("旧格式摘要未标记为需要重算")
	}
}

// 只升不降：别的实例用更强参数写进来的摘要，不能被本实例顺手削弱。
func TestPasswordNeedsRehashOnlyUpgrades(t *testing.T) {
	t.Setenv("PASSWORD_ARGON2_MEMORY", "65536")
	t.Setenv("PASSWORD_ARGON2_ITERATIONS", "3")
	t.Setenv("PASSWORD_ARGON2_PARALLELISM", "2")

	current := HashPassword("Demo@12345")
	if PasswordNeedsRehash(current) {
		t.Fatal("当前参数的摘要被判定需要重算，会导致每次登录都白跑一次哈希")
	}
	weaker := encodeArgon2id(argonParams{memKiB: 8192, iter: 1, par: 1, keyLen: 32},
		[]byte("0123456789abcdef"), make([]byte, 32))
	if !PasswordNeedsRehash(weaker) {
		t.Fatal("更弱参数的摘要未标记为需要重算")
	}
	stronger := encodeArgon2id(argonParams{memKiB: 131072, iter: 4, par: 4, keyLen: 32},
		[]byte("0123456789abcdef"), make([]byte, 32))
	if PasswordNeedsRehash(stronger) {
		t.Fatal("更强参数的摘要被判定需要重算（会削弱安全强度）")
	}
	for _, garbage := range []string{"", "not-a-hash", "$argon2id$v=19$broken"} {
		if !PasswordNeedsRehash(garbage) {
			t.Fatalf("异常摘要 %q 未标记为需要重算", garbage)
		}
	}
}

// 失败路径必须与成功路径同量级耗时：否则「账号不存在」会快两个数量级，
// 攻击者可以用响应时间枚举出哪些手机号注册过。
func TestUnknownDigestCostsSameAsRealVerify(t *testing.T) {
	fastArgon(t)
	h := HashPassword("Demo@12345")

	minOf := func(fn func()) time.Duration {
		best := time.Duration(1 << 62)
		for i := 0; i < 3; i++ {
			start := time.Now()
			fn()
			if d := time.Since(start); d < best {
				best = d
			}
		}
		return best
	}
	valid := minOf(func() { VerifyPassword("Demo@12345", "", h) })
	unknownUser := minOf(func() { VerifyPassword("Demo@12345", "", "") })
	malformed := minOf(func() { VerifyPassword("Demo@12345", "", "$argon2id$v=19$m=65536") })

	t.Logf("耗时：正常校验 %v，账号不存在 %v，摘要损坏 %v", valid, unknownUser, malformed)
	// 只卡下界：失败路径比成功路径快，才是可利用的信息泄露方向。
	if unknownUser*3 < valid {
		t.Fatalf("账号不存在时明显更快（%v vs %v），可被用于枚举已注册手机号", unknownUser, valid)
	}
	if malformed*3 < valid {
		t.Fatalf("摘要损坏时明显更快（%v vs %v），可被用于枚举已注册手机号", malformed, valid)
	}
}

// 内存硬哈希的代价必须自己兜住：容量 1 时并发 4 次校验应被串行化，
// 而不是同时吃掉 4 份内存——登录洪水打挂进程是不可恢复的，排队只是变慢。
func TestPasswordWorkConcurrencyIsCapped(t *testing.T) {
	fastArgon(t)
	t.Setenv("PASSWORD_ARGON2_MAX_CONCURRENCY", "1")
	slotsOnce = sync.Once{}
	slots = nil
	t.Cleanup(func() { slotsOnce = sync.Once{}; slots = nil })

	if got := cap(passwordSlots()); got != 1 {
		t.Fatalf("并发闸门容量 = %d，期望 1", got)
	}
	h := HashPassword("Demo@12345")
	minOf := func(fn func()) time.Duration {
		best := time.Duration(1 << 62)
		for i := 0; i < 3; i++ {
			start := time.Now()
			fn()
			if d := time.Since(start); d < best {
				best = d
			}
		}
		return best
	}
	single := minOf(func() { VerifyPassword("Demo@12345", "", h) })

	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !VerifyPassword("Demo@12345", "", h) {
				t.Error("并发校验返回 false")
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	t.Logf("单次校验 %v，容量 1 下并发 4 次共 %v", single, elapsed)
	if elapsed < single*2 {
		t.Fatalf("并发未被串行化（单次 %v，4 次并发 %v），内存峰值会随并发线性放大", single, elapsed)
	}
}

func TestPasswordSchemeOf(t *testing.T) {
	fastArgon(t)
	if got := PasswordSchemeOf(HashPassword("Demo@12345")); got != Argon2Scheme {
		t.Fatalf("新摘要算法标识 = %q", got)
	}
	if got := PasswordSchemeOf(strings.Repeat("a", 64)); got != LegacyScheme {
		t.Fatalf("旧摘要算法标识 = %q", got)
	}
	if got := PasswordSchemeOf(""); got != "empty" {
		t.Fatalf("空摘要标识 = %q", got)
	}
	if got := PasswordSchemeOf("whatever"); got != "unknown" {
		t.Fatalf("异常摘要标识 = %q", got)
	}
}

// 环境变量是用来适配机器规格的，不是用来把强度打回去的：
// 越界值夹紧、非法值回退默认、低于下限要被生产守卫拦下。
func TestArgonParamsClampingAndGuard(t *testing.T) {
	t.Setenv("PASSWORD_ARGON2_MEMORY", "")
	t.Setenv("PASSWORD_ARGON2_ITERATIONS", "")
	t.Setenv("PASSWORD_ARGON2_PARALLELISM", "")
	if p := currentArgonParams(); p.memKiB != argon2DefMemory || p.iter != argon2DefTime || p.par != argon2DefThreads {
		t.Fatalf("默认参数不正确：%+v", p)
	}
	if PasswordParamsProblem() != "" {
		t.Fatalf("默认参数被判为弱参数：%s", PasswordParamsProblem())
	}

	t.Setenv("PASSWORD_ARGON2_MEMORY", "abc")
	t.Setenv("PASSWORD_ARGON2_ITERATIONS", "-3")
	if p := currentArgonParams(); p.memKiB != argon2DefMemory || p.iter != argon2DefTime {
		t.Fatalf("非法值未回退默认：%+v", p)
	}

	t.Setenv("PASSWORD_ARGON2_MEMORY", "999999999")
	if p := currentArgonParams(); p.memKiB != argon2MaxMemory {
		t.Fatalf("超大内存未夹紧：%d", p.memKiB)
	}

	t.Setenv("PASSWORD_ARGON2_MEMORY", "0")
	problem := PasswordParamsProblem()
	if !strings.Contains(problem, "PASSWORD_ARGON2_MEMORY") {
		t.Fatalf("弱内存参数未被识别：%q", problem)
	}
	t.Logf("弱参数提示：%s", problem)
}
