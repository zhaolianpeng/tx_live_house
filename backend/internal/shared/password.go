package shared

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/argon2"
)

// 密码摘要（v3.3）
//
// v3.2 及之前用的是「5000 轮迭代 SHA-256 + 独立盐列」：没有算法标识、没有内存硬性，
// 一张消费级显卡每秒能试几十亿次，库被拖走后离线爆破的成本几乎为零；换算法还得改表结构。
//
// 现在改为 argon2id，摘要本身自描述：
//
//	$argon2id$v=19$m=65536,t=3,p=2$<salt-b64>$<hash-b64>
//
// 好处有三：① 参数与盐都写在串里，校验只需一列，换参数不用改表；
// ② 前缀让 VerifyPassword 能按算法分派，存量旧摘要仍可校验，登录成功时惰性重算迁移；
// ③ 内存硬性让 GPU/ASIC 无法靠堆算力摊薄每次尝试的成本。
const (
	// Argon2Scheme 是当前密码摘要的算法标识，写在摘要前缀里。
	Argon2Scheme = "argon2id"

	// OWASP《Password Storage Cheat Sheet》给出的最低可接受配置：m=19MiB, t=2, p=1。
	// 低于这条线就等于自己把强度打回去了，生产环境启动即拒绝。
	argon2MinMemory = 19456 // KiB
	argon2MinTime   = 2

	// 默认取更稳的一档：64MiB / 3 轮 / 2 并行。单次约 40~80ms，登录态完全可接受。
	argon2DefMemory  = 65536 // KiB
	argon2DefTime    = 3
	argon2DefThreads = 2

	argon2KeyLen  = 32
	argon2SaltLen = 16

	// 解析上限：摘要来自数据库（可能被篡改或写坏），不能让一个 m=4G 的串把进程 OOM 掉。
	argon2MaxMemory  = 1 << 20 // 1 GiB
	argon2MaxTime    = 12
	argon2MaxThreads = 32

	// 并发闸门默认 4：每次校验要占 m KiB 内存（默认 64MiB），不限并发的话
	// 一波登录洪水就能把进程内存打满——内存硬性的代价必须自己兜住，宁可排队不可 OOM。
	argon2DefConcurrency = 4
)

// LegacyScheme 是 v3.2 及之前的摘要形态标识，只用于识别与迁移，不再用于新记录。
const LegacyScheme = "sha256-iterated"

// burnSalt 是「等时占位」计算用的固定盐：只为消耗与真实校验同量级的 CPU/内存，
// 不参与任何真实校验，也不需要随机。
var burnSalt = []byte("liveplatform-burn")

type argonParams struct {
	memKiB uint32
	iter   uint32
	par    uint8
	keyLen uint32
}

var paramLogOnce sync.Once

var (
	slotsOnce sync.Once
	slots     chan struct{}
)

// passwordSlots 限制同时进行的 argon2 计算数量。超出的请求在 channel 上排队：
// 换来的是「登录变慢」而不是「进程被内存打挂」，后者是不可恢复的。
func passwordSlots() chan struct{} {
	slotsOnce.Do(func() {
		slots = make(chan struct{}, envUint("PASSWORD_ARGON2_MAX_CONCURRENCY", argon2DefConcurrency, 1, 64))
	})
	return slots
}

// enterPasswordWork 占一个并发槽位，返回释放函数。
func enterPasswordWork() func() {
	s := passwordSlots()
	s <- struct{}{}
	return func() { <-s }
}

// currentArgonParams 读取 PASSWORD_ARGON2_MEMORY/ITERATIONS/PARALLELISM 并夹紧到安全区间。
// 每次调用都读环境变量（开销相对 argon2 本身可忽略），便于测试按需调低参数。
func currentArgonParams() argonParams {
	p := argonParams{
		memKiB: envUint("PASSWORD_ARGON2_MEMORY", argon2DefMemory, 8, argon2MaxMemory),
		iter:   envUint("PASSWORD_ARGON2_ITERATIONS", argon2DefTime, 1, argon2MaxTime),
		par:    uint8(envUint("PASSWORD_ARGON2_PARALLELISM", argon2DefThreads, 1, argon2MaxThreads)),
		keyLen: argon2KeyLen,
	}
	paramLogOnce.Do(func() {
		log.Printf("[auth] password hashing: argon2id m=%dKiB t=%d p=%d", p.memKiB, p.iter, p.par)
	})
	return p
}

func envUint(key string, def, lo, hi uint32) uint32 {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	v, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return def
	}
	out := uint32(v)
	if out < lo {
		out = lo
	}
	if out > hi {
		out = hi
	}
	return out
}

// HashPassword 生成 argon2id 自描述摘要，盐随机内嵌。
func HashPassword(password string) string {
	release := enterPasswordWork()
	defer release()
	p := currentArgonParams()
	salt := make([]byte, argon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		panic(err)
	}
	key := argon2.IDKey([]byte(password), salt, p.iter, p.memKiB, p.par, p.keyLen)
	return encodeArgon2id(p, salt, key)
}

func encodeArgon2id(p argonParams, salt, key []byte) string {
	return fmt.Sprintf("$%s$v=%d$m=%d,t=%d,p=%d$%s$%s", Argon2Scheme, argon2.Version,
		p.memKiB, p.iter, p.par, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
}

// VerifyPassword 校验密码。
//
// stored 可以是当前 argon2id 摘要，也可以是 v3.2 的迭代 SHA-256 摘要（此时需要 salt 列）；
// 算法按前缀分派，所以运维不需要停机改数据。
//
// 无论最终是否命中，函数都会跑一次 argon2（等时占位）：否则「账号不存在 / 摘要写坏」
// 会因为提前返回而快上两个数量级，攻击者能用响应耗时枚举出哪些手机号已注册。
func VerifyPassword(password, salt, stored string) bool {
	release := enterPasswordWork()
	defer release()
	stored = strings.TrimSpace(stored)
	switch {
	case strings.HasPrefix(stored, "$"+Argon2Scheme+"$"):
		p, want, gotSalt, err := decodeArgon2id(stored)
		if err != nil {
			burnPasswordWork()
			return false
		}
		got := argon2.IDKey([]byte(password), gotSalt, p.iter, p.memKiB, p.par, uint32(len(want)))
		return subtle.ConstantTimeCompare(got, want) == 1

	case isLegacyDigest(stored):
		// 旧格式：迭代 SHA-256 + 独立盐列。校验后再补一次等价的 argon2 计算，
		// 让「老记录」与「新记录」在响应耗时上不可区分（否则时序差会暴露迁移进度）。
		got := hashPasswordLegacy(password, salt)
		ok := subtle.ConstantTimeCompare([]byte(got), []byte(strings.ToLower(stored))) == 1
		burnPasswordWork()
		return ok

	default:
		burnPasswordWork()
		return false
	}
}

// PasswordNeedsRehash 判断存量摘要是否该升级到当前算法/参数。
// 登录成功时据此惰性重算：不需要批量改密码，也不需要用户重新设置。
func PasswordNeedsRehash(stored string) bool {
	cur := currentArgonParams()
	stored = strings.TrimSpace(stored)
	if !strings.HasPrefix(stored, "$"+Argon2Scheme+"$") {
		return true
	}
	p, key, _, err := decodeArgon2id(stored)
	if err != nil {
		return true
	}
	// 只升不降：参数比当前更高说明是别的实例用了更强的配置，不要顺手削弱它。
	if p.memKiB < cur.memKiB || p.iter < cur.iter || p.par < cur.par {
		return true
	}
	return len(key) < int(cur.keyLen)
}

// PasswordSchemeOf 返回摘要所用的算法标识，用于审计与迁移统计（不含任何摘要内容）。
func PasswordSchemeOf(stored string) string {
	stored = strings.TrimSpace(stored)
	if strings.HasPrefix(stored, "$"+Argon2Scheme+"$") {
		return Argon2Scheme
	}
	if isLegacyDigest(stored) {
		return LegacyScheme
	}
	if stored == "" {
		return "empty"
	}
	return "unknown"
}

// PasswordParamsProblem 返回生产环境不允许的弱参数描述；空串表示合规。
func PasswordParamsProblem() string {
	p := currentArgonParams()
	var bad []string
	if p.memKiB < argon2MinMemory {
		bad = append(bad, fmt.Sprintf("PASSWORD_ARGON2_MEMORY=%d(<%d)", p.memKiB, argon2MinMemory))
	}
	if p.iter < argon2MinTime {
		bad = append(bad, fmt.Sprintf("PASSWORD_ARGON2_ITERATIONS=%d(<%d)", p.iter, argon2MinTime))
	}
	if len(bad) == 0 {
		return ""
	}
	return "密码摘要参数过弱：" + strings.Join(bad, ", ") + "（生产不得低于 OWASP 最低配置 m=19456,t=2,p=1）"
}

func decodeArgon2id(encoded string) (argonParams, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != Argon2Scheme {
		return argonParams{}, nil, nil, fmt.Errorf("密码摘要格式不正确")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return argonParams{}, nil, nil, fmt.Errorf("argon2 版本段无法解析")
	}
	if version != argon2.Version {
		return argonParams{}, nil, nil, fmt.Errorf("不支持的 argon2 版本 v=%d", version)
	}
	var p argonParams
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.memKiB, &p.iter, &p.par); err != nil {
		return argonParams{}, nil, nil, fmt.Errorf("argon2 参数段无法解析")
	}
	// 参数来自不可信来源，必须在分配内存前夹住，避免坏数据把进程打挂。
	if p.memKiB < 8 || p.memKiB > argon2MaxMemory || p.iter < 1 || p.iter > argon2MaxTime ||
		p.par < 1 || p.par > argon2MaxThreads {
		return argonParams{}, nil, nil, fmt.Errorf("argon2 参数超出允许范围")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return argonParams{}, nil, nil, fmt.Errorf("argon2 盐无法解码")
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) < 16 {
		return argonParams{}, nil, nil, fmt.Errorf("argon2 摘要无法解码")
	}
	return p, key, salt, nil
}

// burnPasswordWork 用当前参数跑一次无用的 argon2，把失败路径的耗时拉齐到正常校验。
func burnPasswordWork() {
	p := currentArgonParams()
	_ = argon2.IDKey([]byte("invalid-password"), burnSalt, p.iter, p.memKiB, p.par, p.keyLen)
}

func isLegacyDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	if _, err := hex.DecodeString(s); err != nil {
		return false
	}
	return true
}

// hashPasswordLegacy 复刻 v3.2 及之前的算法（5000 轮迭代 SHA-256 + 独立盐列）。
// 只用于校验存量记录与验证迁移路径，新记录一律走 argon2id。
func hashPasswordLegacy(password, salt string) string {
	h := sha256.Sum256([]byte(salt + ":" + password))
	buf := h[:]
	for i := 0; i < 5000; i++ {
		next := sha256.Sum256(append(buf, []byte(salt)...))
		buf = next[:]
	}
	return hex.EncodeToString(buf)
}
