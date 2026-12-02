package shared

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
)

// 密码摘要的信封加密（v3.11）
//
// v3.3 把摘要换成 argon2id，解决的只是「拖库之后爆破有多慢」；可是**拖库那一刻
// 攻击者已经拿到了全部摘要**——离线爆破没有速率限制、没有审计、没有告警，
// 慢哈希只把「几天」拉长成「几个月」，并没有让摘要变成「拿不到的东西」。
//
// 信封加密补的是这一层：摘要落库前用 AES-256-GCM 再包一层，密钥不在数据库里
// （生产应放 KMS，权限与审计独立于 DB）。拖走备份 / SQL 注入 / 只读副本泄露
// 拿到的都是密文；要爆破得先拿到密钥，而拿密钥会留下另一条链路的痕迹。
//
// 三个设计点：
//   - **AAD 绑定用户 id**：把 A 用户的密文搬到 B 用户行上会解密失败，
//     否则「换一行摘要」就是一种低成本降级攻击（换成自己知道口令的摘要）。
//   - **密钥环 + key id 前缀**（`secrets:v1:<kid>:<payload>`）：轮换时把新密钥设成
//     活跃项，旧密钥留在环里继续解密，存量记录在用户下次登录时惰性重封——
//     不需要停机、不需要批量刷库。
//   - **未配置即关闭**：开发环境没有密钥时按明文存（行为与 v3.10 一致），
//     生产守卫强制要求密钥环——「本地方便」不能变成「线上悄悄不加密」。

const (
	// sealedPrefix 让「密文」与「明文摘要」在同一条列里可区分：
	// 存量记录没有前缀，读到就直接当明文用，因此升级不要求停机迁移。
	sealedPrefix = "secrets:v1:"
	// sealedMaxLen 防御性上限：摘要本身约 100 字符，密文再长也不该超过这个量级。
	sealedMaxLen = 4096
	gcmKeyLen    = 32
)

type secretKeyring struct {
	active string
	keys   map[string][]byte
}

var (
	keyringMu     sync.Mutex
	keyringRaw    string
	keyringVal    *secretKeyring
	keyringErr    error
	keyringLoaded bool
	keyringLogTag string
)

// loadKeyring 按「当前环境变量内容」缓存解析结果：内容变了就重新解析。
// 这样测试可以按用例切密钥，生产则是一次解析、后续只做字符串比较（相对 argon2 可忽略）。
func loadKeyring() (*secretKeyring, error) {
	raw := strings.TrimSpace(os.Getenv("SECRET_BOX_KEYS"))
	active := strings.TrimSpace(Env("SECRET_BOX_KEY_ID", "k1"))
	tag := raw + "|" + active

	keyringMu.Lock()
	defer keyringMu.Unlock()
	if keyringLoaded && tag == keyringLogTag {
		return keyringVal, keyringErr
	}
	keyringLoaded, keyringLogTag = true, tag
	keyringVal, keyringErr = parseKeyring(raw, active)
	if keyringErr != nil {
		log.Printf("[secret] 密码摘要信封加密配置有误：%v", keyringErr)
	} else if keyringVal != nil {
		log.Printf("[secret] 密码摘要信封加密已启用：active=%s keys=%d", keyringVal.active, len(keyringVal.keys))
	} else {
		log.Printf("[secret] 密码摘要未加密（SECRET_BOX_KEYS 为空，仅限本地开发）")
	}
	return keyringVal, keyringErr
}

func parseKeyring(raw, active string) (*secretKeyring, error) {
	if raw == "" {
		return nil, nil
	}
	keys := map[string][]byte{}
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		parts := strings.SplitN(item, ":", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("SECRET_BOX_KEYS 格式应为 kid:base64key，实际 %q", redactKeyItem(item))
		}
		kid := strings.TrimSpace(parts[0])
		if kid == "" || strings.ContainsAny(kid, " :,") {
			return nil, fmt.Errorf("SECRET_BOX_KEYS 的 key id 非法：%q", kid)
		}
		key, err := decodeKey(parts[1])
		if err != nil {
			return nil, fmt.Errorf("SECRET_BOX_KEYS 中 %s 的密钥无法解码：%w", kid, err)
		}
		if len(key) != gcmKeyLen {
			return nil, fmt.Errorf("SECRET_BOX_KEYS 中 %s 的密钥长度应为 %d 字节，实际 %d", kid, gcmKeyLen, len(key))
		}
		keys[kid] = key
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("SECRET_BOX_KEYS 不含任何有效密钥")
	}
	if _, ok := keys[active]; !ok {
		return nil, fmt.Errorf("SECRET_BOX_KEY_ID=%s 不在 SECRET_BOX_KEYS 中", active)
	}
	return &secretKeyring{active: active, keys: keys}, nil
}

// redactKeyItem 只在错误信息里保留 key id，绝不把密钥本身写进日志。
func redactKeyItem(item string) string {
	if i := strings.Index(item, ":"); i > 0 {
		return item[:i] + ":<redacted>"
	}
	return "<redacted>"
}

func decodeKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

// SecretBoxEnabled 表示当前是否真的做了信封加密。
func SecretBoxEnabled() bool {
	kr, err := loadKeyring()
	return err == nil && kr != nil
}

// SecretBoxProblem 返回密钥环配置问题（空串表示没问题），供生产守卫使用。
func SecretBoxProblem() string {
	if _, err := loadKeyring(); err != nil {
		return err.Error()
	}
	if !SecretBoxEnabled() {
		return "SECRET_BOX_KEYS（生产必须启用密码摘要信封加密）"
	}
	return ""
}

// SecretBoxKeyID 返回当前用于加密的 key id（未启用时为空）。
func SecretBoxKeyID() string {
	kr, err := loadKeyring()
	if err != nil || kr == nil {
		return ""
	}
	return kr.active
}

// SealSecret 用活跃密钥加密 plain，aad 参与认证（本项目固定为「pwd|<uid>」）。
// 未启用信封加密时原样返回，调用方无需分支。
func SealSecret(plain, aad string) (string, error) {
	kr, err := loadKeyring()
	if err != nil {
		return "", err
	}
	if kr == nil {
		return plain, nil
	}
	block, err := aes.NewCipher(kr.keys[kr.active])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nil, nonce, []byte(plain), []byte(aad))
	payload := base64.RawURLEncoding.EncodeToString(append(nonce, ct...))
	return sealedPrefix + kr.active + ":" + payload, nil
}

// OpenSecret 解密；未带前缀的值按明文返回（兼容 v3.10 及之前的存量记录）。
func OpenSecret(value, aad string) (string, error) {
	if !SecretSealed(value) {
		return value, nil
	}
	if len(value) > sealedMaxLen {
		return "", fmt.Errorf("密文长度超出上限")
	}
	kr, err := loadKeyring()
	if err != nil {
		return "", err
	}
	if kr == nil {
		return "", fmt.Errorf("记录已加密但当前实例未配置 SECRET_BOX_KEYS")
	}
	rest := strings.TrimPrefix(value, sealedPrefix)
	parts := strings.SplitN(rest, ":", 2)
	if len(parts) != 2 {
		return "", fmt.Errorf("密文格式不正确")
	}
	key, ok := kr.keys[parts[0]]
	if !ok {
		// 轮换时若把旧密钥直接删掉，存量记录会全部解不开——这正是保留密钥环的原因。
		return "", fmt.Errorf("缺少 key id=%s 的密钥（轮换时请保留旧密钥）", parts[0])
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("密文无法解码")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", fmt.Errorf("密文长度不足")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte(aad))
	if err != nil {
		// AAD 不匹配（换了用户）或密钥不对都会走到这里。
		return "", fmt.Errorf("密文认证失败")
	}
	return string(plain), nil
}

// SecretSealed 判断一个存储值是否已是密文。
func SecretSealed(value string) bool {
	return strings.HasPrefix(strings.TrimSpace(value), sealedPrefix)
}

// SecretKeyIDOf 返回密文所用的 key id（非密文返回空串）。
func SecretKeyIDOf(value string) string {
	value = strings.TrimSpace(value)
	if !SecretSealed(value) {
		return ""
	}
	rest := strings.TrimPrefix(value, sealedPrefix)
	if i := strings.Index(rest, ":"); i > 0 {
		return rest[:i]
	}
	return ""
}

// 密码摘要专用的 AAD 与两个薄封装：把「摘要」和「用户 id」绑在一起，
// 防止有人把一条已知口令的摘要搬到别人行上（那种情况下口令校验会通过）。
func passwordAAD(uid string) string { return "pwd|" + uid }

func SealPasswordHash(uid, hash string) (string, error) { return SealSecret(hash, passwordAAD(uid)) }

func OpenPasswordHash(uid, stored string) (string, error) {
	return OpenSecret(stored, passwordAAD(uid))
}
