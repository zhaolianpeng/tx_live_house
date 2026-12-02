package shared

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// NewID 生成带语义前缀的全局唯一 ID。
func NewID(prefix string) string {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return fmt.Sprintf("%s_%d%s", prefix, time.Now().UnixNano()/1e6, hex.EncodeToString(b)[:12])
}

func RandomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// 密码摘要见 password.go：v3.3 起改用 argon2id（自描述格式），并保留对旧格式的校验与惰性迁移。

// ShortHash 返回 16 位十六进制摘要，用作「按内容去重」的确定性主键
// （例如金币流水的幂等键 kind|ref）。同一输入恒定同一输出，跨进程跨重启一致。
func ShortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:16]
}

// HashChain 用于审计日志与证据链的防篡改校验。
func HashChain(prev, payload string) string {
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write([]byte("|"))
	h.Write([]byte(payload))
	return hex.EncodeToString(h.Sum(nil))
}
