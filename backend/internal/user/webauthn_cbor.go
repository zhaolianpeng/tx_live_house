package user

import (
	"errors"
	"fmt"
)

// ---------------------------------------------------------------------------
// v3.59 WebAuthn 的最小 CBOR 编解码器。
//
// 只覆盖本协议实际出现的三种结构：
//   1. attestationObject 顶层 map：{fmt: text, attStmt: map, authData: bytes}；
//   2. COSE 公钥 map：{1: 2(EC2), 3: -7(ES256), -1: 1(P-256), -2: x, -3: y}；
//   3. （编码侧，仅供单测模拟 authenticator）上述结构的生成。
//
// 刻意不引第三方 CBOR 库：协议面很窄，一个 ~100 行的受限编解码器比一个
// 通用库更容易审计——解析器遇到任何超出本清单的类型直接报错（fail-closed），
// 不存在「解析器宽松把恶意构造当成合法结构」的空间。
// ---------------------------------------------------------------------------

var errCBOR = errors.New("cbor: unsupported or malformed structure")

// cborDecodeMap 解码一个确定长度的 map：text 键入 strKeys，int 键入 intKeys。
// 值只允许 text / bytes / int / 空 map（attStmt）。
func cborDecodeMap(b []byte) (map[string]any, map[int]any, error) {
	if len(b) == 0 || int(b[0]&0xE0) != 0xA0 { // major type 5: map
		return nil, nil, errCBOR
	}
	n, rest, err := cborUint(int(b[0]&0x1F), b[1:])
	if err != nil {
		return nil, nil, err
	}
	strKeys, intKeys := map[string]any{}, map[int]any{}
	for i := uint64(0); i < n; i++ {
		if len(rest) == 0 {
			return nil, nil, errCBOR
		}
		kt, kadd := int(rest[0]&0xE0), int(rest[0]&0x1F)
		switch kt {
		case 0x60: // text key
			kv, tail, e := cborTextBody(kadd, rest[1:])
			if e != nil {
				return nil, nil, e
			}
			v, tail2, e := decodeValue(tail)
			if e != nil {
				return nil, nil, e
			}
			rest = tail2
			strKeys[kv] = v
		case 0x00, 0x20: // unsigned / negative int key
			kn, tail, e := cborUint(kadd, rest[1:])
			if e != nil {
				return nil, nil, e
			}
			v, tail2, e := decodeValue(tail)
			if e != nil {
				return nil, nil, e
			}
			rest = tail2
			k := int64(kn)
			if kt == 0x20 {
				k = -1 - k
			}
			intKeys[int(k)] = v
		default:
			return nil, nil, errCBOR
		}
	}
	return strKeys, intKeys, nil
}

// decodeValue 解码单个值：text / bytes / 小整数 / 空 map，返回值与剩余字节。
func decodeValue(b []byte) (any, []byte, error) {
	if len(b) == 0 {
		return nil, nil, errCBOR
	}
	mt, add := int(b[0]&0xE0), int(b[0]&0x1F)
	body := b[1:]
	switch mt {
	case 0x40: // bytes
		_, v, tail, err := cborBytesBody(add, body)
		return v, tail, err
	case 0x60: // text
		v, tail, err := cborTextBody(add, body)
		return v, tail, err
	case 0x00, 0x20: // int
		n, tail, err := cborUint(add, body)
		if err != nil {
			return nil, nil, err
		}
		if mt == 0x20 {
			return int(-1 - int64(n)), tail, nil
		}
		return int(n), tail, nil
	case 0xA0: // 嵌套 map：fmt=none 时 attStmt 为空 map；非空嵌套结构不支持
		if add != 0 {
			return nil, nil, fmt.Errorf("%w: non-empty nested map", errCBOR)
		}
		return map[string]any{}, body, nil
	default:
		return nil, nil, fmt.Errorf("%w: type %x", errCBOR, mt)
	}
}

func cborUint(add int, b []byte) (uint64, []byte, error) {
	if add < 24 {
		return uint64(add), b, nil
	}
	sizes := map[int]int{24: 1, 25: 2, 26: 4, 27: 8}
	size, ok := sizes[add]
	if !ok || len(b) < size {
		return 0, nil, errCBOR
	}
	var v uint64
	for i := 0; i < size; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, b[size:], nil
}

func cborBytesBody(add int, b []byte) (int, []byte, []byte, error) {
	n, rest, err := cborUint(add, b)
	if err != nil {
		return 0, nil, nil, err
	}
	if uint64(len(rest)) < n {
		return 0, nil, nil, errCBOR
	}
	return int(n), rest[:n], rest[n:], nil
}

func cborTextBody(add int, b []byte) (string, []byte, error) {
	_, raw, rest, err := cborBytesBody(add, b)
	if err != nil {
		return "", nil, err
	}
	return string(raw), rest, nil
}

// ---- 编码侧（单测模拟 authenticator 用） ----

// cborHead 生成「major type + 长度」头部：长度 <24 内联，否则加附加字节。
func cborHead(mt byte, n int) []byte {
	if n < 24 {
		return []byte{mt | byte(n)}
	}
	if n < 256 {
		return []byte{mt | 24, byte(n)}
	}
	return []byte{mt | 25, byte(n >> 8), byte(n)}
}

func cborEncodeText(s string) []byte {
	return append(cborHead(0x60, len(s)), []byte(s)...)
}

func cborEncodeBytes(b []byte) []byte {
	return append(cborHead(0x40, len(b)), b...)
}

func cborEncodeInt(v int) []byte {
	if v >= 0 {
		return cborHead(0x00, v)
	}
	return cborHead(0x20, -1-v)
}

// cborEncodeMap 按给定有序键值编码确定长度 map（键全为 text 或 int）。
func cborEncodeMap(entries []cborEntry) []byte {
	out := cborHead(0xA0, len(entries))
	for _, e := range entries {
		if e.IntKey != nil {
			out = append(out, cborEncodeInt(*e.IntKey)...)
		} else {
			out = append(out, cborEncodeText(e.TextKey)...)
		}
		switch v := e.Value.(type) {
		case string:
			out = append(out, cborEncodeText(v)...)
		case []byte:
			out = append(out, cborEncodeBytes(v)...)
		case int:
			out = append(out, cborEncodeInt(v)...)
		case map[string]any: // 嵌套空 map（如 attStmt={}）
			out = append(out, 0xA0)
		}
	}
	return out
}

type cborEntry struct {
	TextKey string
	IntKey  *int
	Value   any
}
