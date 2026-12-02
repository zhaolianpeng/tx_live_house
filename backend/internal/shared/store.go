package shared

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Entity 是所有领域对象的约束：必须暴露 ID。
type Entity interface {
	GetID() string
}

// Storer[T] 是存储抽象。业务层只依赖此接口，介质可在内存表与 MySQL 间切换。
type Storer[T Entity] interface {
	Put(v T)
	Get(id string) (T, bool)
	List() []T
	Find(pred func(T) bool) []T
	Mutate(id string, fn func(*T) error) (T, bool, error)
	// Create 按主键「不存在则插入，存在则原样返回」，created 表示本次是否真的写入。
	// 与 Put 的区别：Put 是无条件覆盖（last-write-wins），会把并发/重放场景下
	// 已经推进过的状态覆盖回旧值；Create 是幂等创建，天然用于「按确定性主键去重」，
	// 例如以订单号为键登记退款任务，重复登记只会得到同一条记录。
	Create(v T) (got T, created bool)
	Delete(id string) bool
	Count() int
}

// NewTable 是存储工厂：设置 DATABASE_DSN 时走 MySQL，否则走零依赖内存表。
func NewTable[T Entity](name string) Storer[T] {
	if dsn := DatabaseDSN(); dsn != "" {
		if t, err := newSQLTable[T](name, dsn); err == nil {
			return t
		} else {
			log.Printf("[store] MySQL unavailable (%v), fallback to memory table: %s", err, name)
		}
	}
	return newMemTable[T](name)
}

// Table[T] 是每个微服务独占的内存表，接口与生产 SQL 实现等价。
// 设置 SNAPSHOT_DIR 后自动做 JSON 快照持久化，便于本地演示重启不丢数据。
// 设置 SNAPSHOT_HMAC_KEY 后快照文件附带 HMAC-SHA256 旁车签名（.json.sig）：
// 加载时校验，不符或缺签一律拒绝加载并禁写快照——快照文件是可以被离线
// 篡改的存储（改完 JSON 重启即生效），签名让「改库」必须过运行时这道墙，
// 与 v3.61 审计链锚定共同覆盖静态与运行时两个面。
type Table[T Entity] struct {
	mu   sync.RWMutex
	data map[string]T
	name string
	file string
}

func SnapshotHMACKey() string { return strings.TrimSpace(os.Getenv("SNAPSHOT_HMAC_KEY")) }

// snapshotSigFile 返回快照的 HMAC 旁车签名文件路径。
func snapshotSigFile(file string) string { return file + ".sig" }

func snapshotHMAC(key string, raw []byte) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write(raw)
	return hex.EncodeToString(mac.Sum(nil))
}

func newMemTable[T Entity](name string) *Table[T] {
	t := &Table[T]{data: make(map[string]T), name: name}
	dir := SnapshotDir()
	if dir == "" {
		return t
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return t
	}
	t.file = filepath.Join(dir, name+".json")
	raw, err := os.ReadFile(t.file)
	if err != nil {
		return t // 首次启动：无快照，正常空表
	}
	if key := SnapshotHMACKey(); key != "" {
		// fail-closed：签名不符或缺签都拒绝加载并禁写快照——被篡改的数据
		// 不能进入内存成为「事实」，写入禁用防止把篡改结果正式固化。
		sig, sigErr := os.ReadFile(snapshotSigFile(t.file))
		mac := snapshotHMAC(key, raw)
		if sigErr != nil || !hmac.Equal([]byte(strings.TrimSpace(string(sig))), []byte(mac)) {
			why := "签名文件缺失"
			if sigErr == nil {
				why = "HMAC 不匹配"
			}
			log.Printf("[store] SNAPSHOT INTEGRITY FAILURE %s: %s — refusing to load, snapshot writes disabled", t.file, why)
			t.file = "" // 拒绝加载 + 禁写：篡改现场保留待人工核查
			return t
		}
	}
	var items []T
	if json.Unmarshal(raw, &items) == nil {
		for _, v := range items {
			t.data[v.GetID()] = v
		}
	}
	return t
}

func (t *Table[T]) Put(v T) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.data[v.GetID()] = v
	t.saveLocked()
}

func (t *Table[T]) Get(id string) (T, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	v, ok := t.data[id]
	return v, ok
}

func (t *Table[T]) List() []T {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]T, 0, len(t.data))
	for _, v := range t.data {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GetID() > out[j].GetID() })
	return out
}

func (t *Table[T]) Find(pred func(T) bool) []T {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := []T{}
	for _, v := range t.data {
		if pred(v) {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GetID() > out[j].GetID() })
	return out
}

func (t *Table[T]) Mutate(id string, fn func(*T) error) (T, bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	v, ok := t.data[id]
	if !ok {
		return v, false, nil
	}
	if err := fn(&v); err != nil {
		return v, true, err
	}
	t.data[id] = v
	t.saveLocked()
	return v, true, nil
}

// Create 幂等创建：已存在则原样返回既有值，绝不覆盖。
func (t *Table[T]) Create(v T) (T, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if cur, ok := t.data[v.GetID()]; ok {
		return cur, false
	}
	t.data[v.GetID()] = v
	t.saveLocked()
	return v, true
}

func (t *Table[T]) Delete(id string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.data[id]; !ok {
		return false
	}
	delete(t.data, id)
	t.saveLocked()
	return true
}

func (t *Table[T]) Count() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.data)
}

func (t *Table[T]) saveLocked() {
	if t.file == "" {
		return
	}
	items := make([]T, 0, len(t.data))
	for _, v := range t.data {
		items = append(items, v)
	}
	raw, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		log.Printf("[store] snapshot marshal %s: %v", t.name, err)
		return
	}
	tmp := t.file + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		log.Printf("[store] snapshot write %s: %v", t.name, err)
		return
	}
	if err := os.Rename(tmp, t.file); err != nil {
		log.Printf("[store] snapshot rename %s: %v", t.name, err)
		return
	}
	// v3.62：写入 HMAC 旁车签名。先落 json 再落 sig——两步之间崩溃会留下
	// 「新 json 旧 sig」，重启时 fail-closed 拒载（数据仍在内存态未持久化，
	// 与「签名被绕过」相比宁可损失一次快照）。
	if key := SnapshotHMACKey(); key != "" {
		sigTmp := snapshotSigFile(t.file) + ".tmp"
		if err := os.WriteFile(sigTmp, []byte(snapshotHMAC(key, raw)), 0o600); err != nil {
			log.Printf("[store] snapshot sign %s: %v", t.name, err)
			return
		}
		if err := os.Rename(sigTmp, snapshotSigFile(t.file)); err != nil {
			log.Printf("[store] snapshot sign rename %s: %v", t.name, err)
		}
	}
}
