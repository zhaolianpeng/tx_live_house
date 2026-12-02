package shared

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/go-sql-driver/mysql"
)

// SQLTable[T] 是 Storer 的 MySQL 实现。
// 采用「域表名 + 实体 ID + JSON payload」的通用存储结构，使泛型实体无需逐表建 DDL。
// 生产环境若要按域分库、字段级查询与索引，可在 deploy/sql/schema.sql 基础上实现专用 Storer。
type SQLTable[T Entity] struct {
	db   *sql.DB
	name string
	mu   sync.Mutex
}

func newSQLTable[T Entity](name, dsn string) (*SQLTable[T], error) {
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(5 * time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping: %w", err)
	}
	// 多服务同时启动时可能并发争抢 DDL 元数据锁，做有限次重试。
	ddl := `CREATE TABLE IF NOT EXISTS kv_store (
		tbl_name   VARCHAR(64) NOT NULL,
		id         VARCHAR(96) NOT NULL,
		payload    JSON NOT NULL,
		updated_at DATETIME(3) NOT NULL,
		PRIMARY KEY (tbl_name, id),
		KEY idx_tbl (tbl_name)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`
	var ddlErr error
	for attempt := 0; attempt < 3; attempt++ {
		_, ddlErr = db.ExecContext(ctx, ddl)
		if ddlErr == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if ddlErr != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init table: %w", ddlErr)
	}
	return &SQLTable[T]{db: db, name: name}, nil
}

// Put 是整条覆盖写（last-write-wins），语义等同「创建或整体替换」。
// 需要「基于当前值修改」的场景必须走 Mutate，否则并发下会互相覆盖。
func (t *SQLTable[T]) Put(v T) {
	raw, err := json.Marshal(v)
	if err != nil {
		return
	}
	_, _ = t.db.Exec(`INSERT INTO kv_store (tbl_name, id, payload, updated_at) VALUES (?, ?, ?, NOW(3))
		ON DUPLICATE KEY UPDATE payload = VALUES(payload), updated_at = VALUES(updated_at)`, t.name, v.GetID(), raw)
}

// Create 幂等创建，跨实例安全：INSERT IGNORE 依赖主键 (tbl_name, id) 的唯一性，
// 并发或重放时只可能有 1 次真的插入成功，其余请求读到既有行原样返回。
// 这正是「按确定性主键去重」的存储层原语——Put 会覆盖，Mutate 又不能创建，
// 二者都不适合做幂等登记。
func (t *SQLTable[T]) Create(v T) (T, bool) {
	raw, err := json.Marshal(v)
	if err != nil {
		return v, false
	}
	res, err := t.db.Exec(`INSERT IGNORE INTO kv_store (tbl_name, id, payload, updated_at)
		VALUES (?, ?, ?, NOW(3))`, t.name, v.GetID(), raw)
	if err == nil {
		if n, aerr := res.RowsAffected(); aerr == nil && n == 1 {
			return v, true
		}
	}
	if cur, ok := t.Get(v.GetID()); ok {
		return cur, false
	}
	return v, false
}

func (t *SQLTable[T]) Get(id string) (T, bool) {
	var zero T
	var raw []byte
	err := t.db.QueryRow(`SELECT payload FROM kv_store WHERE tbl_name = ? AND id = ?`, t.name, id).Scan(&raw)
	if err != nil {
		return zero, false
	}
	var v T
	if json.Unmarshal(raw, &v) != nil {
		return zero, false
	}
	return v, true
}

func (t *SQLTable[T]) List() []T {
	rows, err := t.db.Query(`SELECT payload FROM kv_store WHERE tbl_name = ?`, t.name)
	if err != nil {
		return []T{}
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		var raw []byte
		var v T
		if rows.Scan(&raw) == nil && json.Unmarshal(raw, &v) == nil {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GetID() > out[j].GetID() })
	return out
}

func (t *SQLTable[T]) Find(pred func(T) bool) []T {
	out := []T{}
	for _, v := range t.List() {
		if pred(v) {
			out = append(out, v)
		}
	}
	return out
}

// Mutate 是「读-改-写」的并发安全实现（v2.5）：
//   - 进程内用 t.mu 串行化，避免同实例内两个 goroutine 同时改同一表；
//   - 跨实例用事务 + SELECT ... FOR UPDATE 对目标行加 InnoDB 行锁，
//     使「读到旧值 → 写回」期间其他实例必须排队，从根上消除丢失更新；
//   - 死锁 / 锁等待超时（MySQL 1213 / 1205）做有限次退避重试，避免高并发下直接失败。
//
// 注意：fn 在持有行锁期间执行，必须保持短小、只做内存计算，不得发起网络调用。
func (t *SQLTable[T]) Mutate(id string, fn func(*T) error) (T, bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		v, ok, err := t.mutateOnce(id, fn)
		if err == nil || !isRetryableLockErr(err) {
			return v, ok, err
		}
		lastErr = err
		time.Sleep(time.Duration(20+attempt*40) * time.Millisecond)
	}
	var zero T
	return zero, false, fmt.Errorf("mutate %s/%s: %w", t.name, id, lastErr)
}

func (t *SQLTable[T]) mutateOnce(id string, fn func(*T) error) (T, bool, error) {
	var zero T
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, false, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // commit 后为 no-op

	var raw []byte
	err = tx.QueryRowContext(ctx,
		`SELECT payload FROM kv_store WHERE tbl_name = ? AND id = ? FOR UPDATE`,
		t.name, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, false, nil
	}
	if err != nil {
		return zero, false, fmt.Errorf("select for update: %w", err)
	}
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		return zero, false, fmt.Errorf("decode payload %s/%s: %w", t.name, id, err)
	}
	if err := fn(&v); err != nil {
		return v, true, err
	}
	out, err := json.Marshal(v)
	if err != nil {
		return v, true, fmt.Errorf("encode payload %s/%s: %w", t.name, id, err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE kv_store SET payload = ?, updated_at = NOW(3) WHERE tbl_name = ? AND id = ?`,
		out, t.name, id); err != nil {
		return v, true, fmt.Errorf("update row: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return v, true, fmt.Errorf("commit tx: %w", err)
	}
	return v, true, nil
}

// isRetryableLockErr 识别 MySQL 死锁与锁等待超时，可安全重试。
func isRetryableLockErr(err error) bool {
	if err == nil {
		return false
	}
	var me *mysql.MySQLError
	if errors.As(err, &me) {
		return me.Number == 1213 || me.Number == 1205
	}
	return false
}

func (t *SQLTable[T]) Delete(id string) bool {
	res, err := t.db.Exec(`DELETE FROM kv_store WHERE tbl_name = ? AND id = ?`, t.name, id)
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n > 0
}

func (t *SQLTable[T]) Count() int {
	var n int
	_ = t.db.QueryRow(`SELECT COUNT(*) FROM kv_store WHERE tbl_name = ?`, t.name).Scan(&n)
	return n
}
