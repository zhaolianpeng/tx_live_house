package shared

import (
	"database/sql"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/go-sql-driver/mysql"
)

// ---------------------------------------------------------------------------
// v2.5 存储层并发安全回归
//
// MemTable：进程内由 RWMutex 串行化，并发 Mutate 不得丢更新。
// SQLTable：跨实例由事务 + SELECT ... FOR UPDATE 行锁保证；
// 这里用 sqlmock 校验 SQL 形态与提交 / 回滚 / 死锁重试语义，
// 无需真实 MySQL（容器化环境由 docker compose 提供）。
// ---------------------------------------------------------------------------

func TestMemTableConcurrentMutateNoLostUpdate(t *testing.T) {
	tb := newMemTable[testEntity]("concurrent")
	tb.Put(testEntity{ID: "c", Value: 0})

	const workers = 200
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, ok, err := tb.Mutate("c", func(e *testEntity) error {
				e.Value++
				return nil
			})
			if !ok || err != nil {
				t.Errorf("mutate failed: ok=%v err=%v", ok, err)
			}
		}()
	}
	wg.Wait()
	if v, _ := tb.Get("c"); v.Value != workers {
		t.Fatalf("lost update: got %d want %d", v.Value, workers)
	}
}

func newMockSQLTable(t *testing.T) (*SQLTable[testEntity], sqlmock.Sqlmock, func()) {
	t.Helper()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock: %v", err)
	}
	return &SQLTable[testEntity]{db: db, name: "test_entities"}, mock, func() { _ = db.Close() }
}

func payloadOf(t *testing.T, v testEntity) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return raw
}

// TestSQLTableMutateLocksRowAndCommits：读用 FOR UPDATE 加行锁，写回后提交。
func TestSQLTableMutateLocksRowAndCommits(t *testing.T) {
	tb, mock, done := newMockSQLTable(t)
	defer done()

	before := payloadOf(t, testEntity{ID: "a", Value: 1})
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT payload FROM kv_store WHERE tbl_name = \? AND id = \? FOR UPDATE`).
		WithArgs("test_entities", "a").
		WillReturnRows(sqlmock.NewRows([]string{"payload"}).AddRow(before))
	mock.ExpectExec(`UPDATE kv_store SET payload = \?, updated_at = NOW\(3\) WHERE tbl_name = \? AND id = \?`).
		WithArgs(sqlmock.AnyArg(), "test_entities", "a").
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()

	updated, ok, err := tb.Mutate("a", func(e *testEntity) error { e.Value = 9; return nil })
	if err != nil || !ok || updated.Value != 9 {
		t.Fatalf("mutate failed: %+v ok=%v err=%v", updated, ok, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("SQL 形态不符合预期：%v", err)
	}
}

// TestSQLTableMutateRollsBackOnFnError：业务拒绝（如状态已变更）不写回。
func TestSQLTableMutateRollsBackOnFnError(t *testing.T) {
	tb, mock, done := newMockSQLTable(t)
	defer done()

	mock.ExpectBegin()
	mock.ExpectQuery(`FOR UPDATE`).
		WithArgs("test_entities", "a").
		WillReturnRows(sqlmock.NewRows([]string{"payload"}).
			AddRow(payloadOf(t, testEntity{ID: "a", Value: 1})))
	mock.ExpectRollback()

	_, ok, err := tb.Mutate("a", func(e *testEntity) error { return ErrBadRequest })
	if !ok || !errors.Is(err, ErrBadRequest) {
		t.Fatalf("fn error must propagate: ok=%v err=%v", ok, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("business rejection must not write: %v", err)
	}
}

// TestSQLTableMutateMissingRow：目标行不存在时返回 ok=false，且不加锁写。
func TestSQLTableMutateMissingRow(t *testing.T) {
	tb, mock, done := newMockSQLTable(t)
	defer done()

	mock.ExpectBegin()
	mock.ExpectQuery(`FOR UPDATE`).
		WithArgs("test_entities", "missing").
		WillReturnError(sql.ErrNoRows)
	mock.ExpectRollback()

	_, ok, err := tb.Mutate("missing", func(e *testEntity) error { return nil })
	if ok || err != nil {
		t.Fatalf("missing row must return ok=false, err=nil; got ok=%v err=%v", ok, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unexpected SQL: %v", err)
	}
}

// TestSQLTableMutateRetriesOnDeadlock：MySQL 1213 死锁自动退避重试一次即成功。
func TestSQLTableMutateRetriesOnDeadlock(t *testing.T) {
	tb, mock, done := newMockSQLTable(t)
	defer done()

	mock.ExpectBegin()
	mock.ExpectQuery(`FOR UPDATE`).
		WithArgs("test_entities", "a").
		WillReturnError(&mysql.MySQLError{Number: 1213, Message: "Deadlock found"})
	mock.ExpectRollback()

	mock.ExpectBegin()
	mock.ExpectQuery(`FOR UPDATE`).
		WithArgs("test_entities", "a").
		WillReturnRows(sqlmock.NewRows([]string{"payload"}).
			AddRow(payloadOf(t, testEntity{ID: "a", Value: 3})))
	mock.ExpectExec(`UPDATE kv_store`).
		WithArgs(sqlmock.AnyArg(), "test_entities", "a").
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()

	start := time.Now()
	updated, ok, err := tb.Mutate("a", func(e *testEntity) error { e.Value = 4; return nil })
	if err != nil || !ok || updated.Value != 4 {
		t.Fatalf("retry after deadlock failed: %+v ok=%v err=%v", updated, ok, err)
	}
	if time.Since(start) < 10*time.Millisecond {
		t.Fatalf("expected backoff before retry")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("retry SQL mismatch: %v", err)
	}
}

// TestSQLTableMutateGivesUpAfterRetries：连续死锁时最终返回错误而不是静默成功。
func TestSQLTableMutateGivesUpAfterRetries(t *testing.T) {
	tb, mock, done := newMockSQLTable(t)
	defer done()

	for i := 0; i < 3; i++ {
		mock.ExpectBegin()
		mock.ExpectQuery(`FOR UPDATE`).
			WithArgs("test_entities", "a").
			WillReturnError(&mysql.MySQLError{Number: 1205, Message: "Lock wait timeout exceeded"})
		mock.ExpectRollback()
	}

	if _, ok, err := tb.Mutate("a", func(e *testEntity) error { return nil }); err == nil || ok {
		t.Fatalf("persistent lock errors must surface, got ok=%v err=%v", ok, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expected 3 attempts: %v", err)
	}
}

// TestIsRetryableLockErr：仅死锁与锁等待超时可重试。
func TestIsRetryableLockErr(t *testing.T) {
	if !isRetryableLockErr(&mysql.MySQLError{Number: 1213}) || !isRetryableLockErr(&mysql.MySQLError{Number: 1205}) {
		t.Fatal("deadlock / lock wait timeout must be retryable")
	}
	if isRetryableLockErr(&mysql.MySQLError{Number: 1062}) {
		t.Fatal("duplicate key must not be retried")
	}
	if isRetryableLockErr(errors.New("boom")) || isRetryableLockErr(nil) {
		t.Fatal("non-MySQL errors must not be retried")
	}
}

// ---------------------------------------------------------------------------
// v2.9 Create：按确定性主键幂等创建（资金任务去重的存储层原语）
// ---------------------------------------------------------------------------

func TestMemTableCreateIsIdempotent(t *testing.T) {
	tb := newMemTable[testEntity]("idem")

	first, created := tb.Create(testEntity{ID: "k", Value: 1})
	if !created || first.Value != 1 {
		t.Fatalf("首次创建应写入并返回 created=true，实际 created=%v v=%+v", created, first)
	}
	second, created := tb.Create(testEntity{ID: "k", Value: 99})
	if created {
		t.Fatal("重复创建不应报告 created=true")
	}
	if second.Value != 1 {
		t.Fatalf("重复创建必须返回既有值、不得覆盖，实际 %+v", second)
	}
	if v, _ := tb.Get("k"); v.Value != 1 {
		t.Fatalf("既有记录被覆盖了：%+v", v)
	}
}

func TestMemTableConcurrentCreateWritesOnce(t *testing.T) {
	tb := newMemTable[testEntity]("idem_race")
	const workers = 100
	var wg sync.WaitGroup
	var created int32
	var mu sync.Mutex
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, ok := tb.Create(testEntity{ID: "same", Value: 7})
			if ok {
				mu.Lock()
				created++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if created != 1 {
		t.Fatalf("并发按同一主键创建只能成功一次，实际 %d 次", created)
	}
	if n := tb.Count(); n != 1 {
		t.Fatalf("只应存在一条记录，实际 %d", n)
	}
}

func TestSQLTableCreateUsesInsertIgnore(t *testing.T) {
	tb, mock, done := newMockSQLTable(t)
	defer done()

	// 首次：INSERT IGNORE 影响 1 行 → 视为创建成功。
	mock.ExpectExec(`INSERT IGNORE INTO kv_store`).
		WithArgs("test_entities", "k", payloadOf(t, testEntity{ID: "k", Value: 1})).
		WillReturnResult(sqlmock.NewResult(0, 1))

	if _, created := tb.Create(testEntity{ID: "k", Value: 1}); !created {
		t.Fatal("INSERT IGNORE 命中 1 行应报告 created=true")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("SQL mismatch: %v", err)
	}
}

func TestSQLTableCreateReturnsExistingWhenIgnored(t *testing.T) {
	tb, mock, done := newMockSQLTable(t)
	defer done()

	// 主键已存在：INSERT IGNORE 影响 0 行 → 回读既有值原样返回。
	mock.ExpectExec(`INSERT IGNORE INTO kv_store`).
		WithArgs("test_entities", "k", payloadOf(t, testEntity{ID: "k", Value: 99})).
		WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery(`SELECT payload FROM kv_store`).
		WithArgs("test_entities", "k").
		WillReturnRows(sqlmock.NewRows([]string{"payload"}).AddRow(payloadOf(t, testEntity{ID: "k", Value: 1})))

	got, created := tb.Create(testEntity{ID: "k", Value: 99})
	if created {
		t.Fatal("主键冲突时不应报告 created=true")
	}
	if got.Value != 1 {
		t.Fatalf("应返回既有值而非本次提交值，实际 %+v", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("SQL mismatch: %v", err)
	}
}
