package shared

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// v3.1：写接口幂等键。用内存表 + 计数 handler 验证语义，不依赖任何服务。

func newIdemHarness(t *testing.T) (*Idempotency, *int32) {
	t.Helper()
	var calls int32
	idem := NewIdempotency(newMemTable[IdemRecord]("idem_keys"))
	return idem, &calls
}

// echo 把「执行了几次」写进响应体，便于断言回放的是首次结果而不是重新执行。
func echo(calls *int32, status int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(calls, 1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"exec":` + strconvItoa(int(n)) + `}`))
	}
}

func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func idemReq(t *testing.T, uid, key string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/sessions", strings.NewReader(`{}`))
	r.Header.Set("X-Gateway", "1")
	if uid != "" {
		r.Header.Set("X-User-ID", uid)
		r.Header.Set("X-User-Role", "user")
	}
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	return r
}

func TestIdempotencyWithoutKeyIsPassthrough(t *testing.T) {
	idem, calls := newIdemHarness(t)
	h := idem.Wrap(echo(calls, 201))

	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		h(rec, idemReq(t, "usr_1", ""))
		if rec.Code != 201 {
			t.Fatalf("无键请求应原样执行，实际 %d", rec.Code)
		}
	}
	if atomic.LoadInt32(calls) != 2 {
		t.Fatalf("无键请求不应被合并，实际执行 %d 次", atomic.LoadInt32(calls))
	}
}

func TestIdempotencyReplaysFirstResponse(t *testing.T) {
	idem, calls := newIdemHarness(t)
	h := idem.Wrap(echo(calls, 201))

	first := httptest.NewRecorder()
	h(first, idemReq(t, "usr_1", "key-abc"))
	if first.Code != 201 || first.Body.String() != `{"exec":1}` {
		t.Fatalf("首次应真实执行，实际 %d %s", first.Code, first.Body.String())
	}

	second := httptest.NewRecorder()
	h(second, idemReq(t, "usr_1", "key-abc"))
	if atomic.LoadInt32(calls) != 1 {
		t.Fatalf("同键重试不得重复执行，实际执行 %d 次", atomic.LoadInt32(calls))
	}
	if second.Code != 201 || second.Body.String() != `{"exec":1}` {
		t.Fatalf("应回放首次响应，实际 %d %s", second.Code, second.Body.String())
	}
	if second.Header().Get("Idempotent-Replay") != "true" {
		t.Fatal("回放响应应带 Idempotent-Replay: true，便于客户端与网关识别")
	}
}

func TestIdempotencySeparatesKeysAndUsers(t *testing.T) {
	idem, calls := newIdemHarness(t)
	h := idem.Wrap(echo(calls, 201))

	for _, c := range []struct{ uid, key string }{
		{"usr_1", "key-1"},
		{"usr_1", "key-2"},
		{"usr_2", "key-1"}, // 同一个键、不同用户：必须是两次独立执行
	} {
		rec := httptest.NewRecorder()
		h(rec, idemReq(t, c.uid, c.key))
	}
	if atomic.LoadInt32(calls) != 3 {
		t.Fatalf("不同键或不同用户应各执行一次，实际 %d 次", atomic.LoadInt32(calls))
	}
	// 幂等键不能成为跨用户命中响应的通道。
	if IdemID("usr_1", "POST", "/api/v1/sessions", "k") == IdemID("usr_2", "POST", "/api/v1/sessions", "k") {
		t.Fatal("主键必须包含用户，否则 A 的键会命中 B 的响应")
	}
}

func TestIdempotencyRejectsConcurrentDuplicate(t *testing.T) {
	idem, calls := newIdemHarness(t)
	// 手工占位成「处理中」，模拟另一次请求仍在跑。
	uid, method, path, key := "usr_1", http.MethodPost, "/api/v1/sessions", "key-busy"
	idem.store.Create(IdemRecord{
		ID: IdemID(uid, method, path, key), UserID: uid, Key: key, Method: method, Path: path,
		State: idemStateRunning, CreatedAt: Now(),
	})

	h := idem.Wrap(echo(calls, 201))
	rec := httptest.NewRecorder()
	h(rec, idemReq(t, uid, key))
	if rec.Code != http.StatusConflict {
		t.Fatalf("并发同键应 409，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if atomic.LoadInt32(calls) != 0 {
		t.Fatal("被 409 挡下的请求不得执行 handler")
	}
}

func TestIdempotencyTakesOverStaleInProgress(t *testing.T) {
	idem, calls := newIdemHarness(t)
	uid, method, path, key := "usr_1", http.MethodPost, "/api/v1/sessions", "key-stale"
	old := time.Now().Add(-10 * time.Minute).Format(time.RFC3339)
	idem.store.Create(IdemRecord{
		ID: IdemID(uid, method, path, key), UserID: uid, Key: key, Method: method, Path: path,
		State: idemStateRunning, CreatedAt: old,
	})

	h := idem.Wrap(echo(calls, 201))
	rec := httptest.NewRecorder()
	h(rec, idemReq(t, uid, key))
	if rec.Code != 201 {
		t.Fatalf("处理中超时应可被接管执行，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if atomic.LoadInt32(calls) != 1 {
		t.Fatalf("接管后应执行一次，实际 %d", atomic.LoadInt32(calls))
	}
}

func TestIdempotencyDoesNotCacheServerErrors(t *testing.T) {
	idem, calls := newIdemHarness(t)
	h := idem.Wrap(echo(calls, http.StatusInternalServerError))

	first := httptest.NewRecorder()
	h(first, idemReq(t, "usr_1", "key-500"))
	if first.Code != http.StatusInternalServerError {
		t.Fatalf("首次应返回 500，实际 %d", first.Code)
	}
	second := httptest.NewRecorder()
	h(second, idemReq(t, "usr_1", "key-500"))
	if atomic.LoadInt32(calls) != 2 {
		t.Fatalf("5xx 不得固化，客户端重试应真实重跑，实际执行 %d 次", atomic.LoadInt32(calls))
	}
	if second.Body.String() != `{"exec":2}` {
		t.Fatalf("第二次应是新的执行结果，实际 %s", second.Body.String())
	}
}

func TestIdempotencySkipsOversizedBody(t *testing.T) {
	idem, _ := newIdemHarness(t)
	var calls int32
	h := idem.Wrap(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(200)
		_, _ = w.Write(make([]byte, idemMaxBody+1))
	})

	first := httptest.NewRecorder()
	h(first, idemReq(t, "usr_1", "key-big"))
	second := httptest.NewRecorder()
	h(second, idemReq(t, "usr_1", "key-big"))
	if atomic.LoadInt32(&calls) != 2 {
		t.Fatalf("超大响应不缓存，应重跑，实际执行 %d 次", atomic.LoadInt32(&calls))
	}
	if first.Body.Len() != idemMaxBody+1 || second.Body.Len() != idemMaxBody+1 {
		t.Fatal("不缓存也必须把完整响应返回给客户端")
	}
}

func TestIdempotencyRejectsTooLongKey(t *testing.T) {
	idem, calls := newIdemHarness(t)
	h := idem.Wrap(echo(calls, 201))
	rec := httptest.NewRecorder()
	h(rec, idemReq(t, "usr_1", strings.Repeat("k", 129)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("超长键应 400，实际 %d", rec.Code)
	}
	if atomic.LoadInt32(calls) != 0 {
		t.Fatal("超长键不应执行 handler")
	}
}

func TestIdempotencyConcurrentSameKeyExecutesOnce(t *testing.T) {
	idem, calls := newIdemHarness(t)
	h := idem.Wrap(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(calls, 1)
		time.Sleep(5 * time.Millisecond) // 放大并发窗口
		w.WriteHeader(201)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	var wg sync.WaitGroup
	var created, conflict int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			h(rec, idemReq(t, "usr_race", "key-race"))
			switch rec.Code {
			case 201:
				atomic.AddInt32(&created, 1)
			case http.StatusConflict:
				atomic.AddInt32(&conflict, 1)
			}
		}()
	}
	wg.Wait()
	if n := atomic.LoadInt32(calls); n != 1 {
		t.Fatalf("同键并发只能执行一次，实际 %d 次", n)
	}
	if atomic.LoadInt32(&created)+atomic.LoadInt32(&conflict) != 20 {
		t.Fatalf("其余请求都应是 409，实际 created=%d conflict=%d",
			atomic.LoadInt32(&created), atomic.LoadInt32(&conflict))
	}
}

// ---------------------------------------------------------------------------
// v3.42 幂等键归档：超期 done 键移入归档表（剥离响应体），in_progress 不动。
// ---------------------------------------------------------------------------

func idemPutDone(t *testing.T, i *Idempotency, id string, closedAt string, body string) {
	t.Helper()
	tbl := i.store
	_, created := tbl.Create(IdemRecord{
		ID: id, UserID: "usr_u", Key: "k-" + id, Method: http.MethodPost, Path: "/api/v1/x",
		State: idemStateDone, Status: http.StatusOK, Body: []byte(body),
		CreatedAt: closedAt, ClosedAt: closedAt,
	})
	if !created {
		t.Fatalf("种子记录 %s 创建失败", id)
	}
}

func TestIdemArchiveClosedMovesExpiredAndStripsBody(t *testing.T) {
	i, _ := newIdemHarness(t)
	old := time.Now().Add(-96 * time.Hour).Format(time.RFC3339)
	fresh := time.Now().Add(-1 * time.Hour).Format(time.RFC3339)
	idemPutDone(t, i, "idem_old", old, `{"a":1}`)
	idemPutDone(t, i, "idem_fresh", fresh, `{"b":2}`)
	_, created := i.store.Create(IdemRecord{
		ID: "idem_run", UserID: "usr_u", Key: "k-run", Method: http.MethodPost, Path: "/api/v1/x",
		State: idemStateRunning, CreatedAt: old,
	})
	if !created {
		t.Fatal("in_progress 种子创建失败")
	}

	got := i.ArchiveClosed(time.Now().Add(-72 * time.Hour))
	if got != 1 {
		t.Fatalf("应只归档 1 条超期 done 键，实际 %d", got)
	}
	if _, ok := i.store.Get("idem_old"); ok {
		t.Fatal("归档后活跃表必须删除该记录")
	}
	arc, ok := i.archive.Get("idem_old")
	if !ok {
		t.Fatal("归档表应有该记录")
	}
	if len(arc.Body) != 0 {
		t.Fatalf("归档必须剥离响应体，实际 %d 字节", len(arc.Body))
	}
	if arc.UserID != "usr_u" || arc.State != "done" || arc.Status != http.StatusOK || arc.ClosedAt != old {
		t.Fatalf("归档应保留审计面（键/归属/状态/时间）：%+v", arc)
	}
	// 未超期与 in_progress 不动。
	if _, ok := i.store.Get("idem_fresh"); !ok {
		t.Fatal("未超期键不得归档")
	}
	if _, ok := i.store.Get("idem_run"); !ok {
		t.Fatal("in_progress 不得归档（可能仍被接管）")
	}

	// 归档幂等：重复执行不再产生第二份，只保证活跃侧已清。
	if got := i.ArchiveClosed(time.Now().Add(-72 * time.Hour)); got != 0 {
		t.Fatalf("重复归档应为 0，实际 %d", got)
	}
	if _, ok := i.archive.Get("idem_old"); !ok {
		t.Fatal("已归档记录不得被覆盖或删除")
	}
}

func TestIdemStatsAndRetentionDefaults(t *testing.T) {
	i, _ := newIdemHarness(t)
	idemPutDone(t, i, "idem_s1", time.Now().Format(time.RFC3339), `{}`)
	active, archived := i.IdemStats()
	if active != 1 || archived != 0 {
		t.Fatalf("快照不符：active=%d archived=%d", active, archived)
	}
	if IdemRetention() != 72*time.Hour || IdemCapacityAlert() != 10000 {
		t.Fatalf("默认保留期/阈值不符：%v/%d", IdemRetention(), IdemCapacityAlert())
	}
	t.Setenv("IDEM_RETENTION_HOURS", "24")
	t.Setenv("IDEM_CAPACITY_ALERT", "50")
	if IdemRetention() != 24*time.Hour || IdemCapacityAlert() != 50 {
		t.Fatalf("环境变量覆盖无效：%v/%d", IdemRetention(), IdemCapacityAlert())
	}
}
