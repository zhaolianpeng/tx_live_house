package shared

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// 写接口幂等（Idempotency-Key，v3.1）
//
// 问题：客户端或网关在网络超时后会自动重试 POST。下面这些接口每重试一次
// 就真的多做一次事，而且是花钱的事：
//   POST /api/v1/sessions     建会话 + 建订单 + 推进支付
//   POST /api/v1/invitations  建邀请 + 建订单 + 付款
//   POST /api/v1/bookings     占时段 + 建预约
// 用户看到「网络错误，正在重试」，实际后台已经扣了两次钱。
//
// 做法：客户端给这次「逻辑请求」带一个 Idempotency-Key（同一次请求的多次
// 传输复用同一个键）。服务端以 (用户, 方法, 路径, 键) 派生主键：
//   - Create 抢到主键 → 真实执行，把状态码与响应体存下来
//   - 抢不到且已完成 → 原样回放上次响应，并标 Idempotent-Replay: true
//   - 抢不到且仍在处理 → 409（并发重试，别让它变成两次执行）
//   - 5xx 不缓存：记录被删掉，客户端重试可以真正重跑
//
// 主键派生包含用户 ID：幂等键是「某个用户的某次逻辑请求」，不是全局命名空间，
// 否则 A 用户的键会被 B 用户命中、拿到别人的响应。
// ---------------------------------------------------------------------------

const (
	idemStateRunning = "in_progress"
	idemStateDone    = "done"

	// idemMaxBody 限制可回放的响应体大小；超限则放弃缓存（宁可退化为非幂等，
	// 也不把大对象塞进存储）。
	idemMaxBody = 256 << 10
)

// IdemRecord 是幂等键的执行记录。只存状态码与响应体，不存请求体（避免额外留存用户输入）。
type IdemRecord struct {
	ID        string `json:"id"`
	UserID    string `json:"user_id"`
	Key       string `json:"key"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	State     string `json:"state"`
	Status    int    `json:"status,omitempty"`
	Body      []byte `json:"body,omitempty"`
	CreatedAt string `json:"created_at"`
	ClosedAt  string `json:"closed_at,omitempty"`
}

func (r IdemRecord) GetID() string { return r.ID }

// Idempotency 是把幂等语义套在 handler 外面的薄封装。
type Idempotency struct {
	store Storer[IdemRecord]
	// v3.42 归档表：done 且超过保留期的幂等键移入此处（剥离响应体）。
	archive Storer[IdemRecord]
}

func NewIdempotency(store Storer[IdemRecord]) *Idempotency {
	return &Idempotency{
		store:   store,
		archive: NewTable[IdemRecord]("idem_keys_archive"),
	}
}

// IdempotencyKey 取客户端幂等键；空表示本次请求不参与幂等。
func IdempotencyKey(r *http.Request) string {
	return strings.TrimSpace(r.Header.Get("Idempotency-Key"))
}

// IdemStaleAfter 决定「处理中」状态多久后可被接管（handler 崩溃时不会永久卡住）。
func IdemStaleAfter() time.Duration {
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("IDEMPOTENCY_STALE_SECONDS"))); err == nil && v > 0 {
		return time.Duration(v) * time.Second
	}
	return 60 * time.Second
}

// IdemID 由（用户, 方法, 路径, 键）确定性派生，重复请求必然落在同一主键上。
func IdemID(uid, method, path, key string) string {
	sum := sha256.Sum256([]byte(uid + "|" + method + "|" + path + "|" + key))
	return "idem_" + hex.EncodeToString(sum[:])[:24]
}

// Wrap 返回带幂等语义的 handler。
//
// 注意：只有带 Idempotency-Key 的请求才走这条路径，没有键的请求行为完全不变，
// 因此可以安全地逐步接入，不需要一次性改完所有客户端。
func (i *Idempotency) Wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := IdempotencyKey(r)
		if key == "" {
			next(w, r)
			return
		}
		if len(key) > 128 {
			Fail(w, r, http.StatusBadRequest, "Idempotency-Key 过长（上限 128 字节）")
			return
		}
		uid, _, _ := Identity(r)
		if uid == "" {
			// 无身份的写请求本身会被业务层拒绝，这里不做幂等，避免建出不可归属的记录。
			next(w, r)
			return
		}
		id := IdemID(uid, r.Method, r.URL.Path, key)
		now := time.Now()
		candidate := IdemRecord{
			ID: id, UserID: uid, Key: key, Method: r.Method, Path: r.URL.Path,
			State: idemStateRunning, CreatedAt: Now(),
		}
		rec, created := i.store.Create(candidate)
		if !created {
			switch {
			case rec.State == idemStateDone:
				w.Header().Set("Idempotent-Replay", "true")
				if len(rec.Body) > 0 && w.Header().Get("Content-Type") == "" {
					w.Header().Set("Content-Type", "application/json; charset=utf-8")
				}
				w.WriteHeader(rec.Status)
				_, _ = w.Write(rec.Body)
				return
			case i.stale(rec, now):
				// 上一个执行者大概率已经崩了：接管它，继续执行。
				taken, ok, err := i.store.Mutate(id, func(v *IdemRecord) error {
					if v.State != idemStateRunning || v.CreatedAt != rec.CreatedAt {
						return ErrBadRequest
					}
					v.CreatedAt = Now()
					return nil
				})
				if !ok || err != nil {
					Fail(w, r, http.StatusConflict, "相同 Idempotency-Key 的请求正在处理中，请稍后重试")
					return
				}
				rec = taken
			default:
				Fail(w, r, http.StatusConflict, "相同 Idempotency-Key 的请求正在处理中，请稍后重试")
				return
			}
		}

		cap := &captureWriter{header: http.Header{}, status: http.StatusOK}
		next(cap, r)
		body := cap.body.Bytes()
		if cap.status >= 500 {
			// 服务端故障不该被固化成幂等结果：删掉记录，允许客户端真正重试。
			i.store.Delete(id)
			cap.flushTo(w)
			return
		}
		if len(body) > idemMaxBody {
			// 响应过大：不缓存，退化为非幂等（仍然正常返回本次结果）。
			i.store.Delete(id)
			cap.flushTo(w)
			return
		}
		_, _, _ = i.store.Mutate(id, func(v *IdemRecord) error {
			v.State, v.Status, v.Body, v.ClosedAt = idemStateDone, cap.status, body, Now()
			return nil
		})
		cap.flushTo(w)
	}
}

func (i *Idempotency) stale(rec IdemRecord, now time.Time) bool {
	at, err := time.Parse(time.RFC3339, rec.CreatedAt)
	if err != nil {
		return true // 时间戳坏了就当作已过期，宁可重跑也不永久卡死
	}
	return now.Sub(at) > IdemStaleAfter()
}

// captureWriter 把 handler 的输出先接住，便于落库后再回给客户端。
type captureWriter struct {
	header      http.Header
	status      int
	body        bytes.Buffer
	wroteHeader bool
}

func (c *captureWriter) Header() http.Header { return c.header }

func (c *captureWriter) WriteHeader(status int) {
	if c.wroteHeader {
		return
	}
	c.status, c.wroteHeader = status, true
}

func (c *captureWriter) Write(p []byte) (int, error) {
	if !c.wroteHeader {
		c.wroteHeader = true
	}
	return c.body.Write(p)
}

func (c *captureWriter) flushTo(w http.ResponseWriter) {
	for k, vs := range c.header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(c.status)
	_, _ = io.Copy(w, bytes.NewReader(c.body.Bytes()))
}

// DecodeIdemRecord 便于测试与运维读取记录（JSON 里的 body 是 base64）。
func DecodeIdemRecord(raw []byte) (IdemRecord, error) {
	var rec IdemRecord
	err := json.Unmarshal(raw, &rec)
	return rec, err
}

// ---------------------------------------------------------------------------
// v3.42 幂等键归档与容量告警
//
// 幂等记录一旦 done 就永久堆积：每条含 ≤256KB 的响应体 blob，活跃表只增
// 不减，生产环境是真实的容量/成本风险。归档两难：
//   直接删 → 失去「这个键何时被谁用过、结果状态如何」的审计能力；
//   原样搬 → 容量没省下来，256KB blob 长期滞留反而放大敏感数据泄露面。
// 取中道：归档剥离响应体，保留键、归属、方法、路径、状态与时间——足以
// 审计与排障，且不含用户业务数据快照。
// ---------------------------------------------------------------------------

// IdemRetention 是 done 幂等键在活跃表的保留期（之后归档）。
func IdemRetention() time.Duration {
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("IDEM_RETENTION_HOURS"))); err == nil && v > 0 {
		return time.Duration(v) * time.Hour
	}
	return 72 * time.Hour
}

// IdemCapacityAlert 是活跃表容量告警阈值（记录数）。
func IdemCapacityAlert() int {
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("IDEM_CAPACITY_ALERT"))); err == nil && v > 0 {
		return v
	}
	return 10000
}

// ArchiveClosed 把 done 且关闭时间早于 cutoff 的幂等键移入归档表，
// 返回归档条数。in_progress 不归档（可能仍被接管）；已归档过的键
// （主键相同）只删活跃侧，不重复入库——重复执行幂等。
func (i *Idempotency) ArchiveClosed(cutoff time.Time) (archived int) {
	cutoffStr := cutoff.Format(time.RFC3339)
	for _, rec := range i.store.Find(func(v IdemRecord) bool {
		return v.State == idemStateDone && v.ClosedAt != "" && v.ClosedAt < cutoffStr
	}) {
		_, created := i.archive.Create(IdemRecord{
			ID: rec.ID, UserID: rec.UserID, Key: rec.Key, Method: rec.Method, Path: rec.Path,
			State: rec.State, Status: rec.Status, CreatedAt: rec.CreatedAt, ClosedAt: rec.ClosedAt,
		})
		if created {
			archived++
		}
		i.store.Delete(rec.ID)
	}
	return archived
}

// IdemStats 是容量观测快照：活跃表条数与归档表条数。
func (i *Idempotency) IdemStats() (active, archived int) {
	return len(i.store.List()), len(i.archive.List())
}
