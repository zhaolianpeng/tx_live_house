package gateway

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"liveplatform/internal/shared"
)

// v3.10 token 版本号校验：让「改密 / 重置 / 退出所有设备 / 封禁」即时生效。
//
// 网关是唯一的凭证校验点（下游服务只信 X-Gateway 注入的身份头），所以吊销必须
// 落在这一层：任何一个下游服务自己校验都会漏掉其余服务。
//
// 三个取舍：
//   - **缓存**：当前版本存在 user-svc。每个请求都回源等于给认证链路加一次 RPC，
//     因此缓存 uid → ver，默认 TTL 5 秒；改密/重置/封禁时 user-svc 会主动推送
//     新版本（`POST /internal/auth/token-version`），推送到达即生效，TTL 只是兜底。
//   - **只判「落后」**：token 的 ver 小于当前版本才拒绝。ver 更大只可能来自我们
//     自己的缓存滞后（签名不可伪造），此时放行并记日志，避免刚换完 token 的用户
//     被自己的旧缓存挡住。
//   - **失败策略**：默认 fail-closed（回源失败且无缓存 → 401）。fail-open 会让
//     「user-svc 抖一下」变成吊销绕过窗口，只能作为排障开关（`TOKEN_VER_FAIL_OPEN=1`），
//     生产守卫拒绝该组合。

var (
	errTokenRevoked  = errors.New("token revoked")
	errTokenNoUser   = errors.New("user not found")
	errTokenVerDown  = errors.New("token version lookup unavailable")
	errTokenFrozen   = errors.New("account frozen")
	defVerCacheTTL   = 5 * time.Second
	maxVerCacheEntry = 20000
)

type verEntry struct {
	ver    int64
	status string
	at     time.Time
}

type tokenVerCache struct {
	mu      sync.Mutex
	entries map[string]verEntry
	ttl     time.Duration
	max     int
	// lookup 回源取当前版本与状态；exists=false 表示用户不存在（token 一律拒绝）。
	lookup func(ctx context.Context, uid string) (ver int64, status string, exists bool, err error)
}

func newTokenVerCache() *tokenVerCache {
	return &tokenVerCache{
		entries: map[string]verEntry{},
		ttl:     tokenVerCacheTTL(),
		max:     maxVerCacheEntry,
		lookup:  fetchTokenVersion,
	}
}

func tokenVerCacheTTL() time.Duration {
	raw := strings.TrimSpace(shared.Env("TOKEN_VER_CACHE_TTL", "5s"))
	if raw == "" {
		return defVerCacheTTL
	}
	if _, err := strconv.Atoi(raw); err == nil { // 纯数字按秒解析，与其它配置项一致
		raw = raw + "s"
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return defVerCacheTTL
	}
	if d > 5*time.Minute {
		return 5 * time.Minute
	}
	return d
}

func tokenVerFailOpen() bool {
	switch strings.ToLower(strings.TrimSpace(shared.Env("TOKEN_VER_FAIL_OPEN", ""))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// current 返回某用户当前的 token 版本与账号状态；命中缓存直接返回，否则回源。
// 回源失败时**退回缓存里的旧值**（哪怕已过期）：认证链路不该因为一次抖动
// 把在线用户全部踢下线，而旧值最多让吊销延迟一个 TTL。
func (c *tokenVerCache) current(ctx context.Context, uid string) (int64, string, bool, error) {
	now := time.Now()
	c.mu.Lock()
	e, hit := c.entries[uid]
	c.mu.Unlock()
	if hit && c.ttl > 0 && now.Sub(e.at) < c.ttl {
		return e.ver, e.status, true, nil
	}

	ver, status, exists, err := c.lookup(ctx, uid)
	if err != nil {
		if hit {
			log.Printf("[gateway] token version lookup failed for %s, using stale cache: %v", uid, err)
			return e.ver, e.status, true, nil
		}
		return 0, "", false, err
	}
	if !exists {
		c.drop(uid)
		return 0, "", false, nil
	}
	c.store(uid, ver, status, now)
	return ver, status, true, nil
}

// push 是 user-svc 主动推来的新版本与状态：只增不减——把一个已经吊销的 token
// 重新激活是比延迟吊销严重得多的错误。status 为空表示本次只推版本号，保留旧状态。
func (c *tokenVerCache) push(uid string, ver int64, status string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	old, ok := c.entries[uid]
	if ok && old.ver > ver {
		return
	}
	if ok && status == "" {
		status = old.status
	}
	if len(c.entries) >= c.max {
		c.evictLocked(time.Now())
	}
	c.entries[uid] = verEntry{ver: ver, status: status, at: time.Now()}
}

func (c *tokenVerCache) store(uid string, ver int64, status string, at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if old, ok := c.entries[uid]; ok && old.ver > ver {
		// 回源结果比缓存旧（并发推送与回源交叉）——保留较新的那个。
		return
	}
	if len(c.entries) >= c.max {
		c.evictLocked(at)
	}
	c.entries[uid] = verEntry{ver: ver, status: status, at: at}
}

func (c *tokenVerCache) drop(uid string) {
	c.mu.Lock()
	delete(c.entries, uid)
	c.mu.Unlock()
}

// evictLocked 先清过期条目，仍然超限就随机丢一条：网关是缓存而不是权威存储，
// 丢条目只是多一次回源。
func (c *tokenVerCache) evictLocked(now time.Time) {
	for k, v := range c.entries {
		if now.Sub(v.at) >= c.ttl {
			delete(c.entries, k)
		}
	}
	if len(c.entries) < c.max {
		return
	}
	for k := range c.entries {
		delete(c.entries, k)
		return
	}
}

// check 判定一枚 token 是否仍然有效（版本吊销 + v3.60 应急冻结状态）。
func (c *tokenVerCache) check(ctx context.Context, uid string, tokenVer int64) error {
	cur, status, exists, err := c.current(ctx, uid)
	if err != nil {
		if tokenVerFailOpen() {
			log.Printf("[gateway] TOKEN_VER_FAIL_OPEN=1, accepting token for %s without version check", uid)
			return nil
		}
		return errTokenVerDown
	}
	if !exists {
		return errTokenNoUser
	}
	if status == "frozen" {
		// v3.60：应急冻结优先于版本判定——即使 ver 一致（冻结期间签发的凭证
		// 不存在，但纵深起见状态判断在前），冻结账号的一切 token 请求都拒绝。
		return errTokenFrozen
	}
	if tokenVer < cur {
		return errTokenRevoked
	}
	if tokenVer > cur {
		// 只可能来自缓存滞后（伪造签名过不了），记一条便于发现推送丢失。
		log.Printf("[gateway] token ver %d ahead of cached %d for %s (stale cache?)", tokenVer, cur, uid)
	}
	return nil
}

// failMessage 把内部错误映射成对外文案：不解释「版本号」这种内部机制，
// 但要让用户知道下一步该做什么。
func failMessage(err error) (int, string) {
	switch {
	case errors.Is(err, errTokenFrozen):
		return http.StatusForbidden, "账号处于应急冻结状态：全部登录已失效。确为本人操作可在登录页凭手机号、口令与短信验证码解冻"
	case errors.Is(err, errTokenRevoked):
		return http.StatusUnauthorized, "登录状态已失效（口令已变更或已退出登录），请重新登录"
	case errors.Is(err, errTokenNoUser):
		return http.StatusUnauthorized, "账号不存在或已注销，请重新登录"
	default:
		return http.StatusServiceUnavailable, "登录状态校验暂不可用，请稍后重试"
	}
}

// fetchTokenVersion 回源到 user-svc 的内部端点（版本号 + 账号状态）。
func fetchTokenVersion(ctx context.Context, uid string) (int64, string, bool, error) {
	var out struct {
		UserID string `json:"user_id"`
		Ver    int64  `json:"ver"`
		Status string `json:"status"`
	}
	err := shared.Get(ctx, "user", "/internal/users/"+url.PathEscape(uid)+"/token-version", &out)
	if err != nil {
		var se *shared.ServiceError
		if errors.As(err, &se) && se.Status == http.StatusNotFound {
			return 0, "", false, nil
		}
		return 0, "", false, err
	}
	return out.Ver, out.Status, true, nil
}

// tokenVersionPush 接收 user-svc 推来的新版本（内部端点，外部不可达）。
func (s *Service) tokenVersionPush(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内部服务可调用")
		return
	}
	var in struct {
		UserID string `json:"user_id"`
		Ver    int64  `json:"ver"`
		Status string `json:"status"` // v3.60 可选：冻结/解冻即时生效，空则保留旧状态
	}
	if err := shared.Decode(r, &in); err != nil || strings.TrimSpace(in.UserID) == "" {
		shared.Fail(w, r, http.StatusBadRequest, "缺少 user_id")
		return
	}
	s.vers.push(in.UserID, in.Ver, in.Status)
	shared.OK(w, r, map[string]any{"user_id": in.UserID, "ver": in.Ver})
}
