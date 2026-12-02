package gateway

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"liveplatform/internal/shared"
)

// v3.14 精确吊销校验：token 里的 sid 指向一次具体的登录会话，
// user-svc 把某台设备标记为已退出后，网关据此拒绝该会话的后续请求。
//
// 与版本号（v3.10）的关系是互补而不是替代：
//   - ver 是**全集**：改密 / 重置 / 退出所有设备 / 封禁，一个比较就把全部设备踢掉；
//   - sid 是**单点**：「我在别处登过一台公用电脑，只想踢那一台」。
//
// 与版本号的关键差异在**失败策略**：版本号 fail-closed（回源失败且无缓存 → 503），
// 因为它挡的是「改密后攻击者还能用」这种全局失效；而 sid 校验覆盖**所有**请求，
// fail-closed 意味着 user-svc 抖一下就把全站在线用户踢下线——一次抖动的代价
// 远大于「某台设备的精确吊销延迟一个 TTL 生效」。所以这里默认放行并记日志，
// 有缓存（哪怕过期）则沿用缓存值：缓存说已吊销就继续拒绝，宁可多踢不少踢。

var errSessionRevoked = errors.New("session revoked")

type sessionEntry struct {
	revoked bool
	at      time.Time
}

type sessionRevCache struct {
	mu      sync.Mutex
	entries map[string]sessionEntry
	ttl     time.Duration
	max     int
	// lookup 回源取会话状态；不存在返回 exists=false（视为未吊销——
	// 旧 token 没有会话记录，重启丢内存快照同理，版本号机制仍然兜底）。
	lookup func(ctx context.Context, sid string) (revoked bool, exists bool, err error)
}

func newSessionRevCache() *sessionRevCache {
	return &sessionRevCache{
		entries: map[string]sessionEntry{},
		ttl:     tokenVerCacheTTL(),
		max:     maxVerCacheEntry,
		lookup:  fetchSessionStatus,
	}
}

// check 判定一个会话是否已被精确吊销。
// 任何失败路径都放行（fail-open）：精确吊销延迟生效的代价，
// 小于把全站在线用户踢下线的代价。
func (c *sessionRevCache) check(ctx context.Context, sid string) error {
	now := time.Now()
	c.mu.Lock()
	e, hit := c.entries[sid]
	c.mu.Unlock()
	if hit && c.ttl > 0 && now.Sub(e.at) < c.ttl {
		if e.revoked {
			return errSessionRevoked
		}
		return nil
	}
	revoked, exists, err := c.lookup(ctx, sid)
	if err != nil {
		if hit {
			// 有缓存（哪怕过期）沿用旧值：缓存说已吊销就继续拒绝。
			log.Printf("[gateway] session status lookup failed for %s, using stale cache: %v", sid, err)
			if e.revoked {
				return errSessionRevoked
			}
			return nil
		}
		log.Printf("[gateway] session status lookup failed for %s, accepting (fail-open): %v", sid, err)
		return nil
	}
	if !exists {
		c.drop(sid)
		return nil
	}
	c.store(sid, revoked, now)
	if revoked {
		return errSessionRevoked
	}
	return nil
}

// push 是 user-svc 推来的吊销事件：只置真不置假——
// 把一个已吊销的会话重新激活是比延迟吊销严重得多的错误。
func (c *sessionRevCache) push(sid string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= c.max {
		c.evictLocked(time.Now())
	}
	c.entries[sid] = sessionEntry{revoked: true, at: time.Now()}
}

func (c *sessionRevCache) store(sid string, revoked bool, at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// 并发回源与推送交叉时保留较严格的结果（已吊销优先）。
	if old, ok := c.entries[sid]; ok && old.revoked {
		return
	}
	if len(c.entries) >= c.max {
		c.evictLocked(at)
	}
	c.entries[sid] = sessionEntry{revoked: revoked, at: at}
}

func (c *sessionRevCache) drop(sid string) {
	c.mu.Lock()
	delete(c.entries, sid)
	c.mu.Unlock()
}

// evictLocked 与版本缓存的淘汰策略一致：先清过期，仍超限随机丢一条。
func (c *sessionRevCache) evictLocked(now time.Time) {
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

func fetchSessionStatus(ctx context.Context, sid string) (bool, bool, error) {
	var out struct {
		SID     string `json:"sid"`
		Revoked bool   `json:"revoked"`
		Exists  bool   `json:"exists"`
	}
	err := shared.Get(ctx, "user", "/internal/auth/session-status/"+url.PathEscape(sid), &out)
	if err != nil {
		return false, false, err
	}
	return out.Revoked, out.Exists, nil
}

// sessionRevokedPush 接收 user-svc 推来的精确吊销事件（内部端点，外部不可达）。
func (s *Service) sessionRevokedPush(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内部服务可调用")
		return
	}
	var in struct {
		SID string `json:"sid"`
	}
	if err := shared.Decode(r, &in); err != nil || strings.TrimSpace(in.SID) == "" {
		shared.Fail(w, r, http.StatusBadRequest, "缺少 sid")
		return
	}
	s.sids.push(in.SID)
	shared.OK(w, r, map[string]any{"sid": in.SID, "revoked": true})
}

// sessionFailMessage 与版本吊销共用对外文案：不解释内部机制，
// 但让用户知道该重新登录。
func sessionFailMessage() (int, string) {
	return http.StatusUnauthorized, "该设备的登录状态已被移除，请重新登录"
}
