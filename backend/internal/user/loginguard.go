package user

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// 登录失败限制（v3.4）
//
// 网关的令牌桶是按「IP + 服务」的（60/s、burst 120），它挡得住单机洪水，但挡不住
// 撞库：攻击者手上是「手机号 → 常见口令」的字典，每个号只试几十次就够，而分布式
// IP 让它看起来完全不像洪水。此前 login 对同一个手机号没有任何次数概念——可以无限试。
//
// 这里的策略是**按手机号**计数（不是按用户 ID，也不是只按 IP）：
//   - 按手机号：直接掐住「针对某个账号的撞库」，换 IP、换设备、换时间都绕不过去；
//   - 不按用户 ID：账号不存在也要计数，否则「这个号会不会被锁」就成了账号存在性探针；
//   - 不只看 IP：共享出口 IP（公司/校园/运营商 NAT）会给正常用户连坐。
//
// 成功率语义：**登录成功即清零**。锁定期间即使密码正确也拒绝——否则「锁定」可以被
// 一次正确口令绕过，而攻击者的字典里本来就可能包含正确口令。
const (
	defLoginFailLimit = 5                // 窗口内允许的失败次数
	defLoginFailWin   = 10 * time.Minute // 计数窗口
	defLoginLockTTL   = 15 * time.Minute // 触发后锁定时长
	loginGuardRecent  = 20               // 管理端展示的最近锁定条数
)

// nowForGuard 可在测试中替换，避免用 sleep 验证锁定期。
var nowForGuard = time.Now

type loginPolicy struct {
	limit  int
	window time.Duration
	lock   time.Duration
}

func loginGuardPolicy() loginPolicy {
	return loginPolicy{
		limit:  envIntRange("LOGIN_FAIL_LIMIT", defLoginFailLimit, 2, 100),
		window: envSeconds("LOGIN_FAIL_WINDOW", defLoginFailWin, time.Minute, 24*time.Hour),
		lock:   envSeconds("LOGIN_LOCK_SECONDS", defLoginLockTTL, 30*time.Second, 24*time.Hour),
	}
}

func envIntRange(key string, def, lo, hi int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// envSeconds 同时接受纯秒数与 Go duration 写法（"600" / "10m"），非法值回退默认。
func envSeconds(key string, def, lo, hi time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	var d time.Duration
	if n, err := strconv.Atoi(raw); err == nil {
		d = time.Duration(n) * time.Second
	} else if parsed, err := time.ParseDuration(raw); err == nil {
		d = parsed
	} else {
		return def
	}
	if d < lo {
		return lo
	}
	if d > hi {
		return hi
	}
	return d
}

// guardID 由手机号派生：可反查（解锁时按同一个号再算一次），但表里不存明文。
func guardID(phone string) string {
	sum := sha256.Sum256([]byte("login-guard|" + strings.TrimSpace(phone)))
	return "lg_" + hex.EncodeToString(sum[:])[:16]
}

func parseStamp(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// loginLockedFor 返回该手机号剩余的锁定时间；0 表示未锁定。
func (s *Service) loginLockedFor(phone string) time.Duration {
	rec, ok := s.guard.attempts.Get(guardID(phone))
	if !ok || rec.LockedUntil == "" {
		return 0
	}
	until, ok := parseStamp(rec.LockedUntil)
	if !ok {
		return 0
	}
	if d := until.Sub(nowForGuard()); d > 0 {
		return d
	}
	return 0
}

// loginFail 记一次失败；返回（剩余锁定时间，本次是否刚刚触发锁定）。
func (s *Service) loginFail(phone, ipMask string) (time.Duration, bool) {
	pol := loginGuardPolicy()
	now := nowForGuard()
	id := guardID(phone)
	justLocked := false

	apply := func(v *shared.LoginAttempt) error {
		first, ok := parseStamp(v.FirstFailAt)
		// 超出窗口的旧失败不再计入（否则「上个月错了 4 次」会永久占着配额）。
		if !ok || now.Sub(first) > pol.window {
			v.Fails, v.FirstFailAt = 0, now.Format(time.RFC3339)
		}
		if v.Fails == 0 {
			v.FirstFailAt = now.Format(time.RFC3339)
		}
		v.Fails++
		v.PhoneMask, v.LastFailAt, v.LastIP = shared.MaskPhone(phone), now.Format(time.RFC3339), ipMask
		v.UpdatedAt = now.Format(time.RFC3339)
		if v.Fails >= pol.limit {
			v.LockedUntil = now.Add(pol.lock).Format(time.RFC3339)
			justLocked = true
		}
		return nil
	}

	// v3.69：任意手机号登录失败都会在这里建行，是匿名可达的写入点——顺手
	// 触发过期记录的惰性清扫（按间隔节流，见 stalerecords.go）。
	s.sweepStaleAttempts(now)

	s.guardWriteMu.Lock()
	defer s.guardWriteMu.Unlock()
	if _, ok, _ := s.guard.attempts.Mutate(id, apply); !ok {
		// 首次失败：先幂等创建一行空记录，再走同一条计算路径，
		// 这样并发首错（两个请求同时 Create）也不会把计数丢掉。
		if _, created := s.guard.attempts.Create(shared.LoginAttempt{
			ID: id, PhoneMask: shared.MaskPhone(phone), UpdatedAt: now.Format(time.RFC3339),
		}); !created {
			// 别人刚建好，重新读一次再改。
		}
		_, _, _ = s.guard.attempts.Mutate(id, apply)
	}
	return s.loginLockedFor(phone), justLocked
}

// loginCleared 在登录成功后清零：不累计历史失败，避免「几个月前的失败」把人锁住。
func (s *Service) loginCleared(phone string) {
	s.guard.attempts.Delete(guardID(phone))
}

// unlockLoginGuard 由管理员显式解除锁定；返回是否确实删掉了一条记录。
func (s *Service) unlockLoginGuard(phone string) bool {
	return s.guard.attempts.Delete(guardID(phone))
}

// auditLoginLock 把锁定事件写进审计链。只写脱敏号、次数、窗口与网段，
// 不写明文手机号，也不写口令（哪怕是错误口令）。
func (s *Service) auditLoginLock(r *http.Request, phone, ipMask string, fails int) {
	pol := loginGuardPolicy()
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": "auth", "action": "auth.login.locked", "target": guardID(phone),
		"payload": fmt.Sprintf("fails=%d window=%s lock=%s phone=%s ip=%s",
			fails, pol.window, pol.lock, shared.MaskPhone(phone), ipMask),
	}, nil)
}

// lockResponse 统一锁定响应：429 + Retry-After，文案不区分账号是否存在。
func lockResponse(w http.ResponseWriter, r *http.Request, wait time.Duration) {
	secs := int(math.Ceil(wait.Seconds()))
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	shared.Fail(w, r, http.StatusTooManyRequests,
		fmt.Sprintf("登录尝试过于频繁，账号已临时锁定，请在 %s 后重试", humanWait(wait)))
}

func humanWait(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d 秒", int(math.Ceil(d.Seconds())))
	}
	return fmt.Sprintf("%d 分钟", int(math.Ceil(d.Minutes())))
}

// clientIPMask 返回脱敏后的客户端网段（IPv4 保留 /16，IPv6 保留 /32）。
//
// 保留网段而不是完整地址：足够回答「是不是同一批来源在撞库」，
// 又不至于让「登录失败记录」变成又一份可定位到人的网络日志。
// 网关反向代理会追加 X-Forwarded-For，取第一跳（最靠近客户端的那一个）。
func clientIPMask(r *http.Request) string {
	raw := ""
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		raw = strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	if raw == "" {
		raw = r.RemoteAddr
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	ip := net.ParseIP(strings.Trim(raw, "[]"))
	if ip == nil {
		return "unknown"
	}
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.x.x", v4[0], v4[1])
	}
	return ip.Mask(net.CIDRMask(32, 128)).String() + "/32"
}

// loginGuardSnapshot 供管理端查看当前锁定情况（手机号一律脱敏）。
func (s *Service) loginGuardSnapshot() map[string]any {
	pol := loginGuardPolicy()
	now := nowForGuard()
	locked, tracked := 0, 0
	recent := []map[string]any{}
	for _, a := range s.guard.attempts.List() {
		tracked++
		until, ok := parseStamp(a.LockedUntil)
		if !ok || !until.After(now) {
			continue
		}
		locked++
		recent = append(recent, map[string]any{
			"id": a.ID, "phone": a.PhoneMask, "fails": a.Fails,
			"locked_seconds": int(math.Ceil(until.Sub(now).Seconds())),
			"locked_until":   a.LockedUntil, "last_fail_at": a.LastFailAt, "last_ip": a.LastIP,
		})
	}
	sort.Slice(recent, func(i, j int) bool {
		return recent[i]["locked_seconds"].(int) > recent[j]["locked_seconds"].(int)
	})
	if len(recent) > loginGuardRecent {
		recent = recent[:loginGuardRecent]
	}
	return map[string]any{
		"locked": locked, "tracked": tracked, "recent": recent,
		"alerts": s.guardAlertsView(),
		"policy": map[string]any{
			"fail_limit": pol.limit,
			"window":     pol.window.String(),
			"lock":       pol.lock.String(),
			// v3.9：撞库告警口径（同网段窗口内被锁账号数达到阈值即告警）。
			"alert_subnet_locks": alertSubnetThreshold(),
			"alert_window":       alertWindow().String(),
		},
	}
}
