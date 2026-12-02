package gateway

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

// v3.10：token 版本校验的三条不变量。
//  ① 落后即吊销（等于当前版本才放行，超前只可能是我们自己的缓存滞后）；
//  ② 推送即时生效（不依赖 TTL 过期），且只增不减；
//  ③ 回源故障不得把在线用户全踢下线，也不能变成吊销绕过窗口（默认 fail-closed）。
// v3.60：状态维度不变量——status=frozen 一票拒绝，且即时生效、可即时解除。

func newVerCache(lookup func(ctx context.Context, uid string) (int64, string, bool, error)) *tokenVerCache {
	return &tokenVerCache{
		entries: map[string]verEntry{},
		ttl:     time.Hour,
		max:     4,
		lookup:  lookup,
	}
}

func fixedVer(ver int64) func(context.Context, string) (int64, string, bool, error) {
	return func(context.Context, string) (int64, string, bool, error) { return ver, "active", true, nil }
}

func TestTokenVerRejectsStaleToken(t *testing.T) {
	c := newVerCache(fixedVer(3))
	ctx := context.Background()

	if err := c.check(ctx, "usr_1", 2); !errors.Is(err, errTokenRevoked) {
		t.Fatalf("落后一个版本的 token 应被吊销，实际 %v", err)
	}
	if err := c.check(ctx, "usr_1", 3); err != nil {
		t.Fatalf("当前版本的 token 应放行，实际 %v", err)
	}
	// 超前只可能来自缓存滞后（签名不可伪造），放行而不是把刚换 token 的用户挡住。
	if err := c.check(ctx, "usr_1", 4); err != nil {
		t.Fatalf("超前版本应放行（缓存滞后场景），实际 %v", err)
	}
}

func TestTokenVerPushRevokesImmediately(t *testing.T) {
	c := newVerCache(fixedVer(0))
	ctx := context.Background()

	if err := c.check(ctx, "usr_2", 0); err != nil {
		t.Fatalf("初始版本应放行，实际 %v", err)
	}
	c.push("usr_2", 1, "") // user-svc 改密后推来新版本
	if err := c.check(ctx, "usr_2", 0); !errors.Is(err, errTokenRevoked) {
		t.Fatalf("推送到达后旧 token 应立即失效，实际 %v", err)
	}
	if err := c.check(ctx, "usr_2", 1); err != nil {
		t.Fatalf("新 token 应放行，实际 %v", err)
	}
}

func TestTokenVerPushNeverLowersVersion(t *testing.T) {
	c := newVerCache(fixedVer(0))
	ctx := context.Background()

	c.push("usr_3", 5, "")
	c.push("usr_3", 2, "") // 迟到的旧推送不能把已吊销的 token 重新激活
	if err := c.check(ctx, "usr_3", 4); !errors.Is(err, errTokenRevoked) {
		t.Fatalf("版本只增不减：4 应被 5 吊销，实际 %v", err)
	}
	if v, _, ok, _ := c.current(ctx, "usr_3"); !ok || v != 5 {
		t.Fatalf("缓存版本应保持 5，实际 %d（ok=%v）", v, ok)
	}
}

func TestTokenVerUnknownUserIsRejected(t *testing.T) {
	c := newVerCache(func(context.Context, string) (int64, string, bool, error) { return 0, "", false, nil })
	if err := c.check(context.Background(), "usr_ghost", 0); !errors.Is(err, errTokenNoUser) {
		t.Fatalf("用户不存在时 token 应被拒绝，实际 %v", err)
	}
	status, msg := failMessage(errTokenNoUser)
	if status != http.StatusUnauthorized || msg == "" {
		t.Fatalf("应映射为 401，实际 %d %q", status, msg)
	}
}

func TestTokenVerFailsClosedOnLookupError(t *testing.T) {
	t.Setenv("TOKEN_VER_FAIL_OPEN", "")
	boom := func(context.Context, string) (int64, string, bool, error) {
		return 0, "", false, errors.New("user-svc down")
	}
	c := newVerCache(boom)
	if err := c.check(context.Background(), "usr_4", 0); !errors.Is(err, errTokenVerDown) {
		t.Fatalf("回源失败且无缓存应拒绝（fail-closed），实际 %v", err)
	}
	if status, _ := failMessage(errTokenVerDown); status != http.StatusServiceUnavailable {
		t.Fatalf("应回 503 而不是 401（让客户端知道是暂时不可用），实际 %d", status)
	}

	// 显式开启 fail-open 才放行（排障开关，生产守卫会拒绝该组合）。
	t.Setenv("TOKEN_VER_FAIL_OPEN", "1")
	c2 := newVerCache(boom)
	if err := c2.check(context.Background(), "usr_4", 0); err != nil {
		t.Fatalf("TOKEN_VER_FAIL_OPEN=1 时应放行，实际 %v", err)
	}
}

func TestTokenVerServesStaleCacheDuringOutage(t *testing.T) {
	var fail bool
	lookup := func(context.Context, string) (int64, string, bool, error) {
		if fail {
			return 0, "", false, errors.New("user-svc down")
		}
		return 2, "active", true, nil
	}
	c := newVerCache(lookup)
	c.ttl = time.Millisecond
	ctx := context.Background()

	if err := c.check(ctx, "usr_5", 2); err != nil {
		t.Fatalf("首次校验应放行，实际 %v", err)
	}
	time.Sleep(5 * time.Millisecond) // 让缓存过期
	fail = true
	// 过期后回源失败：仍用旧值判定，在线用户不因一次抖动被集体踢下线。
	if err := c.check(ctx, "usr_5", 2); err != nil {
		t.Fatalf("回源失败应退回旧缓存，实际 %v", err)
	}
	// 旧的判定语义不变：落后版本依然被吊销（不是「故障即放行」）。
	if err := c.check(ctx, "usr_5", 1); !errors.Is(err, errTokenRevoked) {
		t.Fatalf("旧缓存仍在时应继续执行吊销，实际 %v", err)
	}
}

// v3.60：应急冻结经网关即时生效与即时解除（推送路径，与真实调用一致）。
func TestTokenVerFrozenStatusBlocksAllTokens(t *testing.T) {
	c := newVerCache(func(context.Context, string) (int64, string, bool, error) {
		return 7, "active", true, nil
	})
	ctx := context.Background()

	if err := c.check(ctx, "usr_fz", 7); err != nil {
		t.Fatalf("正常状态应放行，实际 %v", err)
	}
	// 冻结（ver 同步 +1 并推送 status）：状态判定在前，新旧 token 一律按冻结拒绝
	//（文案直接引导解冻，比「登录状态已失效」更准确地指向下一步）。
	c.push("usr_fz", 8, "frozen")
	if err := c.check(ctx, "usr_fz", 7); !errors.Is(err, errTokenFrozen) {
		t.Fatalf("冻结伴随版本 +1：旧 token 也应按冻结拒绝，实际 %v", err)
	}
	if err := c.check(ctx, "usr_fz", 8); !errors.Is(err, errTokenFrozen) {
		t.Fatalf("冻结账号的 token 应被状态拦截（ver 已对齐），实际 %v", err)
	}
	code, msg := failMessage(errTokenFrozen)
	if code != http.StatusForbidden || msg == "" {
		t.Fatalf("冻结应映射为 403 且带解冻引导，实际 %d %q", code, msg)
	}
	// 解冻（推送 status=active）：即时恢复判定。
	c.push("usr_fz", 9, "active")
	if err := c.check(ctx, "usr_fz", 9); err != nil {
		t.Fatalf("解冻后应恢复放行判定，实际 %v", err)
	}
}

// 推送只带 ver（不携带 status）时不得清掉缓存中已有的状态字段。
func TestTokenVerPushKeepsStatusWhenEmpty(t *testing.T) {
	c := newVerCache(fixedVer(0))
	ctx := context.Background()
	c.push("usr_st", 1, "frozen")
	c.push("usr_st", 2, "") // 改密推送只带版本号
	if _, st, ok, _ := c.current(ctx, "usr_st"); !ok || st != "frozen" {
		t.Fatalf("ver-only 推送应保留缓存状态，实际 status=%q ok=%v", st, ok)
	}
	if err := c.check(ctx, "usr_st", 2); !errors.Is(err, errTokenFrozen) {
		t.Fatalf("状态保留后冻结判定应继续生效，实际 %v", err)
	}
}

func TestTokenVerCacheTTLParsing(t *testing.T) {
	cases := []struct {
		raw  string
		want time.Duration
	}{
		{"", defVerCacheTTL},
		{"0", 0},
		{"30", 30 * time.Second},
		{"30s", 30 * time.Second},
		{"2m", 2 * time.Minute},
		{"bad", defVerCacheTTL},
		{"-5s", defVerCacheTTL},
		{"99m", 5 * time.Minute}, // 上限夹紧，避免配置成「一天后才吊销」
	}
	for _, tc := range cases {
		t.Setenv("TOKEN_VER_CACHE_TTL", tc.raw)
		if got := tokenVerCacheTTL(); got != tc.want {
			t.Errorf("TOKEN_VER_CACHE_TTL=%q → %v，期望 %v", tc.raw, got, tc.want)
		}
	}
}

func TestTokenVerCacheEvictsWhenFull(t *testing.T) {
	c := newVerCache(fixedVer(0))
	c.max = 2
	for _, uid := range []string{"a", "b", "c"} {
		c.store(uid, 1, "active", time.Now())
	}
	c.mu.Lock()
	n := len(c.entries)
	c.mu.Unlock()
	if n > c.max {
		t.Fatalf("缓存条目不得超过上限 %d，实际 %d", c.max, n)
	}
}
