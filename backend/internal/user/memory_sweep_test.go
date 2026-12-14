package user

import (
	"net/http"
	"testing"
	"time"
)

// v3.68 进程内登记表的过期清扫与硬上限。
//
// 全仓长驻的进程内 map 只有两张，都在 user 服务：WebAuthn 质询表与应急
// 冻结频次记录。两者此前都是只增不减——登录质询匿名可达，每次 begin 留
// 一条，没走完 finish 的永久滞留；冻结记录的 key（手机号）永不回收。
//
//  1. 质询表惰性清扫：过期间隔到期后，下一次 put 清掉全部过期质询；
//  2. 质询表硬上限：表满时注册与登录两条路径一致回 503，取出后恢复；
//  3. 冻结记录：窗口内记录全部过期即回收 key。

// 过期质询在清扫间隔到期后被下一次 put 清掉；间隔内不付扫描成本。
func TestWebAuthnChallengeSweep(t *testing.T) {
	t.Setenv("WEBAUTHN_CHALLENGE_CAP", "4096")
	t.Setenv("WEBAUTHN_CHALLENGE_SWEEP_SECONDS", "1")
	svc := New()

	// 三条质询，随后全部「过期」（回拨 Expires 到 6 分钟前）。
	stale := []string{svc.putChallenge("login", "u1", []byte("a")),
		svc.putChallenge("login", "u2", []byte("b")),
		svc.putChallenge("login", "u3", []byte("c"))}
	svc.waMu.Lock()
	for _, id := range stale {
		c := svc.waChallenges[id]
		c.Expires = time.Now().Add(-6 * time.Minute)
		svc.waChallenges[id] = c
	}
	svc.waMu.Unlock()

	// 清扫间隔未到：不清扫（长度随 put 增长）。
	if id := svc.putChallenge("login", "u4", []byte("d")); id == "" {
		t.Fatal("间隔内 put 应成功")
	}
	svc.waMu.Lock()
	got := len(svc.waChallenges)
	svc.waMu.Unlock()
	if got != 4 {
		t.Fatalf("间隔内不应清扫，实际长度 %d", got)
	}

	// 回拨上次清扫时刻，越过间隔：下一次 put 清掉全部过期质询。
	svc.waMu.Lock()
	svc.waSweptAt = time.Now().Add(-2 * time.Second)
	svc.waMu.Unlock()
	if id := svc.putChallenge("login", "u5", []byte("e")); id == "" {
		t.Fatal("清扫后 put 应成功")
	}
	svc.waMu.Lock()
	defer svc.waMu.Unlock()
	if len(svc.waChallenges) != 2 {
		t.Fatalf("清扫后应只剩 2 条未过期质询，实际 %d", len(svc.waChallenges))
	}
	for _, id := range stale {
		if _, ok := svc.waChallenges[id]; ok {
			t.Fatalf("过期质询 %s 应被清扫", id)
		}
	}
}

// 表满（洪水）时注册与登录一致回 503；质询被取出腾出名额后恢复。
func TestWebAuthnChallengeHardCap(t *testing.T) {
	t.Setenv("WEBAUTHN_CHALLENGE_CAP", "3")
	srv, _ := newWAService(t)

	// 匿名 login/begin 连续三次占满名额。
	var lastChallenge string
	for i := 0; i < 3; i++ {
		code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/login/begin", "", "",
			map[string]any{"phone": "13933000001"}, "")
		if code != http.StatusOK {
			t.Fatalf("第 %d 次 begin 应 200，实际 %d（%v）", i+1, code, out["message"])
		}
		lastChallenge, _ = out["data"].(map[string]any)["challenge_id"].(string)
	}
	// 第四次：登录与注册两条路径同口径 503（不区分账号，不构成探测面）。
	code, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/login/begin", "", "",
		map[string]any{"phone": "13933000001"}, "")
	if code != http.StatusServiceUnavailable {
		t.Fatalf("表满时登录 begin 应 503，实际 %d", code)
	}
	uid, _ := registerAndLogin(t, srv)
	code, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/register/begin", uid, "user", nil, "")
	if code != http.StatusServiceUnavailable {
		t.Fatalf("表满时注册 begin 应 503，实际 %d", code)
	}

	// 完成一次 finish（取出即作废）腾出名额：begin 恢复。
	code, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/login/finish", "", "",
		map[string]any{"phone": "13933000001", "challenge_id": lastChallenge,
			"credential_id": "", "client_data_json": "", "authenticator_data": "", "signature": ""}, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("无凭证的 finish 应 401，实际 %d", code)
	}
	code, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/login/begin", "", "",
		map[string]any{"phone": "13933000001"}, "")
	if code != http.StatusOK {
		t.Fatalf("腾出名额后 begin 应恢复 200，实际 %d", code)
	}
}

// 冻结记录窗口内全部过期即回收 key（此前每个冻结过的手机号永久占一行）。
func TestFreezeLogKeyReclaimed(t *testing.T) {
	svc := New()
	phone := "13933000002"
	now := time.Now()

	svc.recordFreeze(phone, now)
	svc.freezeMu.Lock()
	_, exists := svc.freezeLog[phone]
	svc.freezeMu.Unlock()
	if !exists {
		t.Fatal("登记后应有冻结记录")
	}
	// 窗口内：记录保留，且计入次数。
	if svc.freezeTooFrequent(phone, now.Add(time.Hour)) {
		t.Fatal("窗口内 1 次冻结不应达到上限")
	}
	// 窗口外：记录过期，key 被回收。
	if svc.freezeTooFrequent(phone, now.Add(25*time.Hour)) {
		t.Fatal("窗口外不应达到上限")
	}
	svc.freezeMu.Lock()
	defer svc.freezeMu.Unlock()
	if _, exists := svc.freezeLog[phone]; exists {
		t.Fatal("窗口内记录全部过期后 key 应被回收")
	}
}
