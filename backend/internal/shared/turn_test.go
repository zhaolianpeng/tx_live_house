package shared

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"strconv"
	"testing"
	"time"
)

// TestTurnCredentialsMatchesCoturnSpec 用独立实现（非被测代码路径）重算
// HMAC-SHA1 校验凭证格式符合 coturn REST API 规范。
func TestTurnCredentialsMatchesCoturnSpec(t *testing.T) {
	t.Setenv("TURN_SECRET", "unit-test-secret")
	now := time.Unix(1700000000, 0)
	username, credential := TurnCredentials(15*time.Minute, now)

	expiry, err := strconv.ParseInt(username, 10, 64)
	if err != nil {
		t.Fatalf("username must be numeric unix seconds, got %q", username)
	}
	if want := now.Add(15 * time.Minute).Unix(); expiry != want {
		t.Fatalf("username must encode expiry: got %d want %d", expiry, want)
	}
	mac := hmac.New(sha1.New, []byte("unit-test-secret"))
	mac.Write([]byte(username))
	if credential != base64.StdEncoding.EncodeToString(mac.Sum(nil)) {
		t.Fatalf("credential must be base64(HMAC-SHA1(secret, username)), got %q", credential)
	}
}

func TestTurnCredentialsWithoutSecretReturnsEmpty(t *testing.T) {
	t.Setenv("TURN_SECRET", "")
	username, credential := TurnCredentials(time.Minute, time.Now())
	if username != "" || credential != "" {
		t.Fatalf("empty secret must yield empty credentials, got %q/%q", username, credential)
	}
}

// TestICEServersUsesRestCredentialsWhenSecretPresent：TURN_SECRET 优先于静态凭证。
func TestICEServersUsesRestCredentialsWhenSecretPresent(t *testing.T) {
	t.Setenv("TURN_URL", "turn:turn.example.com:3478?transport=udp")
	t.Setenv("TURN_SECRET", "ice-secret")
	t.Setenv("TURN_USERNAME", "static-user")
	t.Setenv("TURN_CREDENTIAL", "static-pass")

	servers := ICEServers()
	if len(servers) != 2 {
		t.Fatalf("expected stun+turn entries, got %d", len(servers))
	}
	turn := servers[1]
	username, _ := turn["username"].(string)
	credential, _ := turn["credential"].(string)
	if _, err := strconv.ParseInt(username, 10, 64); err != nil {
		t.Fatalf("REST mode username must be numeric unix seconds, got %q", username)
	}
	mac := hmac.New(sha1.New, []byte("ice-secret"))
	mac.Write([]byte(username))
	if credential != base64.StdEncoding.EncodeToString(mac.Sum(nil)) {
		t.Fatalf("credential must be HMAC of username under TURN_SECRET")
	}
	if turn["credentialType"] != "password" {
		t.Fatalf("credentialType must be password, got %v", turn["credentialType"])
	}
}

// TestICEServersFallsBackToStaticWithoutSecret：无 TURN_SECRET 时保留静态凭证（仅演示）。
func TestICEServersFallsBackToStaticWithoutSecret(t *testing.T) {
	t.Setenv("TURN_URL", "turn:turn.example.com:3478?transport=udp")
	t.Setenv("TURN_SECRET", "")
	t.Setenv("TURN_USERNAME", "static-user")
	t.Setenv("TURN_CREDENTIAL", "static-pass")

	servers := ICEServers()
	if len(servers) != 2 {
		t.Fatalf("expected stun+turn entries, got %d", len(servers))
	}
	if servers[1]["username"] != "static-user" || servers[1]["credential"] != "static-pass" {
		t.Fatalf("static fallback broken: %+v", servers[1])
	}
}

// TestTurnTTLParsesAndRejectsGarbage：TURN_TTL 支持合法 duration，非法值回退 15m。
func TestTurnTTLParsesAndRejectsGarbage(t *testing.T) {
	t.Setenv("TURN_TTL", "30m")
	if d := TurnTTL(); d != 30*time.Minute {
		t.Fatalf("TURN_TTL=30m should yield 30m, got %v", d)
	}
	t.Setenv("TURN_TTL", "not-a-duration")
	if d := TurnTTL(); d != 15*time.Minute {
		t.Fatalf("garbage TURN_TTL should fall back to 15m, got %v", d)
	}
	t.Setenv("TURN_TTL", "-5m")
	if d := TurnTTL(); d != 15*time.Minute {
		t.Fatalf("negative TURN_TTL should fall back to 15m, got %v", d)
	}
}

// TestTURNURLsParsesMultipleRelays（v2.4）：TURN_URLS 支持逗号 / 分号 / 空白分隔，
// 且同时容纳 turn: 与 turns:；未设置时回退单个 TURN_URL。
func TestTURNURLsParsesMultipleRelays(t *testing.T) {
	t.Setenv("TURN_URL", "turn:fallback:3478")
	t.Setenv("TURN_URLS", " turn:a:3478?transport=udp, turns:b:443?transport=tcp ;turn:c:3478 ")
	urls := TURNURLs()
	want := []string{"turn:a:3478?transport=udp", "turns:b:443?transport=tcp", "turn:c:3478"}
	if len(urls) != len(want) {
		t.Fatalf("expected %d relays, got %d: %v", len(want), len(urls), urls)
	}
	for i := range want {
		if urls[i] != want[i] {
			t.Fatalf("relay %d mismatch: got %q want %q", i, urls[i], want[i])
		}
	}
	if !HasTURNTLS() {
		t.Fatalf("turns: relay must be detected as TLS")
	}

	t.Setenv("TURN_URLS", "")
	if got := TURNURLs(); len(got) != 1 || got[0] != "turn:fallback:3478" {
		t.Fatalf("must fall back to TURN_URL, got %v", got)
	}
	if HasTURNTLS() {
		t.Fatalf("plaintext relay must not be reported as TLS")
	}
}

// TestICEServersEmitsOneEntryPerRelay：每个中继一条 iceServers 条目，
// 共享同一枚短期凭证（coturn REST 凭证与地址无关）。
func TestICEServersEmitsOneEntryPerRelay(t *testing.T) {
	t.Setenv("TURN_URLS", "turn:a:3478?transport=udp,turns:b:443?transport=tcp")
	t.Setenv("TURN_SECRET", "multi-secret")
	t.Setenv("STUN_URL", "stun:stun.example.com:3478")

	servers := ICEServers()
	if len(servers) != 3 {
		t.Fatalf("expected 1 stun + 2 turn entries, got %d", len(servers))
	}
	if servers[0]["urls"] != "stun:stun.example.com:3478" {
		t.Fatalf("first entry must be stun, got %v", servers[0]["urls"])
	}
	user1, _ := servers[1]["username"].(string)
	user2, _ := servers[2]["username"].(string)
	if user1 == "" || user1 != user2 {
		t.Fatalf("all relays must share one credential, got %q vs %q", user1, user2)
	}
	for _, s := range servers[1:] {
		mac := hmac.New(sha1.New, []byte("multi-secret"))
		mac.Write([]byte(s["username"].(string)))
		if s["credential"] != base64.StdEncoding.EncodeToString(mac.Sum(nil)) {
			t.Fatalf("credential mismatch for %v", s["urls"])
		}
	}
	if servers[2]["urls"] != "turns:b:443?transport=tcp" {
		t.Fatalf("TLS relay must be passed through as turns:, got %v", servers[2]["urls"])
	}
}
