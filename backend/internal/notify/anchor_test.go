package notify

import (
	"net/http"
	"testing"

	"liveplatform/internal/shared"
)

// v3.61 审计链锚点库：独立于审计链的 checkpoint 存储。
//
// 要证明的三件事：
//  1. 写入幂等：同 (service, seq) 相同 hash 重复推送只存一份；
//  2. **同 seq 不同 hash 拒绝覆盖（409）**——这是防整链重写的核心：
//     锚点被改写本身就是最高级别告警，覆盖写入等于销毁证据；
//  3. latest 取 seq 最大的锚点，供对账方取参照。
func TestAuditAnchorIdempotentAndConflict(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)

	code, d := callNotify(t, mux, http.MethodPost, "/internal/audit-anchor",
		`{"service":"risk","seq":10,"hash":"aaaaaaaaaaaaaaaa1","created_at":"2026-12-02T10:00:00Z"}`, true)
	if code != http.StatusCreated {
		t.Fatalf("首推锚点应 201，实际 %d（%v）", code, d)
	}
	code, d = callNotify(t, mux, http.MethodPost, "/internal/audit-anchor",
		`{"service":"risk","seq":10,"hash":"aaaaaaaaaaaaaaaa1","created_at":"2026-12-02T10:00:00Z"}`, true)
	if code != http.StatusOK {
		t.Fatalf("相同锚点重复推送应幂等 200，实际 %d", code)
	}

	// 同 seq 不同 hash：409 拒绝覆盖（防链重写销毁证据）。
	code, d = callNotify(t, mux, http.MethodPost, "/internal/audit-anchor",
		`{"service":"risk","seq":10,"hash":"bbbbbbbbbbbbbbbb2","created_at":"2026-12-02T11:00:00Z"}`, true)
	if code != http.StatusConflict {
		t.Fatalf("同 seq 不同 hash 应 409 拒绝，实际 %d（%v）", code, d)
	}

	// 冲突后原锚点原封不动（覆盖即销毁证据，绝不允许）。
	code, d = callNotify(t, mux, http.MethodGet, "/internal/audit-anchor/latest?service=risk", "", true)
	anchor, _ := d["anchor"].(map[string]any)
	if code != http.StatusOK || anchor == nil || anchor["hash"] != "aaaaaaaaaaaaaaaa1" {
		t.Fatalf("冲突后最新锚点应保持原值，实际 %v", anchor)
	}

	// 更高 seq 的锚点正常追加，latest 跟进。
	callNotify(t, mux, http.MethodPost, "/internal/audit-anchor",
		`{"service":"risk","seq":20,"hash":"cccccccccccccccc3"}`, true)
	code, d = callNotify(t, mux, http.MethodGet, "/internal/audit-anchor/latest?service=risk", "", true)
	anchor, _ = d["anchor"].(map[string]any)
	if anchor == nil || anchor["seq"].(float64) != 20 {
		t.Fatalf("latest 应取最大 seq，实际 %v", anchor)
	}
	if total, _ := d["total"].(float64); total != 2 {
		t.Fatalf("锚点总数应为 2，实际 %v", d["total"])
	}

	// 字段不完整拒绝；不同 service 的锚点互不干扰。
	code, _ = callNotify(t, mux, http.MethodPost, "/internal/audit-anchor",
		`{"service":"","seq":1,"hash":"dddddddddddddddd4"}`, true)
	if code != http.StatusBadRequest {
		t.Fatalf("缺 service 应 400，实际 %d", code)
	}
	callNotify(t, mux, http.MethodPost, "/internal/audit-anchor",
		`{"service":"billing","seq":10,"hash":"eeeeeeeeeeeeeeee5"}`, true)
	code, d = callNotify(t, mux, http.MethodGet, "/internal/audit-anchor/latest?service=risk", "", true)
	anchor, _ = d["anchor"].(map[string]any)
	if anchor == nil || anchor["seq"].(float64) != 20 {
		t.Fatal("billing 的锚点不应混入 risk 的 latest")
	}
	_ = shared.InternalToken
}
