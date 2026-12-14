package risk

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// v3.70：审计日志、规则、风险事件、黑名单四个读口与管理动作同一道闸门。
// 此前它们没有任何身份判断，任意登录用户都能拉到全量审计链。
func TestAdminReadEndpointsRejectNonAdmin(t *testing.T) {
	s := New()
	s.writeAudit("safety-svc", "safety.terminate", "ses_1", "涉黄低俗")
	handlers := map[string]func(http.ResponseWriter, *http.Request){
		"/api/v1/risk/audit-log": s.listAudit,
		"/api/v1/risk/rules":     s.listRules,
		"/api/v1/risk/events":    s.listEvents,
		"/api/v1/risk/blacklist": s.listBlacklist,
	}
	for path, h := range handlers {
		// 普通用户：403，且响应体里不带任何审计条目。
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("X-Gateway", "1")
		r.Header.Set("X-User-ID", "usr_plain")
		r.Header.Set("X-User-Role", "user")
		h(rec, r)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s 普通用户应 403，实际 %d %s", path, rec.Code, rec.Body.String())
		}

		// 匿名（无任何身份头）：同样 403。
		rec = httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s 匿名应 403，实际 %d", path, rec.Code)
		}

		// 管理员：200。
		rec = httptest.NewRecorder()
		r = httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("X-Gateway", "1")
		r.Header.Set("X-User-ID", "usr_admin")
		r.Header.Set("X-User-Role", "admin")
		h(rec, r)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s 管理员应 200，实际 %d %s", path, rec.Code, rec.Body.String())
		}
	}
}

// 黑名单是管理动作：审计里要能查到是谁操作的，而不是一律 "system"。
func TestBlacklistAddAuditRecordsActor(t *testing.T) {
	s := New()
	for _, tc := range []struct {
		name, uid, role, token, wantActor string
	}{
		{"管理员本人", "usr_admin", "admin", "", "usr_admin"},
		{"服务间调用", "", "", shared.InternalToken(), "admin-svc"},
	} {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/api/v1/risk/blacklist",
			strings.NewReader(`{"user_id":"usr_bad","reason":"测试拉黑"}`))
		r.Header.Set("Content-Type", "application/json")
		if tc.token != "" {
			r.Header.Set("X-Internal-Token", tc.token)
		} else {
			r.Header.Set("X-Gateway", "1")
			r.Header.Set("X-User-ID", tc.uid)
			r.Header.Set("X-User-Role", tc.role)
		}
		s.addBlacklist(rec, r)
		if rec.Code != http.StatusCreated {
			t.Fatalf("%s：拉黑应 201，实际 %d %s", tc.name, rec.Code, rec.Body.String())
		}
		var actor string
		for _, a := range s.audits.List() {
			if a.Action == "risk.blacklist.add" && a.Actor == tc.wantActor {
				actor = a.Actor
			}
		}
		if actor != tc.wantActor {
			t.Fatalf("%s：审计中应有 actor=%q 的拉黑记录，实际未找到", tc.name, tc.wantActor)
		}
	}
}

// v3.70：判定阈值取自规则表，规则表不再只是展示品。
func TestRuleThresholdReadsRuleTable(t *testing.T) {
	s := New()
	if got, on := s.ruleThreshold("rule_single_amount", defSingleAmountFen); !on || got != defSingleAmountFen {
		t.Fatalf("默认规则应生效：%d on=%v", got, on)
	}
	if _, on := s.ruleThreshold("rule_daily_amount", defDailyAmountFen); !on {
		t.Fatal("单日上限规则默认应启用")
	}
	// 停用后：对应判定不再执行。
	_, _, _ = s.rules.Mutate("rule_daily_amount", func(v *shared.RiskRule) error {
		v.Enabled = false
		return nil
	})
	if _, on := s.ruleThreshold("rule_daily_amount", defDailyAmountFen); on {
		t.Fatal("停用后单日上限判定应不执行")
	}
	// 调整阈值：判定跟着变。
	_, _, _ = s.rules.Mutate("rule_frequency", func(v *shared.RiskRule) error {
		v.Threshold = 3
		return nil
	})
	if got, _ := s.ruleThreshold("rule_frequency", defFrequencyLimit); got != 3 {
		t.Fatalf("频次阈值应为 3，实际 %d", got)
	}
	// 表里没有的规则回退默认值。
	if got, on := s.ruleThreshold("rule_missing", 42); !on || got != 42 {
		t.Fatalf("缺失规则应回退默认值：%d on=%v", got, on)
	}
}

// v3.70：单日累计消费上限此前只在规则表里存在，没有任何实现。
func TestDailyAmountAllowedSince(t *testing.T) {
	s := New()
	now := time.Now()
	put := func(id, user, decision string, amount int, age time.Duration) {
		s.events.Put(shared.RiskEvent{
			ID: id, UserID: user, Scene: "booking.create", Decision: decision,
			AmountFen: amount, CreatedAt: now.Add(-age).Format(time.RFC3339),
		})
	}
	put("rev_a", "usr_1", "allow", 60000, time.Hour)
	put("rev_b", "usr_1", "allow", 30000, 2*time.Hour)
	put("rev_c", "usr_1", "deny", 90000, time.Hour)     // 被拒的金额不占用额度
	put("rev_d", "usr_1", "allow", 50000, 30*time.Hour) // 出窗
	put("rev_e", "usr_2", "allow", 70000, time.Hour)    // 他人
	if got := s.amountAllowedSince("usr_1", now.Add(-24*time.Hour)); got != 90000 {
		t.Fatalf("usr_1 24 小时内放行金额应为 90000，实际 %d", got)
	}
}
