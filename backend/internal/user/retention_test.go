package user

import (
	"net/http"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// v3.53 个人数据保存期限治理（user 侧）。
//
// 钉住三件事：
//  1. **网段记录**——超过保存期的网段在本人自查时被惰性清理，新鲜记录保留；
//  2. **已吊销会话行**——revoked 超期清理，但**活跃会话无论多旧都不清**
//     （它们是网关 sid 校验与「本机」标记的数据源，不是历史归档）；
//  3. **口径自描述**——响应带 retention_days，与真实清理行为同一配置源。
// ---------------------------------------------------------------------------

func TestLoginNetRetention(t *testing.T) {
	svc, srv, _ := newCloseService(t)
	phone := "13921000007"
	c, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/register", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345", "nickname": "保留期"}, "")
	if c != http.StatusCreated {
		t.Fatalf("注册应 201，实际 %d", c)
	}
	uid := out["data"].(map[string]any)["user"].(map[string]any)["id"].(string)

	// 两条网段记录：一条新鲜（本次登录自然产生），一条拨回保存期之外。
	fresh := loginNet{ID: loginNetID(uid, "10.1.x.x"), UserID: uid, Net: "10.1.x.x",
		FirstSeenAt: time.Now(), LastSeenAt: time.Now(), LoginCount: 3}
	stale := loginNet{ID: loginNetID(uid, "172.16.x.x"), UserID: uid, Net: "172.16.x.x",
		FirstSeenAt: time.Now().AddDate(0, 0, -(loginNetRetentionDays() + 30)),
		LastSeenAt:  time.Now().AddDate(0, 0, -(loginNetRetentionDays() + 30)), LoginCount: 1}
	svc.loginNets.Put(fresh)
	svc.loginNets.Put(stale)

	// 本人自查触发惰性清理。
	c, out, _ = callWith(t, srv, http.MethodGet, "/api/v1/auth/login-nets", uid, "user", nil, "")
	if c != 200 {
		t.Fatalf("网段自查应 200，实际 %d", c)
	}
	nets := out["data"].(map[string]any)["nets"].([]any)
	if len(nets) != 1 || nets[0].(map[string]any)["net"] != "10.1.x.x" {
		t.Fatalf("超期网段应被清理只留新鲜一条，实际 %v", nets)
	}
	if rd, ok := out["data"].(map[string]any)["retention_days"].(float64); !ok || int(rd) != loginNetRetentionDays() {
		t.Fatalf("响应应带与配置一致的 retention_days：%v", out["data"].(map[string]any)["retention_days"])
	}
	if _, ok := svc.loginNets.Get(stale.ID); ok {
		t.Fatal("超期网段记录应已从存储删除")
	}
	if _, ok := svc.loginNets.Get(fresh.ID); !ok {
		t.Fatal("新鲜网段记录应保留")
	}
}

func TestSessionRowRetention(t *testing.T) {
	svc, srv, _ := newCloseService(t)
	phone := "13921000008"
	c, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/register", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345", "nickname": "保留期"}, "")
	if c != http.StatusCreated {
		t.Fatalf("注册应 201，实际 %d", c)
	}
	uid := out["data"].(map[string]any)["user"].(map[string]any)["id"].(string)

	old := time.Now().AddDate(0, 0, -(sessionRowRetentionDays() + 30))
	// 三行：revoked 超期（清）、revoked 新鲜（留）、active 超期（留——安全数据源）。
	revokedOld := loginSession{ID: "dev_old", UserID: uid, Device: "旧设备", Net: "10.0.x.x",
		CreatedAt: old, LastSeenAt: old, Revoked: true, RevokedAt: old}
	revokedNew := loginSession{ID: "dev_new", UserID: uid, Device: "新设备", Net: "10.0.x.x",
		CreatedAt: time.Now(), LastSeenAt: time.Now(), Revoked: true, RevokedAt: time.Now()}
	activeOld := loginSession{ID: "dev_active", UserID: uid, Device: "在线设备", Net: "10.0.x.x",
		CreatedAt: old, LastSeenAt: old, Revoked: false}
	svc.sessions.Put(revokedOld)
	svc.sessions.Put(revokedNew)
	svc.sessions.Put(activeOld)

	// 本人自查触发惰性清理。
	c, out, _ = callWith(t, srv, http.MethodGet, "/api/v1/auth/sessions", uid, "user", nil, "")
	if c != 200 {
		t.Fatalf("设备自查应 200，实际 %d", c)
	}
	rows := out["data"].(map[string]any)["sessions"].([]any)
	sids := map[string]bool{}
	for _, r := range rows {
		sids[r.(map[string]any)["sid"].(string)] = true
	}
	if sids["dev_old"] || len(rows) != 3 {
		t.Fatalf("超期已吊销行应被清理（注册自然产生一行），实际 %d 行：%v", len(rows), sids)
	}
	if _, ok := svc.sessions.Get(revokedOld.ID); ok {
		t.Fatal("超期已吊销会话行应已删除")
	}
	if _, ok := svc.sessions.Get(revokedNew.ID); !ok {
		t.Fatal("新鲜已吊销会话行应保留")
	}
	if _, ok := svc.sessions.Get(activeOld.ID); !ok {
		t.Fatal("活跃会话行无论多旧都不应清理（网关 sid 校验数据源）")
	}
	if rd, ok := out["data"].(map[string]any)["retention_days"].(float64); !ok || int(rd) != sessionRowRetentionDays() {
		t.Fatalf("响应应带与配置一致的 retention_days：%v", out["data"].(map[string]any)["retention_days"])
	}
}
