package shared

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// v3.62 快照完整性 HMAC 签名。
//
// SNAPSHOT_DIR 的 JSON 快照是可以被离线篡改的存储：改完文件重启即生效，
// 伪造的审计条目/余额/凭证直接变成内存里的「事实」。签名让快照必须过
// HMAC 这道墙：
//  1. 正常路径：写入自动附带 .sig 旁车签名，重启校验通过正常加载；
//  2. 篡改 JSON → 签名不匹配 → fail-closed 拒载且禁写（篡改现场保留）；
//  3. 删除/伪造 .sig → 同样拒载（删签名不是绕过通道）；
//  4. 未配置密钥 → 行为与旧版完全一致（本地开发零负担）；
//  5. 生产守卫强制密钥（见 TestValidateProductionConfig）。
//
// 诚实边界：先写 json 再写 sig，两步之间崩溃留下「新 json 旧 sig」，
// 重启时 fail-closed 拒载——宁可损失一次快照，不接受签名被绕过。

type snapItem struct {
	ID   string `json:"id"`
	Note string `json:"note"`
}

func (s snapItem) GetID() string { return s.ID }

func newSnapTable[T Entity](t *testing.T, name string) Storer[T] {
	t.Helper()
	return NewTable[T](name)
}

func TestSnapshotSignedRoundTrip(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SNAPSHOT_DIR", dir)
	t.Setenv("SNAPSHOT_HMAC_KEY", "snap-test-key")

	s1 := newSnapTable[snapItem](t, "snap_ok")
	s1.Put(snapItem{ID: "a1", Note: "first"})

	raw, err := os.ReadFile(filepath.Join(dir, "snap_ok.json"))
	if err != nil {
		t.Fatalf("快照未生成: %v", err)
	}
	sig, err := os.ReadFile(filepath.Join(dir, "snap_ok.json.sig"))
	if err != nil {
		t.Fatalf("签名未生成: %v", err)
	}
	if string(sig) != snapshotHMAC("snap-test-key", raw) {
		t.Fatal("签名应与快照内容匹配")
	}

	// 重启（新表实例）正常加载：签名校验通过。
	s2 := newSnapTable[snapItem](t, "snap_ok")
	if v, ok := s2.Get("a1"); !ok || v.Note != "first" {
		t.Fatalf("重启后应加载快照数据: %v %v", v, ok)
	}
}

func TestSnapshotTamperDetectedAndWriteDisabled(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SNAPSHOT_DIR", dir)
	t.Setenv("SNAPSHOT_HMAC_KEY", "snap-test-key")

	s1 := newSnapTable[snapItem](t, "snap_bad")
	s1.Put(snapItem{ID: "a1", Note: "original"})
	s1.Put(snapItem{ID: "a2", Note: "second"})

	// 模拟持盘攻击者离线篡改：把 JSON 改成对自己有利的值（签名留在原值上）。
	file := filepath.Join(dir, "snap_bad.json")
	var items []snapItem
	b, _ := os.ReadFile(file)
	_ = json.Unmarshal(b, &items)
	forged := []snapItem{{ID: "a1", Note: "forged"}, {ID: "a2", Note: "second"}}
	fb, _ := json.MarshalIndent(forged, "", "  ")
	_ = os.WriteFile(file, fb, 0o600) // .sig 未动——HMAC 校验必然失败

	// 重启：拒载（数据不进入内存成为事实），且写入被禁用。
	s2 := newSnapTable[snapItem](t, "snap_bad")
	if _, ok := s2.Get("a1"); ok {
		t.Fatal("被篡改的快照必须拒绝加载（空表）")
	}
	// 禁写：写操作不产生新的有效签名（篡改现场不被覆盖销毁）。
	s2.Put(snapItem{ID: "a1", Note: "resurrected"})
	sig, _ := os.ReadFile(file + ".sig")
	if sig == nil || string(sig) == snapshotHMAC("snap-test-key", fb) {
		t.Fatal("拒载后快照写入应被禁用（不给篡改结果补签名）")
	}
	// 拒载的表仍可用（内存态），只是不落盘——服务不因存储问题整体不可用。
	if v, ok := s2.Get("a1"); !ok || v.Note != "resurrected" {
		t.Fatalf("拒载后的表应正常工作于内存态: %v %v", v, ok)
	}
}

func TestSnapshotMissingSigRejected(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SNAPSHOT_DIR", dir)
	t.Setenv("SNAPSHOT_HMAC_KEY", "snap-test-key")

	// 伪造一个「看起来正常」的快照但没有签名——删签名不能成为绕过通道。
	forged := []snapItem{{ID: "evil", Note: "injected"}}
	fb, _ := json.MarshalIndent(forged, "", "  ")
	_ = os.WriteFile(filepath.Join(dir, "snap_nosig.json"), fb, 0o600)

	s := newSnapTable[snapItem](t, "snap_nosig")
	if _, ok := s.Get("evil"); ok {
		t.Fatal("缺签名的快照必须拒绝加载")
	}
}

func TestSnapshotForgedSigRejected(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SNAPSHOT_DIR", dir)
	t.Setenv("SNAPSHOT_HMAC_KEY", "snap-test-key")

	// 攻击者连 JSON 带签名一起伪造，但不知道密钥——HMAC 应拒之门外。
	forged := []snapItem{{ID: "evil", Note: "injected"}}
	fb, _ := json.MarshalIndent(forged, "", "  ")
	_ = os.WriteFile(filepath.Join(dir, "snap_forged.json"), fb, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "snap_forged.json.sig"),
		[]byte(snapshotHMAC("attacker-guessed-key", fb)), 0o600)

	s := newSnapTable[snapItem](t, "snap_forged")
	if _, ok := s.Get("evil"); ok {
		t.Fatal("伪造签名（错误密钥）必须被 HMAC 拒绝")
	}
}

// 未配置密钥时行为与旧版一致：不生成签名，快照照常读写（本地开发零负担）。
func TestSnapshotUnsignedModeUnchanged(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SNAPSHOT_DIR", dir)
	t.Setenv("SNAPSHOT_HMAC_KEY", "")

	s1 := newSnapTable[snapItem](t, "snap_plain")
	s1.Put(snapItem{ID: "a1", Note: "plain"})
	if _, err := os.Stat(filepath.Join(dir, "snap_plain.json.sig")); !os.IsNotExist(err) {
		t.Fatal("未配钥不应生成签名文件")
	}
	s2 := newSnapTable[snapItem](t, "snap_plain")
	if v, ok := s2.Get("a1"); !ok || v.Note != "plain" {
		t.Fatalf("无钥模式重启应正常加载: %v %v", v, ok)
	}
}
