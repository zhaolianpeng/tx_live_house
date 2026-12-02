package notify

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.61 审计链锚点（checkpoint）独立存储。
//
// 哈希链的 verify 只能证明「链内自洽」：持有数据库写权限的内部人可以重写
// 整条链（删除/改写历史条目并重算全部 prev_hash/hash），verify 照样通过。
// 锚点是外部参照：risk 服务定期把链尾 (seq, hash) 推到这里——与审计链
// **物理分离**的存储（另一个服务、另一张表）。重写整链必须同时改两个
// 服务的存储，且本表对「同 seq 不同 hash」直接拒绝：
//   - 锚点按 (service, seq) 派生主键，写入幂等；
//   - 同 seq 但 hash 不同 → 409 Conflict，冲突记录保留原值——
//     「锚点被改写」本身就是最高级别告警，覆盖写入等于销毁证据。
//
// 锚点没有删除/修改端点：append-only 的 checkpoint 才有对账价值。
// ---------------------------------------------------------------------------

func anchorID(service string, seq int64) string {
	return fmt.Sprintf("anc_%s_%d", service, seq)
}

// createAnchor 接收 risk 推来的链尾锚点。
func (s *Service) createAnchor(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Service   string `json:"service"`
		Seq       int64  `json:"seq"`
		Hash      string `json:"hash"`
		CreatedAt string `json:"created_at"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	in.Service = strings.TrimSpace(in.Service)
	if in.Service == "" || in.Seq <= 0 || len(in.Hash) < 16 {
		shared.Fail(w, r, http.StatusBadRequest, "锚点字段不完整（service/seq/hash）")
		return
	}
	id := anchorID(in.Service, in.Seq)
	if old, exists := s.anchors.Get(id); exists {
		if old.Hash != in.Hash {
			// 同 seq 不同 hash：链重写或锚点篡改的信号——拒绝覆盖并如实上报冲突。
			shared.Fail(w, r, http.StatusConflict, fmt.Sprintf(
				"锚点冲突：seq=%d 已有 hash=%s，与新 hash=%s 不一致（疑似链重写，请立即人工核查）",
				in.Seq, old.Hash, in.Hash))
			return
		}
		shared.OK(w, r, map[string]any{"anchor": old, "created": false})
		return
	}
	created := shared.AuditAnchor{
		ID: id, Service: in.Service, Seq: in.Seq, Hash: in.Hash,
		CreatedAt: shared.OrNow(in.CreatedAt),
	}
	s.anchors.Put(created)
	shared.Created(w, r, map[string]any{"anchor": created, "created": true})
}

// latestAnchor 返回某服务最新的锚点（seq 最大），供对账方取参照。
func (s *Service) latestAnchor(w http.ResponseWriter, r *http.Request) {
	service := strings.TrimSpace(r.URL.Query().Get("service"))
	if service == "" {
		service = "risk"
	}
	items := s.anchors.Find(func(a shared.AuditAnchor) bool { return a.Service == service })
	if len(items) == 0 {
		shared.OK(w, r, map[string]any{"anchor": nil, "total": 0})
		return
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Seq > items[j].Seq })
	shared.OK(w, r, map[string]any{"anchor": items[0], "total": len(items)})
}

// listAnchors 管理员视图：锚点全列表（供人工核查历史）。
func (s *Service) listAnchors(w http.ResponseWriter, r *http.Request) {
	service := strings.TrimSpace(r.URL.Query().Get("service"))
	items := s.anchors.Find(func(a shared.AuditAnchor) bool {
		return service == "" || a.Service == service
	})
	sort.Slice(items, func(i, j int) bool { return items[i].Seq > items[j].Seq })
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}
