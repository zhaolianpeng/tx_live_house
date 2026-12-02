package shared

import (
	"context"
	"log"
)

// FireAlert 是资金域告警的统一入口（v3.29）：站内信之外，把「必须有人被叫醒」
// 的事件推给 notify-svc，由它落告警台账并 best-effort 外推 webhook。
//
// 设计立场：
//
//	· 告警是 fire-and-forget：投递失败只记录、不返回错误——业务主流程
//	  （对账同步 / 渠道核销 / 任务投递）永远不该因为「叫醒失败」而中断，
//	  但失败必须留在告警台账上，而不是静默丢失；
//	· 只给资金域的关键事件用（对账有差异 / 渠道漏单 / 任务死信），
//	  不要把普通业务通知也灌进来——告警通道被噪声淹没等于没有通道。
func FireAlert(ctx context.Context, sev, source, kind, title, body, ref string) {
	err := Post(ctx, "notify", "/internal/alerts", map[string]any{
		"sev": sev, "source": source, "kind": kind,
		"title": title, "body": body, "ref": ref,
	}, nil)
	if err != nil {
		// notify 不可达时只打日志：告警通道自身故障不能反过来制造业务故障。
		log.Printf("[alert] delivery to notify-svc failed: kind=%s ref=%s err=%v", kind, ref, err)
	}
}
