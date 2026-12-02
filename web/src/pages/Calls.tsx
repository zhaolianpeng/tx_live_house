import { useEffect, useState } from 'react'
import { get, fmtTime, fmtFen } from '../api/client'
import { useApp } from '../context'
import { Badge, Card, Empty, PageHead } from '../components/ui'
import { callStateName } from '../components/CallPanel'
import type { CallRecord } from '../components/CallPanel'

export interface Compensation {
  id: string
  call_id: string
  booking_id: string
  session_id: string
  user_id: string
  type: 'refund' | 'priority_rebooking'
  refund_fen: number
  order_id: string
  reason: string
  state: string
  refund_job_id?: string
  refund_state?: 'pending' | 'done' | 'dead' | string
  created_at: string
}

// 补偿记录签发 ≠ 钱已退回。v2.9 起退款由服务端任务投递，
// 用户看到的必须是「处理中 / 已到账 / 需人工处理」这三种真实状态之一。
export function refundStateLabel(state: string): string {
  if (state === 'done') return '退款已到账'
  if (state === 'dead') return '需人工处理'
  return '退款处理中'
}

function callTone(state: string): string {
  if (state === 'answered' || state === 'completed') return 'badge-ok'
  if (state === 'ringing') return 'badge-warn'
  return 'badge-danger'
}

export default function Calls() {
  const { user } = useApp()
  const [calls, setCalls] = useState<CallRecord[]>([])
  const [comps, setComps] = useState<Compensation[]>([])
  const [busy, setBusy] = useState(false)

  async function load() {
    setBusy(true)
    try {
      const c = await get<any>('/api/v1/calls')
      setCalls(c.items || [])
      const p = await get<any>('/api/v1/compensations')
      setComps(p.items || [])
    } catch { /* ignore */ }
    setBusy(false)
  }

  useEffect(() => {
    void load()
    const t = window.setInterval(() => void load(), 8000)
    return () => window.clearInterval(t)
  }, [])

  const missed = calls.filter((c) => c.state === 'missed').length
  const refund = comps.filter((c) => c.type === 'refund').reduce((n, c) => n + c.refund_fen, 0)

  return (
    <>
      <PageHead title="呼叫与补偿" desc="未接、拒接、爽约的处理记录与资金去向；平台不产生任何余额或代金券"
        action={<button className="btn btn-sm" disabled={busy} onClick={() => void load()}>刷新</button>} />

      <div className="grid grid-3 mt-16">
        <Card title="呼叫总数"><div className="big-num">{calls.length}</div><div className="tiny dim">含进行中与已收尾</div></Card>
        <Card title="未接通"><div className="big-num">{missed}</div><div className="tiny dim">超时未接，已自动退款</div></Card>
        <Card title="原路退款金额"><div className="big-num">{fmtFen(refund)}</div><div className="tiny dim">按订单原路退回，不入平台余额</div></Card>
      </div>

      <div className="grid grid-2 mt-16">
        <Card title="呼叫记录" note="呼叫状态机由服务端与定时补偿任务共同推进">
          {calls.length === 0 ? <Empty text="暂无呼叫记录" /> : (
            <div className="table-wrap"><table>
              <thead><tr><th>状态</th><th>会话</th><th>振铃</th><th>时间</th><th>说明</th></tr></thead>
              <tbody>{calls.map((c) => (
                <tr key={c.id}>
                  <td><Badge text={callStateName[c.state] || c.state} tone={callTone(c.state)} /></td>
                  <td className="mono tiny">{c.session_id}</td>
                  <td>{c.ring_seconds}s</td>
                  <td className="tiny">{fmtTime(c.created_at)}</td>
                  <td className="tiny dim">{c.reason || (c.compensation_id ? '已生成补偿记录' : '—')}</td>
                </tr>
              ))}</tbody>
            </table></div>
          )}
        </Card>

        <Card title="补偿记录" note="仅两种：已支付订单原路退款 / 未收费预约的优先重新预约">
          {comps.length === 0 ? <Empty text="暂无补偿记录" /> : (
            <div className="doc-list">
              {comps.map((c) => (
                <div className="doc-item" key={c.id}>
                  <div className="row">
                    <Badge text={c.type === 'refund' ? '原路退款' : '优先重新预约'}
                      tone={c.type === 'refund' ? 'badge-info' : 'badge-purple'} />
                    <strong className="small">{fmtFen(c.refund_fen)}</strong>
                    <span className="tiny dim">{fmtTime(c.created_at)}</span>
                  </div>
                  <div className="small muted mt-8">{c.reason}</div>
                  <div className="row mt-8">
                    <span className="tiny dim mono">{c.id} · {c.state}</span>
                    {c.refund_state && (
                      <Badge
                        text={refundStateLabel(c.refund_state)}
                        tone={c.refund_state === 'done' ? 'badge-ok'
                          : c.refund_state === 'dead' ? 'badge-danger' : 'badge-warn'}
                      />
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      <Card title="规则说明" className="mt-16">
        <div className="small muted" style={{ lineHeight: 2 }}>
          <div>· 振铃超时、用户拒接、主播撤回 → 呼叫自动收尾，已支付订单原路退款，并写入审计链。</div>
          <div>· 已确认预约超过约定时段仍未开播 → 由后台定时补偿判定爽约，释放时段并登记优先重新预约。</div>
          <div>· 所有补偿只走「原路退款」或「优先重新预约」，<strong>不设余额、代金券、积分、虚拟币或赔付入账</strong>。</div>
          <div>· 当前身份：{user?.nickname}（{user?.role}）；仅能看到本人参与的记录。</div>
        </div>
      </Card>
    </>
  )
}
