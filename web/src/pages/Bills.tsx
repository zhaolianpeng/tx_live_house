import { useEffect, useState } from 'react'
import { get, post, fmtFen, fmtTime, stateName, stateBadge } from '../api/client'
import type { Order, LedgerEntry } from '../api/client'
import { mfaEnabled, stepUp, isStepUpError, stepUpHeaders } from '../api/stepup'
import { useApp } from '../context'
import { PageHead, Notice, StatCard, Card, Badge, Empty } from '../components/ui'

const directionName: Record<string, string> = {
  freeze: '预授权冻结', in: '支付收款', platform_fee: '平台服务费',
  payout: '服务者分账', refund: '原路退款',
}

export default function Bills() {
  const { toast, tick } = useApp()
  const [orders, setOrders] = useState<Order[]>([])
  const [ledger, setLedger] = useState<LedgerEntry[]>([])
  // v3.45 step-up：MFA 用户退款前需验一次动态码，票据 10 分钟内所有退款复用。
  const [mfaOn, setMfaOn] = useState(false)
  const [suTicket, setSuTicket] = useState('')
  const [suCode, setSuCode] = useState('')
  const [suBusy, setSuBusy] = useState(false)

  useEffect(() => { mfaEnabled().then(setMfaOn).catch(() => {}) }, [])

  function load() {
    get<any>('/api/v1/bills').then((d) => {
      setOrders(d.orders || [])
      setLedger(d.ledger || [])
    }).catch((e) => toast('加载失败', (e as Error).message, 'error'))
  }
  useEffect(load, [tick])

  async function verifyStepUp() {
    if (!suCode.trim()) {
      toast('请输入动态码', '验证器 App 当前展示的 6 位码', 'error')
      return
    }
    setSuBusy(true)
    try {
      setSuTicket(await stepUp(suCode))
      setSuCode('')
      toast('已通过两步验证', '票据 10 分钟内有效，期间退款无需重复输码')
    } catch (e) {
      toast('验证失败', (e as Error).message, 'error')
    } finally {
      setSuBusy(false)
    }
  }

  async function refund(id: string) {
    if (mfaOn && !suTicket) {
      toast('需要动态码', '该账号已启用两步验证：请先在上方完成动态码验证，再申请退款', 'error')
      return
    }
    try {
      await post('/api/v1/orders/' + id + '/refund', { reason: '用户主动申请退款' }, stepUpHeaders(suTicket))
      toast('退款已受理', '款项将按原支付渠道退回')
      load()
    } catch (e) {
      const msg = (e as Error).message || ''
      if (isStepUpError(msg)) {
        setSuTicket('')  // 票据过期 / 换人：清掉重新引导输入
        toast('需要重新验证动态码', msg, 'error')
      } else {
        toast('退款失败', msg, 'error')
      }
    }
  }

  const settled = orders.filter((o) => o.state === 'settled').reduce((s, o) => s + o.amount_fen, 0)
  const refunded = orders.filter((o) => o.state === 'refunded').reduce((s, o) => s + o.amount_fen, 0)
  const payout = ledger.filter((l) => l.direction === 'payout').reduce((s, l) => s + l.amount_fen, 0)

  return (
    <>
      <PageHead title="订单与账单" desc="人民币直付订单、按实际时长结算、复式流水可追溯" />
      <Notice>
        资金链路为「用户 → 持牌支付机构 → 平台订单 → 服务者对公分账」。平台不设用户提现、不设虚拟币转让/赠送（金币为单用途预付，余额可原路退现）、
        不设资金池、不设抽奖与多级返佣；未消耗的预授权金额按原渠道退回。
      </Notice>

      {mfaOn && (
        <Card className="mt-16" title={suTicket ? undefined : '退款前二次验证'}
          note={suTicket ? undefined : '已启用两步验证的账号，退款前需验一次动态码（NIST re-authentication）'}>
          {suTicket ? (
            <div className="small">
              <span className="muted">已通过两步验证（票据 10 分钟内有效）</span>{' '}
              <button className="btn btn-sm" onClick={() => { setSuTicket(''); setSuCode('') }}>重新验证</button>
            </div>
          ) : (
            <div className="row">
              <input style={{ maxWidth: 180 }} value={suCode} onChange={(e) => setSuCode(e.target.value)}
                placeholder="6 位动态码" inputMode="numeric" autoComplete="one-time-code"
                onKeyDown={(e) => { if (e.key === 'Enter') verifyStepUp() }} />
              <button className="btn btn-primary btn-sm" disabled={suBusy} onClick={verifyStepUp}>
                {suBusy ? '验证中…' : '验证动态码'}
              </button>
            </div>
          )}
        </Card>
      )}

      <div className="grid grid-4 mt-16">
        <StatCard label="订单总数" value={orders.length} foot="含全部状态" />
        <StatCard label="已结算金额" value={fmtFen(settled)} foot="按实际服务分钟结算" tone="accent" />
        <StatCard label="已退款金额" value={fmtFen(refunded)} foot="含安全策略断流退款" tone="amber" />
        <StatCard label="服务者分账" value={fmtFen(payout)} foot="平台对公结算 80%" tone="blue" />
      </div>

      <Card title="订单列表" className="mt-24">
        {orders.length === 0 ? <Empty text="暂无订单" /> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>订单 ID</th><th>会话</th><th>金额</th><th>状态</th><th>支付渠道</th><th>创建时间</th><th /></tr></thead>
              <tbody>
                {orders.map((o) => (
                  <tr key={o.id}>
                    <td className="mono">{o.id.slice(0, 18)}</td>
                    <td className="mono">{o.session_id.slice(0, 18)}</td>
                    <td>{fmtFen(o.amount_fen)}</td>
                    <td><Badge text={stateName[o.state] || o.state} tone={stateBadge(o.state)} /></td>
                    <td>{o.channel}</td>
                    <td>{fmtTime(o.created_at)}</td>
                    <td>
                      {(o.state === 'frozen' || o.state === 'paid') &&
                        <button className="btn btn-sm" onClick={() => refund(o.id)}>申请退款</button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card title="复式流水" note="只追加不更新，用于对账与审计" className="mt-16">
        {ledger.length === 0 ? <Empty text="暂无流水" /> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>时间</th><th>方向</th><th>金额</th><th>对手方</th><th>摘要</th><th>订单</th></tr></thead>
              <tbody>
                {ledger.map((l) => (
                  <tr key={l.id}>
                    <td>{fmtTime(l.created_at)}</td>
                    <td><Badge text={directionName[l.direction] || l.direction} tone={l.direction === 'refund' ? 'badge-warn' : 'badge-info'} /></td>
                    <td>{fmtFen(l.amount_fen)}</td>
                    <td className="mono">{l.counterparty}</td>
                    <td>{l.memo}</td>
                    <td className="mono">{l.order_id.slice(0, 16)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </>
  )
}
