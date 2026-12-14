import { useEffect, useState } from 'react'
import { api, get, post, fmtFen, fmtTime, fmtCoins, coinsFromFen, coinKindName, couponKindName, couponStatusName, COINS_PER_YUAN } from '../api/client'
import type { CoinAccount, CoinEntry, CoinPackage, Coupon, ReferralInfo } from '../api/client'
import { mfaEnabled, stepUp, isStepUpError, stepUpHeaders } from '../api/stepup'
import { useApp } from '../context'
import { PageHead, Notice, StatCard, Card, Badge, Empty, Modal } from '../components/ui'

/**
 * 我的钱包（v3.23）。
 *
 * 这一屏要说清三件事，而且必须让用户一眼看到：
 * ① 金币是什么：**单用途预付凭证**，1 元 = 10 金币，只能用于一对一连线；
 * ② 不能干什么：不可提现、不可转让、不可赠送、不可兑换现金；
 * ③ 怎么拿回来：未消费余额可以申请原路退现（这是「预付」与「资金池」的分界线，
 *    没有这条，充进去的钱就只能靠消费掉，性质立刻变味）。
 */
export default function Wallet() {
  const { toast, tick, user } = useApp()
  const [d, setD] = useState<any>(null)
  const [busy, setBusy] = useState('')
  const [refundOpen, setRefundOpen] = useState(false)
  const [refundCoins, setRefundCoins] = useState('')
  const [reason, setReason] = useState('')
  // v3.45 step-up：MFA 用户退现前需验一次动态码，票据 10 分钟内复用。
  const [mfaOn, setMfaOn] = useState(false)
  const [suTicket, setSuTicket] = useState('')
  const [suCode, setSuCode] = useState('')
  useEffect(() => { mfaEnabled().then(setMfaOn).catch(() => {}) }, [])
  // v3.24 权益券：券包里同时展示邀请入口（奖励是券，不是现金）。
  const [coupons, setCoupons] = useState<any>(null)
  const [bindCode, setBindCode] = useState('')
  // v3.35：能力开关如实反映「适配层已就绪 ≠ 真实机构已接入」。
  const [payCap, setPayCap] = useState<any>(null)

  const [payMethods, setPayMethods] = useState<any[]>([])
  const [pmToken, setPmToken] = useState('')
  const [pmLast4, setPmLast4] = useState('')
  const [pmBrand, setPmBrand] = useState('visa')

  function loadPayMethods() {
    get<any>('/api/v1/payments/methods').then((d) => setPayMethods(d.items || [])).catch(() => {})
  }

  function loadCoupons() {
    get<any>('/api/v1/payments/capability').then((d) => {
      setPayCap(d)
      if (d?.instant_rmb_enabled) loadPayMethods()
    }).catch(() => {})
    get<any>('/api/v1/coupons').then(setCoupons).catch(() => {})
  }
  useEffect(loadCoupons, [tick])

  function load() {
    get<any>('/api/v1/coins')
      .then(setD)
      .catch((e) => toast('钱包加载失败', (e as Error).message, 'error'))
  }
  useEffect(load, [tick])

  async function recharge(pkg: CoinPackage) {
    setBusy(pkg.id)
    try {
      const created = await post<any>('/api/v1/coins/recharge', { package_id: pkg.id })
      const order = created?.order
      // 支付成功后由平台确认入账（接入持牌机构后由其回调驱动）。
      // 入账发生在服务端：这里只是推进支付，不碰余额。
      await post(`/api/v1/orders/${order.id}/pay`, { channel: 'wechat_pay' })
      toast('充值成功', `${pkg.coins} 金币已到账（${fmtFen(pkg.fen)}）`)
      load()
    } catch (e) {
      toast('充值失败', (e as Error).message, 'error')
    } finally {
      setBusy('')
    }
  }

  async function bindPayMethod() {
    setBusy('pm')
    try {
      await post('/api/v1/payments/methods', {
        token: pmToken.trim(), last4: pmLast4.trim(), brand: pmBrand,
      })
      setPmToken(''); setPmLast4('')
      toast('支付方式已绑定', '平台只保存机构 token 与末四位')
      loadPayMethods()
    } catch (e) {
      toast('绑定失败', (e as Error).message, 'error')
    } finally { setBusy('') }
  }

  async function revokePayMethod(id: string) {
    try {
      await api(`/api/v1/payments/methods/${id}`, { method: 'DELETE' })
      toast('已解绑', '')
      loadPayMethods()
    } catch (e) {
      toast('解绑失败', (e as Error).message, 'error')
    }
  }

  async function submitRefund() {
    const coins = Number(refundCoins || 0)
    if (!coins || coins <= 0) {
      toast('请填写要退的金币数', '留空表示全额退还当前余额', 'error')
      return
    }
    setBusy('refund')
    try {
      if (mfaOn && !suTicket) {
        if (!suCode.trim()) {
          toast('需要动态码', '该账号已启用两步验证：退现前请在下方输入验证器动态码', 'error')
          return
        }
        // 票据必须用本次取到的返回值：setState 不会同步生效，沿用 suTicket
        // 会把空票据带进紧接着的这次请求，两步验证用户退现必然被拒。
        const ticket = await stepUp(suCode)
        setSuTicket(ticket)
        setSuCode('')
        const r = await post<any>('/api/v1/coins/refund', { coins, reason: reason.trim() }, stepUpHeaders(ticket))
        toast('退款已受理', `${r.refunded_coins} 金币按 1:10 折 ${fmtFen(r.refunded_fen)} 原路退回`)
        setRefundOpen(false); setRefundCoins(''); setReason(''); load()
        return
      }
      const r = await post<any>('/api/v1/coins/refund', { coins, reason: reason.trim() }, stepUpHeaders(suTicket))
      toast('退款已受理', `${r.refunded_coins} 金币按 1:10 折 ${fmtFen(r.refunded_fen)} 原路退回`)
      setRefundOpen(false); setRefundCoins(''); setReason(''); load()
    } catch (e) {
      const msg = (e as Error).message || ''
      if (isStepUpError(msg)) {
        setSuTicket('')  // 票据过期 / 换人：清掉重新引导输入
        toast('需要重新验证动态码', msg, 'error')
      } else {
        toast('退款失败', msg, 'error')
      }
    } finally {
      setBusy('')
    }
  }

  async function claimWelcome() {
    setBusy('welcome')
    try {
      const r = await post<any>('/api/v1/coupons/welcome', {})
      toast(r.created ? '已领取新客券' : '你已经领过了', `${fmtFen(r.coupon.amount_fen)} 抵扣券，满 ${fmtFen(r.coupon.min_fen || 0)} 可用`)
      loadCoupons()
    } catch (e) {
      toast('领取失败', (e as Error).message, 'error')
    } finally {
      setBusy('')
    }
  }

  async function bindReferral() {
    const code = bindCode.trim()
    if (!code) { toast('请填写邀请码', '', 'error'); return }
    setBusy('bind')
    try {
      await post('/api/v1/coupons/referral/bind', { code })
      toast('邀请关系已绑定', '好友完成首次付费服务后，你和好友各得一张邀请答谢券')
      setBindCode(''); loadCoupons()
    } catch (e) {
      toast('绑定失败', (e as Error).message, 'error')
    } finally {
      setBusy('')
    }
  }

  if (!d) return <Card title=""><Empty text="正在加载钱包…" /></Card>
  const acc: CoinAccount = d.account || { user_id: '', balance: 0, total_recharged: 0, total_spent: 0, total_refunded: 0, updated_at: '' }
  const packages: CoinPackage[] = d.packages || []
  const entries: CoinEntry[] = d.entries || []
  const role = user?.role || 'user'

  return (
    <>
      <PageHead title="我的钱包" desc="金币用于一对一连线消费：1 元 = 10 金币；不可提现、不可转让，未消费余额可原路退现"
        action={<button className="btn" onClick={() => setRefundOpen(true)} disabled={acc.balance <= 0}>申请余额退现</button>} />

      <Notice>
        金币是<strong>单用途预付凭证</strong>：只能用于平台内一对一连线，<strong>不可提现、不可转让、不可赠送、不可兑换现金</strong>。
        充值比例固定为 1 元 = {COINS_PER_YUAN} 金币，全部档位不做赠送与返利。
        未消费部分可随时申请原路退现 —— 平台不留存、不挪用这笔预付款。
      </Notice>
      {payCap && <Notice tone="warn">
        人民币即时支付：{payCap.instant_rmb_ready ? '适配层已就绪，仍需真实持牌机构签约后开放' : '尚未开放'}。
        即时匹配当前只支持金币余额；预授权/请款/撤销的本地契约已固定，接机构时不需要改业务链路。
      </Notice>}

      <div className="grid grid-4 mt-16">
        <StatCard label="金币余额" value={fmtCoins(acc.balance)}
          foot={`折合 ${fmtFen(acc.balance * (100 / COINS_PER_YUAN))}`} tone="accent" />
        <StatCard label="累计充值" value={fmtCoins(acc.total_recharged)}
          foot={`折合 ${fmtFen(acc.total_recharged * (100 / COINS_PER_YUAN))}`} tone="blue" />
        <StatCard label="累计连线消费" value={fmtCoins(acc.total_spent)}
          foot={acc.total_spent > 0 ? '已确认收入' : '还没有消费记录'} tone="amber" />
        <StatCard label="累计退现" value={fmtCoins(acc.total_refunded)}
          foot="原路退回人民币" tone={acc.total_refunded > 0 ? 'red' : 'blue'} />
      </div>

      {role !== 'provider' && (
        <Card title="我的权益券" className="mt-24"
          note="面额固定、发放确定性：没有抽奖、没有随机、没有开箱；券只能抵扣服务费"
          action={<button className="btn btn-sm" disabled={!!busy} onClick={claimWelcome}>领取新客券</button>}>
          {(() => {
            const items: Coupon[] = coupons?.items || []
            const sm = coupons?.summary || {}
            const invite: ReferralInfo | undefined = coupons?.referral
            return (
              <>
                <div className="grid grid-3">
                  <div className="coupon-stat"><span className="tiny dim">可用券</span><strong>{sm.active || 0} 张 · {fmtFen(sm.active_amount_fen || 0)}</strong></div>
                  <div className="coupon-stat"><span className="tiny dim">已使用</span><strong>{sm.used || 0} 张 · {fmtFen(sm.used_amount_fen || 0)}</strong></div>
                  <div className="coupon-stat"><span className="tiny dim">邀请进度</span><strong>{invite?.rewarded || 0} 人已回馈 · 共 {invite?.invited || 0} 人</strong></div>
                </div>
                <div className="mt-16">
                  {items.length === 0 ? <Empty text="还没有券：可领取新客券，或邀请好友完成首次服务" /> : (
                    <div className="coupon-grid">
                      {items.map((c) => (
                        <div className={'coupon-card ' + c.status} key={c.id}>
                          <div className="coupon-amount">{fmtFen(c.amount_fen)}</div>
                          <div className="coupon-body">
                            <div className="coupon-title">{couponKindName[c.kind] || c.title}</div>
                            <div className="tiny dim">
                              {c.min_fen > 0 ? `满 ${fmtFen(c.min_fen)} 可用 · ` : '无门槛 · '}
                              有效期至 {fmtTime(c.expires_at).slice(0, 10)}
                            </div>
                            <div className="tiny dim">单笔最多抵扣订单金额的 90%</div>
                          </div>
                          <Badge text={couponStatusName[c.status] || c.status}
                            tone={c.status === 'active' ? 'badge-ok' : 'badge-info'} />
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="invite-box mt-16">
                  <div>
                    <div className="invite-title">邀请好友：奖励是券，不是现金</div>
                    <div className="tiny dim" style={{ lineHeight: 1.9 }}>
                      好友完成首次付费服务后，你和好友<strong>各得一张 {fmtFen(invite?.reward_fen || 1000)} 邀请答谢券</strong>
                      （满 {fmtFen(invite?.reward_min_fen || 3000)} 可用）。
                      只有<strong>一层</strong>邀请关系，每人每月最多 {invite?.monthly_cap ?? 2} 张 —— 没有多级佣金、没有返现。
                    </div>
                    <div className="tiny dim mt-8">
                      我的邀请码：<code>{invite?.code || '—'}</code>
                      {invite?.monthly_issued !== undefined && ` · 本月已得 ${invite.monthly_issued}/${invite.monthly_cap} 张`}
                    </div>
                  </div>
                  <div className="invite-bind">
                    <input placeholder="填写好友的邀请码" value={bindCode}
                      onChange={(e) => setBindCode(e.target.value.trim())} />
                    <button className="btn btn-sm" disabled={!!busy} onClick={bindReferral}>绑定</button>
                    <div className="tiny dim">绑定仅限首次付费服务前，且不可更改</div>
                  </div>
                </div>

                <details className="mt-16">
                  <summary className="small muted">券的规则（点开看完整说明）</summary>
                  <ul className="small muted" style={{ lineHeight: 2, marginTop: 8 }}>
                    {(coupons?.rules || []).map((r: string, i: number) => <li key={i}>{r}</li>)}
                  </ul>
                </details>
              </>
            )
          })()}
        </Card>
      )}

      {role !== 'provider' ? (
        <Card title="充值金币" className="mt-24"
          note={`全部档位严格 ${COINS_PER_YUAN}:1 元，不做赠送、返利与首充翻倍（那属于诱导消费）`}>
          <div className="coin-grid">
            {packages.map((p) => (
              <div className={'coin-pkg' + (p.hot ? ' hot' : '')} key={p.id}>
                <div className="coin-pkg-coins">{p.coins}<span> 金币</span></div>
                <div className="coin-pkg-price">{fmtFen(p.fen)}</div>
                <div className="coin-pkg-title">{p.title}{p.hot && <Badge text="推荐" tone="badge-ok" />}</div>
                <button className="btn btn-sm btn-primary" disabled={!!busy} onClick={() => recharge(p)}>
                  {busy === p.id ? '处理中…' : '立即充值'}
                </button>
              </div>
            ))}
          </div>
          <div className="tiny dim mt-16">
            单笔上限 {fmtFen(d.limits?.max_recharge_fen || 50000)}，余额上限 {fmtCoins(d.limits?.max_balance_coins || 100000)}。
            支付成功后由平台确认入账，入账前余额不变；充值仅用于一对一连线消费，不可提现或转让。
          </div>
        </Card>
      ) : (
        <Card title="主播端说明" className="mt-24">
          <div className="small muted" style={{ lineHeight: 2 }}>
            主播侧不参与金币充值：你的收入以人民币结算并按「原路分账」记入账单，
            <strong>平台不提供主播侧虚拟币提现</strong>。想看自己被多少人连线过、累计消费多少金币，
            请到「主播端工作台 · 收入与榜单」。
          </div>
        </Card>
      )}

      <Card title="金币流水" className="mt-16" note="只追加不修改；每一笔都对应一条资金流水，可逐笔对账"
        action={<Badge text={`${entries.length} 条`} tone="badge-info" />}>
        {entries.length === 0 ? <Empty text="暂无金币流水" /> : (
          <div className="table-wrap"><table>
            <thead><tr><th>时间</th><th>类型</th><th>变动</th><th>变动后余额</th><th>折合</th><th>说明</th></tr></thead>
            <tbody>{entries.map((e) => (
              <tr key={e.id}>
                <td className="tiny dim">{fmtTime(e.created_at)}</td>
                <td>{coinKindName[e.kind] || e.kind}</td>
                <td style={{ color: e.direction === 'in' ? 'var(--accent)' : 'var(--amber)' }}>
                  {e.direction === 'in' ? '+' : '−'}{e.coins}
                </td>
                <td>{e.balance_after}</td>
                <td className="dim">{fmtFen(e.amount_fen)}</td>
                <td className="tiny dim">{e.memo}</td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
      </Card>

      <Card title="资金与合规" className="mt-16">
        <div className="small muted" style={{ lineHeight: 2 }}>
          · 记账口径：充值 = 现金流入，连线 = 预收款转收入，退款 = 冲减；主播分账始终是人民币。<br />
          · 金币<strong>不能</strong>提现、转让、赠送，也<strong>不设</strong>充值排行榜与消费排名 ——
          排行榜对消费者就是攀比诱导，平台只做供给侧的连线与消费聚合。<br />
          · 未消费余额原路退现：{d.refund_note || '按 1 金币 = 0.1 元退回'}。
        </div>
      </Card>

      {payCap?.instant_rmb_enabled && (
        <Card title="人民币即时支付（预授权）" className="mt-16"
          note="仅在后端开关打开且机构适配通道就绪时显示；平台不保存卡号、CVV，只保存机构 token 与末四位">
          {payMethods.length === 0
            ? <div className="empty tiny">尚未绑定支付方式；不绑定仍可正常使用金币余额。</div>
            : <div className="table-wrap"><table><thead><tr><th>品牌</th><th>尾号</th><th /></tr></thead>
                <tbody>{payMethods.map((m) => <tr key={m.id}>
                  <td className="small">{m.brand}</td><td className="mono small">···· {m.last4}</td>
                  <td><button className="btn btn-sm btn-ghost" onClick={() => void revokePayMethod(m.id)}>解绑</button></td>
                </tr>)}</tbody></table></div>}
          <div className="row mt-16" style={{ gap: 8, flexWrap: 'wrap' }}>
            <select value={pmBrand} onChange={(e) => setPmBrand(e.target.value)}>
              <option value="visa">VISA</option><option value="mastercard">Mastercard</option><option value="unionpay">银联</option>
            </select>
            <input style={{ width: 220 }} value={pmToken} onChange={(e) => setPmToken(e.target.value)} placeholder="机构 token（不是卡号）" />
            <input style={{ width: 80 }} value={pmLast4} onChange={(e) => setPmLast4(e.target.value.replace(/\D/g, '').slice(0, 4))} placeholder="末四位" />
            <button className="btn btn-sm" disabled={busy === 'pm'} onClick={() => void bindPayMethod()}>
              {busy === 'pm' ? '绑定中…' : '绑定'}
            </button>
            <span className="tiny dim">完整卡号会被拒绝；绑定后可在「即时倾诉」选择人民币支付。</span>
          </div>
        </Card>
      )}

      {refundOpen && (
        <Modal title="余额原路退现" onClose={() => setRefundOpen(false)}
          footer={<><button className="btn" onClick={() => setRefundOpen(false)}>取消</button>
            <button className="btn btn-primary" disabled={busy === 'refund'} onClick={submitRefund}>确认退现</button></>}>
          <div className="notice">
            <span className="notice-icon">✓</span>
            <div>当前余额 <strong>{fmtCoins(acc.balance)}</strong>，最高可退 {fmtFen(acc.balance * (100 / COINS_PER_YUAN))}。
              退回后余额立即扣减，款项按原支付渠道退回。</div>
          </div>
          <div className="field mt-16">
            <label>退现金币数（留空 = 全额）</label>
            <input value={refundCoins} onChange={(e) => setRefundCoins(e.target.value.replace(/[^\d]/g, ''))}
              placeholder={String(acc.balance)} />
            <div className="field-hint">1 金币 = 0.1 元；已消费的金币不能退，只能退未消费余额。</div>
          </div>
          <div className="field mt-16">
            <label>退现原因（选填）</label>
            <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="例如：暂时不用了" />
          </div>
          {mfaOn && (
            <div className="field mt-16">
              {suTicket ? (
                <div className="field-hint">
                  已通过两步验证（票据 10 分钟内有效）
                  <button className="btn btn-sm" style={{ marginLeft: 8 }}
                    onClick={() => { setSuTicket(''); setSuCode('') }}>重新验证</button>
                </div>
              ) : (
                <>
                  <label>验证器动态码（退现前需二次验证）</label>
                  <input value={suCode} onChange={(e) => setSuCode(e.target.value)}
                    placeholder="6 位动态码" inputMode="numeric" autoComplete="one-time-code" />
                </>
              )}
            </div>
          )}
        </Modal>
      )}
    </>
  )
}

