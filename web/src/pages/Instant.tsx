import { useEffect, useState } from 'react'
import { get, post, idemKeyFor, fmtCoins } from '../api/client'
import { useApp } from '../context'
import { PageHead, Notice, Card, StatCard, Badge, Empty } from '../components/ui'
import type { Broadcast } from '../api/client'

interface InstantRequest {
  id: string
  user_id: string
  category: string
  minutes: number
  anonymous: boolean
  anon_alias?: string
  note?: string
  mood?: number
  state: string
  provider_user_id?: string
  invitation_id?: string
  session_id?: string
  reason?: string
  queue_position?: number
  created_at: string
  expires_at: string
}

const stateName: Record<string, string> = {
  queued: '匹配中', offered: '服务者接单中', accepted: '已匹配 · 待签同意书',
  cancelled: '已取消', expired: '已超时', failed: '未完成',
}
const stateTone: Record<string, string> = {
  queued: 'badge-warn', offered: 'badge-info', accepted: 'badge-ok',
  cancelled: '', expired: '', failed: 'badge-danger',
}
const categoryName: Record<string, string> = { emotion: '情感倾听', relation: '关系咨询', styling: '穿搭顾问' }

export default function Instant() {
  const { user, navigate, toast, tick, reload } = useApp()
  const isProvider = user?.role === 'provider'
  const [cfg, setCfg] = useState<any>(null)
  const [balance, setBalance] = useState(0)
  const [category, setCategory] = useState('emotion')
  const [minutes, setMinutes] = useState(15)
  const [anonymous, setAnonymous] = useState(true)
  const [mood, setMood] = useState(0)
  const [note, setNote] = useState('')
  const [idem, setIdem] = useState<{ sig: string; key: string }>({ sig: '', key: '' })
  const [busy, setBusy] = useState(false)
  const [current, setCurrent] = useState<InstantRequest | null>(null)
  const [history, setHistory] = useState<InstantRequest[]>([])
  const [incoming, setIncoming] = useState<InstantRequest[]>([])
  const [broadcasts, setBroadcasts] = useState<Broadcast[]>([])
  const [autoAccept, setAutoAccept] = useState(true)
  const [maxMinutes, setMaxMinutes] = useState(30)
  // v3.36：仅当后端 feature flag 打开且已绑定支付方式时才允许 rmb。
  const [payMode, setPayMode] = useState<'coins' | 'rmb'>('coins')
  const [methods, setMethods] = useState<any[]>([])
  const [methodId, setMethodId] = useState('')

  const rmbEnabled = !!cfg?.instant_rmb_enabled

  useEffect(() => {
    get<any>('/api/v1/instant/config').then(setCfg).catch(() => {})
  }, [tick])

  useEffect(() => {
    if (!rmbEnabled || isProvider) return
    get<any>('/api/v1/payments/methods').then((d) => {
      const items = d.items || []
      setMethods(items)
      setMethodId((prev) => prev || items[0]?.id || '')
    }).catch(() => {})
  }, [rmbEnabled, isProvider, tick])

  function load() {
    get<any>('/api/v1/instant/requests?scope=mine').then((d) => {
      const items: InstantRequest[] = d.items || []
      setHistory(items)
      setCurrent(items.find((x) => ['queued', 'offered', 'accepted'].includes(x.state)) || null)
    }).catch(() => {})
    if (isProvider) {
      get<any>('/api/v1/instant/requests?scope=incoming').then((d) => setIncoming(d.items || [])).catch(() => {})
      get<any>('/api/v1/broadcasts?scope=mine').then((d) => setBroadcasts((d.items || []).filter((b: Broadcast) => b.state === 'live'))).catch(() => {})
    } else {
      get<any>('/api/v1/coins').then((d) => setBalance(d?.account?.balance || 0)).catch(() => {})
    }
  }
  useEffect(load, [tick, isProvider])

  // 匹配状态会由服务端在接单/超时后推进，前台只做轮询展示，不自己改状态。
  useEffect(() => {
    if (!current || !['queued', 'offered', 'accepted'].includes(current.state)) return
    const timer = window.setInterval(() => {
      get<InstantRequest>('/api/v1/instant/requests/' + current.id).then((fresh) => {
        setCurrent(fresh)
        if (!['queued', 'offered', 'accepted'].includes(fresh.state)) {
          load()
          if (fresh.state === 'accepted') toast('已匹配到倾听者', '进入连线页签署同意书后开始服务')
        }
      }).catch(() => {})
    }, 2000)
    return () => window.clearInterval(timer)
  }, [current?.id, current?.state])

  async function start() {
    if (payMode === 'rmb' && !methodId) {
      toast('请先绑定支付方式', '人民币即时支付需要机构 token，平台不存卡号', 'error')
      return
    }
    const signature = JSON.stringify({ category, minutes, anonymous, mood, note, payMode, methodId })
    const k = idemKeyFor(signature, idem)
    setIdem(k)
    setBusy(true)
    try {
      const body: any = { category, minutes, anonymous, mood, note }
      if (rmbEnabled && payMode === 'rmb') {
        body.pay_with = 'rmb'
        body.method_id = methodId
      }
      const d = await post<any>('/api/v1/instant/requests', body, { 'Idempotency-Key': k.key })
      // 成功后复位幂等键：否则同参数再次发起会复用上一次的键，服务端按幂等
      // 规则直接回放旧请求，新的匹配永远不会发出。失败时保留，重试才不会重复下单。
      setIdem({ sig: '', key: '' })
      toast('已开始匹配', '匹配成功前不会扣费')
      setCurrent(d.request)
      load()
    } catch (e) {
      toast('匹配发起失败', (e as Error).message, 'error')
    } finally {
      setBusy(false)
    }
  }

  async function cancel(id: string) {
    try {
      await post('/api/v1/instant/requests/' + id + '/cancel', {})
      toast('已取消', '未产生的费用不会扣除')
      setCurrent(null); load(); reload()
    } catch (e) {
      toast('取消失败', (e as Error).message, 'error')
    }
  }

  async function decide(id: string, action: 'accept' | 'decline') {
    try {
      await post('/api/v1/instant/requests/' + id + '/' + action, {})
      toast(action === 'accept' ? '已接单' : '已忽略', action === 'accept' ? '会话已建立' : '请求已放回队列或结束')
      load(); reload()
    } catch (e) {
      toast('操作失败', (e as Error).message, 'error')
    }
  }

  async function toggleInstant(b: Broadcast, enabled: boolean) {
    try {
      await post('/api/v1/broadcasts/' + b.id + '/instant', {
        enabled, auto_accept: autoAccept, max_minutes: maxMinutes,
      })
      toast(enabled ? '已开启即时接单' : '已关闭即时接单', enabled ? '仅本场次可接即时请求' : '')
      reload(); load()
    } catch (e) {
      toast('设置失败', (e as Error).message, 'error')
    }
  }

  if (isProvider) {
    return (
      <>
        <PageHead title="即时接单" desc="已开播且显式开启后才会收到请求；同一时间只接一单" />
        <Notice>即时请求仍然是一对一：接单后才建房间与全量抽检，不公开推流、不提供回放。危机表达照常投递并推送 12356 援助热线。</Notice>
        <div className="grid grid-2 mt-24">
          <Card title="可接即时请求场次" note="开播卡片上显式开启">
            {broadcasts.length === 0 ? <Empty text="当前没有开播中的场次" /> : broadcasts.map((b) => (
              <div className="broadcast-card" key={b.id}>
                <div className="row spread">
                  <div><strong>{b.title || categoryName[b.category] || b.category}</strong>
                    <div className="small muted">{fmtCoins(Math.round((b.rate_per_min_fen / 10) * 15))} / 15 分钟 · {b.state}</div></div>
                  <div className="row">
                    <label className="small"><input type="checkbox" checked={!!b.instant_enabled}
                      onChange={(e) => toggleInstant(b, e.target.checked)} /> 即时接单</label>
                  </div>
                </div>
              </div>
            ))}
            <div className="row mt-16">
              <label className="small"><input type="checkbox" checked={autoAccept} onChange={(e) => setAutoAccept(e.target.checked)} /> 自动接单</label>
              <span className="small muted">关闭后新请求需手动点击接单，超时自动放回队列</span>
            </div>
            <div className="row mt-8"><span className="small muted">单次最长分钟</span>
              <input type="number" min={1} max={60} value={maxMinutes} onChange={(e) => setMaxMinutes(Number(e.target.value))} />
            </div>
          </Card>
          <Card title="待处理请求" note="来自匹配队列，非预约">
            {incoming.length === 0 ? <Empty text="暂无即时请求" /> : incoming.map((r) => (
              <div className="broadcast-card" key={r.id}>
                <div className="row spread">
                  <div><strong>{r.anon_alias || '匿名访客'}</strong>
                    <div className="small muted">{categoryName[r.category] || r.category} · {r.minutes} 分钟 · {r.note || '无补充说明'}</div>
                    {(r.mood || 0) > 0 && <div className="small muted">情绪自评 {r.mood}/5</div>}</div>
                  <Badge text={stateName[r.state] || r.state} tone={stateTone[r.state] || ''} />
                </div>
                {r.state === 'offered' && <div className="row mt-8">
                  <button className="btn btn-sm" onClick={() => decide(r.id, 'accept')}>接单</button>
                  <button className="btn btn-sm btn-ghost" onClick={() => decide(r.id, 'decline')}>忽略</button>
                </div>}
              </div>
            ))}
          </Card>
        </div>
      </>
    )
  }

  return (
    <>
      <PageHead title="即时倾诉" desc="无需预约，匹配到空闲倾听者即可开始；匹配成功前不扣费" />
      <Notice tone="warn">匿名只对端不可见：平台仍保留实名、全量抽检与审计链。危机表达不会被拦截或断流，双方都会收到 12356 援助热线。</Notice>
      <div className="grid grid-4 mt-24">
        <StatCard label="金币余额" value={fmtCoins(balance)} foot="匹配成功才扣金币" tone="accent" />
        <StatCard label="预计时长" value={minutes + ' 分钟'} foot="1~60 分钟" />
        <StatCard label="队列超时" value={(cfg?.queue_ttl_seconds || 90) + ' 秒'} foot="超时不扣费" />
        <StatCard label="接通保护" value="未接通不扣" foot="取消原路退回金币" tone="blue" />
      </div>

      {current && ['queued', 'offered', 'accepted'].includes(current.state) ? (
        <Card title="当前匹配" note="状态由服务端推进" action={<Badge text={stateName[current.state]} tone={stateTone[current.state] || ''} />}>
          <div className="row spread">
            <div>
              <div><strong>{current.anon_alias || '正在寻找倾听者'}</strong></div>
              <div className="small muted">{categoryName[current.category]} · {current.minutes} 分钟 · {current.created_at}</div>
              {current.state === 'queued' && <div className="small muted">前面还有 {current.queue_position ?? 0} 人 · 超时 {current.expires_at}</div>}
              {current.reason && <div className="small muted">{current.reason}</div>}
            </div>
            <div className="row">
              {current.state === 'accepted' && current.session_id &&
                <button className="btn" onClick={() => navigate('/room/' + current.session_id)}>进入连线并签同意书</button>}
              <button className="btn btn-ghost" onClick={() => cancel(current.id)}>取消匹配</button>
            </div>
          </div>
        </Card>
      ) : (
        <div className="grid grid-2 mt-24">
          <Card title="发起即时匹配" note="金币余额支付，未接通原路退回">
            <div className="field"><label>服务类型</label>
              <select value={category} onChange={(e) => setCategory(e.target.value)}>
                <option value="emotion">情感倾听</option>
                <option value="relation">关系咨询</option>
                <option value="styling">穿搭顾问（外穿服饰）</option>
              </select>
            </div>
            <div className="field"><label>时长（分钟）</label>
              <input type="number" min={1} max={60} value={minutes} onChange={(e) => setMinutes(Number(e.target.value))} />
            </div>
            <div className="field"><label>支付方式</label>
              <div className="row">
                <label className="small"><input type="radio" checked={payMode === 'coins'} onChange={() => setPayMode('coins')} /> 金币余额</label>
                {rmbEnabled && <label className="small"><input type="radio" checked={payMode === 'rmb'} onChange={() => setPayMode('rmb')} /> 人民币（预授权，匹配成功才请款）</label>}
              </div>
              {payMode === 'rmb' && (
                <div className="mt-8">
                  {methods.length === 0
                    ? <div className="tiny dim">尚未绑定支付方式；可到「我的钱包」查看能力说明。平台只保存机构 token 与末四位。</div>
                    : <select value={methodId} onChange={(e) => setMethodId(e.target.value)}>
                        {methods.map((m) => <option key={m.id} value={m.id}>{m.brand} ···· {m.last4}</option>)}
                      </select>}
                </div>
              )}
              <div className="tiny dim mt-4">{payMode === 'coins' ? '未接通原路退回金币余额' : '未接通撤销预授权或按订单原路退款'}</div>
            </div>
            <div className="field"><label>对端身份</label>
              <label className="small"><input type="checkbox" checked={anonymous} onChange={(e) => setAnonymous(e.target.checked)} /> 使用匿名昵称（主播看不到手机号与实名）</label>
            </div>
            {category !== 'styling' && <div className="field"><label>此刻情绪（选填）</label>
              <select value={mood} onChange={(e) => setMood(Number(e.target.value))}>
                <option value={0}>不填写</option><option value={1}>1 · 很低落</option><option value={2}>2</option>
                <option value={3}>3</option><option value={4}>4</option><option value={5}>5 · 状态很好</option>
              </select>
            </div>}
            <div className="field"><label>补充说明（选填）</label>
              <textarea rows={3} maxLength={200} value={note} onChange={(e) => setNote(e.target.value)} placeholder="一句话说明此刻的需要，会过内容安全" />
            </div>
            <div className="row mt-16"><button className="btn" disabled={busy} onClick={start}>{busy ? '匹配中…' : '开始匹配'}</button>
              <span className="small muted">排队与匹配阶段不扣费；服务未开始取消即退金币。</span></div>
          </Card>
          <Card title="匹配记录" note="仅本人可见">
            {history.length === 0 ? <Empty text="还没有即时匹配记录" /> : (
              <div className="table-wrap"><table><thead><tr><th>时间</th><th>类型</th><th>状态</th><th>时长</th></tr></thead>
                <tbody>{history.map((r) => <tr key={r.id}>
                  <td>{r.created_at}</td><td>{categoryName[r.category] || r.category}</td>
                  <td><Badge text={stateName[r.state] || r.state} tone={stateTone[r.state] || ''} /></td>
                  <td>{r.minutes} 分钟</td>
                </tr>)}</tbody></table></div>
            )}
          </Card>
        </div>
      )}
    </>
  )
}
