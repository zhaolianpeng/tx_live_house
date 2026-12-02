import { useEffect, useState } from 'react'
import { get, post, apiImageURL, fmtFen, fmtTime, stateName, stateBadge, categoryName, fmtCoins } from '../api/client'
import type { Session, SafetyCase, AuditLog, Provider, Review, Broadcast, Invitation, Portfolio } from '../api/client'
import { useApp } from '../context'
import { PageHead, Notice, StatCard, Card, Badge, Bars, Empty, Modal } from '../components/ui'

export type AdminView = 'dashboard' | 'reviews' | 'patrol' | 'live' | 'fulfillment' | 'coins' | 'coupons' | 'redline' | 'reconcile' | 'compliance'

const viewMeta: Record<AdminView, { title: string; desc: string }> = {
  dashboard: { title: '运营看板', desc: '聚合会话、内容安全、结算、信令、供给与审计六个域的实时指标' },
  reviews: { title: '资质审核', desc: '服务者入驻材料人工复核，未通过审核不得上线接单' },
  patrol: { title: '巡查与处置', desc: '会话巡查、内容安全工单、强制断流、黑名单与证据链' },
  live: { title: '开播巡查', desc: '实时开播场次、付费邀请与待审评价；支持强制关播并同步断流' },
  fulfillment: { title: '履约质量', desc: '按服务者聚合取消、临场取消、爽约与改期，识别需要关注的供给方' },
  coins: { title: '金币与连线榜', desc: '充值、消费、退款与流通余额；主播侧连线人数与消费金币聚合（不设用户侧排行）' },
  coupons: { title: '权益券', desc: '券的发放、核销与未核销面额：抽奖与邀请返现的合规替代' },
  redline: { title: '红线对照', desc: '每一条被剔除的功能与它的替代实现，均可按表上的接口直接验证' },
  reconcile: { title: '资金对账', desc: '本地四组不变量自检 + 渠道对账单 T+1 核销：自洽不等于真实，必须与持牌机构对账' },
  compliance: { title: '合规说明', desc: '业务红线、控制点与本平台明确不实现的功能清单' },
}

export default function Admin({ view }: { view: AdminView }) {
  const { user, toast, tick } = useApp()
  if (user?.role !== 'admin') {
    return <><PageHead title="管理后台" /><Notice tone="danger">管理端接口需要管理员权限，请使用管理员账号登录。</Notice></>
  }
  return (
    <>
      <PageHead title={viewMeta[view].title} desc={viewMeta[view].desc} />
      {view === 'dashboard' && <Dashboard tick={tick} toast={toast} />}
      {view === 'reviews' && <Reviews tick={tick} toast={toast} />}
      {view === 'patrol' && <Patrol tick={tick} toast={toast} />}
      {view === 'live' && <LivePatrol tick={tick} toast={toast} />}
      {view === 'fulfillment' && <Fulfillment tick={tick} toast={toast} />}
      {view === 'coins' && <Coins tick={tick} toast={toast} />}
      {view === 'coupons' && <Coupons tick={tick} toast={toast} />}
      {view === 'redline' && <Redline tick={tick} toast={toast} />}
      {view === 'reconcile' && <Reconcile tick={tick} toast={toast} />}
      {view === 'compliance' && <Compliance />}
    </>
  )
}

type ToastFn = (title: string, message?: string, kind?: 'ok' | 'error') => void

function Dashboard({ tick, toast }: { tick: number; toast: ToastFn }) {
  const [d, setD] = useState<any>(null)
  const [health, setHealth] = useState<any[]>([])
  const [chain, setChain] = useState<any>(null)
  // v3.61 审计链锚点：跨服务对账状态（防整链重写）+ 手动锚定。
  const [anchor, setAnchor] = useState<any>(null)
  const [anchoring, setAnchoring] = useState(false)
  const loadAnchor = () => get<any>('/api/v1/risk/audit-anchor/verify').then((a) => setAnchor(a)).catch(() => {})
  useEffect(() => {
    get<any>('/api/v1/admin/dashboard').then(setD).catch((e) => toast('看板加载失败', (e as Error).message, 'error'))
    get<any>('/healthz').then((h) => setHealth(h.services || [])).catch(() => {})
    get<any>('/api/v1/risk/audit-verify').then(setChain).catch(() => {})
    loadAnchor()
  }, [tick])

  async function anchorNow() {
    setAnchoring(true)
    try {
      const out = await post<any>('/api/v1/risk/audit-anchor', {})
      toast('锚点已生成', `链尾 seq=${out.anchor?.seq} 已锚定到 notify 独立存储`, 'ok')
      await loadAnchor()
    } catch (e) {
      toast('锚定失败', (e as Error).message, 'error')
    } finally { setAnchoring(false) }
  }

  if (!d) return <Card title=""><Empty text="正在聚合各域数据…" /></Card>
  const s = d.sessions || {}, safe = d.safety || {}, b = d.billing || {}
  const prov = d.providers?.items || []
  const audits = d.audit?.items || []
  const pendingReviews = prov.filter((p: Provider) => p.review_status === 'pending').length

  return (
    <>
      <div className="grid grid-4">
        <StatCard label="会话总数" value={s.session_total ?? 0} foot={`进行中 ${s.session_active ?? 0}`} tone="blue" />
        <StatCard label="安全策略断流" value={s.session_terminated ?? 0} foot={`违规工单 ${safe.case_total ?? 0} / 待复核 ${safe.case_pending ?? 0}`} tone="red" />
        <StatCard label="已结算金额" value={fmtFen(b.settled_fen || 0)} foot={`订单 ${b.order_count ?? 0} 笔`} tone="accent" />
        <StatCard label="待审资质" value={pendingReviews} foot={`审计记录 ${audits.length} 条`} tone="amber" />
      </div>

      <div className="grid grid-2 mt-24">
        <Card title="会话状态分布" note="命中违规的会话会被强制终止并进入人工复核">
          <Bars items={[
            { label: '总会话', value: s.session_total || 0 },
            { label: '进行中', value: s.session_active || 0 },
            { label: '正常结束', value: s.session_ended || 0 },
            { label: '强制断流', value: s.session_terminated || 0, alt: true },
          ]} />
          <div className="mt-16 small dim">内容抽检模式：{safe.inspection_mode || 'full_scan'} · 抽检任务 {safe.inspection_task_total ?? 0} · 证据记录 {safe.evidence_total ?? 0}</div>
        </Card>
        <Card title="微服务健康" note="网关聚合 9 个业务服务">
          <div className="table-wrap">
            <table>
              <thead><tr><th>服务</th><th>端口域</th><th>状态</th></tr></thead>
              <tbody>
                {health.map((h) => (
                  <tr key={h.name}><td className="mono">{h.name}-svc</td><td className="dim">内部 RPC</td>
                    <td><Badge text={h.status} tone={h.status === 'UP' ? 'badge-ok' : 'badge-danger'} /></td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      </div>

      <Card title="最近审计记录"
        note={chain ? `append-only 哈希链 · 链头 ${String(chain.head_hash || '').slice(0, 16)}… · 重算 ${chain.checked} 条` : 'append-only 哈希链，任何管理动作均需留痕'}
        action={chain ? <Badge text={chain.valid ? `完整性校验通过 · ${chain.checked} 条` : '完整性校验失败'}
          tone={chain.valid ? 'badge-ok' : 'badge-danger'} /> : undefined}
        className="mt-16">
        {audits.length === 0 ? <Empty text="暂无审计记录" /> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>时间</th><th>操作者</th><th>动作</th><th>对象</th><th>摘要</th><th>哈希</th></tr></thead>
              <tbody>
                {audits.slice(0, 12).map((a: AuditLog) => (
                  <tr key={a.id}><td>{fmtTime(a.created_at)}</td><td className="mono">{a.actor.slice(0, 16)}</td>
                    <td>{a.action}</td><td className="mono">{a.target.slice(0, 18)}</td><td>{a.payload}</td>
                    <td className="mono dim">{a.hash.slice(0, 10)}…</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="row mt-16">
          <div className="small muted" style={{ flex: 1, lineHeight: 1.9 }}>
            <strong>跨服务对账（v3.61）</strong>：链尾定期锚定到 notify 服务的独立存储——重写整条哈希链
            （重算全部哈希）可以通过上面的链内校验，但无法同时对账两个服务的存储。
            {anchor && (
              <>{' '}当前状态：
                <Badge text={anchor.status === 'match' ? `对账通过 · 锚点 seq=${anchor.anchor?.seq}`
                  : anchor.status === 'no_anchor' ? '尚无锚点'
                  : '对账失败：疑似整链重写'}
                  tone={anchor.status === 'match' ? 'badge-ok' : anchor.status === 'no_anchor' ? 'badge-warn' : 'badge-danger'} />
              </>
            )}
          </div>
          <button className="btn" disabled={anchoring} onClick={anchorNow}>
            {anchoring ? '锚定中…' : '立即锚定链尾'}
          </button>
        </div>
        {anchor?.message && <div className="tiny dim mt-8">{anchor.message}</div>}
      </Card>
    </>
  )
}

function Reviews({ tick, toast }: { tick: number; toast: ToastFn }) {
  const [items, setItems] = useState<Provider[]>([])
  const [reason, setReason] = useState('')
  const [target, setTarget] = useState<Provider | null>(null)
  // 作品集审核（v2.2）
  const [portfolios, setPortfolios] = useState<Portfolio[]>([])
  const [pfoTarget, setPfoTarget] = useState<Portfolio | null>(null)
  const [pfoReason, setPfoReason] = useState('')
  // v3.33 私有衣橱照片审核：只在本会话内可见，审核页不对外公开。
  const [wims, setWims] = useState<any[]>([])
  const [wimTarget, setWimTarget] = useState<any>(null)
  const [wimReason, setWimReason] = useState('')
  const [wimURL, setWimURL] = useState('')
  function load() {
    get<any>('/api/v1/admin/reviews').then((d) => setItems(d.items || [])).catch((e) => toast('加载失败', (e as Error).message, 'error'))
    get<any>('/api/v1/admin/portfolios').then((d) => setPortfolios(d.items || [])).catch(() => {})
    get<any>('/api/v1/admin/wardrobe-images/pending').then((d) => setWims(d.items || [])).catch(() => {})
  }
  useEffect(load, [tick])
  async function decide(decision: string) {
    if (!target) return
    try {
      await post('/api/v1/admin/reviews/' + target.id, { decision, reason })
      toast(decision === 'approve' ? '资质已通过' : '资质已驳回', target.display_name)
      setTarget(null); setReason(''); load()
    } catch (e) { toast('操作失败', (e as Error).message, 'error') }
  }
  async function decidePortfolio(decision: string) {
    if (!pfoTarget) return
    try {
      await post('/api/v1/admin/portfolios/' + pfoTarget.id + '/review', { decision, reason: pfoReason })
      toast(decision === 'approve' ? '案例已通过，将在公开主页展示' : '案例已驳回', pfoTarget.title)
      setPfoTarget(null); setPfoReason(''); load()
    } catch (e) { toast('操作失败', (e as Error).message, 'error') }
  }
  async function openWardrobeImage(item: any) {
    setWimTarget(item); setWimReason(''); setWimURL('')
    try {
      setWimURL(await apiImageURL('/api/v1/admin/wardrobe-images/' + item.id + '/file'))
    } catch (e) { toast('图片加载失败', (e as Error).message, 'error') }
  }
  async function decideWardrobeImage(decision: string) {
    if (!wimTarget) return
    try {
      await post('/api/v1/admin/wardrobe-images/' + wimTarget.id + '/review', { decision, reason: wimReason })
      toast(decision === 'approve' ? '照片已通过，仅本会话双方可见' : '照片已驳回', wimTarget.id)
      if (wimURL) URL.revokeObjectURL(wimURL)
      setWimTarget(null); setWimReason(''); setWimURL(''); load()
    } catch (e) { toast('操作失败', (e as Error).message, 'error') }
  }
  return (
    <>
      <Notice>服务者须提交与类目匹配的资质证明并经人工审核通过，方可上线接单。类目仅限穿搭顾问（外穿服饰）与情感倾听/关系咨询（非医疗定位）。</Notice>
      <Card title={`待审核 ${items.filter((p) => p.review_status === 'pending').length} 项`} className="mt-16">
        {items.length === 0 ? <Empty text="暂无入驻申请" /> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>服务者</th><th>类目</th><th>资质材料</th><th>定价</th><th>状态</th><th /></tr></thead>
              <tbody>
                {items.map((p) => (
                  <tr key={p.id}><td>{p.display_name}<div className="tiny dim mono">{p.id}</div></td>
                    <td>{categoryName[p.category] || p.category}</td><td>{p.credential}</td>
                    <td>{fmtFen(p.rate_per_min_fen)} / 分钟</td>
                    <td><Badge text={stateName[p.review_status] || p.review_status} tone={stateBadge(p.review_status)} /></td>
                    <td><button className="btn btn-sm" onClick={() => { setTarget(p); setReason('') }} disabled={p.review_status !== 'pending'}>复核</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      {target && (
        <Modal title="资质复核" onClose={() => setTarget(null)}
          footer={<><button className="btn" onClick={() => setTarget(null)}>取消</button>
            <button className="btn btn-danger" onClick={() => decide('reject')}>驳回</button>
            <button className="btn btn-primary" onClick={() => decide('approve')}>通过</button></>}>
          <div className="small muted" style={{ lineHeight: 2 }}>
            <div>服务者：<strong>{target.display_name}</strong></div>
            <div>服务类目：{categoryName[target.category] || target.category}</div>
            <div>资质材料：{target.credential}</div>
            <div>简介：{target.bio}</div>
          </div>
          <div className="field mt-16"><label>审核意见</label>
            <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="记录审核依据，将写入审计链" /></div>
        </Modal>
      )}

      <Card title={`作品集案例待审核 ${portfolios.filter((p) => p.state === 'pending').length} 项`} className="mt-24"
        note="案例须去标识化且通过内容安全前置检查才进入本队列；审核通过后在服务者公开主页展示">
        {portfolios.length === 0 ? <Empty text="暂无待审核案例" /> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>案例</th><th>标签</th><th>服务者</th><th>提交时间</th><th /></tr></thead>
              <tbody>
                {portfolios.map((p) => (
                  <tr key={p.id}>
                    <td><strong className="small">{p.title}</strong><div className="tiny dim">{p.summary.slice(0, 50)}…</div></td>
                    <td className="tiny">{(p.tags || []).join(' / ') || '—'}</td>
                    <td className="mono tiny">{p.provider_id.slice(0, 16)}</td>
                    <td className="tiny dim">{fmtTime(p.created_at)}</td>
                    <td><button className="btn btn-sm" onClick={() => { setPfoTarget(p); setPfoReason('') }}>复核</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      {pfoTarget && (
        <Modal title="案例复核" onClose={() => setPfoTarget(null)}
          footer={<><button className="btn" onClick={() => setPfoTarget(null)}>取消</button>
            <button className="btn btn-danger" onClick={() => decidePortfolio('reject')}>驳回</button>
            <button className="btn btn-primary" onClick={() => decidePortfolio('approve')}>通过并公开</button></>}>
          <div className="small muted" style={{ lineHeight: 2 }}>
            <div>标题：<strong>{pfoTarget.title}</strong></div>
            <div>服务者：<span className="mono">{pfoTarget.provider_id}</span></div>
          </div>
          <div className="field mt-16"><label>案例全文</label>
            <div className="review-item">{pfoTarget.summary}</div>
          </div>
          {(pfoTarget.tags || []).length > 0 && (
            <div className="row mt-8">{(pfoTarget.tags || []).map((t) => <Badge key={t} text={t} tone="badge-info" />)}</div>
          )}
          <div className="field mt-16"><label>审核意见（驳回时必填）</label>
            <input value={pfoReason} onChange={(e) => setPfoReason(e.target.value)} placeholder="将写入审计链并反馈给服务者" /></div>
          <Notice tone="warn">复核重点：是否去标识化（无姓名/手机号/微信号）、是否与类目匹配、是否含违规导流内容。</Notice>
        </Modal>
      )}

      <Card title={`私有衣橱照片待审核 ${wims.length} 项`} className="mt-24"
        note="照片只在会话内可见，审核通过后也不会出现在公开主页；不做机审承诺，必须人工看图。">
        {wims.length === 0 ? <Empty text="暂无待审核照片" /> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>照片</th><th>类目</th><th>会话</th><th>备注</th><th>提交时间</th><th /></tr></thead>
              <tbody>
                {wims.map((w) => (
                  <tr key={w.id}>
                    <td className="mono tiny">{w.id}</td>
                    <td className="tiny">{w.category}</td>
                    <td className="mono tiny">{w.session_id}</td>
                    <td className="tiny dim">{w.note || '—'}</td>
                    <td className="tiny dim">{fmtTime(w.created_at)}</td>
                    <td><button className="btn btn-sm" onClick={() => void openWardrobeImage(w)}>看图复核</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      {wimTarget && (
        <Modal title="私有衣橱照片复核" onClose={() => { if (wimURL) URL.revokeObjectURL(wimURL); setWimTarget(null); setWimURL('') }}
          footer={<><button className="btn" onClick={() => { if (wimURL) URL.revokeObjectURL(wimURL); setWimTarget(null); setWimURL('') }}>取消</button>
            <button className="btn btn-danger" onClick={() => void decideWardrobeImage('reject')}>驳回</button>
            <button className="btn btn-primary" onClick={() => void decideWardrobeImage('approve')}>通过（仅会话内可见）</button></>}>
          {wimURL
            ? <img src={wimURL} alt="待审核衣橱照片" style={{ maxWidth: '100%', maxHeight: 380, borderRadius: 6 }} />
            : <div className="empty">图片不可用</div>}
          <div className="field mt-16"><label>审核意见（驳回时必填）</label>
            <input value={wimReason} onChange={(e) => setWimReason(e.target.value)} placeholder="将写入审计链" /></div>
          <Notice tone="warn">复核重点：是否只含受控外穿服饰、是否暴露身份信息或贴身衣物。通过后仅本会话双方可见，不进公开域。</Notice>
        </Modal>
      )}
    </>
  )
}

function Patrol({ tick, toast }: { tick: number; toast: ToastFn }) {
  const [d, setD] = useState<any>(null)
  const [banUser, setBanUser] = useState('')
  function load() {
    get<any>('/api/v1/admin/patrol').then((x) => {
      setD(x)
    }).catch((e) => toast('巡查数据加载失败', (e as Error).message, 'error'))
  }
  useEffect(load, [tick])

  async function terminate(id: string) {
    try { await post('/api/v1/admin/terminate', { session_id: id, reason: '人工巡查判定违规' }); toast('已强制断流', id); load() }
    catch (e) { toast('操作失败', (e as Error).message, 'error') }
  }
  async function decide(id: string, decision: string, uid: string) {
    try { await post('/api/v1/safety/cases/' + id + '/decision', { decision, reason: '人工复核', user_id: uid }); toast('工单已处置', decision); load() }
    catch (e) { toast('操作失败', (e as Error).message, 'error') }
  }
  async function blacklist() {
    if (!banUser) return
    try { await post('/api/v1/admin/blacklist', { user_id: banUser, reason: '人工巡查风险升级' }); toast('已加入黑名单', banUser); setBanUser('') }
    catch (e) { toast('操作失败', (e as Error).message, 'error') }
  }

  if (!d) return <Card title=""><Empty text="正在加载巡查数据…" /></Card>
  const sessions: Session[] = d.sessions?.items || []
  const cases: SafetyCase[] = d.cases?.items || []
  const evidence = d.evidence?.items || []
  const rules = d.rules?.items || []

  return (
    <>
      <Notice tone="danger">
        巡查策略与放任式检测相反：默认全量抽检，机审命中涉黄低俗 / 赌博引流 / high 及以上等级立即断流，
        并自动完成证据留痕、风险升级与订单退款；所有处置动作写入不可篡改的审计链。
      </Notice>

      <ModerationCard toast={toast} />

      <InsiderCard toast={toast} />

      <LoginGuardCard toast={toast} />

      <ResealCard toast={toast} />

      <div className="grid grid-2 mt-16">
        <Card title="风险名单" note="命中黑名单的账号在建会话前置风控阶段即被拒绝">
          <div className="field"><label>用户 ID</label>
            <input value={banUser} onChange={(e) => setBanUser(e.target.value)} placeholder="usr_xxx" /></div>
          <button className="btn btn-block" onClick={blacklist} disabled={!banUser}>加入黑名单</button>
          <div className="mt-16"><div className="small dim mb-8">生效中的风控规则</div>
            <div className="table-wrap"><table><thead><tr><th>规则</th><th>场景</th><th>阈值</th><th>动作</th></tr></thead>
              <tbody>{rules.map((r: any) => (
                <tr key={r.id}><td>{r.name}</td><td className="mono">{r.scene}</td><td>{r.threshold || '—'}</td>
                  <td><Badge text={r.action} tone={r.action === 'deny' ? 'badge-warn' : 'badge-danger'} /></td></tr>
              ))}</tbody></table></div>
          </div>
        </Card>
      </div>

      <Card title="会话巡查" className="mt-16">
        {sessions.length === 0 ? <Empty text="暂无会话" /> : (
          <div className="table-wrap"><table>
            <thead><tr><th>会话</th><th>用户</th><th>服务者</th><th>状态</th><th>金额</th><th>原因</th><th>时间</th><th /></tr></thead>
            <tbody>{sessions.map((s) => (
              <tr key={s.id}><td className="mono">{s.id.slice(0, 18)}</td><td className="mono">{s.user_id}</td>
                <td className="mono">{s.provider_id}</td>
                <td><Badge text={stateName[s.state] || s.state} tone={stateBadge(s.state)} /></td>
                <td>{fmtFen(s.amount_fen)}</td><td>{s.terminate_reason || '—'}</td><td>{fmtTime(s.created_at)}</td>
                <td><button className="btn btn-sm btn-danger" disabled={s.state === 'terminated' || s.state === 'ended'} onClick={() => terminate(s.id)}>强制断流</button></td>
              </tr>
            ))}</tbody></table></div>
        )}
      </Card>

      <Card title="内容安全工单" className="mt-16">
        {cases.length === 0 ? <Empty text="暂无违规工单" /> : (
          <div className="table-wrap"><table>
            <thead><tr><th>工单</th><th>来源</th><th>类别</th><th>等级</th><th>处置</th><th>时间</th><th /></tr></thead>
            <tbody>{cases.map((c) => (
              <tr key={c.id}><td className="mono">{c.id.slice(0, 16)}</td><td>{c.source === 'machine' ? '机审' : c.source === 'report' ? '用户举报' : c.source}</td>
                <td>{c.category}</td><td><Badge text={c.severity} tone="badge-warn" /></td>
                <td><Badge text={stateName[c.decision] || c.decision} tone={stateBadge(c.decision)} /></td>
                <td>{fmtTime(c.created_at)}</td>
                <td>{c.decision === 'pending' && <div className="row">
                  <button className="btn btn-sm btn-danger" onClick={() => decide(c.id, 'confirm', '')}>确认违规</button>
                  <button className="btn btn-sm" onClick={() => decide(c.id, 'dismiss', '')}>排除</button>
                </div>}</td>
              </tr>
            ))}</tbody></table></div>
        )}
      </Card>

      <Card title="证据链" note="仅保存哈希摘要与最小必要片段，WORM 存储并设保留期" className="mt-16">
        {evidence.length === 0 ? <Empty text="暂无证据记录" /> : (
          <div className="table-wrap"><table>
            <thead><tr><th>证据 ID</th><th>工单</th><th>内容摘要</th><th>前序哈希</th><th>当前哈希</th><th>保留至</th></tr></thead>
            <tbody>{evidence.map((e: any) => (
              <tr key={e.id}><td className="mono">{e.id.slice(0, 16)}</td><td className="mono">{e.case_id.slice(0, 16)}</td>
                <td className="mono dim">{e.sha256.slice(0, 14)}…</td><td className="mono dim">{e.prev_hash ? e.prev_hash.slice(0, 12) + '…' : '根'}</td>
                <td className="mono">{e.hash.slice(0, 14)}…</td><td>{e.retention_until.slice(0, 10)}</td></tr>
            ))}</tbody></table></div>
        )}
      </Card>
    </>
  )
}

/** 开播巡查：聚合 session / provider / safety 三域，支持强制关播、评价审核。 */
function LivePatrol({ tick, toast }: { tick: number; toast: ToastFn }) {
  const [d, setD] = useState<any>(null)
  const [busy, setBusy] = useState('')
  const [reason, setReason] = useState('')
  const [closing, setClosing] = useState<Broadcast | null>(null)

  function load() {
    get<any>('/api/v1/admin/live')
      .then(setD)
      .catch((e) => toast('开播巡查加载失败', (e as Error).message, 'error'))
  }
  useEffect(() => {
    load()
    const t = window.setInterval(load, 5000)
    return () => window.clearInterval(t)
  }, [tick])

  async function forceClose() {
    if (!closing) return
    setBusy(closing.id)
    try {
      await post(`/api/v1/admin/broadcasts/${closing.id}/force-close`, { reason: reason.trim() || '管理端巡查强制关播' })
      toast('已强制关播', '连线中的会话已同步断流、退款并留证')
      setClosing(null); setReason(''); load()
    } catch (e) {
      toast('操作失败', (e as Error).message, 'error')
    } finally { setBusy('') }
  }

  async function moderate(id: string, decision: 'approve' | 'reject') {
    setBusy(id)
    try {
      await post(`/api/v1/reviews/${id}/moderate`, { decision, reason: '管理端开播巡查审核' })
      toast(decision === 'approve' ? '评价已通过' : '评价已驳回', '服务者评分已按通过评价重算')
      load()
    } catch (e) {
      toast('审核失败', (e as Error).message, 'error')
    } finally { setBusy('') }
  }

  if (!d) return <Card title=""><Empty text="正在聚合开播、邀请与评价数据…" /></Card>
  const live = d.live || {}
  const rows: { broadcast: Broadcast; invitation_total: number; invitation_pending: number }[] = live.broadcasts || []
  const invites: Invitation[] = live.invitations || []
  const pending: Review[] = (d.pending_reviews || {}).items || []
  const safety = d.safety || {}
  const liveCount = rows.filter((r) => r.broadcast.state === 'live').length
  const busyCount = rows.filter((r) => r.broadcast.state === 'busy').length
  const pendingInvites = invites.filter((i) => i.state === 'pending').length

  return (
    <>
      <Notice tone="danger">
        开播仅代表「可接受一对一付费邀请」，不产生公开推流。管理员可对任一场次强制关播；
        若该场次正在连线，会同步执行<strong>断流、退款、证据留痕与审计</strong>。文字消息与服务评价均纳入内容安全与人工审核。
      </Notice>

      <div className="grid grid-4 mt-16">
        <StatCard label="开播场次" value={live.broadcast_total ?? 0} foot={`可邀请 ${liveCount} · 连线中 ${busyCount}`} tone="accent" />
        <StatCard label="付费邀请" value={live.invitation_total ?? 0} foot={`待处理 ${pendingInvites}`} tone="amber" />
        <StatCard label="进行中连线" value={live.session_active ?? 0} foot="全量抽检已生效" tone="blue" />
        <StatCard label="待审评价" value={pending.length} foot={`违规工单 ${safety.case_total ?? 0}`} tone={pending.length ? 'amber' : 'blue'} />
      </div>

      <Card title="实时开播场次" className="mt-24" note="数据来自 session-svc 内部巡查视图，每 5 秒刷新">
        {rows.length === 0 ? <Empty text="暂无开播记录" /> : (
          <div className="table-wrap"><table>
            <thead><tr><th>场次 / 主题</th><th>主播</th><th>类目</th><th>单价</th><th>邀请</th><th>状态</th><th>开始</th><th /></tr></thead>
            <tbody>{rows.slice().reverse().map((r) => {
              const b = r.broadcast
              return (
                <tr key={b.id}>
                  <td><strong>{b.title || '（未填主题）'}</strong><div className="mono tiny dim">{b.id.slice(0, 20)}</div></td>
                  <td className="mono tiny">{b.user_id}</td>
                  <td>{categoryName[b.category] || b.category}</td>
                  <td>{fmtFen(b.rate_per_min_fen)}/分钟</td>
                  <td>
                    <span className="live-tag">{r.invitation_total} 条</span>{' '}
                    {r.invitation_pending > 0 && <span className="live-tag hot">待处理 {r.invitation_pending}</span>}
                  </td>
                  <td><Badge text={stateName[b.state] || b.state} tone={stateBadge(b.state)} /></td>
                  <td className="tiny dim">{fmtTime(b.started_at)}</td>
                  <td><button className="btn btn-sm btn-danger" disabled={b.state === 'closed' || !!busy}
                    onClick={() => { setClosing(b); setReason('') }}>强制关播</button></td>
                </tr>
              )
            })}</tbody>
          </table></div>
        )}
      </Card>

      <div className="grid grid-2 mt-16">
        <Card title="付费邀请明细" note="待处理邀请超时后会惰性过期并原路退款">
          {invites.length === 0 ? <Empty text="暂无邀请" /> : (
            <div className="table-wrap"><table>
              <thead><tr><th>邀请</th><th>用户</th><th>金额</th><th>状态</th><th>时间</th></tr></thead>
              <tbody>{invites.slice(-8).reverse().map((i) => (
                <tr key={i.id}><td className="mono tiny">{i.id.slice(0, 16)}</td><td className="mono tiny">{i.user_id.slice(0, 14)}</td>
                  <td>{fmtFen(i.amount_fen)}</td><td><Badge text={stateName[i.state] || i.state} tone={stateBadge(i.state)} /></td>
                  <td className="tiny dim">{fmtTime(i.created_at)}</td></tr>
              ))}</tbody>
            </table></div>
          )}
        </Card>

        <Card title="待审服务评价" note="审核通过后才计入 provider.rating 并在服务大厅展示">
          {pending.length === 0 ? <Empty text="暂无待审评价" /> : (
            <div>{pending.map((r) => (
              <div className="pending-review-item" key={r.id}>
                <div className="spread">
                  <span className="stars-mini">{'★'.repeat(r.rating)}{'☆'.repeat(5 - r.rating)}</span>
                  <span className="tiny dim">{fmtTime(r.created_at)}</span>
                </div>
                {r.suspect && (
                  <div className="tiny mt-8" style={{ color: '#b45309' }}>
                    ⚠ 刷分嫌疑：{r.suspect_reason === 'suspect:short-session-top-rating' ? '短时长会话打满分'
                      : r.suspect_reason === 'suspect:recent-top-rating-burst' ? '近期对同一服务者密集打满分' : r.suspect_reason}
                    {' '}（仅提示，处置由你判断）
                  </div>
                )}
                <div className="small mt-8">{r.comment || <span className="dim">（未填写文字评价）</span>}</div>
                <div className="tiny dim mt-8 mono">会话 {r.session_id.slice(0, 18)} · 服务者 {r.provider_id}</div>
                <div className="row mt-8">
                  <button className="btn btn-sm btn-primary" disabled={!!busy} onClick={() => moderate(r.id, 'approve')}>通过</button>
                  <button className="btn btn-sm" disabled={!!busy} onClick={() => moderate(r.id, 'reject')}>驳回</button>
                </div>
              </div>
            ))}</div>
          )}
        </Card>
      </div>

      {closing && (
        <Modal title="强制关播" onClose={() => setClosing(null)}
          footer={<><button className="btn" onClick={() => setClosing(null)}>取消</button>
            <button className="btn btn-danger" disabled={!!busy} onClick={forceClose}>确认强制关播</button></>}>
          <div className="small muted" style={{ lineHeight: 2 }}>
            <div>场次：<strong>{closing.title || '（未填主题）'}</strong></div>
            <div>状态：{stateName[closing.state] || closing.state}</div>
            <div className="mono tiny">{closing.id}</div>
          </div>
          <div className="field mt-16"><label>处置原因（写入审计链）</label>
            <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="例如：巡查发现违规引流" /></div>
          <Notice tone="warn">
            若该场次正在连线，将同步终止会话、关闭媒体房间、原路退款并向主播发送通知；所有动作写入不可篡改的审计链。
          </Notice>
        </Modal>
      )}
    </>
  )
}

/**
 * v3.22 履约质量看板。
 *
 * 这一屏存在的理由：v3.20 记了「谁取消的」、v3.21 记了「改了几次」，但这些事实
 * 只躺在单条预约和审计链里 —— 运营要知道「哪个服务者在反复放鸽子」，只能一条条翻。
 * 不聚合的数据等于没有数据：它不能排序、不能比较、也不能据此处置。
 *
 * 三个刻意的取舍：
 * ① 按**服务日期**落窗，不按创建时间。运营关心「这周该履约的服务里有多少没履约」，
 *    不是「这周新下了多少单」。后者会把还没到期的单子算进分母，把取消率稀释掉。
 * ② 分母只算**已到终态**的单（完成/取消/爽约/过期）。未发生的服务不该被算成未履约。
 * ③ 只按**服务者**聚合，不做用户维度。「哪些用户老被取消」很容易滑向对用户的画像，
 *    那是另一个产品问题，也不该由运营顺手看到。
 */
function Fulfillment({ tick, toast }: { tick: number; toast: ToastFn }) {
  const [d, setD] = useState<any>(null)
  const [days, setDays] = useState(30)
  const [names, setNames] = useState<Record<string, string>>({})

  useEffect(() => {
    get<any>(`/api/v1/admin/fulfillment?days=${days}`)
      .then(setD)
      .catch((e) => toast('履约看板加载失败', (e as Error).message, 'error'))
  }, [tick, days])

  // 服务者显示名从公开服务者列表补齐：履约汇总只回 ID，不在内部端点里做跨服务 JOIN。
  useEffect(() => {
    get<any>('/api/v1/providers').then((r) => {
      const m: Record<string, string> = {}
      for (const p of r.items || []) m[p.id] = p.display_name || p.user_id
      setNames(m)
    }).catch(() => {})
  }, [])

  if (!d) return <Card title=""><Empty text="正在聚合履约数据…" /></Card>
  const t = d.totals || {}
  const rows: any[] = d.providers || []
  const th = d.watch_thresholds || {}
  const pct = (v: any) => `${(Number(v || 0) * 100).toFixed(0)}%`
  const watchCount = rows.filter((r) => r.watch).length

  return (
    <>
      <Notice>
        统计窗口 <strong>{d.from}</strong> ~ <strong>{d.to}</strong>（近 {d.window_days} 天，按<strong>服务日期</strong>落窗）。
        分母只计已到终态的预约，未发生的预约不计入 —— 否则未到期的单子会被算成「未履约」。
      </Notice>

      <div className="row mt-16">
        {[7, 30, 90].map((n) => (
          <button key={n} className={'btn btn-sm' + (days === n ? ' btn-primary' : '')}
            onClick={() => setDays(n)}>近 {n} 天</button>
        ))}
        <span className="small dim">生成于 {fmtTime(d.generated_at)}</span>
      </div>

      <div className="grid grid-4 mt-16">
        <StatCard label="已终态预约" value={t.settled ?? 0} foot={`窗口内预约 ${t.bookings ?? 0} 笔`} tone="blue" />
        <StatCard label="正常完成" value={t.completed ?? 0}
          foot={t.settled ? `完成率 ${pct((t.completed ?? 0) / t.settled)}` : '暂无可统计样本'} tone="accent" />
        <StatCard label="主播取消" value={t.provider_cancelled ?? 0}
          foot={`占已终态 ${pct(t.provider_cancel_rate)}`} tone={(t.provider_cancelled ?? 0) > 0 ? 'amber' : 'blue'} />
        <StatCard label="临场取消 / 需关注" value={`${t.late_cancels ?? 0} / ${watchCount}`}
          foot={`距开始不足 ${th.late_cancel_hours ?? 2} 小时取消`} tone={watchCount ? 'red' : 'blue'} />
      </div>

      <Card title="按服务者履约质量" className="mt-24"
        note={`「需关注」= 窗口内主播取消 ≥ ${th.provider_cancelled ?? 3} 次或临场取消 ≥ ${th.late_cancels ?? 2} 次，与站内告警同口径；看板只提示，不自动处置`}
        action={<Badge text={`${rows.length} 位服务者`} tone="badge-info" />}>
        {rows.length === 0 ? <Empty text="窗口内暂无可统计的预约" /> : (
          <div className="table-wrap"><table>
            <thead>
              <tr>
                <th>服务者</th><th>单量</th><th>完成</th><th>主播取消</th><th>临场取消</th>
                <th>用户撤回</th><th>爽约</th><th>改期</th><th>取消率</th><th>最近事件</th><th>关注</th>
              </tr>
            </thead>
            <tbody>{rows.map((r) => (
              <tr key={r.provider_id} className={r.watch ? 'row-watch' : ''}>
                <td>
                  <strong>{names[r.provider_id] || '（未上架服务者）'}</strong>
                  <div className="mono tiny dim">{r.provider_id.slice(0, 18)}</div>
                </td>
                <td>{r.bookings}</td>
                <td>{r.completed}</td>
                <td className={r.provider_cancelled > 0 ? 'strong-warn' : ''}>
                  {r.provider_cancelled}
                  {r.avg_cancel_lead_minutes > 0 && (
                    <div className="tiny dim">平均提前 {Math.round(r.avg_cancel_lead_minutes / 60 * 10) / 10} 小时</div>
                  )}
                </td>
                <td className={r.late_cancels > 0 ? 'strong-warn' : ''}>{r.late_cancels}</td>
                <td className="dim">{r.user_cancelled}</td>
                <td className="dim">{r.no_show}</td>
                <td className="dim">{r.reschedules}</td>
                <td>{pct(r.provider_cancel_rate)}</td>
                <td className="tiny dim">{fmtTime(r.last_event_at)}</td>
                <td>{r.watch ? <Badge text="需关注" tone="badge-danger" /> : <Badge text="正常" tone="badge-ok" />}</td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
        <div className="tiny dim mt-16">{d.note}</div>
      </Card>
    </>
  )
}

/**
 * 金币与连线榜（v3.23）。
 *
 * 这一屏只做两件事：核对钱（充值 / 消费 / 退款 / 流通余额四条线必须能对上），
 * 以及看供给结构（谁被多少人连线过、累计多少金币）。
 *
 * 刻意**不做**用户侧充值/消费排行：排行榜对消费者是攀比诱导，
 * 本项目从第一版就把「充值排行榜」列在剔除清单里。
 */
function Coins({ tick, toast }: { tick: number; toast: ToastFn }) {
  const [d, setD] = useState<any>(null)
  const [days, setDays] = useState(30)
  const [names, setNames] = useState<Record<string, string>>({})

  useEffect(() => {
    get<any>(`/api/v1/admin/coins?days=${days}`)
      .then(setD)
      .catch((e) => toast('金币看板加载失败', (e as Error).message, 'error'))
  }, [tick, days])

  useEffect(() => {
    get<any>('/api/v1/providers').then((r) => {
      const m: Record<string, string> = {}
      for (const p of r.items || []) m[p.id] = p.display_name || p.user_id
      setNames(m)
    }).catch(() => {})
  }, [])

  if (!d) return <Card title=""><Empty text="正在聚合金币数据…" /></Card>
  const m = d.metrics || {}
  const rows: any[] = d.rows || []

  return (
    <>
      <Notice>
        记账口径：<strong>充值</strong>是现金流入，<strong>连线</strong>是预收款转收入（不重复计现金），
        <strong>退款</strong>冲减。金币 1 元 = 10 个，仅用于一对一连线，不可提现/转让；
        未消费余额可原路退现。榜单只覆盖供给侧，<strong>不设用户侧充值/消费排行</strong>。
      </Notice>

      <div className="row mt-16">
        {[7, 30, 90].map((n) => (
          <button key={n} className={'btn btn-sm' + (days === n ? ' btn-primary' : '')}
            onClick={() => setDays(n)}>近 {n} 天</button>
        ))}
      </div>

      <div className="grid grid-4 mt-16">
        <StatCard label="累计充值" value={fmtFen(m.recharge_fen ?? 0)}
          foot={`${m.recharge_coins ?? 0} 金币`} tone="accent" />
        <StatCard label="累计消费" value={fmtFen(m.spent_fen ?? 0)}
          foot={`${m.spent_coins ?? 0} 金币 · ${m.settled_order_cnt ?? 0} 笔连线`} tone="blue" />
        <StatCard label="流通余额" value={fmtCoins(m.balance_coins ?? 0)}
          foot={`${m.holders ?? 0} 个账户持有`} tone="amber" />
        <StatCard label="已退现" value={fmtFen(m.refund_fen ?? 0)}
          foot={`其中余额退现 ${m.refunded_coins ?? 0} 金币`} tone={(m.refund_fen ?? 0) > 0 ? 'red' : 'blue'} />
      </div>

      <div className="grid grid-2 mt-16">
        <Card title="平台口径">
          <Bars items={[
            { label: '充值金币', value: m.recharge_coins || 0 },
            { label: '消费金币', value: m.spent_coins || 0 },
            { label: '流通余额', value: m.balance_coins || 0, alt: true },
            { label: '退现金币', value: m.refunded_coins || 0, alt: true },
          ]} />
          <div className="small dim mt-16">
            消费用户 {m.connected_users ?? 0} 人 · 结算连线 {m.settled_order_cnt ?? 0} 笔
          </div>
        </Card>
        <Card title="对账提示">
          <div className="small muted" style={{ lineHeight: 2 }}>
            · 充值 = 现金流入；消费 = 预收款转收入；退款 = 冲减 —— 三者独立记录，避免「充 100 消费 100」被算成 200 流水。<br />
            · 金币流水（coin_ledger）与资金流水（ledger）可逐笔对照：每条金币变动都带对应的人民币分值。<br />
            · 主播分成始终是人民币（80%），<strong>平台不提供主播侧虚拟币提现</strong>。
          </div>
        </Card>
      </div>

      <Card title="主播连线与消费榜" className="mt-16"
        note="按已结算订单聚合；连线人数按用户去重。仅供给与运营可见" action={<Badge text={`${rows.length} 位`} tone="badge-info" />}>
        {rows.length === 0 ? <Empty text="窗口内还没有已结算的连线" /> : (
          <div className="table-wrap"><table>
            <thead><tr><th>名次</th><th>主播</th><th>连线人数</th><th>连线次数</th><th>累计金币</th><th>成交额</th><th>分成收入</th></tr></thead>
            <tbody>{rows.slice(0, 50).map((r) => (
              <tr key={r.provider_id}>
                <td className="mono">{r.rank}</td>
                <td><strong>{names[r.provider_id] || '（未上架服务者）'}</strong>
                  <div className="mono tiny dim">{r.provider_id.slice(0, 18)}</div></td>
                <td>{r.connected_users}</td>
                <td className="dim">{r.sessions}</td>
                <td>{fmtCoins(r.coins_consumed)}</td>
                <td className="dim">{fmtFen(r.gmv_fen)}</td>
                <td>{fmtFen(r.income_fen)}</td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
        <div className="tiny dim mt-16">{d.note}</div>
      </Card>
    </>
  )
}

export function Compliance() {
  const [c, setC] = useState<any>(null)
  useEffect(() => { get<any>('/api/v1/compliance').then(setC).catch(() => {}) }, [])
  return (
    <>
      <Notice>本工程为合规产品的可运行骨架，不实现参考材料中记载的涉案业务模式。实际上线仍需取得相应资质、完成等保测评与支付合规。</Notice>
      <div className="grid grid-2 mt-16">
        <Card title="明确不实现的功能">
          <div className="row">{(c?.removed_features || []).map((x: string) => <Badge key={x} text={x} tone="badge-danger" />)}</div>
          <div className="small dim mt-16">上述要素分别对应传播淫秽物品牟利、开设赌场、资金池与多级返佣等高风险法律问题，已从架构层面剔除。</div>
        </Card>
        <Card title="内置合规控制点">
          <div className="row">{(c?.controls || []).map((x: string) => <Badge key={x} text={x} tone="badge-ok" />)}</div>
          <div className="small dim mt-16">抽检模式：{c?.inspection_mode || 'full_scan'} · 资金模型：{c?.fund_model || '—'}</div>
        </Card>
      </div>
      <Card title="角色隔离与媒体授权" className="mt-16"
        note="权限由网关 requiredRole 与 session-svc requireRole 双重强制校验">
        <div className="grid grid-2">
          <div>
            <div className="card-note mb-8">用户端可做</div>
            <div className="row">{(c?.role_model?.user || []).map((x: string) => <Badge key={x} text={x} tone="badge-info" />)}</div>
            <div className="small dim mt-16">用户端调用任何开播 / 接麦 / 关播写接口均返回 403；本端摄像头默认 <span className="mono">unset</span>，须本人显式选择后才可申请设备权限。</div>
          </div>
          <div>
            <div className="card-note mb-8">主播端可做</div>
            <div className="row">{(c?.role_model?.provider || []).map((x: string) => <Badge key={x} text={x} tone="badge-purple" />)}</div>
            <div className="small dim mt-16">开播仅声明「可受邀」，不产生公开推流；媒体房间与全量抽检任务在接麦时才创建。</div>
          </div>
        </div>
      </Card>
      <Card title="断流策略" className="mt-16">
        <div className="small muted">{c?.terminate_policy || '—'}</div>
      </Card>
      <Card title="上线前待补齐" className="mt-16">
        <div className="small muted" style={{ lineHeight: 2 }}>
          ① 真实支付回调验签与对账、实名认证与内容安全厂商 SDK 接入<br />
          ② 媒体服务器（SRS / LiveKit）与 TURN，当前仅实现信令与房间管理<br />
          ③ MySQL / Redis / Kafka 持久化、TLS、KMS 密钥管理与日志脱敏<br />
          ④ 资质证照、隐私政策、未成年人保护机制与 7×24 审核值班
        </div>
      </Card>
    </>
  )
}

/**
 * v3.49 内部人操作异常检测：审计流上的滑窗聚合视图（谁在窗口内密集执行什么）。
 * 触发阈值时 risk 会写 insider.alert 审计、RiskEvent 并通知除当事人外的管理员——
 * 这里展示的是实时聚合，帮助管理员自查与互相监督。
 */
function InsiderCard({ toast }: { toast: ToastFn }) {
  const [items, setItems] = useState<any[]>([])

  function load() {
    get<any>('/api/v1/risk/insider')
      .then((d) => setItems(d.items || []))
      .catch(() => setItems([]))
  }
  useEffect(load, [])

  return (
    <Card title="内部操作异常（当前 1 小时窗口）"
      note="证据调阅 / 申诉复核 / 工单处置 / 停用他人 MFA 等动作按管理员滑窗计数；达阈值自动告警其余管理员并写审计——只叫人，不自动处置">
      {items.length === 0 ? (
        <Empty text="窗口内无密集操作记录" />
      ) : (
        <div className="table-wrap"><table>
          <thead><tr><th>管理员</th><th>动作</th><th>窗口计数</th><th>阈值</th></tr></thead>
          <tbody>{items.map((x, i) => (
            <tr key={i}>
              <td className="mono tiny">{x.actor}</td>
              <td className="mono tiny">{x.action}</td>
              <td><Badge text={String(x.count)} tone={x.count >= x.limit ? 'badge-danger' : 'badge-info'} /></td>
              <td className="tiny dim">{x.limit} / 小时</td>
            </tr>
          ))}</tbody></table></div>
      )}
    </Card>
  )
}

/**
 * v3.2 内容安全策略中心：词表版本 / 规则构成 / shadow 命中（跨服务聚合）。
 * shadow 规则只观察不拦截，用来给新词做灰度——先看误杀率，再决定转 block。
 */
function ModerationCard({ toast }: { toast: ToastFn }) {
  const [st, setSt] = useState<any>(null)
  const [busy, setBusy] = useState(false)

  function load() {
    get<any>('/api/v1/safety/moderation/lexicon')
      .then(setSt)
      .catch((e) => toast('策略中心加载失败', (e as Error).message, 'error'))
  }
  useEffect(load, [])

  async function reload() {
    setBusy(true)
    try {
      const r = await post<any>('/api/v1/safety/moderation/lexicon/reload', {})
      if (r.reloaded) toast('词表已热加载', '版本 ' + (r.lexicon?.version || ''))
      else toast('词表未生效', r.error || '请检查配置', 'error')
      load()
    } catch (e) {
      toast('重载失败', (e as Error).message, 'error')
    } finally {
      setBusy(false)
    }
  }

  if (!st) return <Card title="内容安全策略中心"><Empty text="正在读取词表状态…" /></Card>
  const lx = st.lexicon || {}
  const sh = st.shadow || {}
  const byKeyword = Object.entries(sh.by_keyword || {}) as [string, number][]
  const top = byKeyword.sort((a, b) => b[1] - a[1]).slice(0, 5)

  return (
    <Card
      title="内容安全策略中心"
      note={`词表 ${lx.version || '—'} · 来源 ${lx.source || '—'} · ${lx.entries || 0} 条规则 / ${lx.shadow_rules || 0} 条灰度 / ${lx.crisis_rules || 0} 条危机词`}
      action={<button className="btn" onClick={reload} disabled={busy}>{busy ? '重载中…' : '热加载词表'}</button>}
    >
      {lx.error && <Notice tone="danger">词表加载异常：{lx.error}</Notice>}
      {st.shadow_error && <Notice tone="warn">跨服务聚合不可用：{st.shadow_error}（下方为本地计数）</Notice>}
      <div className="grid grid-4">
        <StatCard label="阻断命中" value={lx.block_hits ?? 0} foot="本进程累计" tone="red" />
        <StatCard label="灰度命中" value={sh.total ?? 0} foot="跨服务聚合" tone="amber" />
        <StatCard label="灰度规则" value={lx.shadow_rules ?? 0} foot="只观察不拦截" tone="blue" />
        <StatCard label="词表版本" value={lx.version || '—'} foot={lx.loaded_at ? fmtTime(lx.loaded_at) : ''} tone="accent" />
      </div>
      <div className="mt-16">
        {top.length === 0
          ? <Empty text="灰度规则暂无命中：新词上线后先看这里，命中足够多再转阻断" />
          : <Bars items={top.map(([k, v]) => ({ label: k, value: v }))} />}
      </div>
      <Notice tone="warn">
        灰度（shadow）规则命中只计数、不拦截，用于上线前评估误杀；确认无误杀后再把 mode 改为 block。
        词表变更会写入审计链，可按版本回溯「这条内容是按哪版规则被拦的」。
      </Notice>
    </Card>
  )
}

/**
 * v3.15 摘要重封批处理：密钥轮换的「完成按钮」。
 *
 * v3.11 的惰性重封只推进到「登录过的账号」——长期不登录的账号永远停在旧 key，
 * 密钥环里的旧密钥因此永远不能删。重封不需要明文口令（信封里包的是摘要字符串），
 * 所以运营可以在这里一键把 plain / stale 主动收敛到活跃密钥；argon2 参数重算
 * 仍需明文口令，只能靠登录时惰性迁移（见 Notice 说明）。
 */
function ResealCard({ toast }: { toast: ToastFn }) {
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<{
    key_id: string; total: number; resealed: number; skipped: number; failed: number; first_error?: string
    mfa_total: number; mfa_resealed: number; mfa_skipped: number; mfa_failed: number
    mfa_pending_total: number; mfa_pending_resealed: number; mfa_pending_failed: number
  } | null>(null)
  // v3.16：迁移进度是可观测的——三个维度各自还有多少条停在旧密钥，
  // 全部归零才允许删钥匙。这里直接读管理端视图，不让人去猜。
  const [st, setSt] = useState<{
    enabled: boolean; key_id: string; total: number; sealed: number; plain: number; stale: number
    mfa_total: number; mfa_sealed: number; mfa_stale: number
    mfa_pending_total: number; mfa_pending_stale: number; old_key_removable: boolean
  } | null>(null)

  const loadStatus = () => {
    get<any>('/api/v1/admin/password-sealing')
      .then(setSt)
      .catch((e) => toast('加密进度加载失败', (e as Error).message, 'error'))
  }
  useEffect(loadStatus, [])

  async function run() {
    if (!window.confirm('确定执行摘要重封吗？该操作会把所有明文摘要与旧密钥密文重封为当前活跃密钥（幂等，可重复执行）。')) return
    setBusy(true)
    try {
      const r = await post<any>('/api/v1/admin/password-reseal', {})
      setResult(r)
      loadStatus()
      const failedAll = (r.failed || 0) + (r.mfa_failed || 0) + (r.mfa_pending_failed || 0)
      if (failedAll > 0) {
        toast('重封完成但有失败',
          `口令失败 ${r.failed} 条 / 两步验证失败 ${r.mfa_failed} 条 / 待确认失败 ${r.mfa_pending_failed} 条：${r.first_error || '详见服务日志'}`,
          'error')
      } else if ((r.resealed || 0) + (r.mfa_resealed || 0) + (r.mfa_pending_resealed || 0) > 0) {
        toast('重封完成',
          `口令 ${r.resealed} 条、两步验证 ${r.mfa_resealed} 条、待确认 ${r.mfa_pending_resealed} 条已收敛到活跃密钥 ${r.key_id}`)
      } else {
        toast('无需重封', `全部记录都已使用活跃密钥 ${r.key_id}`)
      }
    } catch (e) {
      toast('重封失败', (e as Error).message, 'error')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card title="摘要与两步验证密钥重封（密钥治理）"
      note="v3.16：口令、已绑定 MFA、未确认绑定三类信封同批收敛到活跃密钥；幂等可重复执行，动作写入审计链">
      {st && (
        <div className="grid grid-4 mb-16">
          <StatCard label="账号总数" value={st.total} tone="blue" />
          <StatCard label="已加密" value={st.sealed} tone="accent" />
          <StatCard label="明文待迁移" value={st.plain} />
          <StatCard label="旧密钥" value={st.stale} tone={st.stale > 0 ? 'red' : ''} />
        </div>
      )}
      {result && (
        <>
          <div className="grid grid-4 mb-16">
            <StatCard label="口令 · 本次重封" value={result.resealed} tone="accent" />
            <StatCard label="口令 · 已活跃" value={result.skipped} />
            <StatCard label="两步验证 · 本次重封" value={result.mfa_resealed} tone="accent" />
            <StatCard label="两步验证 · 已绑总数" value={result.mfa_total} tone="blue" />
          </div>
          {((result.failed || 0) + (result.mfa_failed || 0) + (result.mfa_pending_failed || 0)) > 0 && (
            <Notice tone="danger">
              口令失败 {result.failed} 条 / 两步验证失败 {result.mfa_failed} 条 /
              未确认绑定失败 {result.mfa_pending_failed} 条
              {result.first_error ? `：${result.first_error}` : ''}。
              旧密钥不能移除——这批记录一旦失去旧密钥就再也解不开。
            </Notice>
          )}
        </>
      )}
      {st && (
        <div className="row mb-16" style={{ gap: 12, flexWrap: 'wrap' }}>
          <Badge text={`已绑定 MFA ${st.mfa_total} 个（旧密钥 ${st.mfa_stale}）`}
            tone={st.mfa_stale > 0 ? 'badge-warn' : 'badge-ok'} />
          <Badge text={`未确认绑定 ${st.mfa_pending_total} 条（旧密钥 ${st.mfa_pending_stale}）`}
            tone={st.mfa_pending_stale > 0 ? 'badge-warn' : 'badge-ok'} />
          <Badge text={st.old_key_removable ? '旧密钥现在可以移除' : '旧密钥暂不可移除'}
            tone={st.old_key_removable ? 'badge-ok' : 'badge-warn'} />
        </div>
      )}
      <div className="row">
        <div className="small muted" style={{ flex: 1, lineHeight: 1.9 }}>
          信封里包的是 argon2 摘要字符串而不是口令本身，所以<strong>重封不需要知道任何人的口令</strong>——
          解开旧信封、用活跃密钥重新封装即可。两步验证密钥（已绑定与未确认绑定）用的是同一套信封，
          只看口令侧就删旧钥匙，会让所有 MFA 用户第二步永远失败：口令能过、动态码解不开。
        </div>
        <button className="btn btn-primary" onClick={run} disabled={busy}>
          {busy ? '处理中…' : '执行重封'}
        </button>
      </div>
      <Notice tone="warn">
        「旧密钥可移除」是三个维度都无旧密钥记录且加密已启用时才为真（服务端算好下发，不靠人眼比对计数）。
        argon2 参数调整（内存 / 迭代数）不在此列：换参数必须拿明文口令重算摘要，
        只能靠用户下次登录时惰性迁移——这是摘要安全性的前提，不是缺陷。
        当前活跃密钥以 <span className="mono">SECRET_BOX_KEY_ID</span> 为准。
      </Notice>
    </Card>
  )
}

/**
 * v3.4 登录防护：哪些手机号正在被撞库、当前锁了几个、可按需人工解锁。
 *
 * 手机号在这一层已经只有脱敏形态（后端连库里的 id 都是 sha256 派生的），
 * 所以「解锁别人」需要运营自己知道完整号码，或直接用派生键 lg_xxx。
 */
function LoginGuardCard({ toast }: { toast: ToastFn }) {
  const [st, setSt] = useState<any>(null)
  const [target, setTarget] = useState('')
  const [busy, setBusy] = useState(false)

  function load() {
    get<any>('/api/v1/admin/login-guard')
      .then(setSt)
      .catch((e) => toast('登录防护加载失败', (e as Error).message, 'error'))
  }
  useEffect(load, [])

  async function unlock() {
    const v = target.trim()
    if (!v) {
      toast('请填写手机号或派生键', '形如 13900000001 或 lg_xxxxxxxxxxxxxxxx', 'error')
      return
    }
    setBusy(true)
    try {
      const body = v.startsWith('lg_') ? { id: v } : { phone: v }
      const r = await post<any>('/api/v1/admin/login-guard/unlock', body)
      if (r.unlocked) toast('已解除锁定', '该手机号可立即重新登录')
      else toast('没有对应的锁定记录', '可能已自动过期或已解锁', 'error')
      setTarget('')
      load()
    } catch (e) {
      toast('解锁失败', (e as Error).message, 'error')
    } finally {
      setBusy(false)
    }
  }

  if (!st) return <Card title="登录防护"><Empty text="正在读取锁定状态…" /></Card>
  const pol = st.policy || {}
  const recent: any[] = st.recent || []
  const alerts: any[] = st.alerts || []

  return (
    <Card
      title="登录防护（撞库限制）"
      note={`同一手机号 ${pol.window || '—'} 内失败 ${pol.fail_limit ?? '—'} 次即锁定 ${pol.lock || '—'}；按手机号计数，换 IP 绕不过`}
      action={<button className="btn" onClick={load}>刷新</button>}
    >
      <div className="grid grid-4">
        <StatCard label="当前锁定" value={st.locked ?? 0} foot="登录一律 429" tone="red" />
        <StatCard label="跟踪账号数" value={st.tracked ?? 0} foot="含未注册号" tone="amber" />
        <StatCard label="失败阈值" value={pol.fail_limit ?? '—'} foot={pol.window || ''} tone="blue" />
        <StatCard label="锁定时长" value={pol.lock || '—'} foot="到期自动解除" tone="accent" />
      </div>

      <div className="mt-16">
        {recent.length === 0
          ? <Empty text="当前没有被锁定的手机号" />
          : recent.map((r) => (
            <div key={r.id} className="spread small"
              style={{ padding: '8px 0', borderBottom: '1px solid var(--border-soft)' }}>
              <span className="mono">{r.phone}</span>
              <span className="dim">失败 {r.fails} 次</span>
              <span className="dim">剩 {Math.ceil((r.locked_seconds || 0) / 60)} 分钟</span>
              <span className="dim mono">{r.last_ip}</span>
              <span className="dim">{r.last_fail_at ? fmtTime(r.last_fail_at) : '—'}</span>
            </div>
          ))}
      </div>

      {/* v3.9 撞库告警：按「网段 + 窗口」聚合被锁账号数，达阈值即告警并主动通知管理员。
          这里只展示网段（203.0.x.x），不留完整 IP，避免看板变成定位到人的网络日志。 */}
      <div className="mt-16">
        <div className="small dim mb-8">
          疑似撞库来源（同网段 {pol.alert_window || '—'} 内锁定 ≥ {pol.alert_subnet_locks ?? '—'} 个账号即告警）
        </div>
        {alerts.length === 0
          ? <Empty text="近期没有网段级撞库信号" />
          : alerts.map((a) => (
            <div key={a.id} className="spread small"
              style={{ padding: '8px 0', borderBottom: '1px solid var(--border-soft)' }}>
              <span className="mono">{a.net}</span>
              <span className="dim">锁定 {a.locks} 个账号</span>
              <span className="dim mono tiny" style={{ maxWidth: '38%', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                {a.phones || '—'}
              </span>
              <span className="dim">已通知 {a.notified ?? 0} 人</span>
              <span className="dim">{a.created_at ? fmtTime(a.created_at) : '—'}</span>
            </div>
          ))}
      </div>

      <div className="field mt-16">
        <label>人工解锁（手机号或派生键）</label>
        <input value={target} onChange={(e) => setTarget(e.target.value)}
          placeholder="13900000001 或 lg_xxxxxxxxxxxxxxxx" />
      </div>
      <button className="btn btn-block" onClick={unlock} disabled={busy}>
        {busy ? '处理中…' : '解除锁定'}
      </button>

      <Notice tone="warn">
        临时锁定是防撞库的必要代价，但也带来可用性风险：有人可以故意用错口令把别人的号锁住。
        因此保留人工解锁通道，并要求把「同一网段批量锁定」当成撞库信号排查。网段级告警会在达到阈值时
        自动写入审计链并给全部管理员发站内信，不必等运营翻看板；生产环境仍应叠加验证码 / 设备指纹 /
        IP 维度限速，而不是只靠硬锁。
      </Notice>
    </Card>
  )
}

/** 权益券口径（v3.24）：券是营销成本，发出去多少、真正抵掉多少必须算得清。 */
function Coupons({ tick, toast }: { tick: number; toast: ToastFn }) {
  const [d, setD] = useState<any>(null)
  useEffect(() => {
    get<any>('/api/v1/admin/coupons').then(setD).catch((e) => toast('券看板加载失败', (e as Error).message, 'error'))
  }, [tick])
  if (!d) return <Card title=""><Empty text="正在聚合券数据…" /></Card>
  const kinds = d.by_kind || {}
  return (
    <>
      <Notice>
        券是<strong>抽奖</strong>与<strong>邀请返现/多级佣金</strong>的合规替代：面额固定、发放确定性、
        不可提现/转让/赠送、只能抵扣服务费，且邀请只有一层并受月度上限约束。
        这里统计的是平台承担的成本，不是用户资产。
      </Notice>

      <div className="grid grid-4 mt-16">
        <StatCard label="累计发放" value={`${d.issued ?? 0} 张`} foot={`核销率 ${d.redeem_rate_percent ?? 0}%`} tone="blue" />
        <StatCard label="已核销" value={fmtFen(d.used_amount_fen ?? 0)}
          foot={`${d.used ?? 0} 张 · 平台实际承担`} tone="accent" />
        <StatCard label="未核销面额" value={fmtFen(d.active_amount_fen ?? 0)}
          foot={`${d.active ?? 0} 张可用 · 或有成本`} tone="amber" />
        <StatCard label="已过期" value={`${d.expired ?? 0} 张`}
          foot={`${fmtFen(d.expired_amount_fen ?? 0)} 未使用即失效`} tone={(d.expired ?? 0) > 0 ? 'red' : 'blue'} />
      </div>

      <div className="grid grid-2 mt-16">
        <Card title="分来源">
          <Bars items={Object.keys(kinds).map((k) => ({
            label: `${k}（${kinds[k].issued} 张）`, value: kinds[k].amount_fen || 0,
          }))} />
          <div className="small dim mt-16">
            welcome 新客券 = 注册即得；referral 邀请券 = 好友首单后发放；care 关怀券 = 按工单发放。
          </div>
        </Card>
        <Card title="规则与上限">
          <div className="small muted" style={{ lineHeight: 2 }}>
            · 单笔最多抵扣订单金额 <strong>{d.caps?.max_discount_percent}%</strong>（保留实付，订单始终有可退金额）。<br />
            · 邀请每人每月最多 <strong>{d.caps?.referral_monthly_cap}</strong> 张，每张 {fmtFen(d.caps?.referral_fen)}。<br />
            · 有效期 <strong>{d.caps?.ttl_days}</strong> 天；过期只失效券本身，已付金币余额与订单权益不受影响。<br />
            · 邀请关系已绑定 <strong>{d.referral?.bindings ?? 0}</strong> 组，已发奖 <strong>{d.referral?.rewarded ?? 0}</strong> 组。<br />
            · {d.fund_model}
          </div>
        </Card>
      </div>
    </>
  )
}

/** 红线对照（v3.24）：把「删了什么、换成了什么、在哪能验证」摆在一屏里。 */
function Redline({ tick, toast }: { tick: number; toast: ToastFn }) {
  const [d, setD] = useState<any>(null)
  useEffect(() => {
    get<any>('/api/v1/admin/redline').then(setD).catch((e) => toast('红线表加载失败', (e as Error).message, 'error'))
  }, [tick])
  if (!d) return <Card title=""><Empty text="正在加载红线对照…" /></Card>
  const rows: any[] = d.rows || []
  return (
    <>
      <Notice>
        这张表由服务端代码维护（不是文档）：每一行都给出<strong>替代实现</strong>与<strong>可调用的接口/控制点</strong>，
        评审时可直接按表验证，不必相信描述。当前共 {d.total} 条。
      </Notice>
      <Card title="红线 → 替代方案" className="mt-16" note={d.note}>
        {rows.map((r) => (
          <div className="redline-row" key={r.item}>
            <div className="redline-head">
              <span className="redline-item">{r.item}</span>
              <Badge text={r.handling} tone={r.handling.startsWith('删除') ? 'badge-danger' : r.handling.startsWith('受限') || r.handling.startsWith('部分') ? 'badge-info' : 'badge-ok'} />
            </div>
            <div className="redline-text"><strong>替代：</strong>{r.replacement}</div>
            {r.endpoints?.length > 0 && (
              <div className="redline-text">
                <strong>接口：</strong>{r.endpoints.map((e: string) => <span key={e} className="redline-code">{e}　</span>)}
              </div>
            )}
            {r.controls?.length > 0 && (
              <div className="redline-text"><strong>控制点：</strong>{r.controls.join('；')}</div>
            )}
            <div className="redline-text tiny dim">验证方式：{r.verified}</div>
          </div>
        ))}
      </Card>
    </>
  )
}

/**
 * 资金对账（v3.25）。
 *
 * 这一屏的存在理由：前面所有版本都在「把账记对」，但记对不等于证明对。
 * 一次漏写流水、一次重试多记、一次并发写坏余额，页面都会照常渲染。
 * 对账把「账对不对」变成一次机器判断，并把差异定位到单号。
 *
 * 立场同样是「只读」：发现差异的正确动作是人工核账，
 * 所以页面上没有任何「一键修复」按钮——自动修复会把证据擦掉。
 */
function Reconcile({ tick, toast }: { tick: number; toast: ToastFn }) {
  const [d, setD] = useState<any>(null)
  const [loading, setLoading] = useState(false)
  const [f, setF] = useState<any>(null)
  const [al, setAl] = useState<any>(null)
  const [syncing, setSyncing] = useState(false)
  const [resolving, setResolving] = useState<any>(null)
  const [note, setNote] = useState('')
  const [by, setBy] = useState('')

  function load() {
    setLoading(true)
    get<any>('/api/v1/admin/reconcile')
      .then(setD)
      .catch((e) => toast('对账失败', (e as Error).message, 'error'))
      .finally(() => setLoading(false))
  }
  function loadFindings() {
    get<any>('/api/v1/admin/reconcile/findings?state=all')
      .then(setF)
      .catch(() => setF(null))
  }
  function loadAlerts() {
    get<any>('/api/v1/admin/alerts')
      .then(setAl)
      .catch(() => setAl(null))
  }
  useEffect(() => { load(); loadFindings(); loadAlerts() }, [tick])

  // 同步是显式动作：GET 对账永远是纯读，写台账必须点这个按钮（或由 cron 走 --sync）。
  function sync() {
    setSyncing(true)
    post<any>('/api/v1/admin/reconcile/sync', {})
      .then((r) => {
        const s = r.sync || {}
        const parts = [`新建 ${s.created ?? 0}`, `更新 ${s.updated ?? 0}`, `复发重开 ${s.reopened ?? 0}`, `自动收口 ${s.resolved ?? 0}`]
        toast('台账已同步', parts.join(' · '))
        load(); loadFindings(); loadAlerts()
      })
      .catch((e) => toast('同步失败', (e as Error).message, 'error'))
      .finally(() => setSyncing(false))
  }
  function submitResolve() {
    if (!resolving) return
    post<any>(`/api/v1/admin/reconcile/findings/${resolving.id}/resolve`, { note, by })
      .then(() => {
        toast('已处置', `${resolving.code} · ${resolving.ref}`)
        setResolving(null); setNote(''); setBy('')
        loadFindings(); loadAlerts()
      })
      .catch((e) => toast('处置失败', (e as Error).message, 'error'))
  }

  if (!d) return <Card title=""><Empty text="正在核对账本…" /></Card>
  const checked = d.checked || {}
  const issues: any[] = d.issues || []
  const byCode = d.by_code || {}
  const cover = d.coverage || {}
  const mj = (cover.money_jobs || {}) as any

  return (
    <>
      <Notice tone={d.ok ? undefined : 'danger'}>
        {d.ok
          ? <>四组不变量全部成立：订单 ↔ 资金流水、金币账户 ↔ 金币流水、券 ↔ 订单、充值单 ↔ 金币入账。</>
          : <><strong>发现 {d.issue_count} 处差异</strong>，请按差异列表逐笔人工核账；本页只读，不提供「一键修复」——自动修正会把证据擦掉。</>}
      </Notice>

      {(d.advisory_count || 0) > 0 && (
        <Notice tone="warn">
          <strong>流程缺口 {d.advisory_count} 处</strong>（账本可能仍是平的，但该做的检查没做——「账平」不等于「查过」）：
          <ul className="small" style={{ margin: '8px 0 0', paddingLeft: 18 }}>
            {(d.advisories || []).map((x: any, i: number) => (
              <li key={i}><span className="mono tiny">{x.code}</span> · {x.ref} —— {x.detail}</li>
            ))}
          </ul>
        </Notice>
      )}

      <div className="grid grid-4 mt-16">
        <StatCard label="校验结论" value={d.ok ? '一致' : '存在差异'}
          foot={d.ok ? '四组不变量通过' : `${d.issue_count} 处需核账`} tone={d.ok ? 'accent' : 'red'} />
        <StatCard label="订单 / 流水" value={`${checked.orders ?? 0} / ${checked.ledger ?? 0}`} foot="已校验的记录数" tone="blue" />
        <StatCard label="金币账户 / 流水" value={`${checked.coin_accounts ?? 0} / ${checked.coin_entries ?? 0}`} foot="余额 = 流水累加" tone="amber" />
        <StatCard label="权益券" value={`${checked.coupons ?? 0} 张`} foot="已核销必须挂在真实订单上" />
      </div>

      <Card title="差异明细" className="mt-16"
        note="每条差异都带单号，可直接用于工单与核账"
        action={<>
          <button className="btn btn-sm" disabled={loading} onClick={load}>{loading ? '核对中…' : '重新核对'}</button>
        </>}>
        {issues.length === 0 ? <Empty text="没有差异" /> : (
          <>
            <div className="row" style={{ flexWrap: 'wrap', gap: 8 }}>
              {Object.keys(byCode).map((k) => (
                <Badge key={k} text={`${k} × ${byCode[k]}`} tone="badge-danger" />
              ))}
            </div>
            <div className="table-wrap mt-16"><table>
              <thead><tr><th>类型</th><th>对象</th><th>说明</th></tr></thead>
              <tbody>{issues.map((x, i) => (
                <tr key={i}>
                  <td className="mono tiny">{x.code}</td>
                  <td className="mono tiny">{x.ref}</td>
                  <td className="tiny">{x.detail}</td>
                </tr>
              ))}</tbody>
            </table></div>
            {d.truncated && <div className="tiny dim mt-8">差异数已达上限，仅显示前 200 条。</div>}
          </>
        )}
      </Card>

      <FindingsCard f={f} syncing={syncing} onSync={sync}
        onResolve={(x: any) => { setResolving(x); setNote(''); setBy('') }} />

      <AlertsCard al={al} />

      <ChannelReconcile tick={tick} toast={toast} />

      <div className="grid grid-3 mt-16">
        <Card title="校验的不变量">
          <ul className="small muted" style={{ lineHeight: 2 }}>
            {(d.invariants || []).map((x: string, i: number) => <li key={i}>{x}</li>)}
          </ul>
        </Card>
        <Card title="覆盖面（查了什么、没查什么）">
          <div className="small muted" style={{ lineHeight: 2 }}>
            · 订单 ↔ 流水、金币账户、券、充值入账：<strong>本地全量</strong>。<br />
            · session 资金任务队列：
            <strong>{cover.session_money_jobs === 'ok' ? '已并入' : cover.session_money_jobs === 'unreachable' ? '不可达（本次没查成，如实标注）' : '分片模式跳过'}</strong>
            {mj.total > 0 && <>（任务 {mj.total}：pending {mj.pending} / done {mj.done} / dead {mj.dead}）</>}。<br />
            · 渠道对账时效：按「本地有收款的日期」反查核销批次，缺口只回看最近 30 天。<br />
            · <span className="dim">「检查过」和「没查成」必须在报告里长得不一样——覆盖面降级永远如实标注。</span>
          </div>
        </Card>
        <Card title="怎么用">
          <div className="small muted" style={{ lineHeight: 2 }}>
            · <strong>每天跑一次</strong>：<code>scripts/reconcile.py</code> 是同一套口径的退出码工具，
            不一致时退出码 1，可直接接 cron 与告警 webhook —— 看板要人打开，而告警只需要一个退出码。<br />
            · <strong>资金动作上线前必跑</strong>：任何改动结算、退款、充值、券核销的版本，先跑对账再发版。<br />
            · <strong>差异一律人工核账</strong>：先定位到单号与流水，再决定是补记、冲正还是回滚；不做自动修复。<br />
            · <strong>issue ≠ advisory</strong>：issue 是账本不一致（退出码 1）；advisory 是流程缺口
            （T+1 对账单漏导、任务滞留），默认只提示，<code>--strict</code> 时也按失败处理。<br />
            · 单量到十万级用按日期分片：<code>self --since/--until</code>（窗口模式跳过账户聚合，避免假告警）。
          </div>
        </Card>
      </div>

      {resolving && (
        <Modal title={`处置：${resolving.code} · ${resolving.ref}`} onClose={() => setResolving(null)}>
          <div className="small muted" style={{ lineHeight: 1.8 }}>{resolving.detail}</div>
          <div className="doc-form mt-16">
            <input value={by} onChange={(e) => setBy(e.target.value)} placeholder="处置人（署名，如 ops_zhang）" />
            <textarea value={note} onChange={(e) => setNote(e.target.value)} rows={4}
              placeholder="处置依据（必填）：核账结论 / 冲正单号 / 任务重放记录 —— 空结论等于没处置" />
          </div>
          <div className="tiny dim mt-8">
            台账只记录「人看过、判断过、依据什么」，不修改任何账目；真正的账务动作
            （补单 / 冲正 / 重放任务）仍要走各自的业务入口。处置会写入审计链。
          </div>
          <div className="row mt-16" style={{ justifyContent: 'flex-end' }}>
            <button className="btn" onClick={() => setResolving(null)}>取消</button>
            <button className="btn btn-primary" disabled={!note.trim() || !by.trim()} onClick={submitResolve}>确认处置</button>
          </div>
        </Modal>
      )}
    </>
  )
}

/**
 * 告警出口（v3.29）。资金域的「必须有人被叫醒」事件（对账差异 / 渠道漏单 /
 * 任务死信）统一落告警台账并外推 webhook（可接 IM / 短信网关）。
 * 外推是 best-effort：失败记录 failed + 原因，未配置记 disabled——
 * 「告警没送出去」本身必须可被检查，否则值班永远不知道错过了什么。
 */
function AlertsCard({ al }: { al: any }) {
  const items: any[] = al?.items || []
  const sevBadge = (s: string) => s === 'critical' ? 'badge-danger' : s === 'warn' ? 'badge-warn' : ''
  return (
    <Card title="告警出口" className="mt-16"
      note={al?.webhook_configured
        ? '已配置 ALERT_WEBHOOK_URL，告警外推到运维通道'
        : '未配置 ALERT_WEBHOOK_URL：告警只落台账（webhook_state=disabled），事件不丢但不会主动叫人'}>
      {items.length === 0 ? <Empty text="暂无告警" /> : (
        <div className="table-wrap"><table>
          <thead><tr><th>级别</th><th>类型</th><th>标题</th><th>外推</th><th>时间</th></tr></thead>
          <tbody>{items.map((a) => (
            <tr key={a.id}>
              <td><Badge text={a.sev} tone={sevBadge(a.sev)} /></td>
              <td className="mono tiny">{a.kind}</td>
              <td className="tiny">{a.title}<div className="tiny dim">{a.body}</div></td>
              <td className="tiny">
                <Badge text={a.webhook_state} tone={a.webhook_state === 'delivered' ? 'badge-ok' : a.webhook_state === 'failed' ? 'badge-danger' : 'badge-warn'} />
                {a.webhook_error && <div className="tiny dim">{a.webhook_error}</div>}
              </td>
              <td className="tiny">{fmtTime(a.created_at)}</td>
            </tr>
          ))}</tbody>
        </table></div>
      )}
      {al && al.webhook_failed > 0 && (
        <div className="tiny mt-8" style={{ color: 'var(--red)' }}>
          有 {al.webhook_failed} 条告警外推失败——去检查 ALERT_WEBHOOK_URL 对端是否可达。
        </div>
      )}
    </Card>
  )
}

/**
 * 差异处置台账（v3.28）。对账负责「发现」，台账负责「留痕」：
 * 同一条差异永远命中同一条条目（kind|code|ref 确定性主键），
 * resolved 后复发自动重开（reopen_count），差异消失自动收口 resolved_stale——
 * 消失 ≠ 有人签字。处置必须署名 + 写明依据；台账不修账，只记录人的决定。
 */
function FindingsCard({ f, syncing, onSync, onResolve }: {
  f: any; syncing: boolean
  onSync: () => void
  onResolve: (x: any) => void
}) {
  const items: any[] = f?.items || []
  const stateBadge = (s: string) =>
    s === 'open' ? 'badge-danger' : s === 'resolved_stale' ? 'badge-warn' : 'badge-ok'
  return (
    <Card title="差异处置台账" className="mt-16"
      note="同一条差异永远命中同一条台账；resolved 后复发自动重开并计数；处置必须署名 + 依据，台账不修账"
      action={<button className="btn btn-sm btn-primary" disabled={syncing} onClick={onSync}>
        {syncing ? '同步中…' : '同步对账到台账'}</button>}>
      {items.length === 0 ? <Empty text="台账为空：点「同步对账到台账」把本次对账的差异落成条目" /> : (
        <div className="table-wrap"><table>
          <thead><tr>
            <th>状态</th><th>类型</th><th>编码</th><th>对象</th><th>出现</th><th>复发</th>
            <th>最近发现</th><th>描述</th><th>处置</th>
          </tr></thead>
          <tbody>{items.map((x) => (
            <tr key={x.id}>
              <td><Badge text={x.state} tone={stateBadge(x.state)} /></td>
              <td className="tiny">{x.kind === 'issue' ? '账本差异' : '流程缺口'}</td>
              <td className="mono tiny">{x.code}</td>
              <td className="mono tiny">{x.ref}</td>
              <td className="tiny">{x.seen_count}</td>
              <td className="tiny">{x.reopen_count > 0 ? <Badge text={`×${x.reopen_count}`} tone="badge-danger" /> : '—'}</td>
              <td className="tiny">{fmtTime(x.last_seen)}</td>
              <td className="tiny" style={{ maxWidth: 340 }}>{x.detail}</td>
              <td className="tiny">
                {x.state === 'open'
                  ? <button className="btn btn-sm" onClick={() => onResolve(x)}>处置</button>
                  : <span className="dim">{x.resolved_by || '—'}<br />{x.resolve_note}</span>}
              </td>
            </tr>
          ))}</tbody>
        </table></div>
      )}
      {f && <div className="tiny dim mt-8">共 {f.total} 条，其中待处置 {f.open} 条。cron 等价物：<code>scripts/reconcile.py self --sync</code></div>}
    </Card>
  )
}

/**
 * 渠道对账（v3.26）。
 *
 * 上面那四组不变量证明的是「本地账自洽」，但自洽不等于真实：
 * 如果本地把一笔没收到的钱记成已收款，四组不变量依然全绿 —— 因为错在两边一致的错。
 * 唯一能发现它的办法是拿持牌机构的对账单按 trade_no 逐笔核销。
 *
 * 本区块只做两件事：看历史批次、导入一份新对账单。
 * 导入写的是「对账结论」，不动订单与流水：发现长短款的正确动作是人工核账后冲正。
 */
function ChannelReconcile({ tick, toast }: { tick: number; toast: ToastFn }) {
  const [items, setItems] = useState<any[]>([])
  const [detail, setDetail] = useState<any>(null)
  const [ch, setCh] = useState('wechat_pay')
  const [date, setDate] = useState(() => new Date().toISOString().slice(0, 10))
  const [csv, setCsv] = useState('trade_no,amount_fen,status\n')
  const [busy, setBusy] = useState(false)

  function load() {
    get<any>('/api/v1/admin/reconcile/channel')
      .then((d) => setItems(d.items || []))
      .catch(() => setItems([]))
  }
  useEffect(load, [tick])

  function open(id: string) {
    get<any>(`/api/v1/admin/reconcile/channel/${id}`)
      .then((d) => setDetail(d.batch))
      .catch((e) => toast('读取批次失败', (e as Error).message, 'error'))
  }

  function submit() {
    let entries: any[]
    try {
      entries = parseStatement(csv)
    } catch (e) {
      toast('对账单格式不对', (e as Error).message, 'error')
      return
    }
    setBusy(true)
    post<any>('/api/v1/admin/reconcile/channel/import', { channel: ch, date, entries })
      .then((d) => {
        const b = d.batch || {}
        const bad = (b.missing_in_channel || 0) + (b.missing_local || 0) + (b.amount_mismatch || 0) + (b.status_mismatch || 0)
        if (bad > 0) toast('对账发现差异', `${bad} 笔需人工核账，批次 ${b.id}`, 'error')
        else toast('对账通过', `${b.matched ?? 0} 笔全部一致${d.created === false ? '（同一份文件，命中既有批次）' : ''}`)
        setDetail(b)
        load()
      })
      .catch((e) => toast('导入失败', (e as Error).message, 'error'))
      .finally(() => setBusy(false))
  }

  return (
    <Card title="渠道对账（T+1 核销）" className="mt-16"
      note="本地自洽 ≠ 与渠道一致：拿持牌机构的对账单按 trade_no 逐笔核销，五类结果按严重程度排序"
      action={<button className="btn btn-sm" onClick={load}>刷新批次</button>}>
      <Notice>
        上面四组不变量证明的是<strong>本地账自洽</strong>。但若本地把一笔没收到的钱记成已收款，
        四组不变量依然全绿——错在「两边一致的错」。因此资金口径必须由外部对账单兜底：
        <strong>missing_in_channel</strong>（本地记了收款、渠道没有）说明账上这笔钱可能是假的；
        <strong>missing_local</strong>（渠道收了钱、本地没单）说明用户付了钱却拿不到服务；
        长短款与状态不符则必须走冲正，<strong>不允许直接改账</strong>。
      </Notice>

      {items.length === 0 ? <Empty text="还没有导入过对账单：把持牌机构导出的 CSV 贴到下面即可（T+1 每天一次）" /> : (
        <div className="table-wrap mt-16"><table>
          <thead><tr>
            <th>批次</th><th>渠道</th><th>日期</th><th>条数</th><th>一致</th>
            <th>渠道缺单</th><th>本地缺单</th><th>长短款</th><th>状态不符</th><th>差额</th>
          </tr></thead>
          <tbody>{items.map((b) => {
            const bad = (b.missing_in_channel || 0) + (b.missing_local || 0) + (b.amount_mismatch || 0) + (b.status_mismatch || 0)
            return (
              <tr key={b.id} style={{ cursor: 'pointer' }} onClick={() => open(b.id)}>
                <td className="mono tiny">{b.id}</td>
                <td className="tiny">{b.channel}</td>
                <td className="tiny">{b.date}</td>
                <td className="tiny">{b.entries}</td>
                <td className="tiny">{b.matched}</td>
                <td className="tiny">{b.missing_in_channel}</td>
                <td className="tiny">{b.missing_local}</td>
                <td className="tiny">{b.amount_mismatch}</td>
                <td className="tiny">{b.status_mismatch}</td>
                <td className="tiny">
                  <Badge text={bad === 0 ? '平' : `${fmtFen(b.diff_fen)}`} tone={bad === 0 ? 'badge-ok' : 'badge-danger'} />
                </td>
              </tr>
            )
          })}</tbody>
        </table></div>
      )}

      <details className="mt-16">
        <summary className="small">导入一份对账单（CSV：trade_no, amount_fen[, status, paid_at]）</summary>
        <div className="row mt-16" style={{ gap: 8, flexWrap: 'wrap' }}>
          <input value={ch} onChange={(e) => setCh(e.target.value)} placeholder="渠道标识，如 wechat_pay" style={{ width: 200 }} />
          <input value={date} onChange={(e) => setDate(e.target.value)} placeholder="YYYY-MM-DD" style={{ width: 150 }} />
          <button className="btn btn-sm btn-primary" disabled={busy} onClick={submit}>{busy ? '核销中…' : '导入并核销'}</button>
        </div>
        <textarea value={csv} onChange={(e) => setCsv(e.target.value)} rows={6}
          style={{ width: '100%', marginTop: 12 }} className="mono tiny" />
        <div className="tiny dim mt-8">
          同一份文件重复导入只会得到同一批结论（批次号按「渠道 + 日期 + 条数 + 总额」确定性生成），
          运营重试不会污染历史。空文件、缺 trade_no、文件内重复 trade_no、负金额一律拒绝。
          命令行等价物：<code>scripts/reconcile.py channel import stmt.csv --channel {ch} --date {date}</code>
        </div>
      </details>

      {detail && (
        <Modal title={`批次 ${detail.id}`} onClose={() => setDetail(null)}>
          <div className="small muted" style={{ lineHeight: 1.9 }}>
            渠道 {detail.channel} · 日期 {detail.date} · {detail.entries} 条 ·
            一致 {detail.matched} · 渠道缺单 {detail.missing_in_channel} ·
            本地缺单 {detail.missing_local} · 长短款 {detail.amount_mismatch} ·
            状态不符 {detail.status_mismatch} · 差额 {fmtFen(detail.diff_fen)}
          </div>
          {(detail.issues || []).length === 0 ? <Empty text="没有差异" /> : (
            <div className="table-wrap mt-16"><table>
              <thead><tr><th>类型</th><th>交易号</th><th>订单</th><th>本地 / 渠道</th><th>说明</th></tr></thead>
              <tbody>{(detail.issues || []).map((x: any, i: number) => (
                <tr key={i}>
                  <td className="mono tiny">{x.code}</td>
                  <td className="mono tiny">{x.trade_no}</td>
                  <td className="mono tiny">{x.order_id || '—'}</td>
                  <td className="tiny">{fmtFen(x.local_fen || 0)} / {fmtFen(x.channel_fen || 0)}</td>
                  <td className="tiny">{x.detail}</td>
                </tr>
              ))}</tbody>
            </table></div>
          )}
          {detail.truncated && <div className="tiny dim mt-8">明细已达上限（500 条），完整数据请查库。</div>}
        </Modal>
      )}
    </Card>
  )
}

/** 把粘贴的 CSV 解析成 entries：认不出表头就报错，绝不猜列序。 */
function parseStatement(text: string) {
  const lines = text.split(/\r?\n/).filter((l) => l.trim() !== '')
  if (lines.length < 2) throw new Error('至少需要一行表头与一行数据')
  const head = lines[0].split(',').map((s) => s.trim())
  const ti = head.indexOf('trade_no')
  const ai = head.indexOf('amount_fen')
  if (ti < 0 || ai < 0) throw new Error('表头必须包含 trade_no 与 amount_fen（列名不能猜）')
  const si = head.indexOf('status')
  const pi = head.indexOf('paid_at')
  return lines.slice(1).map((line, i) => {
    const c = line.split(',').map((s) => s.trim())
    if (!c[ti]) throw new Error(`第 ${i + 2} 行缺少 trade_no`)
    const fen = Number(c[ai])
    if (!Number.isInteger(fen)) throw new Error(`第 ${i + 2} 行 amount_fen 不是整数：${c[ai]}`)
    const e: any = { trade_no: c[ti], amount_fen: fen, status: (si >= 0 && c[si]) || 'success' }
    if (pi >= 0 && c[pi]) e.paid_at = c[pi]
    return e
  })
}
