import { useCallback, useEffect, useRef, useState } from 'react'
import { get, post, fmtFen, fmtTime, categoryName, stateName, stateBadge, portfolioStateName, fmtCoins } from '../api/client'
import type { Broadcast, Invitation, Provider, Session, Review, Portfolio } from '../api/client'
import { useApp } from '../context'
import { PageHead, Notice, Badge, Card, StatCard, Modal } from '../components/ui'
import KycModal from '../components/KycModal'

/** 主播端工作台：主动开播、本地预览、接收并处理用户付费邀请、进入连线。 */
export default function HostConsole() {
  const { user, setUser, navigate, toast, reload, tick } = useApp()
  const [profiles, setProfiles] = useState<Provider[]>([])
  const [allMine, setAllMine] = useState<Provider[]>([])
  const [categories, setCategories] = useState<any[]>([])
  const [reviews, setReviews] = useState<Review[]>([])
  const [applyOpen, setApplyOpen] = useState(false)
  const [applyForm, setApplyForm] = useState({
    display_name: '', category: '', bio: '', credential: '', rate_per_min_fen: 800,
  })
  const [current, setCurrent] = useState<Broadcast | null>(null)
  const [incoming, setIncoming] = useState<Invitation[]>([])
  const [sessions, setSessions] = useState<Session[]>([])
  const [providerId, setProviderId] = useState('')
  const [title, setTitle] = useState('')
  const [note, setNote] = useState('')
  const [previewOn, setPreviewOn] = useState(false)
  const [busy, setBusy] = useState('')
  const [kycOpen, setKycOpen] = useState(false)
  const [rejecting, setRejecting] = useState<Invitation | null>(null)
  const [rejectReason, setRejectReason] = useState('')
  // v3.72：APP 下载入口——主播在电脑端打开工作台时，扫码把客户端装到手机上。
  // 二维码图片由网关同源提供（web/public/qr.png，构建后位于站点根 /qr.png），
  // 内容指向 nginx 的 /app-download/ 下载页（不是直链 APK，微信内置浏览器打不开时仍可引导）。
  const [apkOpen, setApkOpen] = useState(false)
  const APK_DOWNLOAD_URL = 'http://82.156.54.232/app-download/'
  // 作品集（v2.2）
  const [portfolios, setPortfolios] = useState<Portfolio[]>([])
  const [pfoOpen, setPfoOpen] = useState(false)
  const [pfoForm, setPfoForm] = useState({ title: '', summary: '', tags: '' })
  const videoRef = useRef<HTMLVideoElement | null>(null)
  const streamRef = useRef<MediaStream | null>(null)

  const load = useCallback(async () => {
    const [p, c, b, i, s, rv, pf] = await Promise.all([
      get<any>('/api/v1/providers/mine').catch(() => ({ items: [] })),
      get<any>('/api/v1/categories').catch(() => ({ items: [] })),
      get<any>('/api/v1/broadcasts?scope=mine').catch(() => ({ items: [] })),
      get<any>('/api/v1/invitations?scope=incoming').catch(() => ({ items: [] })),
      get<any>('/api/v1/sessions').catch(() => ({ items: [] })),
      get<any>('/api/v1/reviews').catch(() => ({ items: [] })),
      get<any>('/api/v1/portfolios/mine').catch(() => ({ items: [] })),
    ])
    const mineAll: Provider[] = p.items || []
    const approved = mineAll.filter((x) => x.review_status === 'approved')
    setAllMine(mineAll)
    setProfiles(approved)
    setCategories(c.items || [])
    // 表单默认类目必须在受控清单内（此前默认 'language' 只是历史数据的展示映射，
    // 已不是可申请的类目）：不在清单里就落到第一项。
    const codes: string[] = (c.items || []).map((x: any) => x.code)
    setApplyForm((prev) => codes.includes(prev.category) || !codes.length ? prev : { ...prev, category: codes[0] })
    setReviews(rv.items || [])
    setProviderId((prev) => prev || (approved[0]?.id || ''))
    const list: Broadcast[] = b.items || []
    setCurrent(list.find((x) => x.state === 'live' || x.state === 'busy') || null)
    setIncoming(i.items || [])
    setSessions(s.items || [])
    setPortfolios(pf.items || [])
  }, [user?.id])

  useEffect(() => {
    load()
    const t = window.setInterval(load, 4000)
    return () => window.clearInterval(t)
  }, [load, tick])

  function releasePreview() {
    streamRef.current?.getTracks().forEach((t) => t.stop())
    streamRef.current = null
    if (videoRef.current) videoRef.current.srcObject = null
    setPreviewOn(false)
  }
  useEffect(() => () => {
    streamRef.current?.getTracks().forEach((t) => t.stop())
  }, [])

  async function togglePreview() {
    if (previewOn) { releasePreview(); return }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ video: true, audio: true })
      streamRef.current = stream
      if (videoRef.current) videoRef.current.srcObject = stream
      setPreviewOn(true)
      toast('本地开播预览已开启', '画面仅本机可见，未向任何人推流')
    } catch {
      toast('无法开启设备', '请检查摄像头/麦克风权限，或使用 HTTPS 安全上下文', 'error')
    }
  }

  async function startBroadcast() {
    if (user?.kyc_status !== 'verified') {
      setKycOpen(true)
      toast('需要实名认证', '主播开播前必须完成成年人与实名校验', 'error')
      return
    }
    if (!providerId) {
      toast('尚无已审核资质', '需管理员审核通过资质档案后才可主动开播', 'error')
      return
    }
    setBusy('open')
    try {
      await post('/api/v1/broadcasts', { provider_id: providerId, title: title.trim(), note: note.trim() })
      toast('开播成功', '已进入可邀请状态，用户端工作台会看到本场次')
      setTitle(''); setNote('')
      reload()
      await load()
    } catch (e) {
      toast('开播失败', (e as Error).message, 'error')
    } finally {
      setBusy('')
    }
  }

  async function closeBroadcast() {
    if (!current) return
    setBusy('close')
    try {
      await post(`/api/v1/broadcasts/${current.id}/close`, {})
      toast('已关播', '用户端不再展示本场次')
      releasePreview()
      reload()
      await load()
    } catch (e) {
      toast('关播失败', (e as Error).message, 'error')
    } finally {
      setBusy('')
    }
  }

  async function submitApply() {
    if (!applyForm.display_name.trim() || !applyForm.credential.trim()) {
      toast('请填写完整', '展示名称与资质证明为必填项', 'error')
      return
    }
    setBusy('apply')
    try {
      await post('/api/v1/providers', applyForm)
      setApplyOpen(false)
      setApplyForm({ display_name: '', category: '', bio: '', credential: '', rate_per_min_fen: 800 })
      // 复位后再对齐一次清单（类目已加载时不会重新走 load）。
      setApplyForm((prev) => categories.some((x: any) => x.code === prev.category) ? prev : { ...prev, category: categories[0]?.code || '' })
      toast('入驻申请已提交', '管理员审核通过后，重新登录即可使用主播端开播能力')
      reload()
      await load()
    } catch (e) {
      toast('提交失败', (e as Error).message, 'error')
    } finally {
      setBusy('')
    }
  }

  async function submitPortfolio() {
    const tags = pfoForm.tags.split(/[,，、\s]+/).map((t) => t.trim()).filter(Boolean)
    if (!pfoForm.title.trim() || !pfoForm.summary.trim()) {
      toast('请填写完整', '案例标题与描述为必填项', 'error')
      return
    }
    setBusy('pfo')
    try {
      await post('/api/v1/portfolios', { provider_id: providerId, title: pfoForm.title.trim(), summary: pfoForm.summary.trim(), tags })
      setPfoOpen(false)
      setPfoForm({ title: '', summary: '', tags: '' })
      toast('案例已提交', '管理员审核通过后将在公开主页展示')
      reload()
      await load()
    } catch (e) {
      toast('提交失败', (e as Error).message, 'error')
    } finally { setBusy('') }
  }

  async function removePortfolio(id: string) {
    setBusy('pfo-' + id)
    try {
      await post(`/api/v1/portfolios/${id}/remove`, {})
      toast('案例已删除', '')
      reload()
      await load()
    } catch (e) {
      toast('删除失败', (e as Error).message, 'error')
    } finally { setBusy('') }
  }

  async function decide(id: string, action: 'accept' | 'reject', reason = '') {
    setBusy(id + action)
    try {
      const d = await post<any>(`/api/v1/invitations/${id}/${action}`, reason ? { reason } : {})
      toast(action === 'accept' ? '已接麦，连线已建立' : '已拒麦并原路退款',
        action === 'accept' ? '媒体房间与全量抽检任务已创建' : '用户费用将原路退回')
      setRejecting(null); setRejectReason('')
      reload()
      await load()
      if (action === 'accept' && d?.session?.id) navigate('/room/' + d.session.id)
    } catch (e) {
      toast('操作失败', (e as Error).message, 'error')
    } finally {
      setBusy('')
    }
  }

  const selected = profiles.find((p) => p.id === providerId)
  const pending = incoming.filter((x) => x.state === 'pending')
  const activeSessions = sessions.filter((x) => x.state === 'active' || x.state === 'created')
  const myProviderIds = new Set(allMine.map((p) => p.id))
  const myReviews = reviews.filter((r) => myProviderIds.has(r.provider_id))
  const avgRating = myReviews.length
    ? (myReviews.reduce((sum, r) => sum + r.rating, 0) / myReviews.length).toFixed(1)
    : '—'

  return (
    <>
      <PageHead title="主播端工作台" desc="主动开播、查看付费邀请、接麦后进入一对一连线"
        action={<>
          <button className="btn" onClick={() => setApkOpen(true)}>APP下载</button>
          <button className="btn" onClick={() => navigate('/bills')}>分账与账单</button>
        </>} />
      <Notice>
        你是<strong>主播端</strong>，本平台仅允许已实名且资质审核通过的主播主动开播。
        开播表示「可接受一对一付费连麦邀请」，<strong>不产生公开推流、不设直播广场</strong>；
        媒体房间只在接麦后创建，并强制进入全量内容抽检。
      </Notice>

      <div className="grid grid-4 mt-16">
        <StatCard label="已审核资质" value={profiles.length} foot="可开播的专业类目" tone="accent" />
        <StatCard label="当前状态" value={current ? (stateName[current.state] || current.state) : '未开播'} foot={current ? fmtTime(current.started_at) + ' 开始' : '尚未开播'} tone={current?.state === 'busy' ? 'amber' : 'blue'} />
        <StatCard label="待处理邀请" value={pending.length} foot="等待你接麦或拒麦" tone="amber" />
        <StatCard label="进行中连线" value={activeSessions.length} foot="含待开始的会话" />
      </div>

      <div className="grid grid-2 mt-24">
        <Card title="开播控制" note="仅主播端可用；用户端调用会被服务端拒绝">
          {profiles.length === 0 ? (
            <Notice tone="warn">当前账号尚无审核通过的资质档案。请在下方「我的资质档案」提交入驻申请，管理员审核通过并重新登录后即可开播。</Notice>
          ) : (
            <>
              <div className="field">
                <label>使用资质档案</label>
                <select value={providerId} onChange={(e) => setProviderId(e.target.value)} disabled={!!current}>
                  {profiles.map((p) => (
                    <option key={p.id} value={p.id}>{p.display_name} · {categoryName[p.category] || p.category} · {fmtFen(p.rate_per_min_fen)}/分钟</option>
                  ))}
                </select>
                <div className="field-hint">单价由资质档案锁定；{selected ? `评分 ${selected.rating.toFixed(1)}，已服务 ${selected.total_sessions} 次` : ''}</div>
              </div>
              <div className="field mt-16">
                <label>本场主题</label>
                <input value={title} onChange={(e) => setTitle(e.target.value)} disabled={!!current} placeholder="例如：商务英语口语一对一纠音" />
              </div>
              <div className="field mt-16">
                <label>补充说明（选填）</label>
                <input value={note} onChange={(e) => setNote(e.target.value)} disabled={!!current} placeholder="可服务范围、需提前准备的材料等" />
              </div>
              <div className="row mt-16">
                {!current ? (
                  <button className="btn btn-primary" onClick={startBroadcast} disabled={busy === 'open'}>
                    {busy === 'open' ? '开播中…' : '● 主动开播（进入可邀请状态）'}
                  </button>
                ) : (
                  <button className="btn btn-danger" onClick={closeBroadcast} disabled={busy === 'close' || current.state === 'busy'}>
                    {current.state === 'busy' ? '连线中，结束后可关播' : '结束开播'}
                  </button>
                )}
              </div>
              {current && (
                <div className="mt-16 notice">
                  <span className="notice-icon">●</span>
                  <div>
                    <strong>{current.title}</strong><br />
                    <Badge text={stateName[current.state] || current.state} tone={stateBadge(current.state)} />
                    <span className="tiny dim"> 场次 {current.id} · 开始于 {fmtTime(current.started_at)}</span>
                  </div>
                </div>
              )}
            </>
          )}
        </Card>

        <Card title="本地开播预览" note="仅本机可见，未推流；接麦后才创建媒体房间">
          <div className="video-stage host-preview-stage">
            {previewOn ? <video ref={videoRef} autoPlay muted playsInline /> : (
              <div className="stage-placeholder">
                <div className="stage-orb">◎</div>
                <div>本地预览未开启</div>
                <div className="tiny mt-8">开启后仅在本机显示，用于检查画面与光线</div>
              </div>
            )}
            <div className="stage-tag row"><Badge text={previewOn ? '本地预览中' : '未采集'} tone={previewOn ? 'badge-ok' : ''} /></div>
          </div>
          <div className="row mt-16">
            <button className="btn" onClick={togglePreview}>{previewOn ? '关闭本地预览' : '开启本地预览'}</button>
            {activeSessions.length > 0 && (
              <button className="btn btn-primary" onClick={() => navigate('/room/' + activeSessions[0].id)}>进入当前连线</button>
            )}
          </div>
          <Notice tone="warn">连麦中是否开启<strong>用户端</strong>摄像头由用户本人决定，主播端不能代其开启。</Notice>
        </Card>
      </div>

      <Card title="收到的付费邀请" note="接麦创建房间与抽检任务；拒麦原路退款" className="mt-24">
        {incoming.length === 0 ? <div className="empty">暂无邀请，开播后用户端即可发起付费连麦</div> : (
          <div className="table-wrap"><table>
            <thead><tr><th>邀请 / 用户</th><th>时长</th><th>金额</th><th>状态</th><th>时间</th><th>操作</th></tr></thead>
            <tbody>{incoming.slice(0, 12).map((x) => (
              <tr key={x.id}>
                <td><div className="mono tiny">{x.id.slice(0, 18)}</div><div className="tiny dim">用户 {x.user_id}</div></td>
                <td>{x.minutes} 分钟</td>
                <td>{fmtFen(x.amount_fen)}</td>
                <td><Badge text={stateName[x.state] || x.state} tone={stateBadge(x.state)} /></td>
                <td className="tiny dim">{fmtTime(x.created_at)}</td>
                <td>
                  {x.state === 'pending' && <div className="row">
                    <button className="btn btn-sm btn-primary" disabled={!!busy} onClick={() => decide(x.id, 'accept')}>接麦</button>
                    <button className="btn btn-sm" disabled={!!busy} onClick={() => { setRejecting(x); setRejectReason('') }}>拒麦</button>
                  </div>}
                  {x.state === 'accepted' && x.session_id && (
                    <button className="btn btn-sm" onClick={() => navigate('/room/' + x.session_id)}>进入连线</button>
                  )}
                  {(x.state === 'rejected' || x.state === 'expired' || x.state === 'cancelled') && <span className="tiny dim">已退款</span>}
                </td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
      </Card>

      <div className="grid grid-2 mt-24">
        <BoardCard providerId={providerId} />
        <SettlementCard />

      <Card title="我的资质档案" note="入驻申请经人工审核通过后才可主动开播"
          action={<button className="btn btn-sm btn-primary" onClick={() => setApplyOpen(true)}>提交入驻申请</button>}>
          {allMine.length === 0 ? <div className="empty">暂无资质档案，点击右上角提交申请</div> : (
            <div className="table-wrap"><table>
              <thead><tr><th>展示名称</th><th>类目</th><th>状态</th><th>单价</th></tr></thead>
              <tbody>{allMine.map((p) => (
                <tr key={p.id}>
                  <td><strong>{p.display_name}</strong><div className="mono tiny dim">{p.id.slice(0, 16)}</div></td>
                  <td>{categoryName[p.category] || p.category}</td>
                  <td><Badge text={stateName[p.review_status] || p.review_status} tone={stateBadge(p.review_status)} /></td>
                  <td>{fmtFen(p.rate_per_min_fen)}/分钟</td>
                </tr>
              ))}</tbody>
            </table></div>
          )}
          <div className="small dim mt-16">
            审核通过后账号会升级为「主播端」，需重新登录换取新令牌。管理员在「资质审核」工作台处理申请。
          </div>
        </Card>

        <Card title="服务评价" note="仅展示管理员审核通过的评价，评分由已通过评价动态计算">
          <div className="row mb-16">
            <StatCard label="已通过评价" value={myReviews.length} foot="累计可见评价" tone="accent" />
            <StatCard label="评价均分" value={avgRating} foot="满分 5 分" tone="blue" />
          </div>
          {myReviews.length === 0 ? <div className="empty tiny">暂无已通过的评价</div> : (
            <div className="review-list">
              {myReviews.slice(0, 5).map((r) => (
                <div className="review-item" key={r.id}>
                  <div className="spread">
                    <span className="stars-mini">{'★'.repeat(r.rating)}{'☆'.repeat(5 - r.rating)}</span>
                    <span className="tiny dim">{fmtTime(r.created_at)}</span>
                  </div>
                  <div className="small mt-8">{r.comment || <span className="dim">（未填写文字评价）</span>}</div>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      <Card title="作品集案例" note="仅文字案例；提交后经管理员审核才对外公开（上限 20 条）"
        className="mt-24"
        action={<button className="btn btn-sm btn-primary" disabled={profiles.length === 0} onClick={() => setPfoOpen(true)}>发布案例</button>}>
        {profiles.length === 0 ? <div className="empty tiny">资质档案审核通过后才能发布案例</div>
          : portfolios.length === 0 ? <div className="empty tiny">暂无案例；公开主页将展示审核通过的案例</div> : (
            <div className="table-wrap"><table>
              <thead><tr><th>案例</th><th>标签</th><th>状态</th><th>时间</th><th /></tr></thead>
              <tbody>{portfolios.slice(0, 10).map((p) => (
                <tr key={p.id}>
                  <td><strong className="small">{p.title}</strong><div className="tiny dim">{p.summary.slice(0, 40)}…</div></td>
                  <td className="tiny">{(p.tags || []).join(' / ') || '—'}</td>
                  <td><Badge text={portfolioStateName[p.state] || p.state} tone={p.state === 'approved' ? 'badge-ok' : p.state === 'rejected' ? 'badge-danger' : 'badge-warn'} /></td>
                  <td className="tiny dim">{fmtTime(p.created_at)}</td>
                  <td><button className="btn btn-sm" disabled={!!busy} onClick={() => void removePortfolio(p.id)}>删除</button></td>
                </tr>
              ))}</tbody>
            </table></div>
          )}
        {portfolios.some((p) => p.state === 'rejected') && (
          <div className="small dim mt-8">未通过原因：{portfolios.find((p) => p.state === 'rejected')?.moderation_reason || '未填写'}</div>
        )}
        <div className="small dim mt-16">案例必须<strong>去标识化</strong>：不得包含姓名、手机号、微信号等可识别信息；案例描述同步进入内容安全前置检查。</div>
      </Card>

      {applyOpen && (
        <Modal title="服务者入驻申请" onClose={() => setApplyOpen(false)}
          footer={<><button className="btn" onClick={() => setApplyOpen(false)}>取消</button>
            <button className="btn btn-primary" disabled={busy === 'apply'} onClick={submitApply}>提交审核</button></>}>
          <div className="field">
            <label>展示名称</label>
            <input value={applyForm.display_name} onChange={(e) => setApplyForm({ ...applyForm, display_name: e.target.value })} placeholder="例如：李昀 · 英语会话" />
          </div>
          <div className="field">
            <label>服务类目</label>
            <select value={applyForm.category} onChange={(e) => setApplyForm({ ...applyForm, category: e.target.value })}>
              {categories.map((c: any) => <option key={c.code} value={c.code}>{c.name}（{c.note}）</option>)}
            </select>
          </div>
          <div className="field">
            <label>资质证明</label>
            <input value={applyForm.credential} onChange={(e) => setApplyForm({ ...applyForm, credential: e.target.value })} placeholder="证书编号 / 执业证明，需可人工核验" />
          </div>
          <div className="field">
            <label>服务简介</label>
            <input value={applyForm.bio} onChange={(e) => setApplyForm({ ...applyForm, bio: e.target.value })} placeholder="可提供的专业服务范围" />
          </div>
          <div className="field">
            <label>每分钟定价（分）</label>
            <input type="number" min={1} max={5000} value={applyForm.rate_per_min_fen}
              onChange={(e) => setApplyForm({ ...applyForm, rate_per_min_fen: Number(e.target.value) })} />
            <div className="field-hint">当前 {fmtFen(applyForm.rate_per_min_fen)} / 分钟，上限 50 元 / 分钟</div>
          </div>
          <Notice tone="warn">仅开放穿搭顾问（外穿服饰）与情感倾听/关系咨询类专业类目；不含外貌/陪伴导向类目，情感类服务为非医疗定位。提交后进入管理员人工审核队列。</Notice>
        </Modal>
      )}

      {pfoOpen && (
        <Modal title="发布作品集案例" onClose={() => setPfoOpen(false)}
          footer={<><button className="btn" onClick={() => setPfoOpen(false)}>取消</button>
            <button className="btn btn-primary" disabled={busy === 'pfo'} onClick={submitPortfolio}>提交审核</button></>}>
          <div className="field">
            <label>案例标题（1~40 字）</label>
            <input value={pfoForm.title} onChange={(e) => setPfoForm({ ...pfoForm, title: e.target.value })}
              placeholder="例如：通勤场景衣橱瘦身方案" />
          </div>
          <div className="field">
            <label>案例描述（1~600 字）</label>
            <textarea rows={5} value={pfoForm.summary} onChange={(e) => setPfoForm({ ...pfoForm, summary: e.target.value })}
              placeholder="描述服务方式与可公开的效果要点；不得包含任何可识别到具体个人的信息" />
          </div>
          <div className="field">
            <label>标签（最多 5 个，逗号分隔）</label>
            <input value={pfoForm.tags} onChange={(e) => setPfoForm({ ...pfoForm, tags: e.target.value })}
              placeholder="通勤, 基础款, 色彩搭配" />
          </div>
          <Notice tone="warn">案例仅支持文字，不包含图片与联系方式；含手机号 / 微信号等可识别信息会被直接拒绝，命中内容安全规则同样不进入审核。</Notice>
        </Modal>
      )}

      {rejecting && (
        <Modal title="拒绝连麦邀请" onClose={() => setRejecting(null)}
          footer={<><button className="btn" onClick={() => setRejecting(null)}>取消</button>
            <button className="btn btn-danger" disabled={!!busy} onClick={() => decide(rejecting.id, 'reject', rejectReason)}>确认拒麦并退款</button></>}>
          <div className="field">
            <label>原因（选填）</label>
            <input value={rejectReason} onChange={(e) => setRejectReason(e.target.value)} placeholder="例如：当前时段已排满" />
          </div>
          <Notice tone="warn">拒麦后本次 {fmtFen(rejecting.amount_fen)} 将原路退回用户，操作会进入审计链。</Notice>
        </Modal>
      )}
      {apkOpen && (
        <Modal title="连线 APP 下载" onClose={() => setApkOpen(false)}
          footer={<><button className="btn" onClick={() => setApkOpen(false)}>关闭</button>
            <button className="btn btn-primary" onClick={() => window.open(APK_DOWNLOAD_URL, '_blank', 'noopener')}>在浏览器打开下载页</button></>}>
          <div style={{ textAlign: 'center' }}>
            <img src="/qr.png" alt="连线 APP 下载二维码" width="220" height="220"
              style={{ display: 'block', margin: '0 auto', borderRadius: 10, background: '#fff' }} />
            <p className="small mt-16"><strong>手机扫码下载 Android 客户端（v1.4.0）</strong></p>
            <p className="tiny dim">仅支持 Android；安装时如提示「未知来源」请允许本次安装。
              微信内打开若无法直接下载，请点右上角菜单「在浏览器中打开」。</p>
          </div>
        </Modal>
      )}
      <KycModal open={kycOpen} onClose={() => setKycOpen(false)} onDone={(u) => setUser(u)} optional />
    </>
  )
}

/**
 * 收入与连线榜（v3.23）。
 *
 * 口径上刻意做了两件事：
 * ① 只给**供给方**看：用户端调用 `/api/v1/coins/leaderboard` 直接 403 ——
 *    排行榜对消费者就是攀比诱导，这是本项目的既定红线；
 * ② 「连线人数」按用户去重，不是订单数。一个人回头 10 次说明服务好，
 *    不该和「10 个不同的人来试过」被算成同一个数。
 */
function BoardCard({ providerId }: { providerId: string }) {
  const { tick } = useApp()
  const [b, setB] = useState<any>(null)
  const [names, setNames] = useState<Record<string, string>>({})

  useEffect(() => {
    const q = `/api/v1/coins/leaderboard?days=30${providerId ? '&provider_id=' + providerId : ''}`
    get<any>(q).then(setB).catch(() => {})
    // 榜单只回 provider_id，显示名用公开服务者目录补齐（不在资金服务里做跨服务 JOIN）。
    get<any>('/api/v1/providers').then((r) => {
      const m: Record<string, string> = {}
      for (const p of r.items || []) m[p.id] = p.display_name || p.user_id
      setNames(m)
    }).catch(() => {})
  }, [tick, providerId])

  if (!b) return null
  const me = b.me || {}
  const rows: any[] = b.rows || []
  const label = (id: string) => names[id] || id.slice(0, 14)

  return (
    <Card title="收入与连线榜（近 30 天）" className="mt-24"
      note="按已结算的一对一连线订单聚合；连线人数按用户去重 —— 榜单只对主播端与管理端开放"
      action={<Badge text={`共 ${b.total_providers || 0} 位主播有成交`} tone="badge-info" />}>
      <div className="grid grid-4">
        <StatCard label="被连线人数" value={me.connected_users ?? 0}
          foot={`${me.sessions ?? 0} 次连线`} tone="blue" />
        <StatCard label="累计消费金币" value={fmtCoins(me.coins_consumed ?? 0)}
          foot={`折合 ${fmtFen(me.gmv_fen ?? 0)}`} tone="accent" />
        <StatCard label="我的分成收入" value={fmtFen(me.income_fen ?? 0)}
          foot="按 80% 对公分账（人民币结算）" tone="amber" />
        <StatCard label="榜单位置" value={me.rank ? `第 ${me.rank} 名` : '—'}
          foot={me.rank ? `共 ${b.total_providers} 位` : '还没有成交记录'} />
      </div>

      {rows.length === 0 ? (
        <div className="empty">近 30 天还没有已结算的连线</div>
      ) : (
        <div className="table-wrap mt-16"><table>
          <thead><tr><th>名次</th><th>主播</th><th>连线人数</th><th>连线次数</th><th>累计金币</th></tr></thead>
          <tbody>{rows.map((r) => (
            <tr key={r.provider_id} className={r.provider_id === providerId ? 'row-watch' : ''}>
              <td className="mono">{r.rank}</td>
              <td><strong>{label(r.provider_id)}</strong>{r.provider_id === providerId && <Badge text="我" tone="badge-ok" />}</td>
              <td>{r.connected_users}</td>
              <td className="dim">{r.sessions}</td>
              <td>{fmtCoins(r.coins_consumed)}</td>
            </tr>
          ))}</tbody>
        </table></div>
      )}
      <div className="tiny dim mt-16">{b.note}</div>
    </Card>
  )
}

/**
 * 对公结算单（v3.24）——「主播提现」的合规替代。
 *
 * 平台不给主播开可提现余额：收入在持牌机构侧按分账直接进对公账户，
 * 平台内只提供**对账单**与**开票申请**。这样沉淀资金不落在平台账上，
 * 也不会出现「平台代收代付 → 二清」的问题。
 * 页面上必须写明「没有提现按钮」以及为什么没有。
 */
function SettlementCard() {
  const { toast, tick } = useApp()
  const [d, setD] = useState<any>(null)
  const [openPeriod, setOpenPeriod] = useState('')
  const [title, setTitle] = useState('')
  const [taxNo, setTaxNo] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    get<any>('/api/v1/provider/settlements').then(setD).catch(() => setD({ items: [] }))
  }, [tick])

  async function submitInvoice() {
    if (!title.trim() || !taxNo.trim()) { toast('请填写开票抬头与税号', '仅支持对公开票', 'error'); return }
    setBusy(true)
    try {
      const r = await post<any>(`/api/v1/provider/settlements/${openPeriod}/invoice`, { title, tax_no: taxNo })
      toast(r.created ? '开票申请已提交' : '该周期已申请过开票', `${openPeriod} · ${fmtFen(r.invoice.amount_fen)}`)
      setOpenPeriod(''); setTitle(''); setTaxNo('')
      setD(await get<any>('/api/v1/provider/settlements'))
    } catch (e) {
      toast('开票申请失败', (e as Error).message, 'error')
    } finally {
      setBusy(false)
    }
  }

  const items: any[] = d?.items || []
  return (
    <Card title="对公结算单" note="平台对公分账：收入经持牌机构进入对公账户，平台内没有可提现余额"
      action={<Badge text={d?.no_withdraw ? '无提现入口' : '—'} tone="badge-info" />}>
      {items.length === 0 ? (
        <div className="empty">还没有已结算的服务收入</div>
      ) : (
        <div>
          {items.map((x) => (
            <div className="settlement-row" key={x.period}>
              <div>
                <div><strong>{x.period}</strong> <span className="tiny dim">· {x.sessions} 笔</span></div>
                <div className="tiny dim">流水 {fmtFen(x.gross_fen)} · 平台服务费 {fmtFen(x.platform_fee_fen)}</div>
                {(x.invoices || []).length > 0 && (
                  <div className="tiny dim">已申请开票：{(x.invoices || [])[0].state} · {fmtFen((x.invoices || [])[0].amount_fen)}</div>
                )}
              </div>
              <div style={{ textAlign: 'right' }}>
                <div style={{ color: 'var(--accent)', fontWeight: 600 }}>{fmtFen(x.payout_fen)}</div>
                <button className="btn btn-sm mt-8" onClick={() => setOpenPeriod(x.period)}>申请开票</button>
              </div>
            </div>
          ))}
        </div>
      )}
      <div className="tiny dim mt-16">
        为什么没有「提现」：主播一旦能在平台内把收入提成现金，平台就成了支付通道，
        沉淀资金立刻构成资金池并带出代收代付与二清问题。因此收入按 80% 分账直达对公账户，
        平台只提供对账单与开票；<strong>变更收款账户需走资质审核工单，不接受个人账户</strong>。
      </div>

      {openPeriod && (
        <Modal title={`开票申请 · ${openPeriod}`} onClose={() => setOpenPeriod('')}
          footer={<><button className="btn" onClick={() => setOpenPeriod('')}>取消</button>
            <button className="btn btn-primary" disabled={busy} onClick={submitInvoice}>提交申请</button></>}>
          <div className="notice"><span className="notice-icon">✓</span>
            <div>开票金额以结算单为准（由服务端计算，不接受手工填写），仅支持对公开票。</div></div>
          <div className="field mt-16"><label>开票抬头</label>
            <input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="例如：某某文化工作室" /></div>
          <div className="field mt-16"><label>纳税人识别号</label>
            <input value={taxNo} onChange={(e) => setTaxNo(e.target.value)} placeholder="统一社会信用代码" /></div>
        </Modal>
      )}
    </Card>
  )
}
