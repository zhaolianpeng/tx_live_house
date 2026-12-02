import { useCallback, useEffect, useRef, useState } from 'react'
import {
  get, post, categoryName, fmtTime, bookingStateName, slotStateName, wardrobeCategoryName, idemKeyFor,
  cancelReasonName,
} from '../api/client'
import type { Availability, Booking, Provider, Broadcast, WardrobeEntry } from '../api/client'
import { useApp } from '../context'
import { PageHead, Notice, Badge, Card, Modal, Empty } from '../components/ui'
import InviteModal from '../components/InviteModal'

function tomorrow(): string {
  const d = new Date(Date.now() + 24 * 3600 * 1000)
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
}

function bookingBadge(s: string): string {
  if (s === 'confirmed' || s === 'completed') return 'badge-ok'
  if (s === 'rejected' || s === 'provider_cancelled') return 'badge-danger'
  if (s === 'reschedule_proposed') return 'badge-info'
  if (s === 'cancelled' || s === 'expired') return 'badge-warn'
  return 'badge-info'
}

/** 预约日程：主播发布可服务时段，用户预约，主播确认/拒绝，约定时段再走付费连麦。 */
export default function Schedule() {
  const { user, toast, reload, navigate, tick } = useApp()
  const isProvider = user?.role === 'provider'
  const isAdmin = user?.role === 'admin'
  const [profiles, setProfiles] = useState<Provider[]>([])
  const [providers, setProviders] = useState<Provider[]>([])
  const [slots, setSlots] = useState<Availability[]>([])
  const [bookings, setBookings] = useState<Booking[]>([])
  const [liveByProvider, setLiveByProvider] = useState<Record<string, Broadcast>>({})
  const [form, setForm] = useState({ provider_id: '', date: tomorrow(), start_time: '19:00', end_time: '20:00' })
  const [busy, setBusy] = useState('')
  // v3.1 幂等键：请求体不变时复用同一个键，参数变化才换新键。
  const bookingIdem = useRef({ sig: '', key: '' })
  const [bookingTarget, setBookingTarget] = useState<Availability | null>(null)
  const [note, setNote] = useState('')
  // 预约上下文（v2.2）：衣橱快照 / 状态快照
  const [wrItems, setWrItems] = useState<WardrobeEntry[]>([])
  const [wrDraft, setWrDraft] = useState({ category: 'top', color: '', fit: '', note: '' })
  const [moodOn, setMoodOn] = useState(false)
  const [mood, setMood] = useState({ mood: 3, stress: 3, note: '' })
  const [ctxView, setCtxView] = useState<Booking | null>(null)
  const [inviteTarget, setInviteTarget] = useState<Broadcast | null>(null)
  // v3.20：服务者侧取消 —— 必须选原因（枚举），说明可选
  const [cancelTarget, setCancelTarget] = useState<Booking | null>(null)
  const [cancelForm, setCancelForm] = useState({ reason: 'schedule_conflict', note: '' })
  // v3.21：改期提议 —— 服务者选自己的空时段，用户决定接受还是保留原时间
  const [rescheduleTarget, setRescheduleTarget] = useState<Booking | null>(null)
  const [rescheduleForm, setRescheduleForm] = useState({ slot_id: '', note: '' })

  const load = useCallback(async () => {
    const slotScope = isProvider ? 'mine' : isAdmin ? 'all' : 'open'
    const bookingScope = isProvider ? 'incoming' : isAdmin ? 'all' : 'mine'
    const [p, s, b, pl, bl] = await Promise.all([
      get<any>('/api/v1/providers/mine').catch(() => ({ items: [] })),
      get<any>('/api/v1/availabilities?scope=' + slotScope).catch(() => ({ items: [] })),
      get<any>('/api/v1/bookings?scope=' + bookingScope).catch(() => ({ items: [] })),
      get<any>('/api/v1/providers').catch(() => ({ items: [] })),
      get<any>('/api/v1/broadcasts').catch(() => ({ items: [] })),
    ])
    const mineAll: Provider[] = p.items || []
    setProfiles(mineAll.filter((x) => x.review_status === 'approved'))
    setProviders(pl.items || [])
    setSlots(s.items || [])
    setBookings(b.items || [])
    const map: Record<string, Broadcast> = {}
    for (const br of (bl.items || []) as Broadcast[]) map[br.provider_id] = br
    setLiveByProvider(map)
    setForm((f) => ({ ...f, provider_id: f.provider_id || (mineAll.find((x) => x.review_status === 'approved')?.id || '') }))
  }, [isProvider, isAdmin])

  useEffect(() => {
    load()
    const t = window.setInterval(load, 8000)
    return () => window.clearInterval(t)
  }, [load, tick])

  const providerName = (id: string) => providers.find((p) => p.id === id)?.display_name || id.slice(0, 16)

  async function createSlot() {
    if (!form.provider_id) { toast('请选择资质档案', '仅审核通过的主播可发布时段', 'error'); return }
    setBusy('slot')
    try {
      await post('/api/v1/availabilities', form)
      toast('时段已发布', '用户端可在服务预约页看到该时间窗')
      reload(); await load()
    } catch (e) { toast('发布失败', (e as Error).message, 'error') }
    finally { setBusy('') }
  }

  async function action(path: string, label: string, key = path) {
    setBusy(key)
    try {
      await post(path, {})
      toast(label + '成功', '')
      reload(); await load()
    } catch (e) { toast(label + '失败', (e as Error).message, 'error') }
    finally { setBusy('') }
  }

  async function submitCancel() {
    if (!cancelTarget) return
    const reason = cancelForm.reason
    setBusy('cancel')
    try {
      const res = await post<any>(`/api/v1/bookings/${cancelTarget.id}/provider-cancel`, {
        reason, note: cancelForm.note.trim(),
      })
      const recent = res?.recent_cancels
      toast('已取消该预约',
        recent ? `已通知用户；近 30 天你已取消 ${recent} 次${res.alerted_admin ? '，平台运营会与你联系' : ''}` : '已通知用户并释放时段',
        'ok')
      setCancelTarget(null); setCancelForm({ reason: 'schedule_conflict', note: '' })
      reload(); await load()
    } catch (e) { toast('取消失败', (e as Error).message, 'error') }
    finally { setBusy('') }
  }

  async function submitReschedule() {
    if (!rescheduleTarget) return
    if (!rescheduleForm.slot_id) { toast('请选择新时段', '只能改到你自己的可服务时段', 'error'); return }
    setBusy('reschedule')
    try {
      await post(`/api/v1/bookings/${rescheduleTarget.id}/reschedule`, {
        new_slot_id: rescheduleForm.slot_id, note: rescheduleForm.note.trim(),
      })
      toast('已发出改期提议', '用户接受后生效；未处理则 24 小时后自动失效，原预约继续有效')
      setRescheduleTarget(null); setRescheduleForm({ slot_id: '', note: '' })
      reload(); await load()
    } catch (e) { toast('提议失败', (e as Error).message, 'error') }
    finally { setBusy('') }
  }

  async function submitBooking() {
    if (!bookingTarget) return
    const target = providers.find((p) => p.id === bookingTarget.provider_id)
    const payload: any = { slot_id: bookingTarget.id, note: note.trim() }
    if (target?.category === 'styling' && wrItems.length > 0) {
      payload.wardrobe_snapshot = wrItems
    }
    if ((target?.category === 'emotion' || target?.category === 'relation') && moodOn) {
      payload.mood_snapshot = { mood: mood.mood, stress: mood.stress, note: mood.note.trim() }
    }
    setBusy('booking')
    try {
      // v3.1 幂等键：同一份请求体（含衣橱/状态快照）重试时复用同一个键，
      // 服务端回放首次结果，避免「超时重试」变成二次占位。
      bookingIdem.current = idemKeyFor(JSON.stringify(payload), bookingIdem.current)
      await post('/api/v1/bookings', payload, { 'Idempotency-Key': bookingIdem.current.key })
      toast('预约申请已发出', '主播确认后生效；预约阶段不收取任何费用')
      setBookingTarget(null); setNote('')
      setWrItems([]); setWrDraft({ category: 'top', color: '', fit: '', note: '' })
      setMoodOn(false); setMood({ mood: 3, stress: 3, note: '' })
      reload(); await load()
    } catch (e) { toast('预约失败', (e as Error).message, 'error') }
    finally { setBusy('') }
  }

  function addWrItem() {
    if (!wrDraft.color.trim()) { toast('请填写颜色', '每件衣物需填写颜色', 'error'); return }
    if (wrItems.length >= 10) { toast('最多 10 件', '完整衣橱请在会话开始前提交档案', 'error'); return }
    setWrItems([...wrItems, {
      category: wrDraft.category, color: wrDraft.color.trim(),
      fit: wrDraft.fit.trim(), note: wrDraft.note.trim(),
    }])
    setWrDraft({ ...wrDraft, color: '', fit: '', note: '' })
  }

  return (
    <>
      <PageHead title="预约日程" desc="主播发布可服务时段，用户预约未来时段，主播确认后在约定时间进入付费连麦"
        action={<button className="btn btn-sm" onClick={load}>刷新</button>} />
      <Notice>
        <strong>预约只是时间占位，不预收任何费用、不冻结金额、不产生资金池。</strong>
        实际付费仍发生在「主播主动开播 → 用户付费邀请 → 主播接麦」链路，并受实名、风控与消费上限保护。
        主播拒绝、用户撤回或时段过期后，时间窗会自动释放。
      </Notice>

      {isProvider && (
        <div className="grid grid-2 mt-16">
          <Card title="发布可服务时段" note="单个时间窗 15~120 分钟，仅可发布未来 30 天内且至少 10 分钟之后的时段">
            {profiles.length === 0 ? (
              <Notice tone="warn">当前账号尚无审核通过的资质档案，请先到主播端工作台提交入驻申请。</Notice>
            ) : (
              <>
                <div className="field"><label>使用资质档案</label>
                  <select value={form.provider_id} onChange={(e) => setForm({ ...form, provider_id: e.target.value })}>
                    {profiles.map((p) => <option key={p.id} value={p.id}>{p.display_name} · {categoryName[p.category] || p.category}</option>)}
                  </select>
                </div>
                <div className="field"><label>日期</label>
                  <input type="date" value={form.date} onChange={(e) => setForm({ ...form, date: e.target.value })} />
                </div>
                <div className="grid grid-2">
                  <div className="field"><label>开始时间</label>
                    <input type="time" value={form.start_time} onChange={(e) => setForm({ ...form, start_time: e.target.value })} />
                  </div>
                  <div className="field"><label>结束时间</label>
                    <input type="time" value={form.end_time} onChange={(e) => setForm({ ...form, end_time: e.target.value })} />
                  </div>
                </div>
                <button className="btn btn-primary btn-block" disabled={busy === 'slot'} onClick={createSlot}>发布时段</button>
              </>
            )}
          </Card>
          <Card title="时段占用说明" note="预约链路与资金链路完全解耦">
            <div className="cap-list">
              <div className="cap-row ok"><span>①</span><div>发布时段：仅声明可服务时间，不推流、不建房间</div></div>
              <div className="cap-row ok"><span>②</span><div>用户预约：占用该时间窗，状态为「待主播确认」</div></div>
              <div className="cap-row ok"><span>③</span><div>主播确认 / 拒绝：拒绝或撤回自动释放时间窗</div></div>
              <div className="cap-row ok"><span>④</span><div>约定时段到点，仍由用户主动发起付费邀请连麦</div></div>
              <div className="cap-row no"><span>✕</span><div>预约不产生订单、定金、余额或任何可兑换权益</div></div>
            </div>
          </Card>
        </div>
      )}

      <Card title={isProvider ? '我发布的时段' : isAdmin ? '全部可服务时段' : '可预约时段'}
        className="mt-16" note={isProvider ? '已有预约的时段需先处理预约才能下架' : '仅展示未来仍可预约的时间窗'}>
        {slots.length === 0 ? <Empty text={isProvider ? '尚未发布可服务时段' : '暂无可预约时段'} /> : (
          <div className="table-wrap"><table>
            <thead><tr><th>日期</th><th>时间</th><th>服务者</th><th>状态</th><th>发布/占用</th><th /></tr></thead>
            <tbody>{slots.slice(0, 20).map((s) => (
              <tr key={s.id}>
                <td>{s.date}</td>
                <td className="mono">{s.start_time} — {s.end_time}</td>
                <td>{providerName(s.provider_id)}</td>
                <td><Badge text={slotStateName[s.state] || s.state} tone={s.state === 'open' ? 'badge-ok' : s.state === 'closed' ? '' : 'badge-warn'} /></td>
                <td className="tiny dim mono">{s.booking_id ? s.booking_id.slice(0, 18) : fmtTime(s.created_at)}</td>
                <td>
                  {isProvider && s.state === 'open' && (
                    <button className="btn btn-sm" disabled={!!busy}
                      onClick={() => action(`/api/v1/availabilities/${s.id}/close`, '下架', s.id)}>下架</button>
                  )}
                  {!isProvider && !isAdmin && s.state === 'open' && (
                    <button className="btn btn-primary btn-sm" onClick={() => { setBookingTarget(s); setNote('') }}>预约</button>
                  )}
                </td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
      </Card>

      <Card title={isProvider ? '收到的预约' : isAdmin ? '全部预约' : '我的预约'} className="mt-16"
        note="预约状态变更均写入审计链；确认后用户可在约定时段发起付费连麦">
        {bookings.length === 0 ? <Empty text="暂无预约记录" /> : (
          <div className="table-wrap"><table>
            <thead><tr><th>预约</th><th>日期时段</th><th>{isProvider ? '预约用户' : '服务者'}</th><th>时长</th><th>说明</th><th>状态</th><th>操作</th></tr></thead>
            <tbody>{bookings.slice(0, 20).map((b) => {
              const live = liveByProvider[b.provider_id]
              return (
                <tr key={b.id}>
                  <td className="mono tiny">{b.id.slice(0, 18)}<div className="tiny dim">{fmtTime(b.created_at)}</div></td>
                  <td>{b.date}<div className="mono tiny dim">{b.start_time} — {b.end_time}</div>
                    {b.status === 'reschedule_proposed' && b.proposed_date && (
                      <div className="tiny" style={{ color: 'var(--info, #185FA5)' }}>
                        提议改到 {b.proposed_date} {b.proposed_start_time} — {b.proposed_end_time}
                      </div>
                    )}
                  </td>
                  <td className="tiny">{isProvider ? b.user_id.slice(0, 16) : providerName(b.provider_id)}</td>
                  <td>{b.minutes} 分钟</td>
                  <td className="tiny dim">{b.note || '—'}</td>
                  <td>
                    <Badge text={bookingStateName[b.status] || b.status} tone={bookingBadge(b.status)} />
                    {b.status === 'provider_cancelled' && b.cancel_reason && (
                      <div className="tiny dim">
                        {cancelReasonName[b.cancel_reason] || b.cancel_reason}
                        {typeof b.lead_minutes === 'number' && b.lead_minutes >= 0
                          ? ` · 提前 ${b.lead_minutes >= 60 ? Math.floor(b.lead_minutes / 60) + ' 小时' : b.lead_minutes + ' 分钟'}` : ''}
                      </div>
                    )}
                  </td>
                  <td><div className="row">
                    {((b.wardrobe_snapshot || []).length > 0 || b.mood_snapshot) && (
                      <button className="btn btn-sm btn-ghost" onClick={() => setCtxView(b)}>上下文</button>
                    )}
                    {isProvider && b.status === 'requested' && <>
                      <button className="btn btn-sm btn-primary" disabled={!!busy}
                        onClick={() => action(`/api/v1/bookings/${b.id}/confirm`, '确认', b.id)}>确认</button>
                      <button className="btn btn-sm" disabled={!!busy}
                        onClick={() => action(`/api/v1/bookings/${b.id}/reject`, '拒绝', b.id)}>拒绝</button>
                    </>}
                    {(isProvider && (b.status === 'confirmed' || b.status === 'requested' || b.status === 'reschedule_proposed')) && (
                      <button className="btn btn-sm btn-ghost" disabled={!!busy}
                        onClick={() => {
                          setRescheduleTarget(b)
                          setRescheduleForm({ slot_id: b.proposed_slot_id || '', note: '' })
                        }}>换个时间</button>
                    )}
                    {isProvider && b.status === 'confirmed' && (
                      <>
                        <button className="btn btn-sm" disabled={!!busy}
                          onClick={() => action(`/api/v1/bookings/${b.id}/complete`, '标记完成', b.id)}>标记完成</button>
                        <button className="btn btn-sm btn-ghost" disabled={!!busy}
                          onClick={() => { setCancelTarget(b); setCancelForm({ reason: 'schedule_conflict', note: '' }) }}>
                          临时有事</button>
                      </>
                    )}
                    {isProvider && b.status === 'reschedule_proposed' && (
                      <button className="btn btn-sm btn-ghost" disabled={!!busy}
                        onClick={() => { setCancelTarget(b); setCancelForm({ reason: 'schedule_conflict', note: '' }) }}>
                        改为取消</button>
                    )}
                    {!isProvider && !isAdmin && b.status === 'reschedule_proposed' && (
                      <>
                        <button className="btn btn-sm btn-primary" disabled={!!busy}
                          onClick={() => action(`/api/v1/bookings/${b.id}/reschedule/accept`, '接受改期', b.id)}>接受改期</button>
                        <button className="btn btn-sm" disabled={!!busy}
                          onClick={() => action(`/api/v1/bookings/${b.id}/reschedule/decline`, '拒绝改期', b.id)}>保留原时间</button>
                      </>
                    )}
                    {!isProvider && !isAdmin && (b.status === 'requested' || b.status === 'confirmed') && (
                      <button className="btn btn-sm" disabled={!!busy}
                        onClick={() => action(`/api/v1/bookings/${b.id}/cancel`, '撤回', b.id)}>撤回</button>
                    )}
                    {!isProvider && !isAdmin && b.status === 'confirmed' && (
                      live
                        ? <button className="btn btn-sm btn-primary" onClick={() => setInviteTarget(live)}>付费邀请连麦</button>
                        : <button className="btn btn-sm" disabled={!!busy}
                            onClick={() => action(`/api/v1/bookings/${b.id}/remind`, '提醒', b.id)}>提醒主播开播</button>
                    )}
                    {!isProvider && !isAdmin && !live && (
                      <button className="btn btn-sm btn-ghost" onClick={() => navigate('/discover')}>去服务大厅</button>
                    )}
                  </div></td>
                </tr>
              )
            })}</tbody>
          </table></div>
        )}
      </Card>

      {bookingTarget && (() => {
        const target = providers.find((p) => p.id === bookingTarget.provider_id)
        const isStyling = target?.category === 'styling'
        const isEmotion = target?.category === 'emotion' || target?.category === 'relation'
        return (
          <Modal title="预约该时段" onClose={() => setBookingTarget(null)}
            footer={<><button className="btn" onClick={() => setBookingTarget(null)}>取消</button>
              <button className="btn btn-primary" disabled={busy === 'booking'} onClick={submitBooking}>提交预约</button></>}>
            <div className="small muted" style={{ lineHeight: 2 }}>
              <div>服务者：<strong>{providerName(bookingTarget.provider_id)}</strong></div>
              <div>日期：{bookingTarget.date}</div>
              <div>时间：{bookingTarget.start_time} — {bookingTarget.end_time}</div>
            </div>
            <div className="field mt-16"><label>希望聊的内容（选填，200 字以内）</label>
              <textarea rows={3} value={note} onChange={(e) => setNote(e.target.value)} placeholder="例如：想重点练习商务会议开场表达" />
            </div>

            {isStyling && (
              <div className="field mt-16">
                <label>衣橱快照（选填，最多 10 件 · 仅外穿服饰）</label>
                <div className="small dim mb-8">随单附带的现有衣物清单，顾问确认预约前可见，便于提前准备搭配建议。</div>
                {wrItems.length > 0 && (
                  <div className="snapshot-list mb-8">
                    {wrItems.map((it, i) => (
                      <div className="snapshot-item" key={i}>
                        <span className="snapshot-cat">{wardrobeCategoryName[it.category] || it.category}</span>
                        <span>{it.color}{it.fit ? ' · ' + it.fit : ''}{it.note ? ' · ' + it.note : ''}</span>
                        <button className="btn btn-sm btn-ghost" onClick={() => setWrItems(wrItems.filter((_, j) => j !== i))}>移除</button>
                      </div>
                    ))}
                  </div>
                )}
                <div className="row">
                  <select value={wrDraft.category} onChange={(e) => setWrDraft({ ...wrDraft, category: e.target.value })}>
                    {Object.entries(wardrobeCategoryName).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
                  </select>
                  <input style={{ flex: 1 }} value={wrDraft.color} placeholder="颜色（必填）"
                    onChange={(e) => setWrDraft({ ...wrDraft, color: e.target.value })} />
                  <button className="btn btn-sm" onClick={addWrItem}>添加</button>
                </div>
                <div className="row mt-8">
                  <input style={{ flex: 1 }} value={wrDraft.fit} placeholder="版型/尺码（选填）"
                    onChange={(e) => setWrDraft({ ...wrDraft, fit: e.target.value })} />
                  <input style={{ flex: 1 }} value={wrDraft.note} placeholder="备注（选填）"
                    onChange={(e) => setWrDraft({ ...wrDraft, note: e.target.value })} />
                </div>
              </div>
            )}

            {isEmotion && (
              <div className="field mt-16">
                <label className="row">
                  <input type="checkbox" checked={moodOn} onChange={(e) => setMoodOn(e.target.checked)} />
                  <span>附带当下状态快照（选填）</span>
                </label>
                {moodOn && (
                  <>
                    <div className="small dim mb-8">仅供服务者确认预约前了解你的来意与状态；情感类服务为非医疗定位。如你正处于危机状态，请直接拨打 12356 援助热线。</div>
                    <div className="grid grid-2">
                      <div className="field"><label>此刻情绪（1 低落 ~ 5 平和）：{mood.mood}</label>
                        <input type="range" min={1} max={5} value={mood.mood} onChange={(e) => setMood({ ...mood, mood: Number(e.target.value) })} />
                      </div>
                      <div className="field"><label>此刻压力（1 轻松 ~ 5 很大）：{mood.stress}</label>
                        <input type="range" min={1} max={5} value={mood.stress} onChange={(e) => setMood({ ...mood, stress: Number(e.target.value) })} />
                      </div>
                    </div>
                    <input value={mood.note} placeholder="一句话说明来意（选填，60 字以内）"
                      onChange={(e) => setMood({ ...mood, note: e.target.value })} />
                  </>
                )}
              </div>
            )}

            <Notice>提交后状态为「待主播确认」。预约不收费，主播确认后你仍需在约定时段主动发起付费连麦。</Notice>
          </Modal>
        )
      })()}

      {rescheduleTarget && (
        <Modal title="把这场预约改到别的时间" onClose={() => setRescheduleTarget(null)}
          footer={<><button className="btn" onClick={() => setRescheduleTarget(null)}>取消</button>
            <button className="btn btn-primary" disabled={busy === 'reschedule'} onClick={submitReschedule}>发出改期提议</button></>}>
          <div className="small muted" style={{ lineHeight: 2 }}>
            <div>原时段：{rescheduleTarget.date} {rescheduleTarget.start_time} — {rescheduleTarget.end_time}</div>
            <div>用户：<span className="mono tiny">{rescheduleTarget.user_id.slice(0, 16)}</span></div>
          </div>
          <div className="field mt-16"><label>改到哪个时段（你已发布且未被预约的时段）</label>
            <select value={rescheduleForm.slot_id}
              onChange={(e) => setRescheduleForm({ ...rescheduleForm, slot_id: e.target.value })}>
              <option value="">请选择</option>
              {slots.filter((sl) => sl.state === 'open' && sl.id !== rescheduleTarget.slot_id).map((sl) => (
                <option key={sl.id} value={sl.id}>{sl.date} {sl.start_time} — {sl.end_time}</option>
              ))}
            </select>
            {slots.filter((sl) => sl.state === 'open' && sl.id !== rescheduleTarget.slot_id).length === 0 && (
              <div className="small dim mt-8">暂时没有空闲时段。请先在「我的可服务时段」发布新的时间窗，再回来提议改期。</div>
            )}
          </div>
          <div className="field mt-16"><label>说明（选填，200 字以内）</label>
            <textarea rows={3} maxLength={200} value={rescheduleForm.note}
              onChange={(e) => setRescheduleForm({ ...rescheduleForm, note: e.target.value })}
              placeholder="例如：明天临时出差，改到后天同一时段方便吗？" />
          </div>
          <Notice>
            改期需要用户同意：提议期间<strong>原时段继续为你保留</strong>，用户拒绝则原预约不变。
            若 24 小时内未处理，提议自动失效，原预约仍然有效。费用与服务内容不因改期而变化。
          </Notice>
        </Modal>
      )}

      {cancelTarget && (
        <Modal title="临时有事，取消这场预约" onClose={() => setCancelTarget(null)}
          footer={<><button className="btn" onClick={() => setCancelTarget(null)}>再想想</button>
            <button className="btn btn-primary" disabled={busy === 'cancel'} onClick={submitCancel}>确认取消</button></>}>
          <div className="small muted" style={{ lineHeight: 2 }}>
            <div>时段：{cancelTarget.date} {cancelTarget.start_time} — {cancelTarget.end_time}</div>
            <div>用户：<span className="mono tiny">{cancelTarget.user_id.slice(0, 16)}</span></div>
          </div>
          <div className="field mt-16"><label>取消原因（必选）</label>
            <select value={cancelForm.reason} onChange={(e) => setCancelForm({ ...cancelForm, reason: e.target.value })}>
              {Object.entries(cancelReasonName).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
            </select>
            <div className="small dim mt-8">原因会原样告知用户。预约环节不涉及任何费用，取消后时段立即释放。</div>
          </div>
          <div className="field mt-16"><label>补充说明（选填，200 字以内）</label>
            <textarea rows={3} maxLength={200} value={cancelForm.note}
              onChange={(e) => setCancelForm({ ...cancelForm, note: e.target.value })}
              placeholder="例如：突发高烧需要就医，已在站内信与用户说明可改约" />
          </div>
          <Notice tone="warn">
            取消会写入审计链并计入服务者责任记录：近 30 天累计 3 次会通知平台运营。
            请优先考虑与用户协商改约，而不是临场取消。
          </Notice>
        </Modal>
      )}

      {ctxView && (
        <Modal title="预约上下文" onClose={() => setCtxView(null)}>
          <div className="small muted" style={{ lineHeight: 2 }}>
            <div>预约编号：<span className="mono">{ctxView.id.slice(0, 18)}</span></div>
            <div>时段：{ctxView.date} {ctxView.start_time} — {ctxView.end_time}</div>
            {ctxView.note && <div>说明：{ctxView.note}</div>}
          </div>
          {(ctxView.wardrobe_snapshot || []).length > 0 && (
            <div className="field mt-16"><label>衣橱快照（{ctxView.wardrobe_snapshot!.length} 件 · 仅外穿服饰）</label>
              <div className="snapshot-list">
                {ctxView.wardrobe_snapshot!.map((it, i) => (
                  <div className="snapshot-item" key={i}>
                    <span className="snapshot-cat">{wardrobeCategoryName[it.category] || it.category}</span>
                    <span>{it.color}{it.fit ? ' · ' + it.fit : ''}{it.note ? ' · ' + it.note : ''}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
          {ctxView.mood_snapshot && (
            <div className="field mt-16"><label>状态快照</label>
              <div className="small" style={{ lineHeight: 2 }}>
                <div>情绪：{ctxView.mood_snapshot.mood} / 5 · 压力：{ctxView.mood_snapshot.stress} / 5</div>
                {ctxView.mood_snapshot.note && <div className="dim">备注：{ctxView.mood_snapshot.note}</div>}
              </div>
              <Notice tone="warn">仅用于服务准备；非医疗定位。如用户流露自伤等危机信号，请按平台危机干预流程处理并推送 12356。</Notice>
            </div>
          )}
        </Modal>
      )}
      {inviteTarget && <InviteModal broadcast={inviteTarget} onClose={() => setInviteTarget(null)} />}
    </>
  )
}
