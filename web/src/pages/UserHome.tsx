import { useCallback, useEffect, useState } from 'react'
import { get, post, fmtFen, fmtTime, categoryName, stateName, stateBadge } from '../api/client'
import type { Broadcast, Invitation, Session } from '../api/client'
import { useApp } from '../context'
import { PageHead, Notice, Badge, Card, StatCard } from '../components/ui'
import InviteModal from '../components/InviteModal'
import KycModal from '../components/KycModal'
import RetryInviteModal from '../components/RetryInviteModal'

/** 用户端工作台：浏览已开播主播 → 付费邀请 → 等待主播接麦 → 进入连线。 */
export default function UserHome() {
  const { user, setUser, navigate, toast, reload, tick } = useApp()
  const [broadcasts, setBroadcasts] = useState<Broadcast[]>([])
  const [invitations, setInvitations] = useState<Invitation[]>([])
  const [sessions, setSessions] = useState<Session[]>([])
  const [target, setTarget] = useState<Broadcast | null>(null)
  const [kycOpen, setKycOpen] = useState(false)
  const [retryTarget, setRetryTarget] = useState<Invitation | null>(null)
  const [busy, setBusy] = useState('')

  const load = useCallback(async () => {
    const [b, i, s] = await Promise.all([
      get<any>('/api/v1/broadcasts').catch(() => ({ items: [] })),
      get<any>('/api/v1/invitations?scope=mine').catch(() => ({ items: [] })),
      get<any>('/api/v1/sessions').catch(() => ({ items: [] })),
    ])
    setBroadcasts(b.items || [])
    setInvitations(i.items || [])
    setSessions(s.items || [])
  }, [])

  useEffect(() => {
    load()
    const t = window.setInterval(load, 4000) // 主播接麦后自动刷新，无需手动等待
    return () => window.clearInterval(t)
  }, [load, tick])

  function beginInvite(b: Broadcast) {
    if (user?.kyc_status !== 'verified') {
      setKycOpen(true)
      toast('需要实名认证', '完成成年人校验后才可付费邀请连麦', 'error')
      return
    }
    setTarget(b)
  }

  async function cancelInvite(id: string) {
    setBusy(id)
    try {
      await post(`/api/v1/invitations/${id}/cancel`, {})
      toast('邀请已撤回', '费用将原路退回原支付渠道')
      reload()
      await load()
    } catch (e) {
      toast('撤回失败', (e as Error).message, 'error')
    } finally {
      setBusy('')
    }
  }

  const pending = invitations.filter((x) => x.state === 'pending').length
  const activeSessions = sessions.filter((x) => x.state === 'active' || x.state === 'created')

  return (
    <>
      <PageHead title="用户端工作台" desc="只有服务者（主播端）可以开播；这里向已开播的顾问发起付费连麦邀请"
        action={<button className="btn" onClick={() => navigate('/discover')}>浏览资质目录</button>} />
      <Notice>
        你是<strong>用户端</strong>。本端不具备开播能力，服务端已按角色隔离（用户调用开播接口会返回 403）。
        你可以向已开播主播付费邀请连麦；连麦建立后，是否开启本地摄像头完全由你决定，默认不采集。
      </Notice>

      <div className="grid grid-4 mt-16">
        <StatCard label="可邀请主播" value={broadcasts.length} foot="当前开播中" tone="accent" />
        <StatCard label="待处理邀请" value={pending} foot="等待主播接麦" tone="amber" />
        <StatCard label="进行中连线" value={activeSessions.length} foot="进入房间继续服务" tone="blue" />
        <StatCard label="累计连线" value={sessions.length} foot="含已结束与已终止" />
      </div>

      <div className="section-head mt-24">
        <div><h3 className="section-title">正在开播 · 可付费邀请连麦</h3><div className="section-sub">仅一对一服务，不提供公开直播广场</div></div>
        <button className="btn btn-sm" onClick={() => { reload(); load() }}>刷新</button>
      </div>
      <div className="broadcast-grid mt-16">
        {broadcasts.map((b) => (
          <div className="broadcast-card" key={b.id}>
            <div className="spread">
              <div className="row">
                <div className="avatar avatar-live">{b.display_name ? b.display_name.slice(0, 1) : '主'}</div>
                <div>
                  <div className="provider-name">{b.display_name || '主播'}</div>
                  <div className="tiny dim">{categoryName[b.category] || b.category} · 资质已核验</div>
                </div>
              </div>
              <Badge text="● 开播中" tone="badge-ok" />
            </div>
            <div className="broadcast-title">{b.title}</div>
            <div className="provider-bio">{b.note || '接受一对一付费连麦邀请，接麦后建立媒体房间。'}</div>
            <div className="row mb-16">
              <Badge text={'评分 ' + Number(b.provider_rating || 0).toFixed(1)} tone="badge-purple" />
              <span className="tiny dim">已服务 {b.provider_sessions || 0} 次</span>
            </div>
            <div className="spread">
              <div className="price">{fmtFen(b.rate_per_min_fen)} <small>/ 分钟</small></div>
              <button className="btn btn-primary btn-sm" onClick={() => beginInvite(b)}>付费邀请连麦</button>
            </div>
          </div>
        ))}
        {broadcasts.length === 0 && <div className="empty">当前暂无主播开播，主播端开播后会自动出现在这里</div>}
      </div>

      <div className="grid grid-2 mt-24">
        <Card title="我的付费邀请" note="主播接麦 / 拒麦状态自动刷新">
          {invitations.length === 0 ? <div className="empty">暂无邀请记录</div> : (
            <div className="table-wrap"><table>
              <thead><tr><th>场次</th><th>时长 / 金额</th><th>状态</th><th>时间</th><th /></tr></thead>
              <tbody>{invitations.slice(0, 8).map((x) => (
                <tr key={x.id}>
                  <td><div className="mono tiny">{x.broadcast_id.slice(0, 16)}</div></td>
                  <td>{x.minutes} 分钟 / {fmtFen(x.amount_fen)}</td>
                  <td>
                    <Badge
                      text={x.pay_state === 'retrying' ? stateName.retrying
                        : x.pay_state === 'failed' ? stateName.failed
                          : (stateName[x.state] || x.state)}
                      tone={stateBadge(x.pay_state || x.state)}
                    />
                  </td>
                  <td className="tiny dim">{fmtTime(x.created_at)}</td>
                  <td>
                    {x.state === 'pending' && x.pay_state !== 'retrying' && (
                      <button className="btn btn-sm" disabled={busy === x.id} onClick={() => cancelInvite(x.id)}>撤回退款</button>
                    )}
                    {x.state === 'accepted' && x.session_id && (
                      <button className="btn btn-sm btn-primary" onClick={() => navigate('/room/' + x.session_id)}>进入连线</button>
                    )}
                    {x.pay_state === 'failed' && x.pay_with === 'preauth' && !x.retried_at && (
                      <button className="btn btn-sm btn-primary" onClick={() => setRetryTarget(x)}>重试支付</button>
                    )}
                    {x.pay_state === 'failed' && x.retried_at && <span className="tiny dim">已重试</span>}
                    {(x.state === 'rejected' || x.state === 'expired' || x.state === 'cancelled')
                      && x.pay_state !== 'failed' && <span className="tiny dim">已原路退款</span>}
                  </td>
                </tr>
              ))}</tbody>
            </table></div>
          )}
        </Card>

        <Card title="用户端能力边界" note="角色由网关与领域服务双重校验">
          <div className="cap-list">
            <div className="cap-row ok"><span>✓</span><div><strong>浏览已开播主播</strong><div className="tiny dim">仅展示可邀请的一对一场次</div></div></div>
            <div className="cap-row ok"><span>✓</span><div><strong>付费邀请主播连麦</strong><div className="tiny dim">人民币直付，拒麦 / 超时原路退款</div></div></div>
            <div className="cap-row ok"><span>✓</span><div><strong>连麦后自选本地摄像头</strong><div className="tiny dim">摄像头 + 麦克风 / 仅麦克风 / 保持关闭</div></div></div>
            <div className="cap-row no"><span>✕</span><div><strong>主动开播</strong><div className="tiny dim">用户端无入口，服务端强制 403</div></div></div>
            <div className="cap-row no"><span>✕</span><div><strong>替主播接麦 / 关播</strong><div className="tiny dim">仅主播端可操作</div></div></div>
          </div>
        </Card>
      </div>

      <Card title="最近连线" note="会话由内容安全与结算链路共同驱动" className="mt-24">
        {sessions.length === 0 ? <div className="empty">暂无连线记录</div> : (
          <div className="table-wrap"><table>
            <thead><tr><th>会话 ID</th><th>状态</th><th>摄像头选择</th><th>预算</th><th>创建时间</th><th /></tr></thead>
            <tbody>{sessions.slice(0, 6).map((s) => (
              <tr key={s.id}>
                <td className="mono">{s.id.slice(0, 18)}</td>
                <td><Badge text={stateName[s.state] || s.state} tone={stateBadge(s.state)} /></td>
                <td className="tiny">{s.user_camera_opt_in === 'unset' ? '未选择' : s.user_camera_opt_in}</td>
                <td>{fmtFen(s.amount_fen)}</td>
                <td>{fmtTime(s.created_at)}</td>
                <td><button className="btn btn-sm" onClick={() => navigate('/room/' + s.id)}>查看</button></td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
      </Card>

      {target && <InviteModal broadcast={target} onClose={() => setTarget(null)} />}
      {retryTarget && <RetryInviteModal invitation={retryTarget} onClose={() => setRetryTarget(null)} />}
      <KycModal open={kycOpen} onClose={() => setKycOpen(false)} onDone={(u) => setUser(u)} optional />
    </>
  )
}
