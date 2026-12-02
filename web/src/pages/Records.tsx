import { useEffect, useState } from 'react'
import { get, fmtFen, fmtTime } from '../api/client'
import type { ServiceRecord } from '../api/client'
import { useApp } from '../context'
import { PageHead, Notice, Card, Badge, Empty, Modal, StatCard } from '../components/ui'

/**
 * 服务回顾（v3.24）。
 *
 * 这一屏替代的是「可回放的私密录屏」：录屏一旦存在就有泄漏、二次传播与敲诈的可能，
 * 所以永久不做。但用户真正需要的东西其实不是视频，而是——
 *   我买过什么、什么时候、多久、花了多少（对账与维权要用）；
 *   服务者当时给的小结与后续建议（服务的价值在这里）；
 *   我自己填的情绪自评（能看到变化）。
 * 因此这里只有元数据与文字，页面上明确写「不录制、不可回放」。
 */
export default function Records() {
  const { toast } = useApp()
  const [list, setList] = useState<any>(null)
  const [detail, setDetail] = useState<any>(null)
  const [openId, setOpenId] = useState('')

  useEffect(() => {
    get<any>('/api/v1/me/service-records')
      .then(setList)
      .catch((e) => toast('服务回顾加载失败', (e as Error).message, 'error'))
  }, [])

  async function openRecap(id: string) {
    setOpenId(id)
    setDetail(null)
    try {
      setDetail(await get<any>(`/api/v1/sessions/${id}/recap`))
    } catch (e) {
      toast('回顾加载失败', (e as Error).message, 'error')
    }
  }

  if (!list) return <Card title=""><Empty text="正在加载服务回顾…" /></Card>
  const items: ServiceRecord[] = list.items || []
  const sm = list.summary || {}

  return (
    <>
      <PageHead title="服务回顾" desc="你的每一次服务记录：时间、时长、金额与当时的小结；平台不录制、不提供回放" />

      <Notice>
        平台<strong>不录制、不存储可回放的一对一音视频</strong>，本页只有元数据与文字小结。
        违规证据仅保留 sha256 摘要、仅在处置时由管理员按审计流程查看，任何角色都无法回放服务过程。
      </Notice>

      <div className="grid grid-3 mt-16">
        <StatCard label="服务次数" value={String(sm.sessions || 0)} foot="本人参与的一对一会话" tone="blue" />
        <StatCard label="累计时长" value={`${sm.billed_minutes || 0} 分钟`} foot="按实际计费分钟" tone="accent" />
        <StatCard label="累计金额" value={fmtFen(sm.amount_fen || 0)} foot="已结算订单" tone="amber" />
      </div>

      <Card title="服务记录" className="mt-16"
        note="只显示本人参与的会话；点击「查看回顾」看小结与情绪自评"
        action={<Badge text={`${items.length} 条`} tone="badge-info" />}>
        {items.length === 0 ? <Empty text="还没有服务记录：去服务大厅看看" /> : (
          <div className="table-wrap"><table>
            <thead><tr><th>时间</th><th>身份</th><th>服务者</th><th>时长</th><th>金额</th><th>状态</th><th>小结</th><th></th></tr></thead>
            <tbody>{items.map((r) => (
              <tr key={r.session_id}>
                <td className="tiny dim">{fmtTime(r.started_at || r.ended_at)}</td>
                <td>{r.role === 'provider' ? <Badge text="我提供服务" tone="badge-purple" /> : <Badge text="我购买服务" tone="badge-info" />}</td>
                <td className="tiny">{r.provider_id}</td>
                <td>{r.billed_minutes || r.planned_minutes} 分钟</td>
                <td>{fmtFen(r.amount_fen)}</td>
                <td className="tiny dim">{r.state}</td>
                <td>{r.summary_available ? '已填写' : <span className="dim">—</span>}</td>
                <td><button className="btn btn-sm" onClick={() => openRecap(r.session_id)}>查看回顾</button></td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
      </Card>

      <Card title="为什么没有回放" className="mt-16">
        <div className="small muted" style={{ lineHeight: 2 }}>
          · 一对一会话涉及用户隐私与可能的敏感画面，<strong>录屏库存本身就是最大风险</strong>：
          泄漏、二次传播、被用于敲诈，任何一条都会造成不可逆伤害。<br />
          · 因此平台选择「不录」，而不是「录了再加密」：没有数据就没有泄漏面。<br />
          · 若你与小节内容有关的争议需要举证，可走举报/申诉工单，由平台按流程核对会话元数据、
          消息审计与处置记录（不涉及音视频回放）。<br />
          · 你的服务小结与情绪自评可随时在账户中心导出（JSON），属于你的个人数据。
        </div>
      </Card>

      {openId && (
        <Modal title="服务回顾详情" onClose={() => { setOpenId(''); setDetail(null) }}
          footer={<button className="btn" onClick={() => { setOpenId(''); setDetail(null) }}>关闭</button>}>
          {!detail ? <Empty text="加载中…" /> : (
            <>
              <div className="notice">
                <span className="notice-icon">✓</span>
                <div>
                  <strong>{detail.record?.billed_minutes || 0} 分钟</strong> · {fmtFen(detail.record?.amount_fen || 0)} ·
                  {' '}录制状态：<strong>未录制</strong> · 回放：<strong>不提供</strong>
                  {detail.terminated && <div className="tiny" style={{ color: 'var(--red)' }}>该会话曾被安全策略中断</div>}
                </div>
              </div>

              <div className="mt-16">
                <div className="section-label">服务者小结</div>
                {(detail.summaries || []).length === 0
                  ? <div className="small dim">该会话没有可展示的小结（未填写或未通过审核）</div>
                  : (detail.summaries || []).map((s: any, i: number) => (
                    <div key={i} className="recap-block">
                      <div className="small">{s.content}</div>
                      {s.follow_up && <div className="tiny dim mt-8">后续建议：{s.follow_up}</div>}
                      <div className="tiny dim mt-8">{fmtTime(s.updated_at)}</div>
                    </div>
                  ))}
              </div>

              <div className="mt-16">
                <div className="section-label">我的情绪自评</div>
                {(detail.moods || []).length === 0
                  ? <div className="small dim">没有填写情绪自评</div>
                  : <div className="mood-row">{(detail.moods || []).map((m: any, i: number) => (
                    <div key={i} className="mood-chip">
                      <span className="tiny dim">{m.phase === 'pre' ? '服务前' : '服务后'}</span>
                      <strong>心情 {m.mood}/5</strong>
                      <span className="tiny dim">压力 {m.stress}/5</span>
                    </div>
                  ))}</div>}
              </div>

              <div className="mt-16">
                <div className="section-label">会前资料（仅标题）</div>
                {(detail.materials || []).length === 0
                  ? <div className="small dim">没有提交资料</div>
                  : <div className="tag-list">{(detail.materials || []).map((m: any, i: number) => (
                    <span key={i} className="tag">{m.title}</span>
                  ))}</div>}
              </div>

              <div className="tiny dim mt-16">{detail.evidence}</div>
            </>
          )}
        </Modal>
      )}
    </>
  )
}
