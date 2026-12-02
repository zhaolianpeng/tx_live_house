import { useCallback, useEffect, useState } from 'react'
import { get, post, fmtTime, stateName, stateBadge, appealStateName } from '../api/client'
import type { SafetyCase, Session, Appeal } from '../api/client'
import { useApp } from '../context'
import { PageHead, Notice, Badge, Card, Modal, Empty } from '../components/ui'

const reportCategories = ['涉黄低俗', '赌博引流', '暴恐内容', '违法涉政', '辱骂攻击', '隐私泄露', '未成年人出镜', '诈骗诱导', '其他违规']

/** 举报进度与申诉：处置必须可申诉，且复核结论由管理员人工给出。 */
export default function Tickets() {
  const { user, toast, reload, tick } = useApp()
  const isAdmin = user?.role === 'admin'
  const [cases, setCases] = useState<SafetyCase[]>([])
  const [sessions, setSessions] = useState<Session[]>([])
  const [appeals, setAppeals] = useState<Appeal[]>([])
  const [busy, setBusy] = useState('')
  const [appealTarget, setAppealTarget] = useState<Session | null>(null)
  const [reason, setReason] = useState('')
  const [reportOpen, setReportOpen] = useState(false)
  const [report, setReport] = useState({ session_id: '', category: '辱骂攻击', detail: '' })
  const [decisionTarget, setDecisionTarget] = useState<Appeal | null>(null)
  const [reviewNote, setReviewNote] = useState('')
  // v3.48 证据调阅：三道闸门（管理员身份 / 指定工单 / 调阅理由），理由随审计入链。
  const [evCase, setEvCase] = useState<SafetyCase | null>(null)
  const [evReason, setEvReason] = useState('')
  const [evidence, setEvidence] = useState<any[] | null>(null)

  async function fetchEvidence() {
    if (!evCase) return
    if (evReason.trim().length < 8) {
      toast('请填写调阅理由', '至少 8 个字，说明调阅依据；理由将随审计入链', 'error')
      return
    }
    setBusy('evidence')
    try {
      const out = await get<any>(`/api/v1/safety/evidence?case_id=${evCase.id}&reason=${encodeURIComponent(evReason.trim())}`)
      setEvidence(out.items || [])
      toast('调阅已留痕', `本次调阅理由与 ${ (out.items || []).length } 条证据清单已写入审计链`)
    } catch (e) { toast('调阅失败', (e as Error).message, 'error') }
    finally { setBusy('') }
  }

  const load = useCallback(async () => {
    const [c, s, a] = await Promise.all([
      get<any>('/api/v1/safety/cases' + (isAdmin ? '' : '?scope=mine')).catch(() => ({ items: [] })),
      get<any>('/api/v1/sessions').catch(() => ({ items: [] })),
      get<any>('/api/v1/appeals' + (isAdmin ? '?scope=all' : '')).catch(() => ({ items: [] })),
    ])
    setCases(c.items || [])
    setSessions(s.items || [])
    setAppeals(a.items || [])
  }, [isAdmin])

  useEffect(() => { load() }, [load, tick])

  async function submitAppeal() {
    if (!appealTarget || reason.trim().length < 5) {
      toast('请填写申诉理由', '至少 5 个字，便于人工复核', 'error')
      return
    }
    setBusy('appeal')
    try {
      await post('/api/v1/appeals', { session_id: appealTarget.id, reason: reason.trim() })
      toast('申诉已受理', '管理员复核后会通过站内信告知结论')
      setAppealTarget(null); setReason('')
      reload(); await load()
    } catch (e) { toast('提交失败', (e as Error).message, 'error') }
    finally { setBusy('') }
  }

  async function submitReport() {
    if (!report.session_id) { toast('请选择会话', '', 'error'); return }
    setBusy('report')
    try {
      await post('/api/v1/safety/cases', report)
      toast('举报已提交', '工单进入人工审核队列')
      setReportOpen(false); setReport({ session_id: '', category: '辱骂攻击', detail: '' })
      reload(); await load()
    } catch (e) { toast('提交失败', (e as Error).message, 'error') }
    finally { setBusy('') }
  }

  async function decide(decision: string) {
    if (!decisionTarget) return
    setBusy('decide')
    try {
      const out = await post<any>(`/api/v1/appeals/${decisionTarget.id}/decision`, { decision, note: reviewNote.trim() })
      if (out?.second_review_required) {
        // v3.47 双人复核：第一人的撤销意见只登记不生效，等第二名不同管理员确认。
        toast('已登记你的撤销意见', '撤销原处置需要第二名不同管理员确认后才会生效')
      } else {
        toast('复核已提交', '结论已写入审计链并通知申诉人')
      }
      setDecisionTarget(null); setReviewNote('')
      reload(); await load()
    } catch (e) { toast('复核失败', (e as Error).message, 'error') }
    finally { setBusy('') }
  }

  const appealable = sessions.filter((s) => s.state === 'terminated' || s.state === 'ended')
  const pending = appeals.filter((a) => a.state === 'pending')

  return (
    <>
      <PageHead title="举报与申诉" desc="查看举报处置进度，对会话处置结果发起申诉，管理员人工复核"
        action={<button className="btn btn-sm btn-primary" onClick={() => setReportOpen(true)}>提交举报</button>} />
      <Notice>
        平台默认全量内容抽检，命中违规会立即断流并留证；任何处置结果都可以由会话参与者发起<strong>申诉</strong>，
        由管理员人工复核后给出维持、撤销或不予受理的结论。复核动作写入不可篡改的审计链，并通过站内信通知申诉人。
      </Notice>

      {isAdmin && (
        <Card title={`待复核申诉 ${pending.length} 条`} className="mt-16" note="仅管理员可给出复核结论">
          {pending.length === 0 ? <Empty text="暂无待复核申诉" /> : (
            <div className="table-wrap"><table>
              <thead><tr><th>申诉</th><th>会话</th><th>申诉人</th><th>理由</th><th>时限</th><th>状态</th><th /></tr></thead>
              <tbody>{pending.map((a) => {
                const overdue = a.sla_due_at && new Date(a.sla_due_at) < new Date()
                return (
                <tr key={a.id}>
                  <td className="mono tiny">{a.id.slice(0, 18)}</td>
                  <td className="mono tiny">{a.session_id.slice(0, 18)}</td>
                  <td className="mono tiny">{a.user_id.slice(0, 16)}</td>
                  <td className="tiny">{a.reason}</td>
                  <td className={'tiny ' + (overdue ? '' : 'dim')}
                    style={overdue ? { color: '#b45309' } : undefined}>
                    {a.sla_due_at ? fmtTime(a.sla_due_at) + (overdue ? ' · 已超时' : ' 前') : '—'}
                  </td>
                  <td className="tiny">
                    {a.first_reviewer
                      ? <span style={{ color: '#b45309' }}>待第二确认（{a.first_reviewer.slice(0, 12)} 已提交撤销）</span>
                      : a.alerted_at ? <span style={{ color: '#b45309' }}>已告警</span> : '—'}
                  </td>
                  <td><button className="btn btn-sm btn-primary" onClick={() => { setDecisionTarget(a); setReviewNote('') }}>复核</button></td>
                </tr>
                )
              })}</tbody>
            </table></div>
          )}
        </Card>
      )}

      <div className="grid grid-2 mt-16">
        <Card title={isAdmin ? '全部举报工单' : '我的举报'} note="显示提交类别与人工审核结论">
          {cases.length === 0 ? <Empty text="暂无举报工单" /> : (
            <div className="table-wrap"><table>
              <thead><tr><th>工单</th><th>类别</th><th>来源</th><th>处置</th><th>时间</th>{isAdmin && <th>证据</th>}</tr></thead>
              <tbody>{cases.slice(0, 12).map((c) => (
                <tr key={c.id}>
                  <td className="mono tiny">{c.id.slice(0, 16)}</td>
                  <td>{c.category}</td>
                  <td>{c.source === 'report' ? '用户举报' : c.source === 'machine' ? '机审' : c.source}</td>
                  <td><Badge text={stateName[c.decision] || c.decision} tone={stateBadge(c.decision)} /></td>
                  <td className="tiny dim">{fmtTime(c.created_at)}</td>
                  {isAdmin && <td><button className="btn btn-sm" onClick={() => { setEvCase(c); setEvReason(''); setEvidence(null) }}>调阅</button></td>}
                </tr>
              ))}</tbody>
            </table></div>
          )}
        </Card>

        <Card title="我的申诉" note="复核结论会同步到站内信">
          {appeals.length === 0 ? <Empty text="暂无申诉记录" /> : (
            <div className="review-list">
              {appeals.map((a) => (
                <div className="review-item" key={a.id}>
                  <div className="spread">
                    <span className="small">会话 {a.session_id.slice(0, 18)}</span>
                    <Badge text={appealStateName[a.state] || a.state}
                      tone={a.state === 'overturned' ? 'badge-ok' : a.state === 'upheld' ? 'badge-danger' : 'badge-warn'} />
                  </div>
                  <div className="small mt-8">{a.reason}</div>
                  {a.state === 'pending' && a.first_reviewer &&
                    <div className="tiny mt-8" style={{ color: '#b45309' }}>撤销类结论需两名不同管理员确认，当前已有 1 名管理员提交撤销</div>}
                  {a.state === 'pending' && a.sla_due_at &&
                    <div className="tiny dim mt-8">承诺复核时限：{fmtTime(a.sla_due_at)}；超时未复核平台会向管理员告警</div>}
                  {a.review_note && <div className="tiny dim mt-8">复核意见：{a.review_note}</div>}
                  <div className="tiny dim mt-8">{fmtTime(a.created_at)}</div>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      {!isAdmin && (
        <Card title="可申诉的会话" className="mt-16" note="被强制断流或已结束的会话，参与者均可发起一次申诉">
          {appealable.length === 0 ? <Empty text="暂无可申诉的会话" /> : (
            <div className="table-wrap"><table>
              <thead><tr><th>会话</th><th>状态</th><th>原因</th><th>时间</th><th /></tr></thead>
              <tbody>{appealable.slice(0, 12).map((s) => (
                <tr key={s.id}>
                  <td className="mono tiny">{s.id.slice(0, 18)}</td>
                  <td><Badge text={stateName[s.state] || s.state} tone={stateBadge(s.state)} /></td>
                  <td className="tiny dim">{s.terminate_reason || '正常结束'}</td>
                  <td className="tiny dim">{fmtTime(s.created_at)}</td>
                  <td><button className="btn btn-sm" onClick={() => { setAppealTarget(s); setReason('') }}>发起申诉</button></td>
                </tr>
              ))}</tbody>
            </table></div>
          )}
        </Card>
      )}

      {appealTarget && (
        <Modal title="发起申诉" onClose={() => setAppealTarget(null)}
          footer={<><button className="btn" onClick={() => setAppealTarget(null)}>取消</button>
            <button className="btn btn-primary" disabled={busy === 'appeal'} onClick={submitAppeal}>提交申诉</button></>}>
          <div className="small muted">会话 <span className="mono">{appealTarget.id.slice(0, 24)}</span>，当前状态：{stateName[appealTarget.state]}</div>
          <div className="field mt-16"><label>申诉理由（5~500 字）</label>
            <textarea rows={4} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="请说明你认为处置不当的具体理由，便于人工复核" />
          </div>
          <Notice tone="warn">申诉由管理员人工复核，不会自动撤销处置；同一会话同时只允许一条待复核申诉。</Notice>
        </Modal>
      )}

      {evCase && (
        <Modal title="证据调阅" onClose={() => { setEvCase(null); setEvidence(null) }}>
          <div className="small muted" style={{ lineHeight: 2 }}>
            <div>工单：<span className="mono">{evCase.id}</span>（{evCase.category}）</div>
            <div className="tiny">调阅受三道闸门约束：管理员身份 · 仅该工单 · 必须说明理由；理由与本次调阅会写入审计链（谁、何时、为何、看了几条）。</div>
          </div>
          <div className="field mt-16">
            <label>调阅理由（≥ 8 字，随审计入链）</label>
            <input value={evReason} onChange={(e) => setEvReason(e.target.value)}
              placeholder="例如：复核该工单申诉，需核对举报内容与机审凭据" />
          </div>
          <div className="spread mt-16">
            <button className="btn btn-primary" disabled={busy === 'evidence'} onClick={fetchEvidence}>
              {busy === 'evidence' ? '调阅中…' : '调阅证据'}
            </button>
          </div>
          {evidence && (
            <div className="review-list mt-16">
              {evidence.length === 0 ? <Empty text="该工单暂无证据记录" /> : evidence.map((e) => (
                <div className="review-item small" key={e.id}>
                  <div className="spread"><span className="mono tiny">{e.id}</span>
                    <span className="tiny dim">{fmtTime(e.created_at)}</span></div>
                  <div className="tiny mono mt-8">sha256: {String(e.sha256).slice(0, 32)}…</div>
                  <div className="tiny mono dim mt-8">{e.object_key} · 保留至 {fmtTime(e.retention_until)}</div>
                </div>
              ))}
            </div>
          )}
        </Modal>
      )}

      {decisionTarget && (
        <Modal title="申诉复核" onClose={() => setDecisionTarget(null)}
          footer={<><button className="btn" onClick={() => setDecisionTarget(null)}>取消</button>
            <button className="btn" disabled={!!busy} onClick={() => decide('dismiss')}>不予受理</button>
            <button className="btn btn-danger" disabled={!!busy} onClick={() => decide('uphold')}>维持原处置</button>
            <button className="btn btn-primary" disabled={!!busy} onClick={() => decide('overturn')}>撤销原处置</button></>}>
          <div className="small muted" style={{ lineHeight: 2 }}>
            <div>会话：<span className="mono">{decisionTarget.session_id.slice(0, 24)}</span></div>
            {decisionTarget.first_reviewer && (
              <div style={{ color: '#b45309' }}>已有管理员 {decisionTarget.first_reviewer.slice(0, 12)} 提交撤销意见：
                {decisionTarget.first_note ? `「${decisionTarget.first_note}」` : '（无补充说明）'}——
                你的结论将直接生效：同意撤销则申诉通过，维持/不予受理则拒绝撤销。</div>
            )}
            <div>申诉理由：{decisionTarget.reason}</div>
          </div>
          <div className="field mt-16"><label>复核意见（写入审计链并通知申诉人）</label>
            <textarea rows={3} value={reviewNote} onChange={(e) => setReviewNote(e.target.value)} placeholder="记录复核依据" />
          </div>
          <Notice tone="warn">复核结论不可重复修改；所有结论均写入 append-only 审计链。</Notice>
        </Modal>
      )}

      {reportOpen && (
        <Modal title="提交举报" onClose={() => setReportOpen(false)}
          footer={<><button className="btn" onClick={() => setReportOpen(false)}>取消</button>
            <button className="btn btn-primary" disabled={busy === 'report'} onClick={submitReport}>提交举报</button></>}>
          <div className="field"><label>目标会话</label>
            <select value={report.session_id} onChange={(e) => setReport({ ...report, session_id: e.target.value })}>
              <option value="">请选择会话</option>
              {sessions.map((s) => <option key={s.id} value={s.id}>{s.id.slice(0, 22)} · {stateName[s.state] || s.state}</option>)}
            </select>
          </div>
          <div className="field"><label>违规类别</label>
            <select value={report.category} onChange={(e) => setReport({ ...report, category: e.target.value })}>
              {reportCategories.map((c) => <option key={c}>{c}</option>)}
            </select>
          </div>
          <div className="field"><label>情况说明</label>
            <textarea rows={3} value={report.detail} onChange={(e) => setReport({ ...report, detail: e.target.value })} placeholder="请描述具体情况" />
          </div>
        </Modal>
      )}
    </>
  )
}
