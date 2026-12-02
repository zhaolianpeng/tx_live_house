import { useEffect, useState } from 'react'
import { get, post, fmtTime } from '../api/client'
import { Badge, Card, Empty, Modal, Notice } from './ui'

export interface SessionMaterial {
  id: string
  session_id: string
  from_user_id: string
  title: string
  body: string
  state: 'approved' | 'blocked'
  moderation_reason: string
  created_at: string
}

export interface SessionSummary {
  id: string
  session_id: string
  author_id: string
  content: string
  follow_up: string
  state: 'approved' | 'blocked'
  moderation_reason: string
  created_at: string
  updated_at: string
}

interface Policy {
  version: string
  text: string
  content_hash: string
  no_recording: boolean
}

export default function SessionDocs({
  sessionId, isProvider, isUser, sessionState, consented, onSigned, consentOpen, setConsentOpen,
}: {
  sessionId: string
  isProvider: boolean
  isUser: boolean
  sessionState: string
  consented: boolean
  onSigned: () => void
  consentOpen: boolean
  setConsentOpen: (open: boolean) => void
}) {
  const [policy, setPolicy] = useState<Policy | null>(null)
  const [agreed, setAgreed] = useState(false)
  const [signing, setSigning] = useState(false)
  const [materials, setMaterials] = useState<SessionMaterial[]>([])
  const [summary, setSummary] = useState<SessionSummary | null>(null)
  const [matTitle, setMatTitle] = useState('')
  const [matBody, setMatBody] = useState('')
  const [sumContent, setSumContent] = useState('')
  const [sumFollow, setSumFollow] = useState('')
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState('')

  async function loadDocs() {
    try {
      const m = await get<any>(`/api/v1/sessions/${sessionId}/materials`)
      setMaterials(m.items || [])
    } catch { /* ignore */ }
    try {
      const s = await get<any>(`/api/v1/sessions/${sessionId}/summary`)
      setSummary(s.found ? s.summary as SessionSummary : null)
      if (s.found && s.summary) {
        setSumContent(s.summary.content || '')
        setSumFollow(s.summary.follow_up || '')
      }
    } catch { /* ignore */ }
  }

  useEffect(() => {
    get<Policy>('/api/v1/consents/policy').then(setPolicy).catch(() => {})
    void loadDocs()
  }, [sessionId])

  async function sign() {
    setSigning(true)
    try {
      await post(`/api/v1/sessions/${sessionId}/consent`, {
        version: policy?.version || '', agreed: true,
      })
      onSigned()
      setConsentOpen(false)
      setAgreed(false)
      setMsg('知情同意书已签署，可开始连线或接听呼叫')
    } catch (e) {
      setMsg('签署失败：' + (e as Error).message)
    } finally {
      setSigning(false)
    }
  }

  async function addMaterial() {
    if (!matTitle.trim() || !matBody.trim()) return
    setBusy(true)
    try {
      const d = await post<any>(`/api/v1/sessions/${sessionId}/materials`, {
        title: matTitle.trim(), body: matBody.trim(),
      })
      setMatTitle(''); setMatBody('')
      setMsg(d.blocked ? '课前资料命中内容安全规则，未投递给对端' : '课前资料已同步给会话双方')
      await loadDocs()
    } catch (e) {
      setMsg('提交失败：' + (e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  async function saveSummary() {
    setBusy(true)
    try {
      const d = await post<any>(`/api/v1/sessions/${sessionId}/summary`, {
        content: sumContent.trim(), follow_up: sumFollow.trim(),
      })
      setMsg(d.blocked ? '小结命中内容安全规则，未投递给对端' : '服务小结已保存')
      await loadDocs()
    } catch (e) {
      setMsg('保存失败：' + (e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const canSign = isUser && sessionState === 'created' && !consented
  const canSummarize = isProvider && (sessionState === 'ended' || sessionState === 'terminated')

  return (
    <Card title="知情同意 · 课前资料 · 服务小结" className="mt-16"
      note="连线前必须由用户本人签署同意书；资料与小结仅保存文本，均过内容安全规则，平台不录制私密视频">

      {msg && <div className="tiny dim mt-8">{msg}</div>}

      <div className="doc-section">
        <div className="row">
          <strong className="small">知情同意书</strong>
          <Badge text={consented ? '已签署' : '待签署'} tone={consented ? 'badge-ok' : 'badge-warn'} />
          {policy && <span className="tiny dim mono">{policy.version} · {policy.content_hash.slice(0, 12)}…</span>}
          {canSign && <button className="btn btn-primary btn-sm" onClick={() => setConsentOpen(true)}>阅读并签署</button>}
          {!canSign && !consented && <button className="btn btn-sm" onClick={() => setConsentOpen(true)}>查看条款</button>}
        </div>
        <div className="tiny dim mt-8">
          不录制不回放 · 用户端摄像头默认关闭 · 按实际分钟结算并原路退款 · 可在账户中心导出本人数据
        </div>
      </div>

      <div className="doc-section mt-16">
        <strong className="small">课前资料</strong>
        {materials.length === 0 ? <div className="mt-8"><Empty text="暂无课前资料" /></div> : (
          <div className="doc-list mt-8">
            {materials.map((m) => (
              <div key={m.id} className="doc-item">
                <div className="row">
                  <strong>{m.title}</strong>
                  <Badge text={m.state === 'blocked' ? '已拦截' : '已同步'}
                    tone={m.state === 'blocked' ? 'badge-danger' : 'badge-ok'} />
                  <span className="tiny dim">{fmtTime(m.created_at)}</span>
                </div>
                <div className="small muted doc-body">{m.body}</div>
                {m.state === 'blocked' && <div className="tiny chat-blocked">⛔ {m.moderation_reason}</div>}
              </div>
            ))}
          </div>
        )}
        {sessionState !== 'terminated' && (
          <div className="doc-form mt-8">
            <input value={matTitle} maxLength={60} onChange={(e) => setMatTitle(e.target.value)}
              placeholder="资料标题（例如：本次想讨论的搭配清单 / 困扰的问题）" />
            <textarea rows={2} value={matBody} maxLength={1000} onChange={(e) => setMatBody(e.target.value)}
              placeholder="课前资料内容，1000 字以内；不要粘贴证件号、联系方式等敏感信息" />
            <button className="btn btn-sm" disabled={busy || !matTitle.trim() || !matBody.trim()}
              onClick={() => void addMaterial()}>添加资料</button>
          </div>
        )}
      </div>

      <div className="doc-section mt-16">
        <div className="row"><strong className="small">服务小结</strong>
          {summary && <Badge text={summary.state === 'blocked' ? '已拦截' : '已保存'}
            tone={summary.state === 'blocked' ? 'badge-danger' : 'badge-ok'} />}
        </div>
        {canSummarize ? (
          <div className="doc-form mt-8">
            <textarea rows={3} value={sumContent} maxLength={1000} onChange={(e) => setSumContent(e.target.value)}
              placeholder="本次服务的要点与结论，1000 字以内" />
            <textarea rows={2} value={sumFollow} maxLength={500} onChange={(e) => setSumFollow(e.target.value)}
              placeholder="后续建议（选填，500 字以内）" />
            <button className="btn btn-primary btn-sm" disabled={busy || !sumContent.trim()}
              onClick={() => void saveSummary()}>保存小结</button>
          </div>
        ) : summary ? (
          <div className="doc-item mt-8">
            <div className="small muted doc-body">{summary.content}</div>
            {summary.follow_up && <div className="tiny dim mt-8">后续建议：{summary.follow_up}</div>}
            <div className="tiny dim mt-8">{fmtTime(summary.updated_at)}</div>
          </div>
        ) : (
          <div className="tiny dim mt-8">服务结束后由主播填写小结，双方可见。</div>
        )}
      </div>

      {consentOpen && policy && (
        <Modal title={`知情同意书（${policy.version}）`} onClose={() => setConsentOpen(false)}
          footer={<>
            <button className="btn" onClick={() => setConsentOpen(false)}>关闭</button>
            {canSign && <button className="btn btn-primary" disabled={!agreed || signing} onClick={() => void sign()}>
              {signing ? '签署中…' : '我已阅读并同意'}
            </button>}
          </>}>
          <div className="consent-text">{policy.text}</div>
          {canSign ? (
            <label className="consent-check row mt-16">
              <input type="checkbox" checked={agreed} onChange={(e) => setAgreed(e.target.checked)} />
              <span className="small">我已逐条阅读并同意上述条款，理解本端摄像头由本人控制。</span>
            </label>
          ) : (
            <Notice tone="warn">{consented ? '该会话的同意书已由用户本人签署。' : '仅用户本人可在连线开始前签署。'}</Notice>
          )}
        </Modal>
      )}
    </Card>
  )
}
