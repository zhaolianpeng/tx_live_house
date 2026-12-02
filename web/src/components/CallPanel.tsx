import { useEffect, useState } from 'react'
import { get, post } from '../api/client'
import { Badge, Card, Notice } from './ui'

export interface CallRecord {
  id: string
  session_id: string
  room_id: string
  caller_id: string
  callee_id: string
  state: 'ringing' | 'answered' | 'declined' | 'missed' | 'cancelled' | 'completed'
  ring_seconds: number
  created_at: string
  expires_at: string
  answered_at: string
  decided_at: string
  decided_by: string
  reason: string
  compensation_id: string
}

export const callStateName: Record<string, string> = {
  ringing: '呼叫中', answered: '已接听', declined: '已拒接', missed: '未接通',
  cancelled: '已撤回', completed: '已完成',
}

function callTone(state: string): string {
  if (state === 'answered' || state === 'completed') return 'badge-ok'
  if (state === 'ringing') return 'badge-warn'
  if (state === 'missed' || state === 'declined' || state === 'cancelled') return 'badge-danger'
  return ''
}

export default function CallPanel({
  sessionId, isProvider, isUser, sessionState, consented,
  onSessionStarted, onNeedConsent, onLog,
}: {
  sessionId: string
  isProvider: boolean
  isUser: boolean
  sessionState: string
  consented: boolean
  onSessionStarted: () => void
  onNeedConsent: () => void
  onLog: (line: string) => void
}) {
  const [call, setCall] = useState<CallRecord | null>(null)
  const [remaining, setRemaining] = useState(0)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function refresh() {
    try {
      const d = await get<any>(`/api/v1/sessions/${sessionId}/call`)
      setCall(d.found ? d.call as CallRecord : null)
      if (d.found && d.call?.state === 'ringing') {
        const left = Math.max(0, Math.floor((new Date(d.call.expires_at).getTime() - Date.now()) / 1000))
        setRemaining(left)
      }
    } catch { /* 会话不存在时静默 */ }
  }

  useEffect(() => {
    void refresh()
    const t = window.setInterval(() => void refresh(), 2000)
    return () => window.clearInterval(t)
  }, [sessionId])

  useEffect(() => {
    if (remaining <= 0) return
    const t = window.setInterval(() => setRemaining((n) => Math.max(0, n - 1)), 1000)
    return () => window.clearInterval(t)
  }, [call?.id, remaining > 0])

  async function act(kind: 'ring' | 'answer' | 'decline' | 'cancel') {
    setBusy(true)
    setError('')
    try {
      if (kind === 'ring') {
        await post(`/api/v1/sessions/${sessionId}/call`, { ring_seconds: 45 })
        onLog('已发起一对一呼叫，等待用户应答')
      } else if (kind === 'answer') {
        if (!consented) { onNeedConsent(); return }
        await post(`/api/v1/sessions/${sessionId}/call/answer`, {})
        onLog('已接听呼叫，连线开始')
        onSessionStarted()
      } else if (kind === 'decline') {
        await post(`/api/v1/sessions/${sessionId}/call/decline`, { reason: '用户暂不便接听' })
        onLog('已拒接呼叫，订单原路退款')
      } else {
        await post(`/api/v1/sessions/${sessionId}/call/cancel`, {})
        onLog('已撤回呼叫，订单原路退款')
      }
      await refresh()
    } catch (e) {
      setError((e as Error).message)
      onLog('呼叫操作失败：' + (e as Error).message)
      await refresh()
    } finally {
      setBusy(false)
    }
  }

  const ringing = call?.state === 'ringing'
  const canRing = isProvider && sessionState === 'created' && !ringing && call?.state !== 'answered'

  return (
    <Card title="呼叫与接通" className="mt-16"
      note="主播主动呼叫 → 用户应答；未接/拒接/撤回自动原路退款并由定时补偿任务兜底，不产生平台余额">

      {error && <Notice tone="danger">{error}</Notice>}

      {ringing ? (
        <div className="call-ring">
          <div className="row">
            <Badge text={`呼叫中 · ${remaining}s`} tone="badge-warn" />
            <strong>{isUser ? '主播正在呼叫你' : '正在呼叫用户'}</strong>
            <span className="tiny dim">振铃 {call?.ring_seconds}s，超时自动退款</span>
          </div>
          {isUser && (
            <div className="row mt-8">
              {!consented && <span className="tiny dim">接听前需先签署知情同意书 → </span>}
              <button className="btn btn-primary btn-sm" disabled={busy}
                onClick={() => void act('answer')}>{consented ? '接听' : '去签署同意书'}</button>
              <button className="btn btn-sm" disabled={busy} onClick={() => void act('decline')}>拒接并退款</button>
            </div>
          )}
          {isProvider && (
            <div className="row mt-8">
              <button className="btn btn-sm" disabled={busy} onClick={() => void act('cancel')}>撤回呼叫并退款</button>
            </div>
          )}
        </div>
      ) : call ? (
        <div className="row">
          <Badge text={callStateName[call.state] || call.state} tone={callTone(call.state)} />
          <span className="small dim">{call.reason || '一对一呼叫状态已记录'}</span>
          {call.compensation_id && <span className="tiny dim mono">补偿 {call.compensation_id}</span>}
        </div>
      ) : (
        <div className="small dim">本会话暂无呼叫记录。</div>
      )}

      {canRing && (
        <div className="row mt-16">
          <button className="btn btn-primary btn-sm" disabled={busy} onClick={() => void act('ring')}>呼叫用户</button>
          <span className="tiny dim">用户需在知情同意书签署后接听；也可直接使用「开始连线」</span>
        </div>
      )}

      {call && ['missed', 'declined', 'cancelled'].includes(call.state) && (
        <div className="tiny dim mt-8">
          已按规则原路退款并生成补偿记录；用户可在账户中心查看，不会产生任何平台余额或代金券。
        </div>
      )}
    </Card>
  )
}
