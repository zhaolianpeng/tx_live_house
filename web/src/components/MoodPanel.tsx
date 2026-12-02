import { useEffect, useState } from 'react'
import { get, post } from '../api/client'
import { Card, Badge } from './ui'
import { useApp } from '../context'

/**
 * 情感垂类：服务前后情绪自评量表。
 * pre（连线开始前）与 post（服务结束后）各一次，1~5 分 + 选填备注。
 * 量表是服务效果记录而非诊断工具；pre 低分时展示关怀与 12356 热线提示。
 */

interface MoodCheck {
  id: string
  phase: 'pre' | 'post'
  mood: number
  stress: number
  note?: string
  created_at: string
}

function moodWord(v: number): string {
  return ['', '很低', '偏低', '一般', '不错', '很好'][v] || String(v)
}
function stressWord(v: number): string {
  return ['', '很轻', '偏轻', '中等', '偏重', '很重'][v] || String(v)
}

function ScoreRow({ label, value, onChange, hint }: {
  label: string
  value: number
  onChange: (v: number) => void
  hint: string
}) {
  return (
    <div className="mood-row">
      <div className="small"><strong>{label}</strong><span className="tiny dim ml-8">{hint}</span></div>
      <div className="mood-scale">
        {[1, 2, 3, 4, 5].map((v) => (
          <button key={v} type="button"
            className={'mood-cell ' + (value === v ? 'on' : '')}
            onClick={() => onChange(v)}>{v}</button>
        ))}
        <span className="tiny dim">{label === '情绪' ? moodWord(value) : stressWord(value)}</span>
      </div>
    </div>
  )
}

export default function MoodPanel({ sessionId, isUser, sessionState, providerCategory }: {
  sessionId: string
  isUser: boolean
  sessionState: string
  providerCategory: string
}) {
  const { toast } = useApp()
  const [pre, setPre] = useState<MoodCheck | null>(null)
  const [postCheck, setPostCheck] = useState<MoodCheck | null>(null)
  const [editing, setEditing] = useState<'pre' | 'post' | null>(null)
  const [mood, setMood] = useState(3)
  const [stress, setStress] = useState(3)
  const [note, setNote] = useState('')
  const [care, setCare] = useState('')
  const [busy, setBusy] = useState(false)

  async function load() {
    try {
      const d = await get<any>(`/api/v1/sessions/${sessionId}/mood`)
      setPre(d.pre || null)
      setPostCheck(d.post || null)
    } catch { /* 非参与者等场景静默 */ }
  }
  useEffect(() => { void load() }, [sessionId, sessionState])

  const canFillPre = isUser && sessionState === 'created'
  const canFillPost = isUser && (sessionState === 'ended' || sessionState === 'terminated')

  async function submit(phase: 'pre' | 'post') {
    setBusy(true)
    try {
      const d = await post<any>(`/api/v1/sessions/${sessionId}/mood`, {
        phase, mood, stress, note: note.trim(),
      })
      setEditing(null)
      setNote('')
      setCare(d.care || '')
      if (d.care) toast('已记录', d.care, 'error')
      else toast('自评已记录', phase === 'pre' ? '服务开始前自评完成' : '服务结束，感谢反馈')
      await load()
    } catch (e) {
      toast('提交失败', (e as Error).message, 'error')
    } finally { setBusy(false) }
  }

  const moodDelta = pre && postCheck ? postCheck.mood - pre.mood : null
  const stressDelta = pre && postCheck ? postCheck.stress - pre.stress : null

  return (
    <Card title="情绪自评 · 服务效果记录" className="mt-16"
      note="1~5 分自评，前后各一次；仅作倾听服务的效果记录，不构成诊断，不用于推荐或排序">
      {care && <div className="mood-care tiny">{care}</div>}
      {(['pre', 'post'] as const).map((phase) => {
        const data = phase === 'pre' ? pre : postCheck
        const canFill = phase === 'pre' ? canFillPre : canFillPost
        const disabledHint = phase === 'pre' ? '连线开始前可填写' : '服务结束后可填写'
        return (
          <div key={phase} className="mood-section">
            <div className="row" style={{ justifyContent: 'space-between' }}>
              <div className="small"><strong>{phase === 'pre' ? '服务前自评' : '服务后自评'}</strong></div>
              {data ? <Badge text={`${phase === 'pre' ? '已填写' : '已反馈'}`} tone="badge-ok" /> : (
                canFill ? <Badge text={disabledHint} tone="badge-warn" /> : <Badge text="未填写" tone="badge-info" />
              )}
            </div>
            {data ? (
              <div className="mood-row mt-4">
                <div className="small dim">情绪 <strong>{data.mood}</strong>（{moodWord(data.mood)}） · 压力 <strong>{data.stress}</strong>（{stressWord(data.stress)}）</div>
                {data.note && <div className="tiny dim mt-4">备注：{data.note}</div>}
              </div>
            ) : editing === phase ? (
              <div className="mood-form">
                <ScoreRow label="情绪" value={mood} onChange={setMood} hint="1 很低 → 5 很好" />
                <ScoreRow label="压力" value={stress} onChange={setStress} hint="1 很轻 → 5 很重" />
                <input value={note} maxLength={120} placeholder="此刻状态一句话（选填，120 字以内）"
                  onChange={(e) => setNote(e.target.value)} />
                <div className="row mt-8">
                  <button className="btn btn-primary btn-sm" disabled={busy} onClick={() => void submit(phase)}>提交自评</button>
                  <button className="btn btn-sm" onClick={() => setEditing(null)}>取消</button>
                </div>
              </div>
            ) : canFill ? (
              <button className="btn btn-sm mt-8" onClick={() => {
                setMood(3); setStress(3); setNote(''); setEditing(phase)
              }}>开始填写</button>
            ) : (
              <div className="empty tiny mt-4">{isUser ? disabledHint : '等待用户填写'}</div>
            )}
          </div>
        )
      })}
      {moodDelta !== null && (
        <div className="mood-delta small">
          前后对比：情绪 {moodDelta > 0 ? '+' : ''}{moodDelta} · 压力 {stressDelta && stressDelta > 0 ? '+' : ''}{stressDelta ?? '—'}
          <span className="tiny dim ml-8">{moodDelta > 0 ? '倾诉后情绪有所回升' : moodDelta === 0 ? '情绪保持平稳' : '情绪仍偏低，小结中可给出后续建议'}</span>
        </div>
      )}
      {(providerCategory === 'emotion' || providerCategory === 'relation') && (
        <div className="tiny dim mt-8">如你正处于强烈痛苦或出现自伤念头：心理援助热线 12356（24 小时），紧急情况 110 / 120。</div>
      )}
    </Card>
  )
}
