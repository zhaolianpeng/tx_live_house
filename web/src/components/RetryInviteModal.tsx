import { useEffect, useRef, useState } from 'react'
import { get, post, fmtFen, idemKeyFor } from '../api/client'
import type { Invitation } from '../api/client'
import { useApp } from '../context'
import { Modal, Notice, Badge } from './ui'

/**
 * 代扣失败后的一键重试（v3.39）。
 *
 * 三条诚实边界：
 * ① 只给「预授权请款失败」的邀请用——金币 / 直付邀请不存在代扣失败；
 * ② 用户必须显式选择已绑定的支付方式，服务端会再校验归属与 feature flag；
 * ③ 文案明确「未产生扣费」与「最多重试一次」，不把 mock 通道说成真实代扣。
 */
export default function RetryInviteModal({ invitation, onClose }: {
  invitation: Invitation; onClose: () => void
}) {
  const { toast, reload } = useApp()
  const [methods, setMethods] = useState<any[]>([])
  const [methodId, setMethodId] = useState('')
  const [busy, setBusy] = useState(false)
  const idem = useRef({ sig: '', key: '' })

  useEffect(() => {
    get<any>('/api/v1/payments/methods')
      .then((d) => {
        const items = d?.items || []
        setMethods(items)
        if (items.length) setMethodId(items[0].id)
      })
      .catch((e) => toast('支付方式加载失败', (e as Error).message, 'error'))
  }, [])

  async function submit() {
    if (!methodId) {
      toast('请选择支付方式', '请先在钱包页绑定人民币支付方式', 'error')
      return
    }
    setBusy(true)
    try {
      const payload = { method_id: methodId }
      idem.current = idemKeyFor(invitation.id + ':' + methodId, idem.current)
      await post(`/api/v1/invitations/${invitation.id}/retry`, payload, {
        'Idempotency-Key': idem.current.key,
      })
      toast('已重新发起邀请', '请款确认后主播才能接麦；本次失败未产生任何扣费')
      reload()
      onClose()
    } catch (e) {
      toast('重试失败', (e as Error).message, 'error')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal title="重试支付 · 重新发起邀请" onClose={onClose} footer={
      <>
        <button className="btn" onClick={onClose}>取消</button>
        <button className="btn btn-primary" disabled={busy || !methodId} onClick={submit}>
          {busy ? '提交中…' : '确认重试'}
        </button>
      </>
    }>
      <Notice>
        上次请款未成功，<strong>未产生任何扣费</strong>，冻结额度已撤销。这里复用原场次与时长
        （{invitation.minutes} 分钟 / {fmtFen(invitation.amount_fen)}），只需重新选择支付方式。
        同一邀请<strong>最多重试一次</strong>，避免重复扣款。
      </Notice>
      <div className="field mt-16">
        <label>支付方式</label>
        {methods.length === 0 ? (
          <div className="tiny dim">暂无已绑定的支付方式，请先到「钱包」页绑定机构 token 与末四位。</div>
        ) : (
          <select value={methodId} onChange={(e) => setMethodId(e.target.value)}>
            {methods.map((m) => (
              <option key={m.id} value={m.id}>
                {String(m.brand || 'card').toUpperCase()} ···· {m.last4}
              </option>
            ))}
          </select>
        )}
      </div>
      <div className="row mt-16">
        <Badge text="平台不保存卡号 / CVV" tone="badge-ok" />
        <span className="tiny dim">仅保存机构 token 与末四位；mock 通道不代表真实代扣</span>
      </div>
    </Modal>
  )
}
