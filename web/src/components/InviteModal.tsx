import { useEffect, useRef, useState } from 'react'
import { get, post, fmtFen, idemKeyFor, coinsFromFen, fmtCoins } from '../api/client'
import type { Broadcast } from '../api/client'
import { useApp } from '../context'
import { Modal, Notice, Badge } from './ui'

/**
 * 用户端付费邀请主播连麦的唯一入口，用户端/服务大厅共用。
 *
 * v3.23 起支持两种支付方式：金币余额（1 元 = 10 金币）与在线直付。
 * 三个刻意的处理：
 * ① 余额足够时默认选金币 —— 否则用户充了钱还要每次手动切换，充值等于白充；
 * ② 余额不足时按钮不禁用、而是明确提示「还差多少」并给充值入口 ——
 *    禁用按钮只会让用户停在原地，不知道自己该做什么；
 * ③ 选了金币但服务端扣减失败（402）时不自动改用在线支付 ——
 *    静默换通道会让用户以为用的是余额，等看到银行短信才发现。
 */
export default function InviteModal({ broadcast, onClose }: { broadcast: Broadcast; onClose: () => void }) {
  const { toast, reload, navigate } = useApp()
  const [minutes, setMinutes] = useState(10)
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)
  const [balance, setBalance] = useState(0)
  const [payWith, setPayWith] = useState<'coins' | 'rmb'>('rmb')
  // v3.1：同一次逻辑请求（参数未变）的重试必须复用同一个幂等键，
  // 否则「超时重试」在服务端看来就是两次不同的下单。
  const idem = useRef({ sig: '', key: '' })

  const amountFen = minutes * broadcast.rate_per_min_fen
  const needCoins = coinsFromFen(amountFen)

  useEffect(() => {
    get<any>('/api/v1/coins')
      .then((d) => {
        const b = Number(d?.account?.balance || 0)
        setBalance(b)
        // 余额够这一次就直接默认金币：让充值真正变成「可用余额」。
        if (b >= needCoins) setPayWith('coins')
      })
      .catch(() => {})
  }, [])

  const shortOf = payWith === 'coins' && balance < needCoins

  async function submit() {
    setBusy(true)
    try {
      const payload = { broadcast_id: broadcast.id, minutes, note: note.trim(), pay_with: payWith }
      idem.current = idemKeyFor(JSON.stringify(payload), idem.current)
      await post('/api/v1/invitations', payload, { 'Idempotency-Key': idem.current.key })
      toast(payWith === 'coins' ? '邀请已发出（金币支付）' : '付费邀请已发出',
        payWith === 'coins'
          ? `${needCoins} 金币已从余额扣减；主播拒麦或超时会退回金币余额`
          : '主播接麦后建立一对一连线；拒麦或超时将原路退款')
      reload()
      onClose()
    } catch (e) {
      const msg = (e as Error).message
      if (msg.includes('金币')) {
        toast('金币不足', msg, 'error')
        setPayWith('coins')
      } else {
        toast('邀请失败', msg, 'error')
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal title="付费邀请主播连麦" onClose={onClose}
      footer={<>
        <button className="btn" onClick={onClose}>取消</button>
        <button className="btn btn-primary" onClick={submit} disabled={busy}>
          {busy ? '提交中…'
            : payWith === 'coins'
              ? `确认支付 ${needCoins} 金币`
              : `确认支付 ${fmtFen(amountFen)}`}
        </button>
      </>}>
      <div className="notice">
        <span className="notice-icon">✓</span>
        <div>
          主播：<strong>{broadcast.display_name || broadcast.title}</strong>
          <Badge text="资质已核验" tone="badge-info" /><br />
          场次：{broadcast.title}<br />
          单价：{fmtFen(broadcast.rate_per_min_fen)} / 分钟 · 评分 {Number(broadcast.provider_rating || 0).toFixed(1)}
        </div>
      </div>

      <div className="field mt-16">
        <label>预计连麦时长（分钟）</label>
        <select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
          {[5, 10, 15, 20, 30, 45, 60].map((m) => <option key={m} value={m}>{m} 分钟</option>)}
        </select>
        <div className="field-hint">
          本次约 {needCoins} 金币（{fmtFen(amountFen)}）；按实际连麦时长结算，未消耗部分退回原支付方式
        </div>
      </div>

      <div className="field mt-16">
        <label>支付方式</label>
        <div className="row">
          <button className={'btn btn-sm' + (payWith === 'coins' ? ' btn-primary' : '')}
            onClick={() => setPayWith('coins')}>
            金币余额 · {fmtCoins(balance)}
          </button>
          <button className={'btn btn-sm' + (payWith === 'rmb' ? ' btn-primary' : '')}
            onClick={() => setPayWith('rmb')}>
            在线支付 · {fmtFen(amountFen)}
          </button>
          <button className="btn btn-sm btn-ghost" onClick={() => navigate('/wallet')}>去充值</button>
        </div>
        {shortOf && (
          <div className="field-hint" style={{ color: 'var(--amber)' }}>
            余额不足：还差 {needCoins - balance} 金币（约 {fmtFen((needCoins - balance) * 10)}）。
            可以先充值，或改用在线支付。
          </div>
        )}
        {payWith === 'coins' && !shortOf && (
          <div className="field-hint">
            金币仅用于一对一连线消费，<strong>不可提现/转让</strong>；未消费余额可申请原路退现。
          </div>
        )}
      </div>

      <div className="field mt-16">
        <label>想聊聊的问题（选填）</label>
        <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="例如：明天面试的穿搭 / 最近感情里的困扰" />
      </div>
      <Notice tone="warn">
        下单时会依次通过：实名与成年人准入 → 前置风控（黑名单 / 频次 / 消费上限）→ 余额扣减或人民币直付订单。
        主播接麦后才创建媒体房间与内容抽检任务。<strong>连麦后由你自行选择是否开启本地摄像头，默认不采集。</strong>
      </Notice>
    </Modal>
  )
}
