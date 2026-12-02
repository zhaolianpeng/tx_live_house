import { useState } from 'react'
import { get, post, auth } from '../api/client'
import type { User } from '../api/client'
import { useApp } from '../context'
import { Modal, Notice } from './ui'

export default function KycModal({ open, onClose, onDone, optional = false }: {
  open: boolean
  onClose: () => void
  onDone: (u: User) => void
  optional?: boolean
}) {
  const { toast } = useApp()
  const [busy, setBusy] = useState(false)
  const [form, setForm] = useState({ real_name: '', id_number: '', birth_date: '1990-06-07' })

  async function submit() {
    setBusy(true)
    try {
      await post('/api/v1/users/kyc', form)
      const me = await get<User>('/api/v1/users/me')
      auth.save(auth.token(), me)
      onDone(me)
      toast('实名认证通过', '现在可以发起合规连线')
      onClose()
    } catch (e) {
      toast('认证失败', (e as Error).message, 'error')
    } finally {
      setBusy(false)
    }
  }

  if (!open) return null
  return (
    <Modal title="实名认证（合规必需）" onClose={onClose}
      footer={<>
        {optional && <button className="btn" onClick={onClose}>稍后再说</button>}
        <button className="btn btn-primary" onClick={submit} disabled={busy}>{busy ? '提交中…' : '提交认证'}</button>
      </>}>
      <Notice tone="warn">未成年人不得使用一对一连线服务。实名信息仅用于准入校验，脱敏存储并单独审计。</Notice>
      <div className="field mt-16">
        <label>真实姓名</label>
        <input value={form.real_name} onChange={(e) => setForm({ ...form, real_name: e.target.value })} placeholder="请输入真实姓名" />
      </div>
      <div className="field">
        <label>证件号码</label>
        <input value={form.id_number} onChange={(e) => setForm({ ...form, id_number: e.target.value })} placeholder="18 位身份证号码" />
      </div>
      <div className="field">
        <label>出生日期</label>
        <input type="date" value={form.birth_date} onChange={(e) => setForm({ ...form, birth_date: e.target.value })} />
      </div>
    </Modal>
  )
}
