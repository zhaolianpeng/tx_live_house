import { useEffect, useRef, useState } from 'react'
import { api, apiForm, apiImageURL, get, post } from '../api/client'
import { Card, Badge } from './ui'
import { useApp } from '../context'

/** 穿搭垂类：衣橱档案 + 搭配清单（结构化会前资料，仅用户本人提交，顾问只读）。 */

interface WardrobeEntry {
  category: string
  color: string
  fit: string
  note?: string
}

interface WardrobeData {
  id: string
  items: WardrobeEntry[]
  scene: string
  style: string
  created_at: string
}

const CAT_NAMES: Record<string, string> = {
  top: '上衣', bottom: '裤装/裙装', dress: '连衣裙',
  outerwear: '外套', shoes: '鞋', accessory: '配饰',
}
const CAT_OPTIONS = ['', 'top', 'bottom', 'dress', 'outerwear', 'shoes', 'accessory']
const SCENE_OPTIONS = ['通勤', '约会', '面试', '日常', '婚礼/庆典', '旅行', '其他']

export default function WardrobePanel({ sessionId, isUser, sessionActive }: {
  sessionId: string
  isUser: boolean
  sessionActive: boolean
}) {
  const { toast } = useApp()
  const [wardrobe, setWardrobe] = useState<WardrobeData | null>(null)
  const [editing, setEditing] = useState(false)
  const [scene, setScene] = useState('')
  const [style, setStyle] = useState('')
  const [items, setItems] = useState<WardrobeEntry[]>([
    { category: 'top', color: '', fit: '', note: '' },
  ])
  const [busy, setBusy] = useState(false)
  // v3.33 私有衣橱照片：待审只显状态，通过后才有可下载的 blob URL。
  const [images, setImages] = useState<any[]>([])
  const [imgFile, setImgFile] = useState<File | null>(null)
  const [imgCategory, setImgCategory] = useState('top')
  const [imgNote, setImgNote] = useState('')
  const [imgBusy, setImgBusy] = useState(false)
  const urls = useRef<Record<string, string>>({})

  function loadImages() {
    get<any>(`/api/v1/sessions/${sessionId}/wardrobe/images`)
      .then(async (d) => {
        const items: any[] = d.items || []
        setImages(items)
        for (const it of items) {
          if (it.state !== 'approved' || urls.current[it.id]) continue
          try {
            urls.current[it.id] = await apiImageURL(`/api/v1/sessions/${sessionId}/wardrobe/images/${it.id}/file`)
            setImages((prev) => [...prev])
          } catch { /* 审核通过后文件可能因清理不可用，状态仍如实展示 */ }
        }
      })
      .catch(() => {})
  }

  useEffect(() => {
    get<any>(`/api/v1/sessions/${sessionId}/wardrobe`)
      .then((d) => { setWardrobe(d.wardrobe || null) })
      .catch(() => {})
    loadImages()
    return () => {
      Object.values(urls.current).forEach((u) => URL.revokeObjectURL(u))
      urls.current = {}
    }
  }, [sessionId])

  useEffect(() => {
    if (wardrobe && isUser) {
      setScene(wardrobe.scene || '')
      setStyle(wardrobe.style || '')
      setItems(wardrobe.items?.length ? wardrobe.items : [{ category: 'top', color: '', fit: '', note: '' }])
    }
  }, [wardrobe, isUser])

  function update(i: number, patch: Partial<WardrobeEntry>) {
    setItems((list) => list.map((x, idx) => (idx === i ? { ...x, ...patch } : x)))
  }

  async function submit() {
    const clean = items.filter((x) => x.category && x.color.trim())
    if (clean.length === 0) { toast('衣橱为空', '每件衣物至少需要类目和颜色', 'error'); return }
    setBusy(true)
    try {
      const d = await post<any>(`/api/v1/sessions/${sessionId}/wardrobe`, {
        scene, style, items: clean,
      })
      setWardrobe(d.wardrobe)
      setEditing(false)
      toast('衣橱档案已提交', `共 ${clean.length} 件，已同步给会话双方`)
    } catch (e) {
      toast('提交失败', (e as Error).message, 'error')
    } finally { setBusy(false) }
  }

  async function uploadImage() {
    if (!imgFile) { toast('请先选择图片', '仅支持 JPEG / PNG，≤5MB', 'error'); return }
    const form = new FormData()
    form.append('file', imgFile)
    form.append('category', imgCategory)
    form.append('note', imgNote)
    setImgBusy(true)
    try {
      await apiForm(`/api/v1/sessions/${sessionId}/wardrobe/images`, form)
      setImgFile(null); setImgNote('')
      const input = document.getElementById('wardrobe-file-input') as HTMLInputElement | null
      if (input) input.value = ''
      toast('照片已提交', '人工审核通过后仅本会话双方可见，不进公开主页')
      loadImages()
    } catch (e) {
      toast('上传失败', (e as Error).message, 'error')
    } finally { setImgBusy(false) }
  }

  async function removeImage(id: string) {
    try {
      await api(`/api/v1/sessions/${sessionId}/wardrobe/images/${id}`, { method: 'DELETE' })
      if (urls.current[id]) { URL.revokeObjectURL(urls.current[id]); delete urls.current[id] }
      toast('已删除', '审核未通过的照片不会进入会话')
      loadImages()
    } catch (e) {
      toast('删除失败', (e as Error).message, 'error')
    }
  }

  const stateName: Record<string, string> = {
    pending: '待人工审核', approved: '已审核 · 仅本会话可见', rejected: '未通过', deleted: '已删除',
  }

  return (
    <Card title="衣橱档案 · 搭配清单" className="mt-16"
      note="仅限外穿服饰；顾问据此准备搭配建议。一个会话保留最新一份，可更新。"
      action={isUser && !sessionActive ? (
        <button className="btn btn-sm" onClick={() => setEditing((v) => !v)} disabled={busy}>
          {editing ? '收起' : wardrobe ? '更新衣橱' : '填写衣橱'}
        </button>
      ) : undefined}>
      {wardrobe && !editing ? (
        <div className="doc-list">
          {wardrobe.scene && <div className="doc-item">
            <div className="small"><strong>场合</strong>：{wardrobe.scene}</div>
            {wardrobe.style && <div className="small mt-4"><strong>期望风格</strong>：{wardrobe.style}</div>}
          </div>}
          <div className="doc-item">
            <div className="small"><strong>衣物清单（{wardrobe.items?.length || 0} 件）</strong></div>
            <table className="table tiny mt-8"><tbody>
              {(wardrobe.items || []).map((it, i) => (
                <tr key={i}>
                  <td>{CAT_NAMES[it.category] || it.category}</td>
                  <td>{it.color}</td>
                  <td>{it.fit || '—'}</td>
                  <td className="dim">{it.note || ''}</td>
                </tr>
              ))}
            </tbody></table>
          </div>
        </div>
      ) : wardrobe ? null : !editing ? (
        <div className="empty tiny">{isUser ? '尚未填写衣橱档案，连线前提交可获得更准的搭配建议' : '用户尚未提交衣橱档案'}</div>
      ) : null}

      {editing && (
        <div className="doc-form">
          <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
            <div className="field" style={{ minWidth: 130 }}>
              <label className="tiny">场合</label>
              <select value={scene} onChange={(e) => setScene(e.target.value)}>
                {SCENE_OPTIONS.map((x) => <option key={x} value={x}>{x || '不指定'}</option>)}
              </select>
            </div>
            <div className="field" style={{ flex: 1, minWidth: 140 }}>
              <label className="tiny">期望风格（选填）</label>
              <input value={style} maxLength={30} placeholder="例如：简约通勤 / 微慵懒"
                onChange={(e) => setStyle(e.target.value)} />
            </div>
          </div>
          {items.map((it, i) => (
            <div key={i} className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
              <select style={{ width: 110 }} value={it.category} onChange={(e) => update(i, { category: e.target.value })}>
                {CAT_OPTIONS.map((x) => <option key={x} value={x}>{x ? CAT_NAMES[x] : '类目'}</option>)}
              </select>
              <input style={{ width: 90 }} value={it.color} maxLength={20} placeholder="颜色"
                onChange={(e) => update(i, { color: e.target.value })} />
              <input style={{ width: 110 }} value={it.fit} maxLength={20} placeholder="版型/尺码"
                onChange={(e) => update(i, { fit: e.target.value })} />
              <input style={{ flex: 1, minWidth: 110 }} value={it.note || ''} maxLength={60} placeholder="备注（品牌/渠道，选填）"
                onChange={(e) => update(i, { note: e.target.value })} />
              {items.length > 1 && <button className="btn btn-sm" onClick={() => setItems((l) => l.filter((_, idx) => idx !== i))}>移除</button>}
            </div>
          ))}
          <div className="row mt-8">
            <button className="btn btn-sm" onClick={() => setItems((l) => [...l, { category: 'top', color: '', fit: '', note: '' }])}>+ 添加一件</button>
            <button className="btn btn-primary btn-sm" disabled={busy} onClick={() => void submit()}>提交衣橱档案</button>
            <span className="tiny dim">仅限外穿服饰；提交前会过内容安全校验</span>
          </div>
        </div>
      )}

      <div className="mt-16" style={{ borderTop: '1px solid var(--line)', paddingTop: 12 }}>
        <div className="row spread">
          <div><strong>衣橱照片（私有）</strong>
            <div className="tiny dim">每会话最多 10 张 / 每张 ≤5MB；服务端重编码剥离 EXIF，人工审核后仅本会话双方可见，不进公开主页。</div>
          </div>
          <Badge text={`${images.length} / 10`} tone={images.length >= 10 ? 'badge-warn' : ''} />
        </div>
        {images.length > 0 && <div className="row mt-8" style={{ flexWrap: 'wrap', gap: 10 }}>
          {images.map((it) => (
            <div key={it.id} style={{ width: 116 }}>
              {urls.current[it.id]
                ? <img src={urls.current[it.id]} alt="衣橱照片" style={{ width: 112, height: 112, objectFit: 'cover', borderRadius: 6 }} />
                : <div className="empty tiny" style={{ height: 112 }}>待审核 · 不可预览</div>}
              <div className="tiny dim">{CAT_NAMES[it.category] || it.category} · {stateName[it.state] || it.state}</div>
              {isUser && <button className="btn btn-sm btn-ghost" onClick={() => void removeImage(it.id)}>删除</button>}
            </div>
          ))}
        </div>}
        {isUser && images.length < 10 && (
          <div className="row mt-8" style={{ gap: 8, flexWrap: 'wrap' }}>
            <input id="wardrobe-file-input" type="file" accept="image/jpeg,image/png"
              onChange={(e) => setImgFile(e.target.files?.[0] || null)} />
            <select value={imgCategory} onChange={(e) => setImgCategory(e.target.value)}>
              {CAT_OPTIONS.filter(Boolean).map((c) => <option key={c} value={c}>{CAT_NAMES[c]}</option>)}
            </select>
            <input style={{ width: 140 }} value={imgNote} maxLength={60} placeholder="备注（选填）"
              onChange={(e) => setImgNote(e.target.value)} />
            <button className="btn btn-sm" disabled={imgBusy} onClick={() => void uploadImage()}>
              {imgBusy ? '上传中…' : '提交照片'}
            </button>
          </div>
        )}
      </div>
    </Card>
  )
}
