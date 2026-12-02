import { useEffect, useState } from 'react'
import { get, post, categoryName, fmtFen, stateName, stateBadge, fmtTime } from '../api/client'
import type { Provider, Session, Broadcast, Favorite } from '../api/client'
import { useApp } from '../context'
import { PageHead, Notice, Badge, Card, Modal } from '../components/ui'
import InviteModal from '../components/InviteModal'
import KycModal from '../components/KycModal'

const recTopicNames: Record<string, string> = {
  sleep: '睡眠困扰', stress: '情绪压力', loss: '告别与失恋', family: '家庭关系',
  conflict: '沟通冲突', marriage: '婚姻关系', dating: '恋爱关系',
  commute: '通勤着装', date: '约会着装', shape: '体型修饰', basic: '基础款搭配', occasion: '场合着装',
}
const recAllowedTopics: Record<string, string[]> = {
  emotion: ['sleep', 'stress', 'loss', 'family'],
  relation: ['conflict', 'marriage', 'dating', 'family'],
  styling: ['commute', 'date', 'shape', 'basic', 'occasion'],
}
const wardrobeLabels: Record<string, string> = {
  top: '上装', bottom: '下装', dress: '连衣裙', outerwear: '外套', shoes: '鞋履', accessory: '配饰',
}

/** 服务大厅 = 已审核资质目录。真正的付费入口统一走「主播开播 → 用户付费邀请」。 */
export default function Discover() {
  const { user, setUser, navigate, toast, tick } = useApp()
  const [providers, setProviders] = useState<Provider[]>([])
  const [categories, setCategories] = useState<any[]>([])
  const [sessions, setSessions] = useState<Session[]>([])
  const [liveByProvider, setLiveByProvider] = useState<Record<string, Broadcast>>({})
  const [cat, setCat] = useState('')
  const [q, setQ] = useState('')
  const [debouncedQ, setDebouncedQ] = useState('')
  const [sortBy, setSortBy] = useState('rating')
  const [minRating, setMinRating] = useState('')
  const [liveOnly, setLiveOnly] = useState(false)
  const [favOnly, setFavOnly] = useState(false)
  const [favorites, setFavorites] = useState<Favorite[]>([])
  const [target, setTarget] = useState<Broadcast | null>(null)
  const [kycOpen, setKycOpen] = useState(false)
  // v3.32 按需求匹配：主题是受控清单，不把自由文本直接当排序权重。
  const [recOpen, setRecOpen] = useState(false)
  const [recCategory, setRecCategory] = useState('emotion')
  const [recNeed, setRecNeed] = useState('')
  const [recTopics, setRecTopics] = useState<string[]>([])
  const [recMood, setRecMood] = useState(0)
  const [recWardrobe, setRecWardrobe] = useState<string[]>([])
  const [recResult, setRecResult] = useState<any>(null)
  const [recBusy, setRecBusy] = useState(false)

  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedQ(q.trim()), 300)
    return () => window.clearTimeout(t)
  }, [q])

  const loadFavorites = () => {
    if (!user) { setFavorites([]); return }
    get<any>('/api/v1/favorites').then((d) => setFavorites(d.items || [])).catch(() => {})
  }

  useEffect(() => {
    get<any>('/api/v1/categories').then((d) => setCategories(d.items)).catch(() => {})
  }, [])
  useEffect(loadFavorites, [user?.id, tick])
  useEffect(() => {
    const params = new URLSearchParams()
    if (cat) params.set('category', cat)
    if (debouncedQ) params.set('q', debouncedQ)
    if (sortBy) params.set('sort', sortBy)
    if (minRating) params.set('min_rating', minRating)
    const qs = params.toString()
    get<any>('/api/v1/providers' + (qs ? '?' + qs : ''))
      .then((d) => setProviders(d.items || []))
      .catch((e) => toast('加载失败', (e as Error).message, 'error'))
    get<any>('/api/v1/broadcasts')
      .then((d) => {
        const map: Record<string, Broadcast> = {}
        for (const b of (d.items || []) as Broadcast[]) map[b.provider_id] = b
        setLiveByProvider(map)
      }).catch(() => {})
    if (user) {
      get<any>('/api/v1/sessions').then((d) => setSessions((d.items || []).slice(0, 5))).catch(() => {})
    }
  }, [cat, debouncedQ, sortBy, minRating, tick, user?.id])

  async function toggleFav(p: Provider) {
    if (!user) { navigate('/login'); return }
    try {
      const f = favorites.find((x) => x.provider_id === p.id)
      if (f) await post(`/api/v1/favorites/${f.id}/remove`, {})
      else await post('/api/v1/favorites', { provider_id: p.id })
      loadFavorites()
      toast(f ? '已取消收藏' : '已加入收藏', p.display_name)
    } catch (e) { toast('操作失败', (e as Error).message, 'error') }
  }

  const visible = providers.filter((p) => {
    if (liveOnly && !liveByProvider[p.id]) return false
    if (favOnly && !favorites.some((f) => f.provider_id === p.id)) return false
    return true
  })

  async function submitRecommend() {
    if (!user) { navigate('/login'); return }
    setRecBusy(true)
    try {
      const d = await post<any>('/api/v1/providers/recommend', {
        category: recCategory, need_text: recNeed, topics: recTopics, mood: recMood,
        wardrobe_categories: recCategory === 'styling' ? recWardrobe : [], limit: 3,
      })
      setRecResult(d)
    } catch (e) {
      toast('匹配失败', (e as Error).message, 'error')
    } finally {
      setRecBusy(false)
    }
  }

  function toggleTopic(t: string) {
    setRecTopics((prev) => prev.includes(t) ? prev.filter((x) => x !== t) : [...prev, t])
  }

  function begin(p: Provider) {
    if (!user) { navigate('/login'); return }
    if (user.role !== 'user') {
      toast('仅用户端可发起付费邀请', '主播端请到「主播端工作台」开播并等待邀请', 'error')
      return
    }
    const b = liveByProvider[p.id]
    if (!b) {
      toast('该主播尚未开播', '主播主动开播后才可发起付费连麦邀请', 'error')
      return
    }
    if (user.kyc_status !== 'verified') {
      setKycOpen(true)
      toast('需要实名认证', '完成成年人校验后才可付费邀请连麦', 'error')
      return
    }
    setTarget(b)
  }

  return (
    <>
      <PageHead title="服务大厅 · 资质目录" desc="按专业类目浏览已人工审核的服务者，向已开播场次发起付费连麦邀请"
        action={<button className="btn" onClick={() => navigate('/compliance')}>查看合规边界</button>} />
      <Notice>
        平台仅提供穿搭顾问（外穿服饰搭配与试穿反馈）与情感倾听/关系咨询类专业服务。所有服务者均经资质人工审核；每次连线默认进入全量内容抽检，
        命中违规将立即断流并留证。金币为单用途预付（1 元 = 10 金币，不可提现/转让，余额可退），不设打赏、抽奖、邀请返现与用户侧排行榜。
        <strong> 用户端没有开播入口；主播端开播后本页才会出现「付费邀请连麦」按钮。</strong>
      </Notice>

      <Card title="查找服务者" className="mt-16" note="搜索仅覆盖展示名称与专业简介，不提供外貌/性别导向筛选">
        <div className="filter-bar">
          <input className="filter-search" value={q} onChange={(e) => setQ(e.target.value)}
            placeholder="搜索名称、简介或类目关键词…" />
          <select value={sortBy} onChange={(e) => setSortBy(e.target.value)}>
            <option value="rating">按评分排序</option>
            <option value="price_asc">价格从低到高</option>
            <option value="price_desc">价格从高到低</option>
            <option value="sessions">按服务次数</option>
          </select>
          <select value={minRating} onChange={(e) => setMinRating(e.target.value)}>
            <option value="">不限评分</option>
            <option value="4.5">4.5 分以上</option>
            <option value="4">4.0 分以上</option>
            <option value="3">3.0 分以上</option>
          </select>
          <button className={'btn btn-sm ' + (liveOnly ? 'btn-primary' : '')} onClick={() => setLiveOnly(!liveOnly)}>
            {liveOnly ? '✓ ' : ''}只看开播中
          </button>
          {user && <button className={'btn btn-sm ' + (favOnly ? 'btn-primary' : '')} onClick={() => setFavOnly(!favOnly)}>
            {favOnly ? '✓ ' : ''}只看收藏 {favorites.length > 0 ? `(${favorites.length})` : ''}
          </button>}
        </div>
        <div className="row mt-12">
          <button className={'btn btn-sm ' + (cat === '' ? 'btn-primary' : '')} onClick={() => setCat('')}>全部类目</button>
          {categories.map((c) => (
            <button key={c.code} className={'btn btn-sm ' + (cat === c.code ? 'btn-primary' : '')} onClick={() => setCat(c.code)}>
              {c.name}
            </button>
          ))}
          <button className="btn btn-sm" style={{ marginLeft: 'auto' }}
            onClick={() => { if (!user) navigate('/login'); else setRecOpen(true) }}>
            按需求匹配顾问 →
          </button>
        </div>
      </Card>

      <div className="provider-grid mt-16">
        {visible.map((p) => {
          const live = liveByProvider[p.id]
          const canInvite = !!live && user?.role === 'user'
          return (
            <div className="provider-card" key={p.id}>
              <div className="spread">
                <div className="row">
                  <div className="avatar">{p.display_name.slice(0, 1)}</div>
                  <div>
                    <div className="provider-name link" onClick={() => navigate('/provider/' + p.id)}>{p.display_name}</div>
                    <div className="tiny dim">{categoryName[p.category] || p.category}</div>
                  </div>
                </div>
                <div className="row">
                  <Badge text={live ? '● 开播中' : (p.online ? '在线 · 未开播' : '离线')} tone={live ? 'badge-ok' : ''} />
                  <button className={'fav-star ' + (favorites.some((f) => f.provider_id === p.id) ? 'on' : '')}
                    title={favorites.some((f) => f.provider_id === p.id) ? '取消收藏' : '收藏该服务者'}
                    onClick={() => void toggleFav(p)}>★</button>
                </div>
              </div>
              <div className="provider-bio">{p.bio}</div>
              <div className="row mb-16">
                <Badge text="资质已核验" tone="badge-info" />
                {/* v3.46：评分与条数一起展示——没有条数的评分可信度无从判断 */}
                <Badge text={'评分 ' + p.rating.toFixed(1) + (p.rating_count > 0 ? ' · ' + p.rating_count + ' 条' : '')} tone="badge-purple" />
                <span className="tiny dim">已服务 {p.total_sessions} 次</span>
                <span className="price tiny">{fmtFen(p.rate_per_min_fen)} / 分钟</span>
              </div>
              <div className="spread">
                <button className="btn btn-sm btn-ghost" onClick={() => navigate('/provider/' + p.id)}>主页 · 案例与评价</button>
                {user?.role === 'provider' || user?.role === 'admin'
                  ? <button className="btn btn-sm" disabled>仅用户端可邀请</button>
                  : <button className="btn btn-primary btn-sm" onClick={() => begin(p)} disabled={!canInvite}>
                    {live ? '付费邀请连麦' : '待主播开播'}
                  </button>}
              </div>
            </div>
          )
        })}
        {visible.length === 0 && <div className="empty">没有符合条件的服务者，试试放宽筛选条件</div>}
      </div>

      {user && (
        <Card title="最近会话" note="会话状态由内容安全与结算链路共同驱动" className="mt-24">
          {sessions.length === 0 ? <div className="empty">暂无会话记录</div> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>会话 ID</th><th>服务者</th><th>状态</th><th>预算</th><th>创建时间</th><th /></tr></thead>
                <tbody>
                  {sessions.map((s) => (
                    <tr key={s.id}>
                      <td className="mono">{s.id.slice(0, 18)}</td>
                      <td className="mono">{s.provider_id}</td>
                      <td><Badge text={stateName[s.state] || s.state} tone={stateBadge(s.state)} /></td>
                      <td>{fmtFen(s.amount_fen)}</td>
                      <td>{fmtTime(s.created_at)}</td>
                      <td><button className="btn btn-sm" onClick={() => navigate('/room/' + s.id)}>查看</button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}

      {recOpen && (
        <Modal title="按需求匹配顾问" onClose={() => setRecOpen(false)}
          footer={<>
            <button className="btn btn-ghost" onClick={() => setRecOpen(false)}>关闭</button>
            <button className="btn" disabled={recBusy} onClick={() => void submitRecommend()}>
              {recBusy ? '匹配中…' : '推荐 1~3 位'}
            </button>
          </>}>
          <Notice>
            只使用类目、受控需求主题、评分与已审案例排序；不按消费金额、收藏数、外貌或性别排序，推荐不构成诊断。
          </Notice>
          <div className="field mt-16"><label>服务类型</label>
            <select value={recCategory} onChange={(e) => { setRecCategory(e.target.value); setRecTopics([]); setRecWardrobe([]); setRecResult(null) }}>
              <option value="emotion">情感倾听</option>
              <option value="relation">关系咨询</option>
              <option value="styling">穿搭顾问</option>
            </select>
          </div>
          <div className="field"><label>你想解决什么（选填，≤200 字）</label>
            <textarea rows={3} value={recNeed} onChange={(e) => setRecNeed(e.target.value)}
              placeholder="例如：最近睡不着、压力很大；或：想优化通勤搭配" />
          </div>
          <div className="field"><label>需求主题（可多选，决定推荐权重）</label>
            <div className="row">
              {(recAllowedTopics[recCategory] || []).map((t) => (
                <label key={t} className="small"><input type="checkbox" checked={recTopics.includes(t)}
                  onChange={() => toggleTopic(t)} /> {recTopicNames[t]}</label>
              ))}
            </div>
          </div>
          {recCategory === 'styling' && <div className="field"><label>衣橱里已有的类目（折叠成主题，不上传具体衣物）</label>
            <div className="row">
              {Object.entries(wardrobeLabels).map(([k, label]) => (
                <label key={k} className="small"><input type="checkbox" checked={recWardrobe.includes(k)}
                  onChange={() => setRecWardrobe((prev) => prev.includes(k) ? prev.filter((x) => x !== k) : [...prev, k])} /> {label}</label>
              ))}
            </div>
          </div>}
          {recCategory !== 'styling' && <div className="field"><label>此刻情绪（选填）</label>
            <select value={recMood} onChange={(e) => setRecMood(Number(e.target.value))}>
              <option value={0}>不填写</option><option value={1}>1 · 很低落</option><option value={2}>2</option>
              <option value={3}>3</option><option value={4}>4</option><option value={5}>5 · 状态很好</option>
            </select>
          </div>}
          {recResult && (
            <div className="mt-16">
              {recResult.care && <Notice tone="warn">{recResult.care.message} 热线：{recResult.care.hotline}</Notice>}
              {(recResult.items || []).length === 0 && <div className="empty">暂无符合条件的已审核服务者</div>}
              {(recResult.items || []).map((it: any) => (
                <div className="broadcast-card" key={it.provider.id}>
                  <div className="spread">
                    <div><strong>{it.provider.display_name}</strong>
                      <div className="tiny dim">{categoryName[it.provider.category] || it.provider.category} · 评分 {it.provider.rating.toFixed(1)} · 匹配分 {it.score}</div>
                      <div className="small muted">{it.reasons.join(' · ')}</div></div>
                    <button className="btn btn-sm" onClick={() => { setRecOpen(false); navigate('/provider/' + it.provider.id) }}>查看主页</button>
                  </div>
                </div>
              ))}
              <div className="tiny dim mt-8">排序依据：{(recResult.compliance || {}).ranking_basis || '—'}</div>
            </div>
          )}
        </Modal>
      )}

      {target && <InviteModal broadcast={target} onClose={() => setTarget(null)} />}
      <KycModal open={kycOpen} onClose={() => setKycOpen(false)} onDone={(u) => setUser(u)} optional />
    </>
  )
}
