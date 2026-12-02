import { useEffect, useState } from 'react'
import { get, categoryName, fmtFen, fmtTime, fmtCoins } from '../api/client'
import type { Provider, Portfolio, Review } from '../api/client'
import { useApp } from '../context'
import { PageHead, Notice, Badge, Card, Empty } from '../components/ui'

/**
 * 服务者公开主页（v2.2）：资质、评分、服务边界、已审案例与已审评价的公开聚合页。
 * 只消费公开端点（GET /providers/{id}、/providers/{id}/portfolio、/reviews?provider_id=），
 * 不出现任何未审核内容；案例与评价均先过管理员人工审核才进入本页。
 */
export default function ProviderProfile({ providerId }: { providerId: string }) {
  const { user, navigate, toast } = useApp()
  const [provider, setProvider] = useState<Provider | null>(null)
  const [category, setCategory] = useState<any | null>(null)
  const [portfolios, setPortfolios] = useState<Portfolio[]>([])
  const [reviews, setReviews] = useState<Review[]>([])
  // v3.23 公开活跃度：多少人连线过、累计消费多少金币。
  // 只做「被连线/被消费」的聚合，不展示收入 —— 收入是主播本人与运营才该看到的数据。
  const [activity, setActivity] = useState<any>(null)
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    setFailed(false)
    Promise.all([
      get<Provider>('/api/v1/providers/' + providerId),
      get<any>('/api/v1/categories').catch(() => ({ items: [] })),
      get<any>('/api/v1/providers/' + providerId + '/portfolio').catch(() => ({ items: [] })),
      get<any>('/api/v1/reviews?provider_id=' + providerId).catch(() => ({ items: [] })),
      get<any>('/api/v1/coins/providers/' + providerId).catch(() => null),
    ]).then(([p, c, pf, rv, act]) => {
      setActivity(act)
      setProvider(p)
      setCategory((c.items || []).find((x: any) => x.code === p.category) || null)
      setPortfolios(pf.items || [])
      setReviews(rv.items || [])
    }).catch((e) => {
      setFailed(true)
      toast('加载失败', (e as Error).message, 'error')
    })
  }, [providerId, toast])

  if (failed) {
    return (
      <>
        <PageHead title="服务者主页" desc="服务者不存在或已下线" />
        <div className="empty mt-16">该服务者主页无法访问，请返回服务大厅重新选择。</div>
      </>
    )
  }
  if (!provider) {
    return <div className="empty mt-16">正在加载服务者主页…</div>
  }

  const isEmotion = provider.category === 'emotion' || provider.category === 'relation'
  const avg = reviews.length
    ? (reviews.reduce((s, r) => s + r.rating, 0) / reviews.length).toFixed(1)
    : provider.rating.toFixed(1)

  return (
    <>
      <PageHead title={provider.display_name} desc={categoryName[provider.category] + ' · 服务者公开主页'}
        action={<button className="btn btn-sm" onClick={() => navigate('/discover')}>返回服务大厅</button>} />

      <div className="grid grid-2 mt-16">
        <Card title="资质与服务信息" note="资质经人工审核；定价透明，按分钟计费">
          <div className="row mb-16">
            <div className="avatar avatar-lg">{provider.display_name.slice(0, 1)}</div>
            <div>
              <div className="provider-name">{provider.display_name}</div>
              <div className="row">
                <Badge text={categoryName[provider.category] || provider.category} tone="badge-info" />
                <Badge text="资质已核验" tone="badge-ok" />
                <Badge text={provider.online ? '在线' : '离线'} tone={provider.online ? 'badge-ok' : ''} />
              </div>
            </div>
          </div>
          <div className="provider-bio">{provider.bio}</div>
          <div className="cap-list mt-16">
            <div className="cap-row ok"><span>✓</span><div>资质证明：{provider.credential}</div></div>
            <div className="cap-row ok"><span>✓</span><div>评分 {avg} · 累计 {provider.total_sessions} 次服务 · {reviews.length} 条已审评价</div></div>
            <div className="cap-row ok"><span>★</span><div>
              {activity?.connected_users
                ? `近 30 天 ${activity.connected_users} 位用户连线过 · 累计消费 ${fmtCoins(activity.coins_consumed || 0)}`
                : '近 30 天暂无连线记录'}
            </div></div>
            <div className="cap-row ok"><span>¥</span><div>定价 {fmtFen(provider.rate_per_min_fen)} / 分钟</div></div>
          </div>
          {category?.scope && <Notice>服务边界：{category.scope}</Notice>}
          {isEmotion && (
            <Notice tone="warn">情感倾听 / 关系咨询为<strong>非医疗</strong>定位：不提供心理诊断或治疗；
              如出现自伤等危机情况，平台会推送 12356 援助热线并转人工介入。</Notice>
          )}
        </Card>

        <Card title="作品集案例" note="案例由服务者提交、去标识化并经管理员审核后公开，仅文字展示">
          {portfolios.length === 0 ? <Empty text="该服务者暂无公开案例" /> : (
            <div className="review-list">
              {portfolios.map((p) => (
                <div className="review-item" key={p.id}>
                  <div className="spread">
                    <strong className="small">{p.title}</strong>
                    <span className="tiny dim">{fmtTime(p.created_at)}</span>
                  </div>
                  <div className="small mt-8">{p.summary}</div>
                  {(p.tags || []).length > 0 && (
                    <div className="row mt-8">
                      {(p.tags || []).map((t) => <Badge key={t} text={t} tone="badge-info" />)}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      <Card title="用户评价" note="仅展示审核通过的评价；未审核内容不会出现在任何公开页面" className="mt-24">
        {reviews.length === 0 ? <Empty text="暂无已审核评价" /> : (
          <div className="review-list">
            {reviews.slice(0, 10).map((r) => (
              <div className="review-item" key={r.id}>
                <div className="spread">
                  <span className="stars-mini">{'★'.repeat(r.rating)}{'☆'.repeat(5 - r.rating)}</span>
                  <span className="tiny dim">{fmtTime(r.created_at)}</span>
                </div>
                <div className="small mt-8">{r.comment || <span className="dim">（未填写文字评价）</span>}</div>
              </div>
            ))}
          </div>
        )}
      </Card>

      {user?.role === 'user' && (
        <Notice>如需预约该服务者，可到「预约日程」选择其发布的可服务时段，
          预约时可随单附带{provider.category === 'styling' ? '衣橱快照' : '当下状态快照'}，帮助服务者提前了解你的需求。预约不收取任何费用。</Notice>
      )}
    </>
  )
}
