import type { ReactNode } from 'react'

export function Card({ title, note, action, children, className = '' }: {
  title?: string; note?: string; action?: ReactNode; children: ReactNode; className?: string
}) {
  return (
    <div className={'card ' + className}>
      {(title || action) && (
        <div className="card-head">
          <div>
            {title && <h3 className="card-title">{title}</h3>}
            {note && <div className="card-note mt-8">{note}</div>}
          </div>
          {action}
        </div>
      )}
      {children}
    </div>
  )
}

export function StatCard({ label, value, foot, tone = '' }: {
  label: string; value: ReactNode; foot?: string; tone?: '' | 'accent' | 'blue' | 'amber' | 'red'
}) {
  return (
    <div className={'stat ' + tone}>
      <div className="stat-label">{label}</div>
      <div className="stat-value">{value}</div>
      {foot && <div className="stat-foot">{foot}</div>}
    </div>
  )
}

export function Badge({ text, tone = '' }: { text: string; tone?: string }) {
  return <span className={'badge ' + tone}>{text}</span>
}

export function Notice({ children, tone = '' }: { children: ReactNode; tone?: '' | 'warn' | 'danger' }) {
  const icon = tone === 'danger' ? '!' : tone === 'warn' ? '△' : '✓'
  return (
    <div className={'notice ' + tone}>
      <span className="notice-icon">{icon}</span>
      <div>{children}</div>
    </div>
  )
}

export function Modal({ title, children, onClose, footer }: {
  title: string; children: ReactNode; onClose: () => void; footer?: ReactNode
}) {
  return (
    <div className="overlay" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <h3 className="modal-title">{title}</h3>
        {children}
        {footer && <div className="row mt-24" style={{ justifyContent: 'flex-end' }}>{footer}</div>}
      </div>
    </div>
  )
}

export function Empty({ text = '暂无数据' }: { text?: string }) {
  return <div className="empty">{text}</div>
}

export function PageHead({ title, desc, action }: { title: string; desc?: string; action?: ReactNode }) {
  return (
    <div className="page-head">
      <div>
        <h2 className="page-title">{title}</h2>
        {desc && <p className="page-desc">{desc}</p>}
      </div>
      {action}
    </div>
  )
}

export function Bars({ items }: { items: { label: string; value: number; alt?: boolean }[] }) {
  const max = Math.max(1, ...items.map((i) => i.value))
  return (
    <div className="bars">
      {items.map((i) => (
        <div className="bar-col" key={i.label}>
          <div className="bar-value">{i.value}</div>
          <div className={'bar ' + (i.alt ? 'alt' : '')} style={{ height: Math.max(3, (i.value / max) * 88) + 'px' }} />
          <div className="bar-label">{i.label}</div>
        </div>
      ))}
    </div>
  )
}
