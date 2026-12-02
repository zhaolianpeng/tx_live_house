import { useEffect, useRef, useState } from 'react'
import { Card } from './ui'
import type { WhiteboardMessage } from '../rtc/peerLink'

/**
 * 协作白板（v2.2）：P2P DataChannel 同步笔画，不经过服务端、不留存。
 * 坐标用 0~1 归一化值传输，双方画布尺寸不同也能对齐。
 */

const PALETTE = ['#2f3542', '#35c9a3', '#e5a94b', '#f2777a', '#5b8def', '#a06ee1']
const WIDTHS = [2, 4, 8]

function drawSeg(ctx: CanvasRenderingContext2D, m: WhiteboardMessage, w: number, h: number): void {
  if (m.t !== 'seg' || m.x0 == null || m.y0 == null || m.x1 == null || m.y1 == null) return
  ctx.strokeStyle = m.color || '#2f3542'
  ctx.lineWidth = m.width || 2
  ctx.lineCap = 'round'
  ctx.lineJoin = 'round'
  ctx.beginPath()
  ctx.moveTo(m.x0 * w, m.y0 * h)
  ctx.lineTo(m.x1 * w, m.y1 * h)
  ctx.stroke()
}

export default function Whiteboard({ send, connected }: {
  send: (msg: WhiteboardMessage) => void
  connected: boolean
}) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null)
  const drawingRef = useRef(false)
  const lastRef = useRef<{ x: number; y: number } | null>(null)
  const [color, setColor] = useState(PALETTE[0])
  const [width, setWidth] = useState(WIDTHS[1])
  const [strokeCount, setStrokeCount] = useState(0)

  useEffect(() => {
    // 外部（对端）笔画通过这个回调注入 —— 由父组件把 peerLink.onWhiteboard 接到 window 自定义事件。
    const onRemote = (e: Event) => {
      const detail = (e as CustomEvent<WhiteboardMessage>).detail
      const cv = canvasRef.current
      if (!cv) return
      const ctx = cv.getContext('2d')
      if (!ctx) return
      if (detail.t === 'clear') {
        ctx.clearRect(0, 0, cv.width, cv.height)
        setStrokeCount(0)
      } else {
        drawSeg(ctx, detail, cv.width, cv.height)
        setStrokeCount((n) => n + 1)
      }
    }
    window.addEventListener('wb-remote', onRemote as EventListener)
    return () => window.removeEventListener('wb-remote', onRemote as EventListener)
  }, [])

  function pos(e: React.PointerEvent<HTMLCanvasElement>): { x: number; y: number } {
    const rect = e.currentTarget.getBoundingClientRect()
    return {
      x: Math.min(1, Math.max(0, (e.clientX - rect.left) / rect.width)),
      y: Math.min(1, Math.max(0, (e.clientY - rect.top) / rect.height)),
    }
  }

  function onDown(e: React.PointerEvent<HTMLCanvasElement>): void {
    if (!connected) return
    drawingRef.current = true
    lastRef.current = pos(e)
    e.currentTarget.setPointerCapture(e.pointerId)
  }

  function onMove(e: React.PointerEvent<HTMLCanvasElement>): void {
    if (!drawingRef.current || !connected) return
    const p = pos(e)
    const last = lastRef.current
    if (last) {
      const msg: WhiteboardMessage = {
        t: 'seg', x0: last.x, y0: last.y, x1: p.x, y1: p.y, color, width,
      }
      const cv = canvasRef.current
      const ctx = cv?.getContext('2d')
      if (cv && ctx) {
        drawSeg(ctx, msg, cv.width, cv.height)
        send(msg)
        setStrokeCount((n) => n + 1)
      }
    }
    lastRef.current = p
  }

  function onUp(): void {
    drawingRef.current = false
    lastRef.current = null
  }

  function clear(): void {
    const cv = canvasRef.current
    const ctx = cv?.getContext('2d')
    if (cv && ctx) ctx.clearRect(0, 0, cv.width, cv.height)
    setStrokeCount(0)
    send({ t: 'clear' })
  }

  return (
    <Card title="协作白板" className="mt-16"
      note={connected ? '双方实时同步（P2P 数据通道，内容不经服务端、不留存）' : '跨端链路连通后可协作'}>
      <div className="row mb-8" style={{ flexWrap: 'wrap', gap: 6 }}>
        {PALETTE.map((c) => (
          <button key={c} type="button" className={'wb-color ' + (color === c ? 'on' : '')}
            style={{ background: c }} onClick={() => setColor(c)} aria-label={'颜色 ' + c} />
        ))}
        <span className="wb-sep" />
        {WIDTHS.map((w) => (
          <button key={w} type="button" className={'wb-width ' + (width === w ? 'on' : '')}
            onClick={() => setWidth(w)} aria-label={'粗细 ' + w}>
            <span style={{ width: w * 2.2, height: w * 2.2 }} />
          </button>
        ))}
        <span className="wb-sep" />
        <button className="btn btn-sm" onClick={clear} disabled={!connected}>清空双方画板</button>
        <span className="tiny dim">{strokeCount} 笔</span>
      </div>
      <canvas ref={canvasRef} width={640} height={360} className="wb-canvas"
        onPointerDown={onDown} onPointerMove={onMove} onPointerUp={onUp} onPointerLeave={onUp} />
    </Card>
  )
}
