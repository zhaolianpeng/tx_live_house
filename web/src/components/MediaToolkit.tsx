import { useState } from 'react'
import { Badge, Card, Empty } from './ui'
import type { RtcStats, PeerTransport } from '../rtc/peerLink'
import { runPreflight } from '../rtc/preflight'
import type { PreflightReport } from '../rtc/preflight'

const levelTone: Record<string, string> = {
  ok: 'badge-ok', warn: 'badge-warn', fail: 'badge-danger',
}
const levelText: Record<string, string> = { ok: '通过', warn: '提示', fail: '未通过' }

function statTone(v: number, warnAt: number, badAt: number): string {
  if (v >= badAt) return 'qos-bad'
  if (v >= warnAt) return 'qos-warn'
  return 'qos-ok'
}

export default function MediaToolkit({
  iceServers, transport, transportDetail, stats, peerActive, onLog,
}: {
  iceServers: RTCIceServer[]
  transport: PeerTransport | null
  transportDetail: string
  stats: RtcStats | null
  peerActive: boolean
  onLog: (line: string) => void
}) {
  const [report, setReport] = useState<PreflightReport | null>(null)
  const [busy, setBusy] = useState(false)

  async function selfCheck() {
    setBusy(true)
    onLog('开始开播前自检：设备权限 / ICE 候选 / TURN 中继')
    try {
      const r = await runPreflight(iceServers)
      setReport(r)
      onLog(`自检完成：${r.summary === 'ready' ? '全部通过' : r.summary === 'degraded' ? '部分项目需关注' : '存在失败项'}（${r.durationMs}ms，中继 ${r.relayReachable ? '可达' : '未可达'}）`)
    } catch (e) {
      onLog('自检异常：' + (e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card title="通话自检与链路质量" className="mt-16"
      note="开播前探测设备权限与 ICE/TURN 可达性；连麦中按 2 秒采样 QoS（仅本地统计，不上传媒体内容）"
      action={<button className="btn btn-sm" disabled={busy} onClick={() => void selfCheck()}>
        {busy ? '自检中…' : '运行自检'}
      </button>}>
      <div className="qos-grid">
        <div className="qos-cell">
          <div className="qos-label">信令通道</div>
          <div className="qos-value">
            <Badge text={transport === 'websocket' ? 'WebSocket 长连' : transport === 'http' ? 'HTTP 轮询降级' : '未建立'}
              tone={transport === 'websocket' ? 'badge-ok' : transport === 'http' ? 'badge-warn' : ''} />
          </div>
          <div className="tiny dim">{transportDetail || (peerActive ? '正在协商' : '尚未建立跨端连麦')}</div>
        </div>
        <div className="qos-cell">
          <div className="qos-label">下行码率</div>
          <div className={'qos-value ' + (stats ? '' : 'dim')}>{stats ? stats.inboundKbps + ' kbps' : '—'}</div>
          <div className="tiny dim">inbound-rtp 采样</div>
        </div>
        <div className="qos-cell">
          <div className="qos-label">丢包率</div>
          <div className={'qos-value ' + (stats ? statTone(stats.lossRate, 2, 5) : 'dim')}>
            {stats ? stats.lossRate.toFixed(1) + '%' : '—'}
          </div>
          <div className="tiny dim">累计丢失 {stats?.packetsLost ?? 0} 包</div>
        </div>
        <div className="qos-cell">
          <div className="qos-label">往返时延</div>
          <div className={'qos-value ' + (stats?.rttMs != null ? statTone(stats.rttMs, 150, 300) : 'dim')}>
            {stats?.rttMs != null ? stats.rttMs + ' ms' : '—'}
          </div>
          <div className="tiny dim">抖动 {stats?.jitterMs ?? 0} ms</div>
        </div>
        <div className="qos-cell">
          <div className="qos-label">对端分辨率</div>
          <div className="qos-value">{stats?.width ? `${stats.width}×${stats.height ?? 0}` : '—'}</div>
          <div className="tiny dim">ICE {stats?.candidateType || '未知'}</div>
        </div>
        <div className="qos-cell">
          <div className="qos-label">TURN 中继</div>
          <div className="qos-value">
            {report ? <Badge text={report.relayReachable ? '已可达' : '未可达'}
              tone={report.relayReachable ? 'badge-ok' : 'badge-warn'} /> : <span className="dim">未自检</span>}
          </div>
          <div className="tiny dim">{iceServers.length} 组 ICE 配置</div>
        </div>
      </div>

      {report ? (
        <div className="preflight-list mt-16">
          {report.items.map((it) => (
            <div className="preflight-row" key={it.key}>
              <Badge text={levelText[it.level]} tone={levelTone[it.level]} />
              <strong>{it.label}</strong>
              <span className="tiny dim">{it.detail}</span>
            </div>
          ))}
          <div className="tiny dim mt-8">
            自检时间 {new Date(report.checkedAt).toLocaleTimeString('zh-CN', { hour12: false })} ·
            耗时 {report.durationMs}ms · 候选类型 {report.candidateTypes.join(' / ') || '无'}
          </div>
        </div>
      ) : (
        <div className="mt-16"><Empty text="点击「运行自检」查看设备与网络探测结果" /></div>
      )}
    </Card>
  )
}
