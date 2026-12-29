import { useRef, useState, type ReactNode, type PointerEvent as ReactPointerEvent } from 'react'
import { AlertCircle, Check, LoaderCircle, Minus } from 'lucide-react'
import type { ServiceState, Severity, TrafficPoint } from '@/types'
import { cn } from '@/lib/utils'
import { formatTime } from '@/lib/format'

export function Panel({ title, description, action, children, className }: { title?: string; description?: string; action?: ReactNode; children: ReactNode; className?: string }) {
  return <section className={cn('panel', className)}>
    {(title || action) && <div className="panel-header"><div>{title && <h2>{title}</h2>}{description && <p>{description}</p>}</div>{action}</div>}
    <div className="panel-body">{children}</div>
  </section>
}

export function StatusBadge({ state, label }: { state: ServiceState | Severity | 'healthy' | 'unknown'; label?: string }) {
  const labels: Record<string, string> = { running: 'Работает', stopped: 'Остановлен', degraded: 'Деградация', success: 'Успешно', info: 'Информация', warning: 'Внимание', error: 'Ошибка', healthy: 'Доступен', unknown: 'Не проверен' }
  return <span className={cn('status-badge', `status-${state}`)}><span className="status-dot" />{label ?? labels[state]}</span>
}

export function Spinner({ label = 'Загрузка' }: { label?: string }) {
  return <span className="spinner"><LoaderCircle aria-hidden="true" />{label}</span>
}

export function EmptyState({ title, detail }: { title: string; detail: string }) {
  return <div className="empty-state"><Minus aria-hidden="true" /><strong>{title}</strong><p>{detail}</p></div>
}

export function ErrorState({ message, retry }: { message: string; retry?: () => void }) {
  return <div className="error-state" role="alert"><AlertCircle aria-hidden="true" /><div><strong>Данные недоступны</strong><p>{message}</p></div>{retry && <button className="button button-secondary" onClick={retry}>Повторить</button>}</div>
}

function formatSpeedShort(bytesPerSec: number): string {
  const mbps = (bytesPerSec * 8) / 1_000_000
  if (mbps >= 100) return `${Math.round(mbps)} Мбит/с`
  if (mbps >= 1) return `${mbps.toFixed(1)} Мбит/с`
  const kbps = (bytesPerSec * 8) / 1_000
  return kbps >= 1 ? `${Math.round(kbps)} Кбит/с` : '0 Кбит/с'
}

function formatAxisMbps(bytesPerSec: number, maxMbps: number): string {
  const mbps = (bytesPerSec * 8) / 1_000_000
  if (maxMbps < 5) return mbps.toFixed(1)
  return String(Math.round(mbps))
}

export function TrafficChart({ data, compact = false }: { data: TrafficPoint[]; compact?: boolean }) {
  const svgRef = useRef<SVGSVGElement | null>(null)
  const [cursorRatio, setCursorRatio] = useState<number | null>(null)
  const width = 900
  const height = compact ? 180 : 260
  const padding = { top: 22, right: 16, bottom: 30, left: 50 }
  const plotW = width - padding.left - padding.right
  const plotH = height - padding.top - padding.bottom
  const max = Math.max(1, ...data.flatMap((point) => [point.download, point.upload])) * 1.15
  const maxMbps = (max * 8) / 1_000_000

  const x = (ratio: number) => padding.left + ratio * plotW
  const y = (value: number) => padding.top + plotH * (1 - value / max)
  const path = (key: 'download' | 'upload') => data.map((point, index) => {
    const rx = data.length > 1 ? index / (data.length - 1) : 0
    return `${index ? 'L' : 'M'} ${x(rx).toFixed(1)} ${y(point[key]).toFixed(1)}`
  }).join(' ')

  const handlePointerMove = (event: ReactPointerEvent<SVGSVGElement>) => {
    const svg = svgRef.current
    if (!svg || data.length === 0) return
    const rect = svg.getBoundingClientRect()
    if (rect.width <= 0) return
    const vx = ((event.clientX - rect.left) / rect.width) * width
    const ratio = Math.max(0, Math.min(1, (vx - padding.left) / plotW))
    setCursorRatio(ratio)
  }

  const handlePointerLeave = () => setCursorRatio(null)

  const activeIndex = cursorRatio !== null && data.length > 0
    ? Math.round(cursorRatio * (data.length - 1))
    : null
  const activePoint = activeIndex !== null ? data[activeIndex] : null

  let markerDownY = 0
  let markerUpY = 0
  if (cursorRatio !== null && data.length > 0) {
    const pos = cursorRatio * (data.length - 1)
    const i0 = Math.floor(pos)
    const i1 = Math.min(i0 + 1, data.length - 1)
    const frac = pos - i0
    const downVal = data[i0].download + (data[i1].download - data[i0].download) * frac
    const upVal = data[i0].upload + (data[i1].upload - data[i0].upload) * frac
    markerDownY = y(downVal)
    markerUpY = y(upVal)
  }
  const cursorX = cursorRatio !== null ? x(cursorRatio) : 0
  const cursorLeftPct = (cursorX / width) * 100
  const tooltipOnLeft = cursorLeftPct > 62

  return <div className="traffic-chart interactive-chart" onMouseLeave={handlePointerLeave}>
    <div className="chart-legend">
      <span><i className="legend-download" />Загрузка</span>
      <span><i className="legend-upload" />Отдача</span>
      <span className="chart-unit-label">Мбит/с · наведите для замера</span>
    </div>
    {data.length ? <>
      <svg
        ref={svgRef}
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label={`График скорости WAN. Максимум ${formatSpeedShort(max)}`}
        preserveAspectRatio="none"
        className="traffic-svg"
        onPointerMove={handlePointerMove}
        onMouseMove={handlePointerMove}
        onMouseLeave={handlePointerLeave}
        onPointerLeave={handlePointerLeave}
      >
        <defs><linearGradient id="traffic-fill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="var(--ns-accent)" stopOpacity=".24" /><stop offset="100%" stopColor="var(--ns-accent)" stopOpacity="0" /></linearGradient></defs>
        {[0, .25, .5, .75, 1].map((ratio) => <g key={ratio}><line className="chart-grid" x1={padding.left} x2={width - padding.right} y1={y(max * ratio)} y2={y(max * ratio)} /><text className="chart-axis" x={padding.left - 9} y={y(max * ratio) + 4} textAnchor="end">{formatAxisMbps(max * ratio, maxMbps)}</text></g>)}
        <path className="chart-area" d={`${path('download')} L ${x(1)} ${height - padding.bottom} L ${x(0)} ${height - padding.bottom} Z`} />
        <path className="chart-line chart-download" d={path('download')} />
        <path className="chart-line chart-upload" d={path('upload')} />
        {[0, Math.floor((data.length - 1) / 2), data.length - 1].filter((v, i, a) => a.indexOf(v) === i).map((index) => {
          const rx = data.length > 1 ? index / (data.length - 1) : 0
          return <text key={`lbl-${index}`} className="chart-axis" x={x(rx)} y={height - 6} textAnchor={index === 0 ? 'start' : index === data.length - 1 ? 'end' : 'middle'}>{formatTime(data[index].time)}</text>
        })}
        {cursorRatio !== null && <g className="chart-cursor-layer" pointerEvents="none">
          <line className="chart-crosshair" x1={cursorX} x2={cursorX} y1={padding.top - 6} y2={height - padding.bottom} />
          <circle className="chart-hover-dot dot-upload" cx={cursorX} cy={markerUpY} r={5.5} />
          <circle className="chart-hover-dot dot-download" cx={cursorX} cy={markerDownY} r={6} />
        </g>}
      </svg>
      {activePoint && cursorRatio !== null && <div
        className={`chart-tooltip${tooltipOnLeft ? ' tooltip-left' : ''}`}
        style={{ left: `${cursorLeftPct}%` }}
        role="tooltip"
        data-sample-index={activeIndex ?? undefined}
      >
        <div className="chart-tooltip-time">{formatTime(activePoint.time)}</div>
        <div className="chart-tooltip-row down"><span className="tt-dot" /><span>Загрузка</span><strong>{formatSpeedShort(activePoint.download)}</strong></div>
        <div className="chart-tooltip-row up"><span className="tt-dot" /><span>Отдача</span><strong>{formatSpeedShort(activePoint.upload)}</strong></div>
      </div>}
    </> : <EmptyState title="Трафика пока нет" detail="График появится после первых соединений." />}
  </div>
}

export function CheckMark({ passed }: { passed: boolean }) {
  return passed ? <Check className="icon-success" aria-label="Да" /> : <Minus aria-label="Нет" />
}
