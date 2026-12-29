import { Activity, ArrowDown, ArrowUp, Cpu, Flame, HardDrive, MemoryStick, Router } from 'lucide-react'
import { Panel, StatusBadge } from '@/components/common'
import { useDashboard } from '@/hooks/useDashboard'

function pluralCores(n: number): string {
  const mod100 = n % 100
  const mod10 = n % 10
  if (mod100 >= 11 && mod100 <= 14) return 'ядер'
  if (mod10 === 1) return 'ядро'
  if (mod10 >= 2 && mod10 <= 4) return 'ядра'
  return 'ядер'
}

function toMbps(bytesPerSec: number): string {
  const mbps = (bytesPerSec * 8) / 1_000_000
  if (mbps >= 100) return String(Math.round(mbps))
  if (mbps >= 10) return mbps.toFixed(1)
  return mbps.toFixed(1)
}

function MeterBar({ percent, tone = 'accent' }: { percent: number; tone?: 'accent' | 'cyan' | 'green' | 'warn' | 'danger' }) {
  const clamped = Math.max(0, Math.min(100, Number.isFinite(percent) ? percent : 0))
  return <div className={`meter-track tone-${tone}`}><div className="meter-fill" style={{ width: `${clamped}%` }} /></div>
}

export default function RouterPanel() {
  const { snapshot } = useDashboard()
  if (!snapshot) return null
  const { router, traffic, service, groups } = snapshot
  const mainGroup = groups[0]
  const activeName = mainGroup?.active ?? '—'

  const temp = router.temperatureC
  const tempTone = temp === null ? 'accent' : temp > 80 ? 'danger' : temp > 65 ? 'warn' : 'green'
  const tempLabel = temp === null ? 'Датчик не найден' : temp > 80 ? 'Горячо' : temp > 65 ? 'Тёплый' : 'Норма'
  const cpuPct = router.cpuUsagePercent

  return <Panel
    className="router-panel"
    title="Скорость и ресурсы роутера"
    description={`Живой мониторинг ядра Meow и железа OpenWrt · Маршрут: ${activeName}`}
    action={<StatusBadge state={service.state} label={`${service.backend} ${service.version || ''}`} />}
  >
    <div className="router-hero-grid">
      <div className="router-speed-hero">
        <div className="speed-ring-wrap" aria-hidden="true">
          <div className="speed-ring-outer" />
          <div className="speed-ring-inner" />
          <div className="speed-ring-core" />
        </div>
        <div className="router-speed-numbers">
          <div className="router-model-line"><Router />{router.model || 'OpenWrt Router'}</div>
          <div className="speed-pair">
            <div className="speed-metric speed-down">
              <span className="speed-label"><ArrowDown />Загрузка</span>
              <strong>{toMbps(traffic.download)}</strong>
              <small>Мбит/с</small>
            </div>
            <div className="speed-metric speed-up">
              <span className="speed-label"><ArrowUp />Отдача</span>
              <strong>{toMbps(traffic.upload)}</strong>
              <small>Мбит/с</small>
            </div>
          </div>
          <p className="speed-sub">Активных соединений: {traffic.connections} · Состояние: {service.state === 'running' ? 'онлайн' : service.state === 'stopped' ? 'остановлено' : 'проверка'}</p>
          <div className="dns-ping-line" title="Проверка времени ответа DNS-сервера роутера каждые 2 секунды">
            <span className="dns-ping-dot" />
            <span>Пинг DNS (<b>{router.dnsServer || '8.8.8.8'}</b>):</span>
            <strong>{router.dnsPingMs !== null && router.dnsPingMs !== undefined ? `${router.dnsPingMs} мс` : 'замер…'}</strong>
          </div>
        </div>
      </div>

      <div className="resource-grid">
        <div className="resource-card">
          <div className="resource-head"><Cpu /><span>Процессор</span></div>
          <div className="resource-value cpu-name">{router.cpuModel}</div>
          <p className="resource-sub">{router.cpuCores} {pluralCores(router.cpuCores)} · {router.model || 'роутер'}</p>
          <MeterBar percent={cpuPct ?? 0} tone="accent" />
          <p className="resource-foot">Загрузка CPU: <b>{cpuPct !== null ? `${cpuPct}%` : 'замер…'}</b></p>
        </div>

        <div className="resource-card">
          <div className="resource-head"><Flame /><span>Температура</span></div>
          <div className="resource-value">{temp !== null ? `${temp.toFixed(1)}` : '—'}{temp !== null && <small> °C</small>}</div>
          <p className="resource-sub">{tempLabel}</p>
          <MeterBar percent={temp !== null ? Math.min(100, (temp / 100) * 100) : 0} tone={tempTone} />
          <p className="resource-foot">Load average: <b>{router.loadAverage.length ? router.loadAverage.map((v) => v.toFixed(2)).join(' / ') : '—'}</b></p>
        </div>

        <div className="resource-card">
          <div className="resource-head"><MemoryStick /><span>Оперативная память (RAM)</span></div>
          <div className="resource-value">{router.ramPercent.toFixed(0)}<small> %</small></div>
          <p className="resource-sub">{router.ramUsedMb} из {router.ramTotalMb} МБ занято</p>
          <MeterBar percent={router.ramPercent} tone="cyan" />
          <p className="resource-foot">Нагрузка на память процесса и системы</p>
        </div>

        <div className="resource-card">
          <div className="resource-head"><HardDrive /><span>Память флеш (Flash / Overlay)</span></div>
          <div className="resource-value">{router.flashPercent.toFixed(0)}<small> %</small></div>
          <p className="resource-sub">{router.flashUsedMb} из {router.flashTotalMb} МБ занято</p>
          <MeterBar percent={router.flashPercent} tone="green" />
          <p className="resource-foot">Свободно: {Math.max(0, router.flashTotalMb - router.flashUsedMb)} МБ под настройки</p>
        </div>

        <div className="resource-card dns-ping-card">
          <div className="resource-head"><Activity /><span>Пинг DNS ({router.dnsServer || '8.8.8.8'})</span></div>
          <div className="resource-value">{router.dnsPingMs !== null && router.dnsPingMs !== undefined ? `${router.dnsPingMs}` : '—'}{router.dnsPingMs !== null && router.dnsPingMs !== undefined && <small> мс</small>}</div>
          <p className="resource-sub">DNS-сервер: {router.dnsServer || '8.8.8.8'}</p>
          <MeterBar percent={router.dnsPingMs !== null && router.dnsPingMs !== undefined ? Math.min(100, (router.dnsPingMs / 150) * 100) : 0} tone={(router.dnsPingMs ?? 0) > 100 ? 'warn' : 'green'} />
          <p className="resource-foot">Отклик DNS каждые 2 секунды · меньше — лучше</p>
        </div>
      </div>
    </div>
  </Panel>
}
