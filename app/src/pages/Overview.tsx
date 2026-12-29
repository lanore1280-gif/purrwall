import { ChevronRight, CircleCheck, Clock3, Globe2, Route, ShieldCheck } from 'lucide-react'
import { Link } from 'react-router'
import { EmptyState, Panel, StatusBadge, TrafficChart } from '@/components/common'
import RegionPanel from '@/components/RegionPanel'
import RouterPanel from '@/components/RouterPanel'
import UpdatesPanel from '@/components/UpdatesPanel'
import { formatTime } from '@/lib/format'
import { useDashboard } from '@/hooks/useDashboard'

export default function Overview() {
  const { snapshot, call, busy } = useDashboard()
  if (!snapshot) return null
  const mainGroup = snapshot.groups[0]
  const active = snapshot.proxies.find((proxy) => proxy.name === mainGroup?.active)
  return <div className="dashboard-grid">
    <RouterPanel />

    <RegionPanel />

    <UpdatesPanel />

    <Panel title="Трафик" description={`Реальная скорость на WAN-интерфейсе роутера (${snapshot.traffic.wanInterface || 'wan'}) · последние 60 секунд`} className="traffic-panel" action={<span className="live-label"><span />LIVE</span>}><TrafficChart data={snapshot.traffic.history} /></Panel>

    <Panel title="Активный маршрут" description={mainGroup ? `Группа ${mainGroup.name}` : 'Группа не настроена'} className="active-panel">
      {mainGroup && active ? <div className="active-proxy"><div className="proxy-orb"><Globe2 /></div><StatusBadge state={active.healthy ? 'healthy' : 'unknown'} /><h3>{active.name}</h3><p>{active.protocol.toUpperCase()} · {active.server}</p><div className="latency-large"><strong>{active.latency ?? '—'}</strong><span>мс</span></div><label className="field-label" htmlFor="active-proxy">Быстрое переключение</label><select id="active-proxy" value={mainGroup.active} disabled={busy !== null} onChange={(event) => void call('select_proxy', { group: mainGroup.name, proxy: event.target.value })}>{mainGroup.proxies.map((name) => <option key={name}>{name}</option>)}</select><Link className="text-link" to="/proxies">Все узлы <ChevronRight /></Link></div> : <EmptyState title="Нет активного узла" detail="Добавьте прокси и выберите его в группе." />}
    </Panel>

    <Panel title="Маршрутизация" description="Текущий сетевой профиль" action={<Link to="/routing" className="icon-button" aria-label="Открыть маршрутизацию"><ChevronRight /></Link>}>
      <div className="routing-summary"><div><span className="summary-icon"><Route /></span><span><small>Режим шлюза</small><strong>{snapshot.settings.transparentProxy ? snapshot.settings.tcpMode === 'tproxy' ? 'TPROXY' : 'REDIRECT' : 'Только explicit proxy'}</strong></span></div><div><span className="summary-icon"><ShieldCheck /></span><span><small>DNS</small><strong>{snapshot.dns.enabled ? snapshot.dns.mode : 'Выключен'}</strong></span></div><div><span className="summary-icon"><CircleCheck /></span><span><small>Правила</small><strong>{snapshot.rules.length} активных</strong></span></div></div>
    </Panel>

    <Panel title="Последняя проверка" description="Состояние основных компонентов" action={<Link to="/diagnostics" className="text-link">Подробнее <ChevronRight /></Link>}>
      <div className="diagnostic-mini">{snapshot.diagnostics.slice(0, 3).map((item) => <div key={item.id}><span className={`diagnostic-dot ${item.status}`} /> <span>{item.label}</span><small>{item.status === 'passed' ? 'ОК' : item.status === 'not-run' ? 'Не проверено' : 'Ошибка'}</small></div>)}</div>
    </Panel>

    <Panel title="События" description="Последние изменения и результаты проверок" className="events-panel">
      {snapshot.events.length ? <div className="event-list">{snapshot.events.slice(0, 4).map((event) => <div className="event-row" key={event.id}><span className={`event-icon event-${event.severity}`}><Clock3 /></span><div><p>{event.message}</p><time>{formatTime(event.time)}</time></div></div>)}</div> : <EmptyState title="Событий пока нет" detail="Здесь появятся изменения конфигурации и состояния службы." />}
    </Panel>
  </div>
}
