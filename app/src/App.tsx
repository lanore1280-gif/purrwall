import { useEffect, useState } from 'react'
import { Navigate, NavLink, Outlet, Route, Routes, useLocation } from 'react-router'
import { Activity, Ban, Cable, CheckCircle2, ChevronDown, CircleGauge, Database as Dns, FlaskConical, Laptop, ListFilter, Menu, Moon, Pause, Play, RefreshCw, RotateCcw, Save, Settings, Shield, ShieldCheck, Sun, X, Zap } from 'lucide-react'
import { usePurrwall } from '@/hooks/usePurrwall'
import { useTheme, type Theme } from '@/hooks/useTheme'
import type { DashboardContext } from '@/hooks/useDashboard'
import { ErrorState, Spinner, StatusBadge } from '@/components/common'
import { formatUptime } from '@/lib/format'
import Overview from '@/pages/Overview'
import Proxies from '@/pages/Proxies'
import Routing from '@/pages/Routing'
import DnsPage from '@/pages/Dns'
import DohPage from '@/pages/Doh'
import AdBlockPage from '@/pages/AdBlock'
import Clients from '@/pages/Clients'
import Diagnostics from '@/pages/Diagnostics'
import SettingsPage from '@/pages/Settings'
import './App.css'

const navigation = [
  { to: '/', label: 'Обзор', icon: CircleGauge },
  { to: '/proxies', label: 'Прокси', icon: Cable },
  { to: '/routing', label: 'Маршрутизация', icon: ListFilter },
  { to: '/dns', label: 'DNS', icon: Dns },
  { to: '/doh', label: 'DNS over HTTPS', icon: Shield },
  { to: '/adblock', label: 'Блокировка рекламы', icon: Ban },
  { to: '/clients', label: 'Клиенты', icon: Laptop },
  { to: '/diagnostics', label: 'Диагностика', icon: Activity },
  { to: '/settings', label: 'Настройки', icon: Settings },
]

const titles: Record<string, [string, string]> = {
  '/': ['Обзор сети', 'Состояние и трафик вашего шлюза в реальном времени'],
  '/proxies': ['Прокси и группы', 'Узлы, задержка и политика выбора маршрута'],
  '/routing': ['Маршрутизация', 'Правила обрабатываются сверху вниз'],
  '/dns': ['DNS', 'Разрешение имён и защита от утечек запросов'],
  '/doh': ['DNS over HTTPS', 'Шифрованный DNS для телефонов, планшетов и браузеров · профиль для iOS и инструкции'],
  '/adblock': ['Блокировка рекламы', 'Фильтрация рекламы, трекеров и вредоносных доменов на уровне DNS'],
  '/clients': ['Клиенты', 'Активные устройства и их маршруты'],
  '/diagnostics': ['Диагностика', 'Проверки конфигурации и сетевого пути'],
  '/settings': ['Настройки', 'Служба, прозрачный прокси и безопасность'],
}

function ThemeControl({ theme, setTheme }: { theme: Theme; setTheme: (theme: Theme) => void }) {
  return <label className="theme-control"><span className="sr-only">Тема интерфейса</span>{theme === 'dark' ? <Moon /> : <Sun />}<select value={theme} onChange={(event) => setTheme(event.target.value as Theme)}><option value="system">Системная</option><option value="light">Светлая</option><option value="dark">Тёмная</option></select><ChevronDown /></label>
}

function Shell() {
  const dashboard = usePurrwall()
  const { snapshot, loading, stale, error, busy, notice, paused, setPaused, refresh, call, api } = dashboard
  const { theme, setTheme } = useTheme()
  const [menuOpen, setMenuOpen] = useState(false)
  const [serviceOpen, setServiceOpen] = useState(false)
  const location = useLocation()
  const [title, subtitle] = titles[location.pathname] ?? titles['/']

  useEffect(() => {
    const close = (event: KeyboardEvent) => { if (event.key === 'Escape') { setMenuOpen(false); setServiceOpen(false) } }
    window.addEventListener('keydown', close)
    return () => window.removeEventListener('keydown', close)
  }, [])

  return <div className="app-shell">
    <a className="skip-link" href="#main-content">К основному содержимому</a>
    {menuOpen && <button className="menu-backdrop" aria-label="Закрыть меню" onClick={() => setMenuOpen(false)} />}
    <aside className={menuOpen ? 'sidebar sidebar-open' : 'sidebar'}>
      <div className="brand"><span className="brand-mark"><img src={window.PurrwallRuntime?.logoUrl ?? '/assets/logo.png'} alt="PurrWall" /></span><span>Purr<b>Wall</b></span><button className="icon-button sidebar-close" aria-label="Закрыть меню" onClick={() => setMenuOpen(false)}><X /></button></div>
      <div className="workspace-label">РАБОЧЕЕ ПРОСТРАНСТВО</div>
      <nav className="main-nav" aria-label="Основная навигация">
        {navigation.map(({ to, label, icon: Icon }) => <NavLink key={to} to={to} end={to === '/'} onClick={() => { setMenuOpen(false); setServiceOpen(false) }}><Icon /><span>{label}</span>{to === '/proxies' && snapshot && <span className="nav-count">{snapshot.proxies.filter((item) => item.protocol !== 'direct').length}</span>}</NavLink>)}
      </nav>
      <div className="sidebar-bottom">
        <div className="router-card"><div className="router-icon"><Zap /></div><div><strong>OpenWrt Gateway</strong><span>192.168.1.1</span></div><span className="online-pin" /></div>
        <div className="build-label">PURRWALL · OPENWRT</div>
      </div>
    </aside>

    <div className="app-content">
      <div className="topbar">
        <button className="icon-button menu-button" aria-label="Открыть меню" onClick={() => setMenuOpen(true)}><Menu /></button>
        <div className="breadcrumb"><span>PurrWall</span><span>/</span><strong>{title}</strong></div>
        <div className="topbar-actions">
          {api?.mode === 'luci' && <a className="button button-secondary" href="/cgi-bin/luci/admin/status/overview">LuCI</a>}
          {api?.mode === 'preview' && <span className="preview-badge"><FlaskConical />Preview</span>}
          <button className={paused ? 'icon-button active' : 'icon-button'} title={paused ? 'Возобновить обновление' : 'Приостановить обновление'} aria-label={paused ? 'Возобновить обновление' : 'Приостановить обновление'} onClick={() => setPaused(!paused)}>{paused ? <Play /> : <Pause />}</button>
          <ThemeControl theme={theme} setTheme={setTheme} />
          {snapshot && <div className="service-menu">
            <button className="service-trigger" aria-expanded={serviceOpen} onClick={() => setServiceOpen(!serviceOpen)}><StatusBadge state={snapshot.service.state} /><ChevronDown /></button>
            {serviceOpen && <div className="service-popover"><strong>Служба PurrWall</strong><p>{snapshot.service.backend} {snapshot.service.version} · {formatUptime(snapshot.service.uptimeSeconds)}</p>{snapshot.service.state === 'stopped' ? <button onClick={() => void call('service', { action: 'start' })} disabled={busy !== null}><Play />Запустить</button> : <><button onClick={() => void call('service', { action: 'restart' })} disabled={busy !== null}><RefreshCw />Перезапустить</button><button className="danger-text" onClick={() => void call('service', { action: 'stop' })} disabled={busy !== null}><Pause />Остановить</button></>}</div>}
          </div>}
        </div>
      </div>

      <main id="main-content" className="main-content">
        <div className="page-heading"><div><div className="heading-line"><h1>{title}</h1>{stale && <span className="stale-badge">Данные устарели</span>}</div><p>{subtitle}</p></div>{!['/', '/adblock', '/doh', '/dns'].includes(location.pathname) && <div className="page-actions">
          <button className="button button-secondary" onClick={() => void call('validate')} disabled={!snapshot || busy !== null || snapshot?.applyJob?.running}><ShieldCheck />{busy === 'validate' ? 'Проверка…' : 'Проверить'}</button>
          {snapshot?.dirty && <button className="button button-ghost" onClick={() => void call('revert')} disabled={busy !== null || snapshot?.applyJob?.running}><RotateCcw />Отменить</button>}
          <button className="button button-secondary" onClick={() => void call('save')} disabled={!snapshot?.dirty || busy !== null || snapshot?.applyJob?.running}><Save />Сохранить</button>
          <button className="button button-primary" onClick={() => void call('apply')} disabled={!snapshot || busy !== null || snapshot?.applyJob?.running}><Zap />{busy === 'apply' || snapshot?.applyJob?.running ? 'Применение…' : 'Сохранить и применить'}</button>
        </div>}</div>
        {snapshot?.applyJob?.running && <div className="apply-job-banner" role="status"><RefreshCw className="apply-spin" /><div><strong>Применяем изменения на роутере…</strong><span>{snapshot.applyJob.stage || 'Страница обновится автоматически — можно продолжать смотреть разделы.'}</span></div></div>}
        {error && snapshot && <div className="inline-alert"><span>{error}</span><button onClick={() => void refresh()}>Обновить</button></div>}
        {notice && <div className={notice.error ? 'toast toast-error' : 'toast'} role="status">{notice.error ? <X /> : <CheckCircle2 />}<span>{notice.text}</span></div>}
        {loading && !snapshot ? <div className="initial-loading"><Spinner label="Получаем состояние маршрутизатора" /></div> : !snapshot ? <ErrorState message={error ?? 'Снимок состояния не получен'} retry={() => void refresh()} /> : <Outlet context={dashboard satisfies DashboardContext} />}
      </main>
      <div className="app-footer"><span>PurrWall · Rust + Meow</span><span>{snapshot ? `Ревизия ${snapshot.revision} · ${paused ? 'обновление приостановлено' : 'данные 3 с · скорость 2 с'}` : 'Нет соединения'}</span></div>
    </div>
  </div>
}

export default function App() {
  return <Routes><Route element={<Shell />}><Route index element={<Overview />} /><Route path="proxies" element={<Proxies />} /><Route path="routing" element={<Routing />} /><Route path="dns" element={<DnsPage />} /><Route path="doh" element={<DohPage />} /><Route path="adblock" element={<AdBlockPage />} /><Route path="clients" element={<Clients />} /><Route path="diagnostics" element={<Diagnostics />} /><Route path="settings" element={<SettingsPage />} /><Route path="*" element={<Navigate to="/" replace />} /></Route></Routes>
}
