import { useMemo, useState, type FormEvent } from 'react'
import { Gauge, Globe2, Link2, Plus, RefreshCw, Search, Server, Trash2, Zap } from 'lucide-react'
import { EmptyState, Panel, StatusBadge } from '@/components/common'
import SubscriptionsPanel from '@/components/SubscriptionsPanel'
import AmneziaWgPanel from '@/components/AmneziaWgPanel'
import { useDashboard } from '@/hooks/useDashboard'

export default function Proxies() {
  const { snapshot, call, busy } = useDashboard()
  const [query, setQuery] = useState('')
  const [link, setLink] = useState('')
  const [linkError, setLinkError] = useState<string | null>(null)
  const nodes = useMemo(
    () => snapshot?.proxies.filter((proxy) => proxy.name.toLowerCase().includes(query.toLowerCase()) || proxy.server.toLowerCase().includes(query.toLowerCase())) ?? [],
    [snapshot, query],
  )
  if (!snapshot) return null

  const groups = snapshot.groups.filter((group) => group.name !== 'GLOBAL')

  const submitLink = async (event: FormEvent) => {
    event.preventDefault()
    const trimmed = link.trim()
    if (!trimmed) {
      setLinkError('Вставьте ссылку vless://, ss://, trojan://, vmess:// или hy2://')
      return
    }
    if (!/^(vless|ss|trojan|vmess|hy2|hysteria2):\/\//i.test(trimmed)) {
      setLinkError('Ссылка должна начинаться с vless://, ss://, trojan://, vmess:// или hy2://')
      return
    }
    setLinkError(null)
    const added = await call('import_proxy', { link: trimmed })
    if (added) {
      setLink('')
      await call('apply')
    }
  }

  const removeProxy = async (name: string) => {
    const removed = await call('delete_proxy', { name })
    if (removed) await call('apply')
  }

  return <div className="page-stack">
    <div className="toolbar">
      <label className="search-field"><Search /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Найти узел или сервер" aria-label="Поиск прокси" /></label>
      <span className="toolbar-note">Пароли и ключи в списке не отображаются</span>
    </div>

    <Panel title="Добавить VPN по ссылке" description="Быстрый способ добавить обычный сервер (VLESS, Trojan, Shadowsocks, VMess, Hysteria2)">
      <form onSubmit={(event) => void submitLink(event)} className="inline-rule-editor">
        <label className="form-field">
          <span>Ссылка сервера</span>
          <div className="inline-add-row">
            <Link2 className="field-inline-icon" aria-hidden="true" />
            <input aria-label="Ссылка VPN-узла" type="text" value={link} onChange={(event) => setLink(event.target.value)} placeholder="vless://... или hy2://..." />
            <button type="submit" className="button button-primary" disabled={busy !== null}><Plus />Добавить и применить</button>
          </div>
          <p className="field-help">Просто вставьте ссылку от провайдера VPN — сервер сам сохранится и сразу начнёт работать.</p>
        </label>
        {linkError && <p className="form-error" role="alert">{linkError}</p>}
      </form>
    </Panel>

    {groups.map((group) => <Panel key={group.id} title={group.name} description={group.kind === 'select' ? 'Ручной выбор узла' : group.kind === 'url-test' ? 'Автоматический выбор по задержке' : 'Автоматический переход при отказе'} action={<div className="panel-actions"><span className="count-chip">{group.proxies.length} узлов</span><button className="button button-secondary button-small" disabled={busy !== null} onClick={() => void call('test_group', { group: group.name })}><RefreshCw />{busy === 'test_group' ? 'Проверка…' : 'Проверить все'}</button></div>}>
      <div className="proxy-list">{group.proxies.map((name) => nodes.find((proxy) => proxy.name === name)).filter(Boolean).map((proxy) => {
        const item = proxy!
        const canDelete = item.name !== 'DIRECT' && item.name !== 'REJECT'
        return <div className={item.name === group.active ? 'proxy-row proxy-active' : 'proxy-row'} key={`${group.id}-${item.id}-${item.name}`}>
          <span className="proxy-type-icon">{item.protocol === 'direct' ? <Zap /> : <Server />}</span>
          <div className="proxy-name"><strong>{item.name}</strong><span>{item.server}</span></div>
          <span className="protocol-chip">{item.protocol.toUpperCase()}</span>
          <span className="udp-chip">UDP {item.udp ? '✓' : '—'}</span>
          <div className="proxy-latency" title={item.protocol === 'direct' ? 'Прямой маршрут без туннеля' : item.protocol === 'wireguard' ? 'ICMP-пинг через интерфейс туннеля до 1.1.1.1' : 'HTTP-задержка через узел Meow до generate_204'}>
            {item.protocol === 'direct' ? <span className="latency-na">напрямую</span> : item.protocol === 'reject' ? <span className="latency-na">—</span> : <><strong className={item.latency !== null && item.latency !== undefined && item.latency < 80 ? 'latency-good' : ''}>{item.latency ?? '—'}</strong><span>мс</span></>}
          </div>
          <StatusBadge state={item.healthy ? 'healthy' : 'unknown'} label={item.healthy === false ? 'Недоступен' : undefined} />
          <div className="row-actions">
            {(item.protocol !== 'direct' && item.protocol !== 'reject') && <button className="icon-button" title={item.protocol === 'wireguard' ? 'Проверить ICMP-пинг через интерфейс туннеля' : 'Проверить HTTP-задержку через узел Meow'} aria-label={`Проверить ${item.name}`} disabled={busy !== null} onClick={() => void call('test_proxy', { proxy: item.name })}><Gauge /></button>}
            {group.kind === 'select' && item.name !== group.active && <button className="button button-secondary button-small" disabled={busy !== null} onClick={() => void call('select_proxy', { group: group.name, proxy: item.name })}>Выбрать</button>}
            {item.name === group.active && <span className="selected-chip">Выбран</span>}
            {canDelete && <button className="icon-button danger-text" title="Удалить этот VPN / узел" aria-label={`Удалить узел ${item.name}`} disabled={busy !== null} onClick={() => void removeProxy(item.name)}><Trash2 /></button>}
          </div>
        </div>
      })}</div>
      {!group.proxies.some((name) => nodes.some((proxy) => proxy.name === name)) && <EmptyState title="Совпадений нет" detail="Измените поисковый запрос." />}
    </Panel>)}
    {!groups.length && <Panel><EmptyState title="Группы не настроены" detail="Группы появятся после импорта подписки или добавления узлов в конфигурацию." /></Panel>}
    <AmneziaWgPanel />
    <SubscriptionsPanel />
    <div className="info-banner"><Globe2 /><div><strong>Откуда берётся пинг — одно число в строке, карточках и уведомлении</strong><p>Для туннелей AmneziaWG/WireGuard из профилей — ICMP-пинг с роутера через сетевой интерфейс туннеля до 1.1.1.1 (одинаково при кнопке «Проверить все» и по значку на строке). Для прокси-узлов Meow — HTTP-задержка через сам узел до generate_204, и свежий замер сразу записывается в строку. «Пинг DNS» на главной — отдельный прямой ICMP до DNS-сервера роутера без VPN, поэтому его число отличается от пинга туннеля. DIRECT — локальный маршрут без туннеля, пинг не измеряется.</p></div></div>
  </div>
}
