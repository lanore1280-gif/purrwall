import { useState, type FormEvent } from 'react'
import { Activity, ArrowDown, ArrowUp, CheckCircle2, Database as Dns, Globe2, Plus, Save, ShieldCheck, Trash2 } from 'lucide-react'
import { Panel } from '@/components/common'
import { SettingToggle } from '@/components/SettingToggle'
import { useDashboard } from '@/hooks/useDashboard'
import type { DnsSettings } from '@/types'

type PingInfo = { ok: boolean; pingMs: number | null }

export default function DnsPage() {
  const { snapshot, call, busy } = useDashboard()
  const [draft, setDraft] = useState<DnsSettings | null>(snapshot?.dns ?? null)
  const [newServer, setNewServer] = useState('')
  const [pingMap, setPingMap] = useState<Record<string, PingInfo>>({})
  const [formError, setFormError] = useState('')
  const [syncedRevision, setSyncedRevision] = useState(snapshot?.revision ?? 0)
  if (snapshot && !snapshot.dirty && syncedRevision !== snapshot.revision) {
    setSyncedRevision(snapshot.revision)
    setDraft(snapshot.dns)
  }
  if (!snapshot || !draft) return null

  const servers = draft.nameservers
  const dp = snapshot.dnsPriority
  const isBusy = busy !== null
  const update = (dns: Partial<DnsSettings>) => { const next = { ...draft, ...dns }; setDraft(next); setFormError('') }

  const addServer = (event?: FormEvent) => {
    event?.preventDefault()
    const s = newServer.trim()
    if (!s) { setFormError('Введите IP-адрес DNS или ссылку https://…/dns-query'); return }
    if (/\s/.test(s)) { setFormError('Адрес DNS не должен содержать пробелов'); return }
    if (servers.includes(s)) { setFormError('Этот DNS-сервер уже есть в списке'); return }
    update({ nameservers: [...servers, s] })
    setNewServer('')
    setFormError('')
  }

  const removeServer = (index: number) => {
    update({ nameservers: servers.filter((_, i) => i !== index) })
  }

  const moveServer = (index: number, delta: number) => {
    const target = index + delta
    if (target < 0 || target >= servers.length) return
    const next = [...servers]
    const tmp = next[index]
    next[index] = next[target]
    next[target] = tmp
    update({ nameservers: next })
  }

  const runPing = async () => {
    if (!servers.length) { setFormError('Добавьте хотя бы один DNS-сервер для проверки пинга'); return }
    setFormError('')
    const result = await call('dns_probe', { servers })
    const arr = result?.dnsProbe as { server: string; ok: boolean; pingMs: number | null }[] | undefined
    if (arr) {
      const map: Record<string, PingInfo> = {}
      for (const item of arr) map[item.server] = { ok: item.ok, pingMs: item.pingMs }
      setPingMap(map)
    }
  }

  const save = async () => {
    if (draft.enabled && !servers.length) { setFormError('Добавьте хотя бы один upstream DNS через кнопку «+ Добавить»'); return }
    if (!/^\S+:\d+$/.test(draft.listen)) { setFormError('Адрес прослушивания должен иметь вид 0.0.0.0:1053'); return }
    setFormError('')
    const saved = await call('update_dns', { dns: { ...draft, nameservers: servers } })
    if (saved) await call('apply')
  }

  return <div className="two-column-page">
    <div className="page-stack">
      <Panel title="Приоритетные DNS для VPN" description="Первый доступный сервер сверху используется всегда · при недоступности переходим к следующему по списку" action={<button type="button" className="button button-secondary button-small" disabled={isBusy || !servers.length} onClick={() => void runPing()}><Activity />{busy === 'dns_probe' ? 'Проверяем…' : 'Проверить пинг'}</button>}>
        {dp && dp.running && servers.length > 0 && <div className={`dns-active-banner${dp.failover ? ' is-failover' : ''}`} data-testid="dns-priority-status">
          <ShieldCheck />
          <div>
            {dp.reachable && dp.activeServer
              ? dp.failover
                ? <><strong>Работает резервный DNS №{(dp.activeIndex ?? 0) + 1}</strong><p>{dp.activeServer} — верхние серверы сейчас не отвечают. Как только приоритетный вернётся, роутер вернётся к нему автоматически.</p></>
                : <><strong>Используется приоритетный DNS №{(dp.activeIndex ?? 0) + 1}</strong><p>{dp.activeServer} · самый верхний доступный сервер из вашего списка</p></>
              : <><strong>Ни один DNS сейчас не ответил</strong><p>{dp.lastError || 'Проверка продолжается автоматически каждые несколько секунд.'}</p></>}
          </div>
        </div>}

        <div className="dns-priority-list" data-testid="dns-priority-list">
          {servers.map((server, index) => {
            const p = pingMap[server]
            return <div className={`dns-priority-row${index === 0 ? ' is-top-priority' : ''}`} key={server} data-server={server}>
              <span className="dns-order-badge">{index + 1}</span>
              <div className="dns-priority-info">
                <code>{server}</code>
                <span className="dns-row-meta">
                  {index === 0 ? 'Высший приоритет — используется первым' : `Приоритет ${index + 1} — используется, если №${index} недоступен`}
                </span>
              </div>
              <span className={`dns-ping-pill ${p ? (p.ok ? 'is-ok' : 'is-down') : ''}`} data-testid={`dns-ping-${index}`}>
                {p ? (p.ok ? `${p.pingMs ?? '—'} мс` : 'Не отвечает') : 'пинг не проверен'}
              </span>
              <div className="dns-order-controls">
                <button type="button" className="icon-button" title="Поднять приоритет (выше)" aria-label={`Поднять DNS ${server}`} disabled={isBusy || index === 0} onClick={() => moveServer(index, -1)}><ArrowUp /></button>
                <button type="button" className="icon-button" title="Понизить приоритет (ниже)" aria-label={`Опустить DNS ${server}`} disabled={isBusy || index === servers.length - 1} onClick={() => moveServer(index, 1)}><ArrowDown /></button>
                <button type="button" className="icon-button danger-text" title="Удалить из списка" aria-label={`Удалить DNS ${server}`} disabled={isBusy} onClick={() => removeServer(index)}><Trash2 /></button>
              </div>
            </div>
          })}
          {servers.length === 0 && <p className="field-help">Список пуст — добавьте хотя бы один сервер ниже.</p>}
        </div>

        <form className="dns-add-row" onSubmit={addServer}>
          <input aria-label="Новый DNS-сервер" placeholder="IP (например 1.1.1.1) или https://…/dns-query" value={newServer} disabled={isBusy} onChange={(e) => setNewServer(e.target.value)} />
          <button type="submit" className="button button-secondary" disabled={isBusy || !newServer.trim()}><Plus />Добавить</button>
        </form>
        <p className="field-help">Стрелки ↑ и ↓ меняют приоритет: верхний DNS используется сперва, до самого нижнего. «Проверить пинг» измеряет реальный отклик сервера, не применяя список.</p>

        {formError && <p className="form-error" role="alert">{formError}</p>}
        <div className="form-actions dns-save-row">
          <button type="button" className="button button-primary" disabled={isBusy} onClick={() => void save()}><Save />{busy === 'apply' ? 'Применяем…' : 'Сохранить и применить DNS'}</button>
          {snapshot.dirty && <span className="field-help">Применение идёт в фоне — статус обновится сам.</span>}
        </div>
      </Panel>

      <Panel title="DNS-резолвер" description="Локальный DNS роутера и настройки для устройств домашней сети">
        <SettingToggle title="Встроенный DNS" description="PurrWall отвечает на DNS-запросы домашних устройств, используя список DNS выше." checked={draft.enabled} disabled={isBusy} icon={<Dns />} onChange={(enabled) => update({ enabled })} />
        <SettingToggle title="DNS-шлюз для клиентов LAN" description="Направляет DNS-запросы телефонов и компьютеров локальной сети в PurrWall." checked={snapshot.settings.dnsHijack} disabled={!draft.enabled || isBusy} icon={<ShieldCheck />} onChange={(dnsHijack) => void call('update_settings', { settings: { ...snapshot.settings, dnsHijack } })} />
        <div className="field-group"><span className="field-label">Режим ответов</span><div className="segmented"><button type="button" className={draft.mode === 'fake-ip' ? 'active' : ''} disabled={!draft.enabled} onClick={() => update({ mode: 'fake-ip' })}>Fake-IP</button><button type="button" className={draft.mode === 'redir-host' ? 'active' : ''} disabled={!draft.enabled} onClick={() => update({ mode: 'redir-host' })}>Redir-host</button></div><p className="field-help">Fake-IP сокращает число удалённых резолвов. Redir-host сохраняет реальные адреса в ответах.</p></div>
        <form className="form-grid dns-advanced-grid" onSubmit={(e) => { e.preventDefault(); void save() }}>
          <label className="form-field"><span>Адрес прослушивания</span><input value={draft.listen} disabled={!draft.enabled} onChange={(event) => update({ listen: event.target.value })} /></label>
          <label className="form-field"><span>Fake-IP диапазон</span><input value={draft.fakeIpRange} disabled={!draft.enabled || draft.mode !== 'fake-ip'} onChange={(event) => update({ fakeIpRange: event.target.value })} /></label>
        </form>
      </Panel>
    </div>
    <Panel title="Как работает приоритет DNS" description="Один понятный путь от клиента до выбранного резолвера">
      <div className="dns-flow"><div><span><Globe2 /></span><strong>Клиент LAN</strong><small>DNS-запрос</small></div><i>→</i><div><span><ShieldCheck /></span><strong>PurrWall</strong><small>{draft.enabled ? draft.mode : 'выключен'}</small></div><i>→</i><div><span><CheckCircle2 /></span><strong>DNS №1</strong><small>{servers.length} серверов в очереди</small></div></div>
      <div className="info-banner compact"><ShieldCheck /><div><strong>Строго сверху вниз</strong><p>Фоновая проверка на роутере проверяет список начиная с первого адреса и ставит на вершину только первый ответивший DNS. Если он стал недоступен — переходит к следующему и так до конца списка.</p></div></div>
    </Panel>
  </div>
}
