import { useState, type FormEvent } from 'react'
import { CheckCircle2, Database as Dns, Globe2, Save, ShieldCheck } from 'lucide-react'
import { Panel } from '@/components/common'
import { SettingToggle } from '@/components/SettingToggle'
import { useDashboard } from '@/hooks/useDashboard'
import type { DnsSettings } from '@/types'

export default function DnsPage() {
  const { snapshot, call, busy } = useDashboard()
  const [draft, setDraft] = useState<DnsSettings | null>(snapshot?.dns ?? null)
  const [nameservers, setNameservers] = useState(snapshot?.dns.nameservers.join('\n') ?? '')
  const [formError, setFormError] = useState('')
  const [syncedRevision, setSyncedRevision] = useState(snapshot?.revision ?? 0)
  if (snapshot && !snapshot.dirty && syncedRevision !== snapshot.revision) {
    setSyncedRevision(snapshot.revision)
    setDraft(snapshot.dns)
    setNameservers(snapshot.dns.nameservers.join('\n'))
  }
  if (!snapshot || !draft) return null
  const update = (dns: Partial<DnsSettings>) => { const next = { ...draft, ...dns }; setDraft(next); if ('enabled' in dns || 'mode' in dns) void call('update_dns', { dns: next }) }
  const save = async (event: FormEvent) => {
    event.preventDefault()
    const servers = nameservers.split(/[\s,]+/).filter(Boolean)
    if (draft.enabled && !servers.length) { setFormError('Добавьте хотя бы один upstream DNS'); return }
    if (!/^\S+:\d+$/.test(draft.listen)) { setFormError('Адрес прослушивания должен иметь вид 0.0.0.0:1053'); return }
    setFormError('')
    await call('update_dns', { dns: { ...draft, nameservers: servers } })
  }
  return <div className="two-column-page">
    <div className="page-stack">
      <Panel title="DNS-резолвер" description="Настройки применяются только после проверки кандидата">
        <SettingToggle title="Встроенный DNS" description="PurrWall отвечает на DNS-запросы домашних устройств, используя выбранные вами защищённые DNS-серверы." checked={draft.enabled} disabled={busy !== null} icon={<Dns />} onChange={(enabled) => update({ enabled })} />
        <SettingToggle title="DNS-шлюз для клиентов LAN" description="Направляет DNS-запросы телефонов и компьютеров локальной сети в PurrWall для обработки по вашим настройкам DNS." checked={snapshot.settings.dnsHijack} disabled={!draft.enabled || busy !== null} icon={<ShieldCheck />} onChange={(dnsHijack) => void call('update_settings', { settings: { ...snapshot.settings, dnsHijack } })} />
        <div className="field-group"><span className="field-label">Режим ответов</span><div className="segmented"><button className={draft.mode === 'fake-ip' ? 'active' : ''} disabled={!draft.enabled} onClick={() => update({ mode: 'fake-ip' })}>Fake-IP</button><button className={draft.mode === 'redir-host' ? 'active' : ''} disabled={!draft.enabled} onClick={() => update({ mode: 'redir-host' })}>Redir-host</button></div><p className="field-help">Fake-IP сокращает число удалённых резолвов. Redir-host сохраняет реальные адреса в ответах.</p></div>
      </Panel>
      <Panel title="Адреса и upstream" description="По одному DNS-серверу на строку">
        <form className="form-grid" onSubmit={save}><label className="form-field"><span>Адрес прослушивания</span><input value={draft.listen} disabled={!draft.enabled} onChange={(event) => setDraft({ ...draft, listen: event.target.value })} /></label><label className="form-field"><span>Fake-IP диапазон</span><input value={draft.fakeIpRange} disabled={!draft.enabled || draft.mode !== 'fake-ip'} onChange={(event) => setDraft({ ...draft, fakeIpRange: event.target.value })} /></label><label className="form-field"><span>Upstream DNS</span><textarea rows={4} value={nameservers} disabled={!draft.enabled} onChange={(event) => setNameservers(event.target.value)} /></label>{formError && <p className="form-error" role="alert">{formError}</p>}<div><button className="button button-primary" disabled={!draft.enabled || busy !== null}><Save />Сохранить DNS в черновик</button></div></form>
      </Panel>
    </div>
    <Panel title="Как это работает" description="Согласованный DNS-путь без скрытых побочных эффектов">
      <div className="dns-flow"><div><span><Globe2 /></span><strong>Клиент LAN</strong><small>DNS-запрос</small></div><i>→</i><div><span><ShieldCheck /></span><strong>PurrWall</strong><small>{draft.enabled ? draft.mode : 'выключен'}</small></div><i>→</i><div><span><CheckCircle2 /></span><strong>Upstream</strong><small>{draft.nameservers.length} сервера</small></div></div><div className="info-banner compact"><ShieldCheck /><div><strong>Без утечек по умолчанию</strong><p>Перехват активен только при включённом встроенном DNS. До Apply действующая конфигурация не меняется.</p></div></div></Panel>
  </div>
}
