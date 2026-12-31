import { useState, type FormEvent } from 'react'
import { Link2, Pencil, Trash2, X } from 'lucide-react'
import { Panel } from '@/components/common'
import { useDashboard } from '@/hooks/useDashboard'

export default function SubscriptionsPanel() {
  const { snapshot, call, busy } = useDashboard()
  const [name, setName] = useState('')
  const [url, setUrl] = useState('')
  const [interval, setInterval] = useState('3600')
  const [fetchProxy, setFetchProxy] = useState('DIRECT')
  const [editing, setEditing] = useState(false)
  if (!snapshot) return null

  const submitSubscription = async (event: FormEvent) => {
    event.preventDefault()
    const parsedInterval = interval.trim() ? Number(interval) : null
    if (!name.trim() || (parsedInterval !== null && (!Number.isInteger(parsedInterval) || parsedInterval <= 0))) return
    const result = await call('save_subscription', { name: name.trim(), url: url.trim(), interval: parsedInterval, proxy: fetchProxy === 'DIRECT' ? null : fetchProxy })
    if (result) {
      setName(''); setUrl(''); setInterval('3600'); setFetchProxy('DIRECT'); setEditing(false)
    }
  }

  return <>
    <Panel title="Подписки" description="URL подписки хранится на роутере и никогда не включается в AppSnapshot. Оставьте URL пустым при редактировании, чтобы сохранить прежний.">
      {snapshot.subscriptions.length > 0 && <div className="subscription-list">{snapshot.subscriptions.map((item) => <div className="subscription-row" key={item.name}>
        <div><strong>{item.name}</strong><span>{item.interval ? `${item.interval} с` : 'Однократно'} · fetch через {item.proxy ?? 'DIRECT'}</span></div>
        <div className="row-actions">
          <button className="icon-button" title="Изменить параметры" aria-label={`Изменить подписку ${item.name}`} disabled={busy !== null} onClick={() => { setName(item.name); setUrl(''); setInterval(item.interval?.toString() ?? ''); setFetchProxy(item.proxy ?? 'DIRECT'); setEditing(true) }}><Pencil /></button>
          <button className="icon-button danger-text" title="Удалить" aria-label={`Удалить подписку ${item.name}`} disabled={busy !== null} onClick={() => void call('delete_subscription', { name: item.name })}><Trash2 /></button>
        </div>
      </div>)}</div>}
      <form className="form-grid subscription-form" onSubmit={submitSubscription}>
        <label className="form-field"><span>Имя</span><input value={name} onChange={(event) => setName(event.target.value)} placeholder="main" disabled={editing || busy !== null} /></label>
        <label className="form-field"><span>{editing ? 'Новый URL (необязательно)' : 'Subscription URL'}</span><input type="password" autoComplete="off" value={url} onChange={(event) => setUrl(event.target.value)} placeholder={editing ? 'Оставить прежний URL' : 'https://…'} disabled={busy !== null} /></label>
        <label className="form-field"><span>Интервал, секунды (пусто — однократно)</span><input type="number" min="1" value={interval} onChange={(event) => setInterval(event.target.value)} disabled={busy !== null} /></label>
        <label className="form-field"><span>Скачивать через</span><select value={fetchProxy} onChange={(event) => setFetchProxy(event.target.value)} disabled={busy !== null}><option value="DIRECT">DIRECT</option>{snapshot.groups.map((group) => <option key={group.name} value={group.name}>{group.name}</option>)}</select></label>
        <div className="form-actions"><button className="button button-secondary" disabled={!name.trim() || (!editing && !url.trim()) || busy !== null}>{editing ? 'Обновить в черновике' : 'Добавить в черновик'}</button>{editing && <button type="button" className="button button-ghost" onClick={() => { setEditing(false); setName(''); setUrl('') }}><X />Отмена</button>}</div>
      </form>
      <p className="field-help"><Link2 size={14} /> Чтобы узлы добавлялись сразу, пользуйтесь формой «Добавить VPN по ссылке» вверху страницы. Подписки скачиваются Meow только при применении: после кнопки «Добавить в черновик» сверху появится плашка с кнопкой «Сохранить и применить».</p>
    </Panel>
  </>
}
