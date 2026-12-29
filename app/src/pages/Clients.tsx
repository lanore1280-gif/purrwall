import { useMemo, useState } from 'react'
import { ArrowDown, ArrowUp, Laptop, Search } from 'lucide-react'
import { EmptyState, Panel } from '@/components/common'
import { formatBytes, formatTime } from '@/lib/format'
import { useDashboard } from '@/hooks/useDashboard'

export default function Clients() {
  const { snapshot } = useDashboard()
  const [query, setQuery] = useState('')
  const clients = useMemo(() => snapshot?.clients.filter((client) => `${client.name} ${client.address}`.toLowerCase().includes(query.toLowerCase())) ?? [], [snapshot, query])
  if (!snapshot) return null
  return <div className="page-stack"><div className="toolbar"><label className="search-field"><Search /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Имя или IP-адрес" aria-label="Поиск клиента" /></label><span className="count-chip">{snapshot.clients.length} активных</span></div><Panel title="Устройства" description="Клиенты с активными соединениями через PurrWall"><div className="clients-grid">{clients.map((client) => <article className="client-card" key={client.id}><div className="client-heading"><span className="client-icon"><Laptop /></span><div><strong>{client.name}</strong><code>{client.address}</code></div><span className="online-pin" /></div><div className="client-stats"><div><span>Соединения</span><strong>{client.connections}</strong></div><div><span>Маршрут</span><strong>{client.target}</strong></div></div><div className="client-traffic"><span><ArrowDown />{formatBytes(client.download)}</span><span><ArrowUp />{formatBytes(client.upload)}</span></div><div className="client-card-footer">Активен в {formatTime(client.lastSeen)}</div></article>)}</div>{!clients.length && <EmptyState title={snapshot.clients.length ? 'Совпадений нет' : 'Активных клиентов нет'} detail={snapshot.clients.length ? 'Измените поисковый запрос.' : 'Устройства появятся после прохождения трафика через шлюз.'} />}</Panel></div>
}
