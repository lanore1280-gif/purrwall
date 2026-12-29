import { Activity, CheckCircle2, Download, FlaskConical, ShieldCheck, XCircle } from 'lucide-react'
import { Panel } from '@/components/common'
import { formatTime } from '@/lib/format'
import { useDashboard } from '@/hooks/useDashboard'

export default function Diagnostics() {
  const { snapshot, call, busy } = useDashboard()
  if (!snapshot) return null
  const exportReport = () => {
    const report = { generatedAt: new Date().toISOString(), service: snapshot.service, diagnostics: snapshot.diagnostics, settings: snapshot.settings, dns: snapshot.dns, rules: snapshot.rules, events: snapshot.events }
    const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }))
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = `purrwall-diagnostics-${new Date().toISOString().slice(0, 10)}.json`
    anchor.click()
    URL.revokeObjectURL(url)
  }
  return <div className="page-stack">
    <Panel title="Проверка системы" description="Каждая проверка выполняется отдельно; отсутствие результата не считается успехом" action={<div className="panel-actions"><button className="button button-secondary" onClick={exportReport}><Download />Экспорт</button><button className="button button-primary" disabled={busy !== null} onClick={() => void call('diagnostics')}><Activity />{busy === 'diagnostics' ? 'Выполняется…' : 'Запустить проверки'}</button></div>}>
      <div className="diagnostics-list">{snapshot.diagnostics.map((item) => <article key={item.id} className="diagnostic-row"><span className={`diagnostic-status ${item.status}`}>{item.status === 'passed' ? <CheckCircle2 /> : item.status === 'failed' ? <XCircle /> : <ShieldCheck />}</span><div><strong>{item.label}</strong><p>{item.detail}</p></div><div className="diagnostic-meta"><span className={`result-chip ${item.status}`}>{item.status === 'passed' ? 'Пройдено' : item.status === 'failed' ? 'Ошибка' : item.status === 'running' ? 'Выполняется' : 'Не запускалось'}</span><time>{formatTime(item.checkedAt)}</time></div></article>)}</div>
    </Panel>
    <Panel title="Проверка кандидата" description="Внутренняя валидация и настоящий meow -t выполняются до изменения рабочей конфигурации" action={<button className="button button-secondary" disabled={busy !== null} onClick={() => void call('validate')}><FlaskConical />Проверить конфигурацию</button>}>
      <div className="validation-flow"><div><span>01</span><strong>AppConfig</strong><small>Схема и ссылки</small></div><i>→</i><div><span>02</span><strong>Meow -t</strong><small>Настоящий backend</small></div><i>→</i><div><span>03</span><strong>Readiness</strong><small>API и dataplane</small></div><i>→</i><div><span>04</span><strong>Known-good</strong><small>Snapshot и rollback</small></div></div>
    </Panel>
    <Panel title="Журнал событий" description="Секреты и параметры подключения в журнал не включаются"><div className="event-log">{snapshot.events.map((event) => <div key={event.id}><time>{formatTime(event.time)}</time><span className={`log-level ${event.severity}`}>{event.severity.toUpperCase()}</span><p>{event.message}</p></div>)}</div></Panel>
  </div>
}
