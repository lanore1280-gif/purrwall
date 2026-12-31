import { useState, type FormEvent } from 'react'
import { Download, RefreshCw, SearchCheck, Shield, ShieldAlert, ShieldCheck, Zap } from 'lucide-react'
import { Panel, StatusBadge } from '@/components/common'
import { SettingToggle } from '@/components/SettingToggle'
import { useDashboard } from '@/hooks/useDashboard'
import type { AdblockCheckResult, AdblockInput, AdblockState } from '@/types'

const formatNum = (value: number) => value.toLocaleString('ru-RU')

function formatUpdated(epoch: number): string {
  if (!epoch) return 'Ещё не обновлялся'
  const date = new Date(epoch * 1000)
  return date.toLocaleString('ru-RU', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })
}

function toInput(draft: AdblockState): AdblockInput {
  const split = (text: string) => text.split(/[\n,]+/).map((item) => item.trim()).filter(Boolean)
  return {
    enabled: draft.enabled,
    list: draft.list,
    extraLists: draft.extraLists,
    autoUpdate: draft.autoUpdate,
    allowDomains: split(draft.allowDomainsText),
    blockDomains: split(draft.blockDomainsText),
  }
}

export default function AdBlockPage() {
  const { snapshot, call, busy, api } = useDashboard()
  const [draft, setDraft] = useState<AdblockState | null>(snapshot?.adblock ?? null)
  const [syncedRevision, setSyncedRevision] = useState(snapshot?.revision ?? 0)
  const [query, setQuery] = useState('')
  const [checkResult, setCheckResult] = useState<AdblockCheckResult | null>(null)
  const [checking, setChecking] = useState(false)

  if (snapshot && !snapshot.dirty && syncedRevision !== snapshot.revision) {
    setSyncedRevision(snapshot.revision)
    setDraft(snapshot.adblock)
  }
  if (!snapshot || !draft) return null

  const isBusy = busy !== null

  const updateDraft = (patch: Partial<AdblockState>, saveToDraft = true) => {
    const next = { ...draft, ...patch }
    setDraft(next)
    if (saveToDraft) void call('update_adblock', { adblock: toInput(next) })
  }

  const toggleExtra = (id: string, enabled: boolean) => {
    const next = enabled ? [...draft.extraLists.filter((item) => item !== id), id] : draft.extraLists.filter((item) => item !== id)
    updateDraft({ extraLists: next })
  }

  const applyNow = async () => {
    const saved = await call('update_adblock', { adblock: toInput(draft) })
    if (saved) await call('adblock_refresh', { force: false })
  }

  const refreshLists = async () => {
    const saved = await call('update_adblock', { adblock: toInput(draft) })
    if (saved) await call('adblock_refresh', { force: true })
  }

  const runCheck = async (event?: FormEvent) => {
    event?.preventDefault()
    if (!query.trim() || !api || checking) return
    setChecking(true)
    try {
      const result = await api.call<AdblockCheckResult>('adblock_check', { domain: query.trim() })
      setCheckResult(result)
    } catch (reason) {
      setCheckResult({ domain: query.trim(), state: 'invalid', message: reason instanceof Error ? reason.message : 'Не удалось проверить домен' })
    } finally {
      setChecking(false)
    }
  }

  const live = snapshot.adblock
  const jobRunning = Boolean(live.job?.running)
  const isLocked = isBusy || jobRunning
  const activePreset = draft.presets.find((item) => item.id === draft.list)
  const ramMb = Math.round(live.availMemKb / 1024)

  return <div className="page-stack">
    <div className="metrics-grid">
      <div className="metric-card">
        <div className="metric-label">Доменов в блокировке</div>
        <div className="metric-value">{live.count ? formatNum(live.count) : '—'}</div>
        <div className="metric-foot">Белый список: {formatNum(live.allowCount)} доменов</div>
      </div>
      <div className="metric-card">
        <div className="metric-label">Режим защиты</div>
        <div className="metric-value">{live.enabled ? activePreset?.label ?? live.list : 'Выключена'}</div>
        <div className="metric-foot">{live.enabled ? (live.applied ? <span className="trend-positive">Применено на роутере</span> : 'Ожидает применения') : 'DNS идёт без фильтра'}</div>
      </div>
      <div className="metric-card">
        <div className="metric-label">Последнее обновление</div>
        <div className="metric-value adblock-date-value">{formatUpdated(live.updatedAt)}</div>
        <div className="metric-foot">{live.autoUpdate ? 'Автообновление раз в сутки включено' : 'Только вручную'}</div>
      </div>
      <div className="metric-card">
        <div className="metric-label">Память и состояние</div>
        <div className="metric-value">{ramMb ? `${ramMb} МБ` : '—'} <small>доступно</small></div>
        <div className="metric-foot"><StatusBadge state={live.enabled ? (live.applied ? 'running' : 'warning') : 'stopped'} label={jobRunning ? 'Обновление' : live.enabled ? (live.applied ? 'Активна' : 'Не применена') : 'Выключена'} /></div>
      </div>
    </div>

    {live.job && (live.job.running || live.job.error) && (
      <div className={`update-job-box${live.job.error ? ' has-error' : ''}`} data-testid="adblock-job">
        <div className="update-job-head"><span className="update-job-stage">{live.job.stage}</span><strong className="update-job-pct">{live.job.percent}%</strong></div>
        <div className="meter-track update-meter" role="progressbar" aria-label="Прогресс обновления списков" aria-valuenow={live.job.percent} aria-valuemin={0} aria-valuemax={100}>
          <div className="meter-fill" style={{ width: `${Math.max(3, live.job.percent)}%` }} />
        </div>
        {live.job.error && <p className="form-error update-job-error" role="alert">{live.job.error}</p>}
      </div>
    )}
    {live.lastWarning && <div className="info-banner adblock-warning"><ShieldAlert /><div><strong>Внимание при обновлении списков</strong><p>{live.lastWarning}</p></div></div>}

    <div className="two-column-page">
      <div className="page-stack">
        <Panel title="Общее управление" description="Блокировка работает внутри DNS Meow (порт 1053) и действует на все домашние устройства — без изменения правил маршрутизации и таблиц фаервола"
          action={<div className="page-actions">
            <button className="button button-secondary" disabled={isLocked} onClick={() => void refreshLists()}><Download />{jobRunning || busy === 'adblock_refresh' ? 'Выполняется…' : 'Обновить списки сейчас'}</button>
            <button className="button button-primary" disabled={isLocked} onClick={() => void applyNow()}><Zap />{jobRunning || isBusy ? 'Применение…' : 'Сохранить и применить'}</button>
          </div>}>
          <SettingToggle
            title="Блокировать рекламу и трекеры"
            description={draft.enabled ? 'DNS-запросы к рекламным доменам получают пустой ответ, не создавая соединений с рекламными серверами.' : 'Включите фильтрацию и нажмите «Сохранить и применить» — списки будут скачаны роутером автоматически.'}
            checked={draft.enabled}
            disabled={isBusy}
            icon={<ShieldCheck />}
            onChange={(enabled) => updateDraft({ enabled })}
          />
          <SettingToggle
            title="Автообновление списков раз в сутки"
            description="Роутер сам скачивает свежие версии списков и обновляет их в памяти Meow без перезапуска службы."
            checked={draft.autoUpdate}
            disabled={isBusy}
            icon={<RefreshCw />}
            onChange={(autoUpdate) => updateDraft({ autoUpdate })}
          />
          {!snapshot.dns.enabled && <div className="info-banner compact"><ShieldAlert /><div><strong>Встроенный DNS выключен</strong><p>Для работы фильтрации включите «Встроенный DNS» в разделе DNS.</p></div></div>}
        </Panel>

        <Panel title="Базовый пресет" description="Выберите один из пяти уровней фильтрации">
          <div className="adblock-presets" role="radiogroup" aria-label="Пресет фильтрации">
            {draft.presets.map((preset) => (
              <button key={preset.id} type="button" role="radio" aria-checked={draft.list === preset.id}
                className={draft.list === preset.id ? 'adblock-preset-card active' : 'adblock-preset-card'}
                disabled={isBusy} onClick={() => updateDraft({ list: preset.id })}>
                <strong>{preset.label}</strong>
                <span>{preset.description}</span>
              </button>
            ))}
          </div>
        </Panel>

        <Panel title="Дополнительные списки" description="Подключаются поверх выбранного пресета">
          <div className="adblock-extra-grid">
            {draft.extraCatalog.map((item) => (
              <SettingToggle key={item.id} title={item.label} description={item.description} checked={draft.extraLists.includes(item.id)} disabled={isBusy} onChange={(on) => toggleExtra(item.id, on)} />
            ))}
          </div>
        </Panel>

        <Panel title="Собственные исключения и блокировка" description="По одному домену в строке. Поддомены тоже учитываются: запись example.com покрывает ads.example.com">
          <form className="form-grid" onSubmit={(event) => { event.preventDefault(); void applyNow() }}>
            <div className="adblock-textarea-grid">
              <label className="form-field">
                <span>Белый список — всегда разрешать</span>
                <textarea rows={6} placeholder={'example.com\ncdn.example.com'} value={draft.allowDomainsText} onChange={(event) => updateDraft({ allowDomainsText: event.target.value }, false)} />
                <small className="field-help">Служебные проверки связи и NTP уже включены во встроенный защитный список автоматически.</small>
              </label>
              <label className="form-field">
                <span>Дополнительно заблокировать</span>
                <textarea rows={6} placeholder={'banner.example\ntracker.example'} value={draft.blockDomainsText} onChange={(event) => updateDraft({ blockDomainsText: event.target.value }, false)} />
                <small className="field-help">Добавляется к выбранному пресету. Изменения вступят в силу после применения.</small>
              </label>
            </div>
            <p className="field-help">Белый список и дополнительная блокировка сохраняются и вступают в силу общей кнопкой <b>«Сохранить и применить»</b> в карточке «Общее управление» выше — отдельная вторая кнопка применения здесь не нужна. Чтобы проверить конкретный домен сразу, используйте форму «Проверить домен» справа.</p>
          </form>
        </Panel>
      </div>

      <div className="page-stack">
        <Panel title="Проверить домен" description="Проверьте, блокируется ли конкретный домен текущими списками">
          <form className="adblock-check-form" onSubmit={runCheck}>
            <div className="search-field"><SearchCheck /><input aria-label="Домен для проверки" placeholder="Например, doubleclick.net" value={query} onChange={(event) => setQuery(event.target.value)} /></div>
            <button type="submit" className="button button-secondary" disabled={!query.trim() || checking || !api}>{checking ? 'Проверка…' : 'Проверить'}</button>
          </form>
          {checkResult && (
            <div className={`adblock-check-result state-${checkResult.state}`} data-testid="adblock-check-result" role="status">
              <strong>{checkResult.domain}</strong>
              <p>{checkResult.message}</p>
              {checkResult.source && <span className="count-chip">{checkResult.source}</span>}
            </div>
          )}
        </Panel>

        <Panel title="Используемые источники" description="Списки скачиваются самим роутером с публичных зеркал и хранятся в оперативной памяти">
          {live.sources.length === 0 ? <p className="field-help">Списки ещё не загружались. Включите фильтрацию и нажмите «Сохранить и применить».</p> : (
            <div className="adblock-source-list">
              {live.sources.map((src) => (
                <div key={src.id} className="adblock-source-row">
                  <div><strong>{src.label}</strong><small>{src.version ? `Версия ${src.version}` : formatUpdated(src.updatedAt)}</small></div>
                  <span className="count-chip">{formatNum(src.count)}</span>
                </div>
              ))}
            </div>
          )}
          <div className="info-banner compact adblock-credits">
            <Shield />
            <div>
              <strong>Открытые источники списков</strong>
              <p>HaGeZi DNS Blocklists и Tachyon Lists загружаются роутером напрямую по сети. Файлы списков не входят в состав пакета PurrWall. Восстановление списков после перезагрузки выполняется автоматически.</p>
            </div>
          </div>
        </Panel>
      </div>
    </div>
  </div>
}
