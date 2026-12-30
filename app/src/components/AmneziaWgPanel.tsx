import { useRef, useState, type FormEvent } from 'react'
import { FileUp, KeyRound, LogOut, Plus, RefreshCw, Search, ShieldCheck, Trash2, Zap } from 'lucide-react'
import { Panel } from '@/components/common'
import { useDashboard } from '@/hooks/useDashboard'

export default function AmneziaWgPanel() {
  const { snapshot, call, busy } = useDashboard()
  const [mode, setMode] = useState<'conf' | 'vpn'>('vpn')
  const [content, setContent] = useState('')
  const [vpnLink, setVpnLink] = useState('')
  const [luciName, setLuciName] = useState('')
  const [fileLabel, setFileLabel] = useState('')
  const [localError, setLocalError] = useState('')
  const [working, setWorking] = useState(false)
  const [countryFilter, setCountryFilter] = useState('')
  const fileInput = useRef<HTMLInputElement>(null)

  const prem = snapshot?.amneziaPremium
  const awgCountries = (prem?.countries ?? [])
    .filter((c) => !c.protocols || c.protocols.includes('awg'))
    .slice()
    .sort((a, b) => a.name.localeCompare(b.name, 'ru'))
  const countryConfigIssued = (prem?.issuedConfigs ?? []).filter((i) => i.sourceType === 'country_config')
  const isIssuedCountryConfig = (code: string) => countryConfigIssued.some((i) => i.countryCode.toLowerCase() === code.toLowerCase())
  const managedCountry = (prem?.managed?.countryCode || '').toLowerCase()
  const normalizedFilter = countryFilter.trim().toLowerCase()
  const visibleCountries = normalizedFilter
    ? awgCountries.filter((c) => c.name.toLowerCase().includes(normalizedFilter) || c.code.toLowerCase().includes(normalizedFilter))
    : awgCountries

  if (!snapshot) return null
  const cleanInterfaceInput = (raw: string): string | null => {
    const v = raw.trim()
    if (!v) return ''
    if (!/^[A-Za-z0-9_]{1,15}$/.test(v)) return null
    if (['wan', 'wan6', 'lan', 'loopback', 'eth0', 'lo'].includes(v.toLowerCase())) return null
    return v
  }

  const submitConf = async (event: FormEvent) => {
    event.preventDefault()
    setLocalError('')
    const text = content.trim()
    if (!text) { setLocalError('Выберите файл .conf с компьютера или вставьте его текст.'); return }
    const cleanIf = cleanInterfaceInput(luciName)
    if (cleanIf === null) { setLocalError('Имя для LuCI: только латинские буквы, цифры и _, от 1 до 15 символов (например NL или EE).'); return }
    setWorking(true)
    const result = await call('import_amneziawg', {
      content: text,
      format: 'conf',
      interfaceName: cleanIf || undefined,
      name: cleanIf || undefined,
    })
    if (result) {
      const applied = await call('apply')
      if (applied) {
        setContent(''); setLuciName(''); setFileLabel('')
        if (fileInput.current) fileInput.current.value = ''
      }
    }
    setWorking(false)
  }

  const submitVpn = async (event: FormEvent) => {
    event.preventDefault()
    setLocalError('')
    if (!vpnLink.trim()) { setLocalError('Вставьте ссылку vpn:// из приложения AmneziaVPN или ключ подписки Amnezia Premium.'); return }
    setWorking(true)
    const result = await call('import_amneziawg', { content: vpnLink.trim(), format: 'vpn' })
    if (result?.premiumCatalogLoaded) {
      setVpnLink('')
      setLocalError('')
    } else if (result) {
      const applied = await call('apply')
      if (applied) setVpnLink('')
    }
    setWorking(false)
  }

  const loadSubscriptionKey = async (key: string) => {
    setLocalError('')
    if (!key.trim()) { setLocalError('Вставьте полный ключ подписки, начинающийся с vpn://.'); return }
    setWorking(true)
    const result = await call('amnezia_premium_login', { key: key.trim() })
    if (result) setVpnLink('')
    setWorking(false)
  }

  const clearSubscription = async () => {
    const ok = window.confirm('Удалить ключ подписки с роутера? Слоты на шлюзе не отзываются, ваши .conf файлы и добавленные туннели остаются на месте.')
    if (!ok) return
    setLocalError('')
    setWorking(true)
    const result = await call('amnezia_premium_clear')
    if (result) { setVpnLink(''); setCountryFilter('') }
    setWorking(false)
  }

  // One-click region switch: backend rotates our own subscription slot; manual .conf never touched.
  const switchCountry = async (code: string) => {
    setLocalError('')
    if (snapshot?.applyJob?.running) return
    setWorking(true)
    // Backend saves the managed profile and starts background apply atomically.
    // Live progress comes from snapshot.applyJob via dashboard polling.
    await call('amnezia_premium_switch', { countryCode: code })
    setWorking(false)
  }

  const revokeCountry = async (code: string, name: string) => {
    const ok = window.confirm(`Отозвать выданный файл конфигурации «${name}» (${code}) на шлюзе Amnezia? Слот устройства освободится. Если вы пользуетесь этим файлом на другом устройстве, оно потеряет доступ. Продолжить?`)
    if (!ok) return
    setLocalError('')
    setWorking(true)
    await call('amnezia_premium_revoke', { countryCode: code })
    setWorking(false)
  }

  const removeProfile = async (profileName: string) => {
    setLocalError('')
    const result = await call('delete_amneziawg', { name: profileName })
    if (result) await call('apply')
  }

  const readFile = async (file: File | undefined) => {
    if (!file) return
    if (file.size > 64 * 1024) { setFileLabel('Файл больше 64 КБ'); return }
    const text = await file.text()
    setContent(text)
    setFileLabel(file.name)
    setLocalError('')
    const stem = file.name.replace(/\.conf$/i, '').replace(/[^A-Za-z0-9_]/g, '').slice(0, 15)
    setLuciName(stem)
  }

  const applyRunning = Boolean(snapshot?.applyJob?.running)
  const isBusy = busy !== null || working || applyRunning
  const freeSlots = prem ? Math.max(0, prem.maxDeviceCount - prem.activeDeviceCount) : 0
  const endDateText = (() => {
    if (!prem?.subscriptionEndDate) return '—'
    const d = new Date(prem.subscriptionEndDate)
    return Number.isNaN(d.getTime()) ? prem.subscriptionEndDate.slice(0, 10) : d.toLocaleDateString('ru-RU', { day: 'numeric', month: 'long', year: 'numeric' })
  })()

  return <Panel
    title="AmneziaWG"
    description="Нативный туннель в ядре OpenWrt: регионы появляются в LuCI «Сеть → Интерфейсы» и переключаются на главной без перезапуска Meow"
    action={<div className="panel-actions">
      <button type="button" className={mode === 'vpn' ? 'button button-primary button-small' : 'button button-secondary button-small'} onClick={() => { setMode('vpn'); setLocalError('') }}>Ссылка vpn://</button>
      <button type="button" className={mode === 'conf' ? 'button button-primary button-small' : 'button button-secondary button-small'} onClick={() => { setMode('conf'); setLocalError('') }}>Файл .conf</button>
    </div>}
  >
    {snapshot.amneziawg.length > 0 && <div className="awg-profile-list">
      {snapshot.amneziawg.map((item) => <div className="subscription-row" key={item.id}>
        <div>
          <strong>{item.countryCode ? `${isoFlag(item.countryCode)} ` : ''}{item.name}</strong>
          <span>Интерфейс в LuCI: <b className="inline-b">{item.interfaceName}</b> · MTU {item.mtu} · {item.hasObfuscation ? 'AmneziaWG' : 'WireGuard совместимый'}</span>
        </div>
        <div className="row-actions">
          {prem?.managed?.profileName === item.name && <span className="protocol-chip premium-owned-chip" title="Управляется подпиской — при переключении страны обновляется этот туннель">Подписка</span>}
          <span className="protocol-chip">AWG</span>
          <button type="button" className="icon-button danger-text" title="Удалить этот VPN-интерфейс и регион" aria-label={`Удалить AmneziaWG ${item.name}`} disabled={isBusy} onClick={() => void removeProfile(item.name)}><Trash2 /></button>
        </div>
      </div>)}
    </div>}

    {mode === 'vpn' ? <form className="form-grid" onSubmit={submitVpn}>
      <label className="form-field">
        <span>Ссылка vpn:// или ключ подписки Amnezia Premium</span>
        <input type="text" aria-label="Ссылка vpn://" autoComplete="off" spellCheck={false} value={vpnLink} onChange={(e) => setVpnLink(e.target.value)} placeholder={prem?.storedKey ? 'Вставьте новый ключ vpn:// для смены подписки…' : 'vpn://…'} disabled={isBusy} />
        <p className="field-help">Поддерживаются оба вида ссылок Amnezia: готовая конфигурация сервера (добавится сразу) и подписочный ключ Amnezia Premium (ниже откроется список стран — без траты слота при простом вставлении). Ключ не подставляется в поле автоматически.</p>
      </label>
      {localError && <p className="form-error" role="alert">{localError}</p>}
      <div className="form-actions">
        <button type="submit" className="button button-primary" disabled={!vpnLink.trim() || isBusy}><Plus />{working ? 'Выполняем…' : 'Добавить регион'}</button>
        {vpnLink.trim().startsWith('vpn://') && <button type="button" className="button button-secondary" disabled={isBusy} onClick={() => void loadSubscriptionKey(vpnLink)}><KeyRound />Загрузить как подписку Premium</button>}
      </div>
    </form> : <form className="form-grid" onSubmit={submitConf}>
      <label className="form-field"><span>Файл конфигурации (.conf)</span><input ref={fileInput} aria-label="Файл .conf" type="file" accept=".conf,text/plain" disabled={isBusy} onChange={(e) => void readFile(e.target.files?.[0])} /></label>
      <label className="form-field">
        <span>Название VPN в разделе LuCI «Сеть → Интерфейсы»</span>
        <input aria-label="Название интерфейса в LuCI" value={luciName} onChange={(e) => setLuciName(e.target.value)} placeholder="Например: NL" disabled={isBusy} />
        <p className="field-help">Это имя увидит роутер в своих интерфейсах. Только латиница и цифры (например NL, EE), до 15 символов.</p>
      </label>
      {fileLabel && <p className="field-help"><FileUp size={14} /> Загружен файл: {fileLabel}. Ключи проверяются на роутере.</p>}
      {localError && <p className="form-error" role="alert">{localError}</p>}
      <div className="form-actions"><button type="submit" className="button button-primary" disabled={!content.trim() || isBusy}><Plus />{working ? 'Добавляем и применяем…' : 'Добавить файл .conf'}</button></div>
    </form>}

    {prem?.hasCatalog && <div className="premium-card" data-testid="premium-card">
      <div className="premium-card-head">
        <div>
          <strong className="section-title">{prem.planName || 'Amnezia Premium'} · Подписка</strong>
          <p className="field-help">Действует до: <b>{endDateText}</b></p>
        </div>
        <div className="panel-actions">
          <button type="button" className="button button-secondary button-small" disabled={isBusy} onClick={() => void call('amnezia_premium_catalog')}><RefreshCw />Обновить данные</button>
          <button type="button" className="button button-secondary button-small danger-text" disabled={isBusy} onClick={() => void clearSubscription()}><LogOut />Удалить подписку</button>
        </div>
      </div>
      <div className={`premium-quota ${freeSlots === 0 ? 'quota-full' : ''}`}>
        <div className="premium-quota-line"><span>Активные подключения</span><b>{prem.activeDeviceCount} из {prem.maxDeviceCount}</b><span>Свободно слотов: <b>{freeSlots}</b></span></div>
        <div className="meter-track tone-accent"><div className="meter-fill" style={{ width: `${prem.maxDeviceCount > 0 ? Math.min(100, prem.activeDeviceCount / prem.maxDeviceCount * 100) : 0}%` }} /></div>
        {freeSlots === 0 && <p className="field-help">Все слоты заняты. При переключении страны менеджер сначала попробует освободить слот своего прежнего туннеля подписки — ваши ручные .conf он не тронет.</p>}
      </div>

      <div className="premium-switch-box">
        <div className="premium-switch-head">
          <span className="field-label"><Zap size={14} className="inline-icon" /> Быстрая смена страны подписки в 1 нажатие</span>
          <label className="search-field premium-search">
            <Search />
            <input aria-label="Поиск страны подписки" placeholder="Найти страну…" value={countryFilter} onChange={(e) => setCountryFilter(e.target.value)} disabled={isBusy} />
          </label>
        </div>
        <p className="field-help">Нажмите страну: менеджер выдаст конфигурацию, добавит и выберет туннель, а слот предыдущего туннеля подписки освободит — слоты не накапливаются. Ваши ручные <b>.conf</b> файлы и устройства приложения AmneziaVPN менеджер не удаляет и не отзывает.</p>
        {(working || applyRunning) && <p className="premium-working-note" role="status">
          {applyRunning
            ? (snapshot?.applyJob?.stage || 'Применяем выбранный регион на роутере…')
            : 'Запрашиваем конфигурацию у шлюза Amnezia… обычно до 10 секунд, далее роутер применит туннель в фоне.'}
        </p>}
        <div className="premium-country-chips" role="group" aria-label="Страны подписки для переключения">
          {visibleCountries.map((c) => {
            const active = managedCountry !== '' && managedCountry === c.code.toLowerCase()
            const issued = isIssuedCountryConfig(c.code)
            return <button
              type="button"
              key={c.code}
              className={`premium-country-chip${active ? ' is-active' : ''}`}
              aria-pressed={active}
              data-country-code={c.code}
              title={active ? 'Текущий регион подписки (нажмите для мгновенного выбора туннеля)' : issued ? 'Конфигурация уже выдавалась — без нового слота' : 'Выдать и переключить в одно нажатие'}
              disabled={isBusy || !prem.storedKey}
              onClick={() => void switchCountry(c.code)}
            >
              <span>{countryFlag(c.code)} {c.name}</span>
              {active ? <b>✓ текущая</b> : issued ? <small>без слота</small> : null}
            </button>
          })}
          {visibleCountries.length === 0 && <p className="field-help">Страны по запросу не найдены — попробуйте другое название.</p>}
        </div>
      </div>

      {countryConfigIssued.length > 0 && <div className="premium-issued-box">
        <span className="field-label">Ручное освобождение выданных файлов (только по вашей кнопке)</span>
        <div className="premium-issued-list">
          {countryConfigIssued.map((i) => {
            const cName = prem.countries.find((c) => c.code.toLowerCase() === i.countryCode.toLowerCase())?.name || i.countryCode.toUpperCase()
            return <div key={`${i.countryCode}-${i.lastDownloaded}`} className="premium-issued-row">
              <span>{countryFlag(i.countryCode)} {cName} <small className="field-help">({i.countryCode})</small></span>
              <button type="button" className="button button-secondary button-small" disabled={isBusy} onClick={() => void revokeCountry(i.countryCode, cName)}>Освободить слот</button>
            </div>
          })}
        </div>
        <p className="field-help">Отзыв (revoke) возвращает слот подписке, но отключает устройства, использующие этот файл. Устройства приложения AmneziaVPN здесь не показаны и программно не трогаются.</p>
      </div>}
      <p className="field-help">Ключ подписки хранится на роутере с правами только root. Чтобы подключить другую подписку, вставьте новый ключ выше или сначала нажмите «Удалить подписку».</p>
    </div>}
    {!prem?.hasCatalog && prem?.storedKey && <div className="form-actions" style={{ marginTop: 12 }}>
      <button type="button" className="button button-secondary" disabled={isBusy} onClick={() => void call('amnezia_premium_catalog')}><KeyRound />Загрузить список стран подписки</button>
      <button type="button" className="button button-secondary danger-text" disabled={isBusy} onClick={() => void clearSubscription()}><LogOut />Удалить подписку</button>
    </div>}

    <p className="field-help"><ShieldCheck size={14} /> Добавление и удаление применяются сразу. Ваши .conf файлы вы добавляете и удаляете сами кнопкой корзины — подписка их не перезаписывает.</p>
  </Panel>
}

function countryFlag(code: string): string {
  const two = code.trim().toLowerCase().startsWith('us-') ? 'us' : code.trim().slice(0, 2).toUpperCase()
  return isoFlag(two)
}

function isoFlag(code: string): string {
  const up = code.toUpperCase()
  if (!/^[A-Z]{2}$/.test(up)) return ''
  return String.fromCodePoint(0x1f1e6 + up.charCodeAt(0) - 65, 0x1f1e6 + up.charCodeAt(1) - 65)
}
