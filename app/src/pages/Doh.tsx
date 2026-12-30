import { useEffect, useState } from 'react'
import { Check, Copy, Download, Globe2, Lock, Shield, Smartphone, Tablet, X } from 'lucide-react'
import { Panel, StatusBadge } from '@/components/common'
import { SettingToggle } from '@/components/SettingToggle'
import { useDashboard } from '@/hooks/useDashboard'

type ModalKind = 'ios' | 'android' | null

const UI_COLORS = { bg: '#f8fafc', card: '#ffffff', border: '#cbd5e1', text: '#0f172a', muted: '#475569', accent: '#ea580c', accentSoft: '#ffedd5', green: '#16a34a' }

function IosStepArt({ step }: { step: 1 | 2 | 3 | 4 }) {
  const c = UI_COLORS
  return (
    <svg viewBox="0 0 340 176" className="doh-art" role="img" aria-label={`Шаг ${step} установки профиля на iOS`}>
      <rect x="0" y="0" width="340" height="176" rx="12" fill={c.bg} stroke={c.border} />
      {step === 1 && <>
        <rect x="24" y="14" width="110" height="148" rx="16" fill={c.card} stroke={c.text} strokeWidth="2.5" />
        <rect x="52" y="21" width="54" height="8" rx="4" fill={c.text} />
        <rect x="38" y="42" width="82" height="52" rx="8" fill={c.accentSoft} stroke={c.accent} strokeWidth="1.5" />
        <text x="79" y="64" textAnchor="middle" fontSize="10" fontWeight="700" fill={c.text}>Профиль</text>
        <text x="79" y="80" textAnchor="middle" fontSize="9.5" fill={c.accent}>Загружен</text>
        <rect x="38" y="104" width="82" height="22" rx="6" fill={c.accent} />
        <text x="79" y="118" textAnchor="middle" fontSize="9.5" fontWeight="700" fill="#ffffff">Открыть</text>
        <path d="M146 88 H168" stroke={c.accent} strokeWidth="3" />
        <path d="M164 82 L172 88 L164 94" fill="none" stroke={c.accent} strokeWidth="3" />
        <text x="190" y="58" fontSize="12" fontWeight="700" fill={c.text}>Safari скачает файл</text>
        <text x="190" y="80" fontSize="11" fill={c.muted}>Нажмите «Разрешить»,</text>
        <text x="190" y="96" fontSize="11" fill={c.muted}>затем «Загрузить».</text>
        <text x="190" y="124" fontSize="11" fill={c.text} fontWeight="600">Откройте уведомление</text>
        <text x="190" y="140" fontSize="11" fill={c.text} fontWeight="600">о загрузке профиля.</text>
      </>}
      {step === 2 && <>
        <rect x="24" y="10" width="150" height="156" rx="14" fill={c.card} stroke={c.text} strokeWidth="2.5" />
        <text x="38" y="30" fontSize="11" fontWeight="700" fill={c.text}>VPN и управление</text>
        <rect x="34" y="40" width="130" height="26" rx="5" fill={c.bg} />
        <text x="42" y="57" fontSize="10.5" fill={c.text}>Основные › Устройство</text>
        <rect x="34" y="76" width="130" height="34" rx="6" fill={c.accentSoft} stroke={c.accent} strokeWidth="2" />
        <text x="42" y="97" fontSize="11" fontWeight="700" fill={c.text}>PurrWall DoH</text>
        <rect x="34" y="118" width="130" height="26" rx="6" fill={c.accent} />
        <text x="99" y="135" textAnchor="middle" fontSize="11" fontWeight="700" fill="#ffffff">Установить</text>
        <text x="194" y="54" fontSize="12" fontWeight="700" fill={c.text}>Установить профиль</text>
        <text x="194" y="80" fontSize="11" fill={c.muted}>Настройки → Основные →</text>
        <text x="194" y="97" fontSize="11" fill={c.muted}>VPN и упр. устройством</text>
        <text x="194" y="124" fontSize="11" fill={c.muted}>Выберите PurrWall DoH</text>
        <text x="194" y="141" fontSize="11" fill={c.text} fontWeight="600">и нажмите «Установить»</text>
      </>}
      {step === 3 && <>
        <rect x="24" y="10" width="156" height="156" rx="14" fill={c.card} stroke={c.text} strokeWidth="2.5" />
        <text x="36" y="31" fontSize="10.5" fontWeight="700" fill={c.text}>Доверие сертификатам</text>
        <rect x="32" y="46" width="140" height="44" rx="7" fill={c.accentSoft} stroke={c.accent} strokeWidth="2" />
        <text x="40" y="64" fontSize="9.5" fontWeight="700" fill={c.text}>PurrWall DoH Cert</text>
        <text x="40" y="80" fontSize="9" fill={c.muted}>Включено для доверия</text>
        <rect x="146" y="58" width="20" height="20" rx="5" fill={c.green} />
        <path d="M150 68 L154 72 L162 63" fill="none" stroke="#ffffff" strokeWidth="2.4" />
        <rect x="32" y="104" width="140" height="42" rx="7" fill={c.bg} stroke={c.green} strokeWidth="1.5" />
        <circle cx="52" cy="125" r="9" fill={c.green} />
        <path d="M48 125 L51 128 L56 122" fill="none" stroke="#ffffff" strokeWidth="2" />
        <text x="68" y="129" fontSize="10.5" fontWeight="700" fill={c.text}>DoH активен</text>
        <text x="196" y="56" fontSize="12" fontWeight="700" fill={c.text}>Доверие сертификату</text>
        <text x="196" y="82" fontSize="11" fill={c.muted}>Настройки → Основные →</text>
        <text x="196" y="98" fontSize="11" fill={c.muted}>Об этом устройстве →</text>
        <text x="196" y="114" fontSize="11" fill={c.muted}>Доверие сертификатам</text>
        <text x="196" y="138" fontSize="11" fontWeight="700" fill={c.accent}>Включите тумблер</text>
      </>}
      {step === 4 && <>
        <rect x="24" y="10" width="156" height="156" rx="14" fill={c.card} stroke={c.text} strokeWidth="2.5" />
        <text x="36" y="31" fontSize="12" fontWeight="700" fill={c.text}>DNS</text>
        <rect x="32" y="44" width="140" height="28" rx="6" fill={c.bg} stroke={c.border} />
        <text x="42" y="62" fontSize="10.5" fill={c.muted}>Автоматически</text>
        <rect x="32" y="78" width="140" height="32" rx="6" fill={c.accentSoft} stroke={c.accent} strokeWidth="2" />
        <text x="40" y="98" fontSize="11" fontWeight="700" fill={c.text}>PurrWall DoH</text>
        <circle cx="158" cy="94" r="8" fill={c.accent} />
        <path d="M154 94 L157 97 L162 91" fill="none" stroke="#ffffff" strokeWidth="2" />
        <rect x="32" y="118" width="140" height="28" rx="6" fill={c.bg} stroke={c.border} />
        <text x="42" y="136" fontSize="10.5" fill={c.text}>Включён (профиль)</text>
        <text x="194" y="54" fontSize="12" fontWeight="700" fill={c.text}>Выберите профиль</text>
        <text x="194" y="80" fontSize="11" fill={c.muted}>Настройки → Основные →</text>
        <text x="194" y="97" fontSize="11" fill={c.muted}>VPN и упр. → раздел DNS</text>
        <text x="194" y="124" fontSize="11" fontWeight="700" fill={c.accent}>Поставьте галочку</text>
        <text x="194" y="141" fontSize="11" fontWeight="700" fill={c.text}>на PurrWall DoH</text>
      </>}
    </svg>
  )
}

function AndroidStepArt({ step }: { step: 1 | 2 | 3 }) {
  const c = UI_COLORS
  return (
    <svg viewBox="0 0 340 176" className="doh-art" role="img" aria-label={`Шаг ${step} настройки DoH на Android`}>
      <rect x="0" y="0" width="340" height="176" rx="12" fill={c.bg} stroke={c.border} />
      {step === 1 && <>
        <rect x="26" y="10" width="128" height="156" rx="14" fill={c.card} stroke={c.text} strokeWidth="2.5" />
        <text x="40" y="32" fontSize="11" fontWeight="700" fill={c.text}>Сертификат CA</text>
        <rect x="36" y="44" width="108" height="32" rx="6" fill={c.accentSoft} stroke={c.accent} strokeWidth="1.5" />
        <text x="90" y="63" textAnchor="middle" fontSize="9.5" fontWeight="700" fill={c.text}>purrwall-doh-ca</text>
        <rect x="36" y="88" width="108" height="26" rx="6" fill={c.accent} />
        <text x="90" y="105" textAnchor="middle" fontSize="10.5" fontWeight="700" fill="#ffffff">Установить CA</text>
        <text x="40" y="136" fontSize="10" fill={c.muted}>Категория: «Сертификат</text>
        <text x="40" y="150" fontSize="10" fill={c.muted}>для приложений (CA)»</text>
        <text x="176" y="50" fontSize="12" fontWeight="700" fill={c.text}>1. Скачайте сертификат CA</text>
        <text x="176" y="76" fontSize="11" fill={c.muted}>Настройки Android →</text>
        <text x="176" y="93" fontSize="11" fill={c.muted}>Безопасность → Дополнительно →</text>
        <text x="176" y="110" fontSize="11" fill={c.muted}>Установка сертификата</text>
        <text x="176" y="134" fontSize="11" fontWeight="700" fill={c.text}>Тип: «Сертификат CA»</text>
      </>}
      {step === 2 && <>
        <rect x="26" y="10" width="150" height="156" rx="14" fill={c.card} stroke={c.text} strokeWidth="2.5" />
        <text x="38" y="30" fontSize="10.5" fontWeight="700" fill={c.text}>Настройки Chrome</text>
        <rect x="34" y="40" width="134" height="24" rx="5" fill={c.bg} />
        <text x="40" y="56" fontSize="9.5" fill={c.text}>Конфиденциальность</text>
        <rect x="34" y="70" width="134" height="30" rx="6" fill={c.accentSoft} stroke={c.accent} strokeWidth="1.8" />
        <text x="40" y="88" fontSize="10" fontWeight="700" fill={c.text}>Безопасный DNS-сервер</text>
        <rect x="34" y="110" width="134" height="38" rx="6" fill={c.bg} stroke={c.border} />
        <text x="40" y="125" fontSize="9.5" fontWeight="700" fill={c.text}>Выберите свой сервер</text>
        <text x="40" y="140" fontSize="8.5" fill={c.muted}>вставьте HTTPS-адрес</text>
        <text x="194" y="52" fontSize="12" fontWeight="700" fill={c.text}>2. Безопасный DNS</text>
        <text x="194" y="78" fontSize="11" fill={c.muted}>Chrome → ⋮ → Настройки →</text>
        <text x="194" y="95" fontSize="11" fill={c.muted}>Конфиденциальность →</text>
        <text x="194" y="112" fontSize="11" fill={c.muted}>Безопасность →</text>
        <text x="194" y="129" fontSize="11" fill={c.muted}>«Использовать безопасный</text>
        <text x="194" y="145" fontSize="11" fontWeight="700" fill={c.accent}>DNS-сервер»</text>
      </>}
      {step === 3 && <>
        <rect x="26" y="14" width="288" height="44" rx="8" fill={c.card} stroke={c.accent} strokeWidth="2" />
        <text x="40" y="33" fontSize="10" fontWeight="700" fill={c.text}>Пользовательский DNS-сервер:</text>
        <text x="40" y="49" fontSize="9.5" fill={c.accent} fontWeight="600">https://192.168.1.1:8443/cgi-bin/dns-query</text>
        <rect x="26" y="74" width="288" height="40" rx="8" fill={c.card} stroke={c.green} strokeWidth="2" />
        <circle cx="48" cy="94" r="10" fill={c.green} />
        <path d="M43 94 L47 98 L53 91" fill="none" stroke="#ffffff" strokeWidth="2.2" />
        <text x="66" y="99" fontSize="11.5" fontWeight="700" fill={c.text}>DoH работает в Chrome — DNS шифруется</text>
        <text x="26" y="138" fontSize="10.5" fill={c.muted}>Системный «Частный DNS» (Private DNS) в Android</text>
        <text x="26" y="154" fontSize="10.5" fill={c.muted}>использует DoT и доменное имя, а не DoH URL.</text>
      </>}
    </svg>
  )
}

export default function DohPage() {
  const { snapshot, call, busy } = useDashboard()
  const [modal, setModal] = useState<ModalKind>(null)
  const [copied, setCopied] = useState('')
  const serverClientIp = snapshot?.doh?.clientIp ?? ''
  const serverCustomUrl = snapshot?.doh?.customServerUrl ?? ''
  const [ipInput, setIpInput] = useState(serverClientIp)
  const [urlInput, setUrlInput] = useState(serverCustomUrl)
  const [ipMsg, setIpMsg] = useState('')

  useEffect(() => { setIpInput(serverClientIp) }, [serverClientIp])
  useEffect(() => { setUrlInput(serverCustomUrl) }, [serverCustomUrl])

  useEffect(() => {
    if (!modal) return
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setModal(null) }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [modal])

  if (!snapshot) return null
  const doh = snapshot.doh
  const enabled = Boolean(doh?.enabled)
  const running = Boolean(doh?.running)
  const serverUrl = doh?.serverUrl || '—'
  const httpsProfileUrl = doh?.httpsProfileUrl || `https://${doh?.wanIp || doh?.clientIp || doh?.lanIp || '192.168.1.1'}:${doh?.httpsPort || 8443}/cgi-bin/profile`
  const serverAddressesText = (doh?.serverAddresses && doh.serverAddresses.length ? doh.serverAddresses.join(', ') : (doh?.clientIp || doh?.lanIp || ''))
  const lanServerUrl = doh?.lanServerUrl || `https://purrwall.local:${doh?.httpsPort || 8443}/cgi-bin/dns-query`
  const isBusy = busy !== null
  const act = doh?.activity
  // Download the profile over the same host the admin used to open LuCI.
  const pageHost = window.location.hostname || doh?.lanIp || '192.168.1.1'
  const hostForUrl = pageHost.includes(':') && !pageHost.startsWith('[') ? `[${pageHost}]` : pageHost
  const profileUrlForBrowser = `http://${hostForUrl}:${doh?.httpPort ?? 8053}/cgi-bin/profile`
  const lanProfileUrlForBrowser = `http://${hostForUrl}:${doh?.httpPort ?? 8053}/cgi-bin/profile?lan=1`
  const caUrlForBrowser = `http://${hostForUrl}:${doh?.httpPort ?? 8053}/purrwall-doh-ca.crt`

  const copyText = async (label: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(label)
      setTimeout(() => setCopied(''), 1800)
    } catch {
      setCopied('')
    }
  }

  return <div className="page-stack doh-page">
    <Panel
      title="DNS over HTTPS (DoH)"
      description="Шифрованный DNS-канал для телефонов, планшетов и браузеров. Запросы уходят через встроенный DNS Meow — правила маршрутизации и блокировка рекламы действуют и для DoH."
      action={<StatusBadge state={!enabled ? 'stopped' : running ? 'healthy' : 'warning'} label={!enabled ? 'Выключен' : running ? 'Работает' : 'Запуск…'} />}
    >
      <SettingToggle
        title="Включить DNS over HTTPS"
        description="По умолчанию выключено. Включается и выключается сразу — перезапуск основного VPN и перезагрузка роутера не нужны."
        checked={enabled}
        disabled={isBusy}
        icon={<Lock />}
        onChange={(value) => void call('set_doh', { enabled: value })}
      />

      <div className="doh-ip-editor">
        <label className="form-field">
          <span>Введите свой IP-адрес (или домен), который указать на телефоне</span>
          <input
            type="text"
            value={ipInput}
            placeholder={doh?.lanIp || '192.168.1.1'}
            disabled={isBusy}
            onChange={(e) => { setIpInput(e.target.value); setIpMsg('') }}
          />
        </label>
        <label className="form-field">
          <span>Свой полный DoH-адрес (необязательно — если на верхнем роутере внешний порт отличается от {doh?.httpsPort ?? 8443})</span>
          <input
            type="text"
            value={urlInput}
            placeholder={`https://${ipInput.trim() || 'example.com'}/cgi-bin/dns-query`}
            disabled={isBusy}
            onChange={(e) => { setUrlInput(e.target.value); setIpMsg('') }}
          />
        </label>
        <div className="doh-ip-actions">
          <button
            type="button"
            className="button button-primary"
            disabled={isBusy}
            onClick={() => void (async () => {
              const ok = await call('set_doh', { enabled, clientIp: ipInput.trim(), serverUrl: urlInput.trim(), httpPort: doh?.httpPort ?? 8053, httpsPort: doh?.httpsPort ?? 8443 })
              if (ok) setIpMsg('Адрес применён, сертификат и профиль обновлены.')
            })()}
          >{busy === 'set_doh' ? 'Применяем…' : 'Сохранить адрес'}</button>
          <span className="field-help">Сертификат выпускается сразу под введённый адрес, LAN IP {doh?.lanIp || ''} и WAN IP {doh?.wanIp || ''}.</span>
        </div>
        {ipMsg && <p className="field-help doh-ip-saved">{ipMsg} Если профиль уже стоит на iPhone — удалите старый профиль и скачайте новый заново.</p>}
      </div>

      {(doh?.warnings?.length ?? 0) > 0 && <div className="doh-warnings" role="alert">
        {doh?.warnings?.map((w, i) => <div key={i} className="doh-warning-item"><strong>Важно:</strong> {w}</div>)}
      </div>}

      <div className={`doh-usage-card ${act && act.activeNow ? 'is-live' : ''}`}>
        <div className="doh-usage-head">
          <span className="field-label">Использование DoH (идёт ли трафик)</span>
          <span className={`doh-live-pill ${act && act.activeNow ? 'live' : ''}`}><i />{!enabled ? 'DoH выключен' : act && act.activeNow ? 'Трафик идёт сейчас' : act && act.queriesTotal > 0 ? 'Был активен' : 'Запросов пока нет'}</span>
        </div>
        <div className="doh-usage-grid">
          <div><small>Запросов принято</small><strong>{act?.queriesTotal ?? 0}</strong></div>
          <div><small>Ответов отдано</small><strong>{act?.okQueries ?? 0}</strong></div>
          <div><small>Устройство (IP клиента)</small><strong>{act && act.lastClientIp ? act.lastClientIp : '—'}</strong></div>
          <div><small>Последний домен</small><strong>{act && act.lastDomain ? act.lastDomain : '—'}</strong></div>
        </div>
        <p className="field-help doh-usage-foot">
          {act && act.secondsSinceLast !== null && act.lastQueryEpoch > 0
            ? `Последний запрос: ${act.secondsSinceLast} сек. назад. Счётчик обновляется автоматически каждые 3 секунды.`
            : 'Включите DoH и откройте сайт на телефоне — здесь сразу появится IP телефона и счётчик запросов.'}
        </p>
      </div>

      {enabled && <div className="doh-endpoints">
        <div className="doh-endpoint-row">
          <div>
            <span className="field-label">HTTPS-адрес профиля (ServerURL по схеме Apple)</span>
            <code className="doh-url">{serverUrl}</code>
            <span className="field-help">ServerAddresses: {serverAddressesText || '—'} · телефон соединяется напрямую с этим IP. Не открывайте ServerURL как сайт — сейчас сервер при прямом открытии покажет сообщение «PurrWall DoH РАБОТАЕТ».</span>
          </div>
          <button type="button" className="button button-secondary button-small" onClick={() => void copyText('https', serverUrl)}>{copied === 'https' ? <Check /> : <Copy />}{copied === 'https' ? 'Скопировано' : 'Копировать'}</button>
        </div>
        <div className="doh-endpoint-row">
          <div>
            <span className="field-label">Прямая ссылка на профиль iOS — открыть в Safari на iPhone (через порт 443, работает и на LTE)</span>
            <code className="doh-url">{httpsProfileUrl}</code>
          </div>
          <button type="button" className="button button-secondary button-small" onClick={() => void copyText('httpsprof', httpsProfileUrl)}>{copied === 'httpsprof' ? <Check /> : <Copy />}{copied === 'httpsprof' ? 'Ссылка скопирована' : 'Копировать ссылку'}</button>
        </div>
        <div className="doh-endpoint-row">
          <div>
            <span className="field-label">Адрес для домашней Wi-Fi (LAN)</span>
            <code className="doh-url">{lanServerUrl}</code>
          </div>
          <button type="button" className="button button-secondary button-small" onClick={() => void copyText('lan', lanServerUrl)}>{copied === 'lan' ? <Check /> : <Copy />}{copied === 'lan' ? 'Скопировано' : 'Копировать'}</button>
        </div>
        <div className="doh-endpoint-row">
          <div>
            <span className="field-label">HTTP-адрес (для клиентов, разрешающих локальный HTTP)</span>
            <code className="doh-url">{doh?.httpServerUrl || '—'}</code>
          </div>
          <button type="button" className="button button-secondary button-small" onClick={() => void copyText('http', doh?.httpServerUrl || '')}>{copied === 'http' ? <Check /> : <Copy />}{copied === 'http' ? 'Скопировано' : 'Копировать'}</button>
        </div>
      </div>}
    </Panel>

    <div className="doh-devices-grid">
      <Panel title="iPhone и iPad" description="Один профиль конфигурации для iOS — системный DoH сразу для всех приложений" action={<Smartphone className="section-icon" />}>
        <p className="field-help">Профиль включает адрес нашего DoH-сервера и корневой сертификат. После установки обязательно выберите профиль в разделе DNS на iPhone (шаг 4 в инструкции).</p>
        <div className="doh-actions-col">
          {enabled ? (
            <>
              <a className="button button-primary doh-download-btn" href={lanProfileUrlForBrowser} download="purrwall-doh-lan.mobileconfig"><Download />Профиль для домашней Wi-Fi ({doh?.lanIp})</a>
              <span className="field-help">Работает сразу в домашнем Wi-Fi. Указывает телефону на {lanServerUrl}.</span>
              <a className="button button-secondary doh-download-btn" href={profileUrlForBrowser} download="purrwall-doh.mobileconfig"><Download />Профиль с вашим адресом ({doh?.clientIp || doh?.lanIp}{doh?.customServerUrl ? ' · свой URL' : ''})</a>
              <span className="field-help">Для мобильного интернета — только если этот внешний адрес и порт реально проброшены до роутера (иначе DNS уйдёт в никуда и интернет пропадёт).</span>
            </>
          ) : (
            <button type="button" className="button button-primary doh-download-btn" disabled><Download />Сначала включите DoH выше</button>
          )}
          <button type="button" className="button button-secondary" onClick={() => setModal('ios')}><Tablet />Как установить на iOS — инструкция с картинками</button>
        </div>
      </Panel>

      <Panel title="Android" description="Безопасный DNS в Chrome и приложениях с поддержкой DoH" action={<Smartphone className="section-icon" />}>
        <p className="field-help">Системный «Частный DNS» Android работает по другому протоколу (DoT с доменным именем), поэтому для DoH мы даём готовую инструкцию с сертификатом и настройкой Chrome.</p>
        <div className="doh-actions-col">
          <button type="button" className="button button-primary" onClick={() => setModal('android')}><Shield />Инструкция для Android с картинками</button>
          {enabled && <a className="button button-secondary" href={caUrlForBrowser} download="purrwall-doh-ca.crt"><Download />Скачать сертификат CA</a>}
          {enabled && <button type="button" className="button button-ghost" onClick={() => void copyText('doh-android', serverUrl)}>{copied === 'doh-android' ? <Check /> : <Copy />}{copied === 'doh-android' ? 'Адрес скопирован' : 'Скопировать DoH-адрес'}</button>}
        </div>
      </Panel>
    </div>

    <div className="info-banner compact"><Globe2 /><div><strong>Как это устроено · и как сразу вернуть интернет на iPhone</strong><p>DoH слушает порты HTTP {doh?.httpPort ?? 8053} и HTTPS {doh?.httpsPort ?? 8443} и передаёт запросы в Meow (блокировка рекламы работает и в DoH). При включении DoH порт HTTPS автоматически открывается в фаерволе OpenWrt на интерфейсе WAN. Если на iPhone пропал интернет — откройте <b>Настройки → Основные → VPN и управление устройством (или VPN, DNS…) → DNS</b> и выберите <b>«Автоматически»</b>.</p></div></div>

    {modal && <div className="doh-modal-backdrop" onClick={() => setModal(null)}>
      <div className="doh-modal" role="dialog" aria-modal="true" aria-label={modal === 'ios' ? 'Инструкция для iOS' : 'Инструкция для Android'} onClick={(e) => e.stopPropagation()}>
        <div className="doh-modal-head">
          <div>
            <h3>{modal === 'ios' ? 'Установка DoH на iPhone / iPad' : 'Настройка DoH на Android'}</h3>
            <p>{modal === 'ios' ? 'Три простых шага — нужны Safari и «Настройки».' : 'Для Android браузера Chrome: сертификат + безопасный DNS.'}</p>
          </div>
          <button type="button" className="icon-button" aria-label="Закрыть инструкцию" onClick={() => setModal(null)}><X /></button>
        </div>

        <div className="doh-modal-body">
          {modal === 'ios' ? <>
            <div className="doh-step"><div className="doh-step-text"><b>Шаг 1. Скачайте профиль в Safari</b><p>Нажмите «Профиль для домашней Wi-Fi» (или «Профиль с вашим адресом») на этой странице с iPhone/iPad в Safari (ссылка {lanProfileUrlForBrowser}). Во всплывающем окне разрешите загрузку профиля.</p></div><IosStepArt step={1} /></div>
            <div className="doh-step"><div className="doh-step-text"><b>Шаг 2. Установите профиль в Настройках</b><p>Откройте приложение «Настройки». Либо в самом верху нажмите строку «Профиль загружен», либо перейдите: Основные → VPN и управление устройством → PurrWall DoH. Нажмите «Установить» и подтвердите кодом устройства.</p></div><IosStepArt step={2} /></div>
            <div className="doh-step"><div className="doh-step-text"><b>Шаг 3. Включите полное доверие сертификату</b><p>Без этого шага iOS не доверяет локальному корневому сертификату. Откройте Настройки → Основные → Об этом устройстве → в самом низу «Доверие сертификатам» (Certificate Trust Settings). Включите переключатель напротив корневого сертификата PurrWall DoH Root CA и подтвердите.</p></div><IosStepArt step={3} /></div>
            <div className="doh-step"><div className="doh-step-text"><b>Шаг 4. Активируйте DoH в разделе DNS (обязательно!)</b><p>Установленного сертификата мало — сам профиль шифрованного DNS нужно выбрать. Перейдите Настройки → Основные → VPN и управление устройством (в новых iOS — «VPN, DNS и управление устройством») → пункт <b>DNS</b>. Поставьте галочку на <b>PurrWall DoH</b>. Чтобы вернуть обычный DNS — выберите там же «Автоматически». После подключения проверьте карточку «Использование DoH» на этой странице: при запросах с телефона счётчик растёт, а IP клиента меняется на адрес телефона.</p></div><IosStepArt step={4} /></div>
            <div className="doh-modal-actions">
              {enabled && <a className="button button-primary" href={lanProfileUrlForBrowser} download="purrwall-doh-lan.mobileconfig"><Download />Скачать профиль для Wi-Fi</a>}
              <button type="button" className="button button-secondary" onClick={() => setModal(null)}>Понятно, закрыть</button>
            </div>
          </> : <>
            <div className="doh-step"><div className="doh-step-text"><b>Шаг 1. Установите сертификат CA</b><p>Скачайте сертификат CA (кнопка ниже или кнопкой выше на странице), откройте Настройки Android → Безопасность (или «Безопасность и конфиденциальность») → Дополнительные настройки → Шифрование и учётные данные / Установка сертификата → выберите тип «Сертификат CA» и укажите скачанный файл <code>purrwall-doh-ca.der</code>.</p></div><AndroidStepArt step={1} /></div>
            <div className="doh-step"><div className="doh-step-text"><b>Шаг 2. Включите безопасный DNS в Chrome</b><p>В Chrome откройте ⋮ (меню) → Настройки → Конфиденциальность и безопасность → Безопасность → прокрутите до «Расширенные» / «Использовать безопасный DNS-сервер».</p></div><AndroidStepArt step={2} /></div>
            <div className="doh-step"><div className="doh-step-text"><b>Шаг 3. Вставьте наш DoH-адрес</b><p>Выберите «Добавить пользовательский DNS-сервер» (или «Свой DNS-сервер») и вставьте адрес <code>{serverUrl}</code>. Сохраните — весь DNS браузера пойдёт через шифрованный DoH.</p></div><AndroidStepArt step={3} /></div>
            <div className="doh-modal-actions">
              {enabled && <>
                <a className="button button-primary" href={caUrlForBrowser} download="purrwall-doh-ca.crt"><Download />Скачать сертификат CA</a>
                <button type="button" className="button button-secondary" onClick={() => void copyText('modal-url', serverUrl)}><Copy />{copied === 'modal-url' ? 'Адрес скопирован' : 'Скопировать DoH-адрес'}</button>
              </>}
              <button type="button" className="button button-secondary" onClick={() => setModal(null)}>Закрыть</button>
            </div>
          </>}
        </div>
      </div>
    </div>}
  </div>
}
