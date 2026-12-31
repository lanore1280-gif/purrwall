import { useState } from 'react'
import { Check, Globe2, ListFilter, Network, Power, RefreshCw, Zap } from 'lucide-react'
import { Panel } from '@/components/common'
import { SettingToggle } from '@/components/SettingToggle'
import { useDashboard } from '@/hooks/useDashboard'

function isoToFlag(code: string | null | undefined): string {
  if (!code || code.length !== 2) return ''
  const upper = code.toUpperCase()
  if (!/^[A-Z]{2}$/.test(upper)) return ''
  return String.fromCodePoint(0x1f1e6 + upper.charCodeAt(0) - 65, 0x1f1e6 + upper.charCodeAt(1) - 65)
}

function emojiPrefix(name: string): string {
  const chars = Array.from(name)
  if (chars.length >= 2) {
    const a = chars[0].codePointAt(0) ?? 0
    const b = chars[1].codePointAt(0) ?? 0
    if (a >= 0x1f1e6 && a <= 0x1f1ff && b >= 0x1f1e6 && b <= 0x1f1ff) return chars[0] + chars[1]
  }
  return ''
}

export default function RegionPanel() {
  const { snapshot, call, busy } = useDashboard()
  const [modeBusy, setModeBusy] = useState(false)
  const [modeError, setModeError] = useState('')

  if (!snapshot) return null

  const groups = snapshot.groups ?? []
  // Only the VPN group is managed on the main screen (no GLOBAL / extra group selector).
  const group = groups.find((g) => g.name === 'VPN' && g.kind === 'select')
    ?? groups.find((g) => g.kind === 'select' && g.name !== 'GLOBAL')
    ?? null

  const matchRule = snapshot.rules.find((rule) => rule.type === 'MATCH')
  // Default mode is "Из списка маршрутизации" whenever MATCH goes DIRECT.
  const trafficMode: 'full' | 'lists' = matchRule && matchRule.target === 'DIRECT' ? 'lists' : 'full'
  const fullTarget = groups.some((g) => g.name === 'VPN')
    ? 'VPN'
    : (matchRule && !['DIRECT', 'REJECT'].includes(matchRule.target) ? matchRule.target : group?.name ?? 'VPN')

  const switchTrafficMode = async (next: 'full' | 'lists') => {
    if (next === trafficMode || busy !== null || modeBusy) return
    setModeBusy(true)
    setModeError('')
    const target = next === 'full' ? fullTarget : 'DIRECT'
    const saved = await call('save_rule', {
      rule: { id: matchRule?.id ?? '', type: 'MATCH', value: '', target, noResolve: false },
    })
    if (saved) {
      await call('apply')
    } else {
      setModeError('Не удалось переключить режим. Попробуйте ещё раз.')
    }
    setModeBusy(false)
  }

  const vpnOn = snapshot.settings.vpnEnabled !== false

  const metaByName = new Map<string, { code: string | null }>()
  snapshot.amneziawg.forEach((item) => metaByName.set(item.name, { code: item.countryCode }))
  const proxiesByName = new Map(snapshot.proxies.map((p) => [p.name, p]))

  const flagFor = (name: string): string => {
    const fromMeta = isoToFlag(metaByName.get(name)?.code)
    if (fromMeta) return fromMeta
    return emojiPrefix(name)
  }

  const disabled = busy !== null || modeBusy

  return <Panel
    className="region-panel"
    title="VPN"
    description="Выберите туннель — переключение мгновенное, без перезапуска службы и обрыва соединений"
    action={group && group.proxies.length > 1 ? (
      <button className="button button-secondary button-small" disabled={disabled} onClick={() => void call('test_group', { group: group.name })}>
        <RefreshCw />{busy === 'test_group' ? 'Проверка…' : 'Проверить задержку'}
      </button>
    ) : undefined}
  >
    <div className="vpn-master-row">
      <button
        type="button"
        className={`button ${vpnOn ? 'button-secondary' : 'button-primary'} vpn-master-btn`}
        aria-label={vpnOn ? 'Отключить VPN' : 'Включить VPN'}
        aria-pressed={vpnOn}
        disabled={disabled}
        onClick={() => void call('set_service_flags', { vpnEnabled: !vpnOn })}
      >
        <Power />{vpnOn ? 'Отключить VPN' : 'Включить VPN'}
      </button>
      <p className="vpn-off-hint">
        {vpnOn
          ? `VPN включён${group ? ` (выбран ${group.active})` : ''}. ${snapshot.settings.killSwitch ? 'Kill Switch включён: если отключить VPN, сайты из списков заблокируются, а остальной интернет продолжит работать.' : 'Kill Switch выключен: если отключить VPN, трафик пойдёт напрямую.'}`
          : snapshot.settings.killSwitch
            ? 'VPN выключен: сайты из списков заблокированы Kill Switch (не утекают мимо туннеля), остальной интернет работает напрямую.'
            : 'VPN выключен: трафик идёт напрямую через провайдера.'}
      </p>
    </div>

    <div className="vpn-autoreconnect-box">
      <SettingToggle
        title="Автопереподключение интернета"
        description="Каждые 15 секунд проверяет связь. Если интернет пропал — роутер сам переподключает VPN и восстанавливает доступ."
        checked={snapshot.settings.autoReconnect !== false}
        disabled={disabled}
        onChange={(autoReconnect) => void call('set_service_flags', { autoReconnect })}
      />
    </div>

    <div className="traffic-mode-block">
      <div className="traffic-mode-head">
        <span className="field-label">Как пускать трафик через туннель</span>
        <div className="segmented traffic-mode-switch" role="group" aria-label="Режим маршрутизации трафика">
          <button type="button" className={trafficMode === 'full' ? 'active' : ''} aria-pressed={trafficMode === 'full'} disabled={disabled} onClick={() => void switchTrafficMode('full')}>
            <Network />Весь трафик
          </button>
          <button type="button" className={trafficMode === 'lists' ? 'active' : ''} aria-pressed={trafficMode === 'lists'} disabled={disabled} onClick={() => void switchTrafficMode('lists')}>
            <ListFilter />Из списка маршрутизации
          </button>
        </div>
      </div>
      <p className="field-help">
        {trafficMode === 'full'
          ? 'Весь трафик — все сайты и приложения идут через выбранный туннель VPN. Исключения: списки с маршрутом «Напрямую (DIRECT)» и отдельные правила DIRECT всё равно идут напрямую.'
          : 'Из списка маршрутизации — через VPN идут только сайты и подсети из включённых списков на странице «Маршрутизация», всё остальное идёт напрямую. Работает и когда списков пока нет (тогда весь интернет идёт напрямую).'}
        {modeBusy && <strong> Применяем изменение…</strong>}
      </p>
      {modeError && <p className="form-error" role="alert">{modeError}</p>}
    </div>

    {group && group.proxies.length > 0 ? <>
      <div className="region-grid" role="list">
        {group.proxies.map((name) => {
          const active = group.active === name
          const proxy = proxiesByName.get(name)
          const isAwg = metaByName.has(name)
          const isDirect = name === 'DIRECT' || name === 'REJECT'
          const flag = flagFor(name)
          const latency = proxy?.latency
          const available = latency !== null && latency !== undefined || proxy?.healthy === true
          const statusLabel = available ? 'Доступен' : proxy?.healthy === false ? 'Недоступен' : 'Не проверен'
          const protocolLabel = name === 'DIRECT' ? 'Прямое подключение' : isAwg ? 'AmneziaWG' : (proxy?.protocol ?? 'VPN').toUpperCase()
          const latencyText = latency !== null && latency !== undefined ? `${latency} мс` : '— мс'
          return <button
            type="button"
            role="listitem"
            key={name}
            className={active ? 'region-card region-card-active' : 'region-card'}
            aria-pressed={active}
            disabled={disabled || active}
            onClick={() => void call('select_proxy', { group: group.name, proxy: name })}
          >
            <span className="region-card-main">
              <span className="region-flag" aria-hidden="true">{isDirect ? <Zap /> : flag || <Globe2 />}</span>
              <span className="region-info">
                <strong>{name}</strong>
                <span>{protocolLabel}</span>
              </span>
              {active && <span className="region-selected-pill"><Check />Выбран</span>}
            </span>
            <span className="region-card-meta">
              <span className="region-badges">
                {(proxy?.udp || isDirect) && <span className="region-udp-chip">UDP ✓</span>}
                <span className="region-latency">{name === 'DIRECT' ? 'локально' : latencyText}</span>
              </span>
              <span className={available ? 'region-status is-online' : proxy?.healthy === false ? 'region-status is-down' : 'region-status'}>
                <i aria-hidden="true" />{statusLabel}
              </span>
            </span>
          </button>
        })}
      </div>
      <p className="field-help">Активный туннель: <strong>{group.active}</strong>. Одинаковые цифры мс показываются на карточках, в списке «Прокси» и в уведомлении после проверки. Метод замера зависит от типа узла: для профилей AmneziaWG — ICMP-пинг с роутера через интерфейс туннеля до 1.1.1.1, для прокси-узлов Meow — HTTP-задержка через узел до generate_204 (обновляется кнопкой «Проверить задержку»). Плашка «Пинг DNS» выше мерит <b>прямой</b> ICMP с роутера до DNS-сервера напрямую без туннеля, поэтому её число всегда другое — так и задумано.</p>
    </> : <p className="field-help">Туннели для группы VPN не найдены. Добавьте профиль AmneziaWG или узел в разделе «Прокси».</p>}
  </Panel>
}
