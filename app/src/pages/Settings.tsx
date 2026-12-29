import { useState, type FormEvent } from 'react'
import { Fingerprint, Globe2, Lock, Network, Power, Save, Shield, ShieldAlert, ShieldCheck, SlidersHorizontal, Wrench } from 'lucide-react'
import { Panel } from '@/components/common'
import { SettingToggle } from '@/components/SettingToggle'
import UpdatesPanel from '@/components/UpdatesPanel'
import { useDashboard } from '@/hooks/useDashboard'
import type { PurrwallSettings } from '@/types'

const MIN_MTU = 576
const MAX_MTU = 1500
function isValidMtu(value: number): boolean {
  return Number.isInteger(value) && value >= MIN_MTU && value <= MAX_MTU
}

export default function SettingsPage() {
  const { snapshot, call, busy } = useDashboard()
  const [draft, setDraft] = useState<PurrwallSettings | null>(snapshot?.settings ?? null)
  const [formError, setFormError] = useState('')
  const [mtuText, setMtuText] = useState(String(snapshot?.settings.mtu ?? 1280))
  const [mtuError, setMtuError] = useState('')
  const [syncedRevision, setSyncedRevision] = useState(snapshot?.revision ?? 0)

  if (snapshot && !snapshot.dirty && syncedRevision !== snapshot.revision) {
    setSyncedRevision(snapshot.revision)
    setDraft(snapshot.settings)
    setMtuText(String(snapshot.settings.mtu))
  }

  if (!snapshot || !draft) return null
  const update = (settings: Partial<PurrwallSettings>) => { const next = { ...draft, ...settings }; setDraft(next); void call('update_settings', { settings: next }) }

  const applyMtuField = () => {
    const value = Number(mtuText)
    if (!isValidMtu(value)) {
      setMtuError(`MTU должен быть целым числом от ${MIN_MTU} до ${MAX_MTU} (рекомендуется 1280)`)
      return false
    }
    setMtuError('')
    if (draft.mtu !== value) update({ mtu: value })
    return true
  }

  const savePorts = async (event: FormEvent) => {
    event.preventDefault()
    if ([draft.mixedPort, draft.apiPort].some((port) => port < 1 || port > 65535)) { setFormError('Порты должны быть в диапазоне 1–65535'); return }
    if (draft.mixedPort === draft.apiPort) { setFormError('Explicit proxy и Control API должны использовать разные порты'); return }
    setFormError('')
    await call('update_settings', { settings: draft })
  }

  return <div className="settings-layout">
    <div className="two-column-page settings-page">
      <div className="page-stack">
        <Panel title="Служба" description="Основной запуск и доступ к PurrWall">
          <SettingToggle title="PurrWall при загрузке" description="Если роутер перезагрузится, PurrWall сам включится и применит выбранные маршруты." checked={draft.enabled} disabled={busy !== null} icon={<Power />} onChange={(enabled) => { setDraft({ ...draft, enabled }); void call('service', { action: enabled ? 'enable_autostart' : 'disable_autostart' }) }} />
          <SettingToggle title="Доступ из LAN" description="Позволяет телефонам и компьютерам дома вручную подключаться к PurrWall как к прокси. Для автоматической работы не обязательно." checked={draft.allowLan} disabled={busy !== null} icon={<Globe2 />} onChange={(allowLan) => update({ allowLan })} />
          <SettingToggle title="IPv6" description="Пускать через VPN новые адреса интернета (IPv6). Включайте, только если ваш провайдер выдаёт IPv6." checked={draft.ipv6} disabled={busy !== null} icon={<Network />} onChange={(ipv6) => update({ ipv6 })} />
        </Panel>

        <Panel title="Прозрачный шлюз" description="Автоматическая маршрутизация трафика всех устройств домашней сети">
          <SettingToggle title="LAN gateway (маршрутизация сети)" description="Интернет-трафик телефонов, телевизоров и компьютеров дома направляется по выбранным маршрутам автоматически. Настраивать их не нужно." checked={draft.transparentProxy} disabled={busy !== null} icon={<Network />} onChange={(transparentProxy) => update({ transparentProxy })} />
          <div className="field-group"><span className="field-label">TCP-режим</span><div className="segmented"><button type="button" disabled={!draft.transparentProxy} className={draft.tcpMode === 'redirect' ? 'active' : ''} onClick={() => update({ tcpMode: 'redirect' })}>REDIRECT</button><button type="button" disabled={!draft.transparentProxy} className={draft.tcpMode === 'tproxy' ? 'active' : ''} onClick={() => update({ tcpMode: 'tproxy' })}>TPROXY</button></div><p className="field-help">REDIRECT работает только с сайтами (TCP). TPROXY передаёт в VPN и другие программы, и работает быстрее.</p></div>
          <SettingToggle title="UDP TPROXY" description="Пропускать через VPN видеозвонки, голосовые звонки и онлайн-игры (UDP-трафик), а не только сайты. Требует режим TPROXY." checked={draft.udp} disabled={!draft.transparentProxy || draft.tcpMode !== 'tproxy' || busy !== null} onChange={(udp) => update({ udp })} />
          <SettingToggle title="DNS для LAN (единый DNS-шлюз)" description="Направляет DNS-запросы домашних устройств на встроенный резолвер PurrWall для единого управления адресами и правилами маршрутизации." checked={draft.dnsHijack} disabled={!snapshot.dns.enabled || busy !== null} onChange={(dnsHijack) => update({ dnsHijack })} />
        </Panel>

        <Panel title="Сеть и MTU" description="Размер пакетов данных и согласованность маршрутов">
          <SettingToggle
            title="Коррекция MTU / TCP MSS"
            description="Ограничивает размер пакетов и сегментов TCP под заданный MTU для стабильной работы в сетях с нестандартным MTU. Помогает при задержках и зависаниях соединений. Применяется к трафику и интерфейсам AmneziaWG (не выше значения из их конфигурации)."
            checked={draft.fixMtu}
            disabled={busy !== null}
            icon={<Wrench />}
            onChange={(fixMtu) => {
              const candidate = Number(mtuText)
              if (fixMtu && !isValidMtu(candidate)) { setMtuError(`Сначала укажите MTU от ${MIN_MTU} до ${MAX_MTU}`); return }
              setMtuError('')
              update({ fixMtu, ...(isValidMtu(candidate) ? { mtu: candidate } : {}) })
            }}
          />
          <div className="mtu-inline-row">
            <label className="form-field mtu-field">
              <span>Значение MTU ({MIN_MTU}–{MAX_MTU})</span>
              <input
                type="number"
                inputMode="numeric"
                min={MIN_MTU}
                max={MAX_MTU}
                aria-label="Значение MTU"
                value={mtuText}
                onChange={(e) => { setMtuText(e.target.value); setMtuError('') }}
                onBlur={() => { if (mtuText.trim() !== '') applyMtuField() }}
              />
            </label>
            <button type="button" className="button button-secondary button-small" disabled={busy !== null} onClick={applyMtuField}>Применить MTU</button>
          </div>
          {mtuError && <p className="form-error" role="alert">{mtuError}</p>}
          <p className="field-help">По умолчанию MTU 1280 (при выключенной галочке значение сохраняется, но не применяется). У AmneziaWG используется меньшее из значений конфига и этого поля.</p>

          <SettingToggle
            title="Ограничить транзитный IPv6"
            description="При включении ограничивает пересылку транзитного IPv6 из локальной сети, когда туннель работает только по IPv4. Локальный IPv6 сохраняется."
            checked={draft.blockIpv6Leak}
            disabled={busy !== null}
            icon={<Lock />}
            onChange={(blockIpv6Leak) => update({ blockIpv6Leak })}
          />
        </Panel>
      </div>

      <div className="page-stack">
        <Panel title="Сетевая совместимость" description="Дополнительные параметры протоколов и DNS. Каждую опцию можно настроить отдельно.">
          <SettingToggle
            title="DNS через VPN-туннель (DoH)"
            description="Отправляет защищённые DNS-запросы (DoH) через VPN-туннель с соблюдением правил маршрутизации, чтобы разрешение имён следовало той же политике, что и основной трафик."
            checked={draft.dnsTunnelIsolation}
            disabled={busy !== null}
            icon={<ShieldCheck />}
            onChange={(dnsTunnelIsolation) => update({ dnsTunnelIsolation })}
          />
          <SettingToggle
            title="Контроль внешних DoH/DoT в LAN"
            description="Ограничивает обращения устройств локальной сети к сторонним публичным DoH-серверам (из списка известных адресов на порту 443) и DoT (порт 853). Обычный HTTPS и процессы Meow и PurrWall не затрагиваются."
            checked={draft.blockLanDoh}
            disabled={busy !== null}
            icon={<Shield />}
            onChange={(blockLanDoh) => update({ blockLanDoh })}
          />
          <SettingToggle
            title="Профиль TLS-клиента (uTLS)"
            description="Задаёт профиль TLS-соединения (Chrome или случайный профиль) для совместимости с разными серверами и сетевым оборудованием. Поддерживается протоколами с TLS (VLESS, Trojan, VMess и др.)."
            checked={draft.utlsFingerprint}
            disabled={busy !== null}
            icon={<Fingerprint />}
            onChange={(utlsFingerprint) => update({ utlsFingerprint })}
          />
          <div className="field-group utls-select-group">
            <span className="field-label">Профиль TLS</span>
            <select aria-label="Профиль TLS-клиента" value={draft.utlsProfile} disabled={busy !== null || !draft.utlsFingerprint} onChange={(e) => update({ utlsProfile: e.target.value as 'chrome' | 'random' })}>
              <option value="chrome">Chrome (профиль браузера)</option>
              <option value="random">Случайный профиль (random)</option>
            </select>
            <p className="field-help">Профиль «random» — случайный профиль в Meow (проверено командой meow -t: значение «randomized» ядро Meow не принимает).</p>
          </div>
          <SettingToggle
            title="Фрагментация ClientHello (недоступно в Meow 0.33.3)"
            description="Параметр разбиения стартового TLS-пакета. Проверка meow -t показала, что Meow 0.33.3 пока не поддерживает эту опцию и игнорирует её, поэтому переключатель отключён. Для настройки совместимости TLS используйте профиль выше."
            checked={false}
            disabled
            icon={<SlidersHorizontal />}
            onChange={() => undefined}
          />
          <SettingToggle
            title="Переводить QUIC на TCP (ограничить UDP 443)"
            description="Снижает долю трафика QUIC (UDP 443), переводя браузеры на стандартное TCP-соединение с TLS. Полезно в сетях, где UDP-транспорт работает нестабильно."
            checked={draft.blockQuic}
            disabled={busy !== null}
            onChange={(blockQuic) => update({ blockQuic })}
          />
        </Panel>

        <Panel title="Аварийная изоляция" description="Правила на случай недоступности туннеля">
          <div className={draft.killSwitch ? 'warning-banner active' : 'warning-banner'}><ShieldAlert /><div><strong>{draft.killSwitch ? 'Kill switch включён' : 'Kill switch выключен'}</strong><p>{draft.killSwitch ? 'Если защищённый путь упал, трафик выбранных списков не отправляется напрямую.' : 'При ошибке применения настройки вернутся к последнему рабочему состоянию.'}</p></div></div>
          <SettingToggle title="Kill Switch (блокировать сайты списка при отключении или обрыве VPN)" description="Включено: при выключенном или оборванном VPN сайты из VPN-списков блокируются и не идут мимо туннеля, а остальной интернет работает напрямую. Выключено: если VPN отвалится, трафик пойдёт напрямую («пускать напрямую при обрыве»). Не действует на весь интернет целиком в режиме «Из списка маршрутизации»." checked={draft.killSwitch} disabled={busy !== null} onChange={(killSwitch) => update({ killSwitch })} />
        </Panel>

        <Panel title="Порты и журнал" description="Для продвинутых: меняйте, только если знаете зачем">
          <form className="form-grid" onSubmit={savePorts}>
            <label className="form-field"><span>HTTP/SOCKS5 mixed-port</span><input type="number" min="1" max="65535" value={draft.mixedPort} onChange={(event) => setDraft({ ...draft, mixedPort: Number(event.target.value) })} /></label>
            <label className="form-field"><span>Control API</span><input type="number" min="1" max="65535" value={draft.apiPort} onChange={(event) => setDraft({ ...draft, apiPort: Number(event.target.value) })} /></label>
            <label className="form-field"><span>Routing mark</span><input type="number" min="1" value={draft.routingMark} onChange={(event) => setDraft({ ...draft, routingMark: Number(event.target.value) })} /></label>
            <label className="form-field"><span>Подробность журнала</span><select value={draft.logLevel} onChange={(event) => { const logLevel = event.target.value as PurrwallSettings['logLevel']; setDraft({ ...draft, logLevel }); void call('update_settings', { settings: { ...draft, logLevel } }) }}>{['error', 'warn', 'info', 'debug', 'trace'].map((level) => <option key={level}>{level}</option>)}</select></label>
            {formError && <p className="form-error" role="alert">{formError}</p>}
            <div><button className="button button-secondary" disabled={busy !== null}><Save />Сохранить порты</button></div>
          </form>
        </Panel>
      </div>
    </div>
    <UpdatesPanel />
  </div>
}
