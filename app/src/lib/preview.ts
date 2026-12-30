import type { AppEvent, AppSnapshot, Diagnostic, MutationResult, PurrwallApi, RouteRule, UserList } from '@/types'

const now = () => new Date().toISOString()
const uid = () => globalThis.crypto?.randomUUID?.() ?? String(Date.now() + Math.random())
const clone = <T,>(value: T): T => structuredClone(value)
const delay = (ms = 220) => new Promise((resolve) => setTimeout(resolve, ms))

const history = Array.from({ length: 24 }, (_, index) => ({
  time: new Date(Date.now() - (23 - index) * 60_000).toISOString(),
  download: Math.round(1.4e6 + Math.sin(index / 2.8) * 8e5 + (index % 5) * 9e4),
  upload: Math.round(3.5e5 + Math.cos(index / 3.1) * 1.8e5 + (index % 4) * 4e4),
}))

function initialSnapshot(): AppSnapshot {
  return {
    revision: 12,
    updatedAt: now(),
    dirty: false,
    applying: false,
    service: { state: 'running', backend: 'Meow', version: '0.33.3', uptimeSeconds: 18_422 },
    traffic: { download: 2_340_000, upload: 486_000, connections: 38, history },
    proxies: [
      { id: 'edge-hel', name: 'Helsinki · Edge 01', protocol: 'vless', server: 'hel01.purrwall.example', latency: 42, healthy: true, udp: false },
      { id: 'edge-ams', name: 'Amsterdam · Edge 02', protocol: 'vless', server: 'ams02.purrwall.example', latency: 61, healthy: true, udp: false },
      { id: 'edge-fra', name: 'Frankfurt · Edge 03', protocol: 'trojan', server: 'fra03.purrwall.example', latency: 78, healthy: true, udp: true },
      { id: 'edge-waw', name: 'Warsaw · Edge 04', protocol: 'hysteria2', server: 'waw04.purrwall.example', latency: null, healthy: null, udp: true },
      { id: 'direct', name: 'DIRECT', protocol: 'direct', server: 'Локальный маршрут', latency: 0, healthy: true, udp: true },
    ],
    groups: [
      { id: 'group-main', name: 'Proxy', kind: 'select', active: 'Helsinki · Edge 01', proxies: ['Helsinki · Edge 01', 'Amsterdam · Edge 02', 'Frankfurt · Edge 03', 'Warsaw · Edge 04', 'DIRECT'] },
      { id: 'group-auto', name: 'Auto', kind: 'url-test', active: 'Helsinki · Edge 01', proxies: ['Helsinki · Edge 01', 'Amsterdam · Edge 02', 'Frankfurt · Edge 03'] },
    ],
    rules: [
      { id: 'rule-lan', type: 'IP-CIDR', value: '192.168.0.0/16', target: 'DIRECT', noResolve: true },
      { id: 'rule-ru', type: 'DOMAIN-SUFFIX', value: 'example.ru', target: 'DIRECT', noResolve: false },
      { id: 'rule-service', type: 'DOMAIN-SUFFIX', value: 'example.com', target: 'Proxy', noResolve: false },
      { id: 'rule-match', type: 'MATCH', value: '', target: 'Proxy', noResolve: false },
    ],
    userLists: [],
    communityCatalog: [
      { id: 'russia_inside', label: 'Россия внутри (russia_inside)' },
      { id: 'russia_outside', label: 'Россия снаружи (russia_outside)' },
      { id: 'youtube', label: 'YouTube' },
      { id: 'discord', label: 'Discord' },
      { id: 'telegram', label: 'Telegram' },
      { id: 'meta', label: 'Meta (Instagram / Facebook)' },
      { id: 'twitter', label: 'Twitter / X' },
      { id: 'tiktok', label: 'TikTok' },
    ],
    clients: [
      { id: 'client-1', address: '192.168.1.42', name: 'workstation', connections: 21, download: 1_820_000, upload: 310_000, target: 'Proxy', lastSeen: now() },
      { id: 'client-2', address: '192.168.1.63', name: 'laptop', connections: 11, download: 420_000, upload: 128_000, target: 'Proxy', lastSeen: now() },
      { id: 'client-3', address: '192.168.1.81', name: 'media-box', connections: 6, download: 98_000, upload: 48_000, target: 'DIRECT', lastSeen: now() },
    ],
    diagnostics: [
      { id: 'config', label: 'Конфигурация', status: 'passed', detail: 'Схема 1, ссылки и финальный MATCH корректны', checkedAt: now() },
      { id: 'meow', label: 'Meow -t', status: 'passed', detail: 'Meow 0.33.3 принял кандидата', checkedAt: now() },
      { id: 'api', label: 'Control API', status: 'passed', detail: 'Ответ получен за 8 мс', checkedAt: now() },
      { id: 'dns', label: 'DNS', status: 'passed', detail: 'Fake-IP и upstream отвечают', checkedAt: now() },
      { id: 'gateway', label: 'LAN gateway', status: 'not-run', detail: 'TPROXY проверяется в изолированной среде', checkedAt: null },
    ],
    events: [
      { id: 'event-1', time: now(), severity: 'success', message: 'Конфигурация применена, known-good обновлён' },
      { id: 'event-2', time: new Date(Date.now() - 8 * 60_000).toISOString(), severity: 'info', message: 'Группа Auto завершила проверку 3 узлов' },
      { id: 'event-3', time: new Date(Date.now() - 31 * 60_000).toISOString(), severity: 'warning', message: 'Warsaw · Edge 04 не ответил на проверку задержки' },
    ],
    settings: {
      enabled: true, allowLan: true, ipv6: false, transparentProxy: true, tcpMode: 'tproxy', udp: true, dnsHijack: true, killSwitch: false, logLevel: 'info', mixedPort: 7890, apiPort: 9090, routingMark: 9527,
      fixMtu: false, mtu: 1280, dnsTunnelIsolation: false, blockLanDoh: false, utlsFingerprint: false, utlsProfile: 'chrome', tlsFragment: false, blockQuic: false, blockIpv6Leak: false,
      autoCheckUpdates: true, autoUpdateMeow: false, autoUpdatePurrwall: false, purrwallRepo: 'https://github.com/lanore1280-gif/purrwall', meowRepo: 'https://github.com/madeye/meow-rs',
    },
    router: {
      model: 'Cudy WR3000S (preview)', cpuModel: 'MediaTek MT7981B', cpuCores: 4, cpuUsagePercent: 17.5, loadAverage: [0.42, 0.38, 0.31], temperatureC: 48.6,
      ramTotalMb: 512, ramUsedMb: 238, ramPercent: 46.5, flashTotalMb: 29, flashUsedMb: 12, flashPercent: 41.4,
      dnsServer: '8.8.8.8', dnsPingMs: 20.4,
    },
    updates: {
      lastCheckedAt: null, lastCheckedEpoch: 0,
      purrwall: { current: '0.1.0', latest: '0.1.0', updateAvailable: false, assetName: null, error: null },
      meow: { current: '0.33.3', latest: '0.33.3', updateAvailable: false, assetName: null, error: null },
    },
    dns: { enabled: true, mode: 'fake-ip', listen: '0.0.0.0:1053', fakeIpRange: '198.18.0.0/16', nameservers: ['1.1.1.1', '8.8.8.8'] },
    dnsPriority: { running: true, total: 2, reachable: true, activeIndex: 0, activeServer: 'https://1.1.1.1/dns-query?proxy=VPN', failover: false, pingMs: 18, lastError: null, updatedEpoch: 0 },
    adblock: {
      enabled: false, list: 'pro', extraLists: [], autoUpdate: true,
      allowDomainsText: '', blockDomainsText: '', applied: false, count: 0, allowCount: 15, updatedAt: 0,
      stats: { last1h: 18, last24h: 342, week: 2180, topDevices: [{ ip: '192.168.1.100', name: 'HOME-PC', count: 120 }, { ip: '192.168.1.105', name: 'iPhone', count: 95 }, { ip: '192.168.1.108', name: 'TV', count: 64 }] },
      sources: [
        { id: 'pro', label: 'Pro', count: 0, version: '', updatedAt: 0 },
      ],
      presets: [
        { id: 'light', label: 'Light', description: 'Лёгкий базовый фильтр: основные рекламные и трекерные домены.' },
        { id: 'multi', label: 'Multi', description: 'Сбалансированный список рекламы и трекеров.' },
        { id: 'pro', label: 'Pro', description: 'Расширенная защита от рекламы и трекеров. Рекомендуется.' },
        { id: 'proplus', label: 'Pro++', description: 'Продвинутый уровень фильтрации.' },
        { id: 'ultimate', label: 'Ultimate', description: 'Максимальная строгость фильтрации.' },
      ],
      extraCatalog: [
        { id: 'tif', label: 'Защита от фишинга (TIF mini)', description: 'Вредоносные и фишинговые домены.' },
        { id: 'doh', label: 'Чужие DoH-серверы', description: 'Внешние DNS-over-HTTPS резолверы.' },
        { id: 'android_ads', label: 'Реклама в Android-приложениях', description: 'Рекламные SDK в играх и приложениях.' },
        { id: 'mobile_telemetry', label: 'Телеметрия смартфонов', description: 'Аналитика мобильных систем.' },
        { id: 'win_telemetry', label: 'Телеметрия Windows', description: 'Диагностика Windows.' },
        { id: 'smarttv_ads', label: 'Реклама Smart TV', description: 'Реклама и аналитика телевизоров.' },
        { id: 'gambling', label: 'Казино и азартные игры', description: 'Азартные сайты.' },
      ],
      availMemKb: 350_000, lastWarning: '', job: null,
    },
    doh: {
      enabled: false, clientIp: '', lanIp: '192.168.1.1', activity: { queriesTotal: 0, okQueries: 0, lastQueryEpoch: 0, secondsSinceLast: null, lastClientIp: '', lastDomain: '', activeNow: false }, httpPort: 8053, httpsPort: 8443,
      serverUrl: 'https://192.168.1.1:8443/cgi-bin/dns-query',
      httpServerUrl: 'http://192.168.1.1:8053/cgi-bin/dns-query',
      profileUrl: 'http://192.168.1.1:8053/purrwall-doh.mobileconfig',
      lanProfileUrl: 'http://192.168.1.1:8053/cgi-bin/profile?lan=1',
      lanServerUrl: 'https://192.168.1.1:8443/cgi-bin/dns-query',
      customServerUrl: '', warnings: [],
      caUrl: 'http://192.168.1.1:8053/purrwall-doh-ca.der',
      running: false,
    },
    subscriptions: [],
    amneziawg: [],
    amneziaPremium: {
      storedKey: false, hasCatalog: false, planName: 'Amnezia Premium', subscriptionEndDate: '2027-05-23T06:00:22Z',
      activeDeviceCount: 5, maxDeviceCount: 7,
      countries: [
        { code: 'nl', name: 'Netherlands', protocols: ['awg', 'vless'] },
        { code: 'de', name: 'Germany', protocols: ['awg', 'vless'] },
        { code: 'fi', name: 'Finland', protocols: ['awg'] },
        { code: 'ch', name: 'Switzerland [P2P]', protocols: ['awg'] },
      ],
      issuedConfigs: [{ countryCode: 'nl', lastDownloaded: '2026-11-23T10:00:00Z', portalUpdatedAt: '2026-04-08T10:00:00Z', sourceType: 'country_config' }],
      managed: null,
      mirrorUrl: 'https://storage.googleapis.com/amnezia/cp', updatedEpoch: 0,
    },
  }
}

export function createPreviewApi(): PurrwallApi {
  const state = initialSnapshot()
  let saved = clone(state)
  const touch = (message: string, severity: AppEvent['severity'] = 'success'): MutationResult => {
    state.revision += 1
    state.updatedAt = now()
    state.events = [{ id: uid(), time: now(), severity, message }, ...state.events].slice(0, 50)
    return { message, snapshot: clone(state) }
  }
  const configProjection = (value: AppSnapshot) => ({
    settings: value.settings,
    dns: value.dns,
    adblock: (({ enabled, list, extraLists, autoUpdate, allowDomainsText, blockDomainsText }) => ({ enabled, list, extraLists, autoUpdate, allowDomainsText, blockDomainsText }))(value.adblock),
    rules: value.rules,
    subscriptions: value.subscriptions,
    amneziawg: value.amneziawg.map((a) => a.name),
    proxies: value.proxies.map((p) => ({ name: p.name, protocol: p.protocol, server: p.server, udp: p.udp })),
    groups: value.groups.map((g) => ({ name: g.name, kind: g.kind, proxies: g.proxies })),
  })
  const mutate = (message: string, change: () => void): MutationResult => {
    change()
    state.dirty = JSON.stringify(configProjection(state)) !== JSON.stringify(configProjection(saved))
    return touch(message, 'info')
  }

  return {
    mode: 'preview',
    async getSnapshot(signal?: AbortSignal) {
      await delay(160)
      if (signal?.aborted) throw new DOMException('Aborted', 'AbortError')
      if (state.service.state === 'running') {
        const previous = state.traffic.history.at(-1)
        state.traffic.download = Math.max(0, Math.round((previous?.download ?? 1e6) * (0.86 + Math.random() * 0.28)))
        state.traffic.upload = Math.max(0, Math.round((previous?.upload ?? 2e5) * (0.86 + Math.random() * 0.28)))
        state.traffic.history = [...state.traffic.history.slice(1), { time: now(), download: state.traffic.download, upload: state.traffic.upload }]
        state.service.uptimeSeconds += 5
      }
      state.updatedAt = now()
      return clone(state)
    },
    async call<T = MutationResult>(method: string, params: Record<string, unknown> = {}, signal?: AbortSignal): Promise<T> {
      await delay()
      if (signal?.aborted) throw new DOMException('Aborted', 'AbortError')
      let result: MutationResult
      switch (method) {
        case 'service': {
          const action = String(params.action)
          if (!['start', 'stop', 'restart'].includes(action)) throw new Error('Неизвестное действие службы')
          state.service.state = action === 'stop' ? 'stopped' : 'running'
          state.settings.enabled = action !== 'stop'
          if (action !== 'stop') state.service.uptimeSeconds = 0
          result = touch(action === 'stop' ? 'Служба остановлена' : action === 'restart' ? 'Служба перезапущена' : 'Служба запущена', action === 'stop' ? 'warning' : 'success')
          break
        }
        case 'select_proxy': {
          const group = state.groups.find((item) => item.name === params.group)
          if (!group || !group.proxies.includes(String(params.proxy))) throw new Error('Группа или узел не найдены')
          if (group.kind !== 'select') throw new Error('Автоматическая группа не поддерживает ручной выбор')
          group.active = String(params.proxy)
          result = touch(`Для ${group.name} выбран ${group.active}`)
          break
        }
        case 'test_proxy': {
          const proxy = state.proxies.find((item) => item.name === params.proxy)
          if (!proxy) throw new Error('Узел не найден')
          proxy.healthy = true
          proxy.latency = proxy.protocol === 'direct' ? 0 : Math.round(35 + Math.random() * 65)
          result = touch(`${proxy.name}: ${proxy.latency} мс`)
          break
        }
        case 'test_group': {
          const group = state.groups.find((item) => item.name === params.group)
          if (!group) throw new Error('Группа не найдена')
          state.proxies.filter((proxy) => group.proxies.includes(proxy.name)).forEach((proxy) => { proxy.latency = Math.round(35 + Math.random() * 65); proxy.healthy = true })
          result = touch(`Проверено узлов: ${group.proxies.length}`)
          break
        }
        case 'update_settings': {
          result = mutate('Настройки сохранены в черновике', () => { state.settings = { ...state.settings, ...(params.settings as AppSnapshot['settings']) } })
          break
        }
        case 'dns_probe': {
          const list = Array.isArray(params.servers) ? params.servers.map(String) : state.dns.nameservers
          const dnsProbe = list.map((server, idx) => ({ server, ok: true, pingMs: 12 + idx * 7 }))
          result = { message: `Проверка DNS: отвечают ${dnsProbe.length} из ${list.length}`, dnsProbe, snapshot: clone(state) }
          break
        }
        case 'update_dns': {
          result = mutate('DNS сохранён в черновике', () => { state.dns = { ...state.dns, ...(params.dns as AppSnapshot['dns']) } })
          break
        }
        case 'update_adblock': {
          const input = (params.adblock ?? {}) as Partial<import('@/types').AdblockInput>
          result = mutate('Настройки блокировки рекламы сохранены в черновике', () => {
            const toText = (v: unknown) => Array.isArray(v) ? v.join('\n') : String(v ?? '')
            state.adblock = {
              ...state.adblock,
              ...(input.enabled !== undefined ? { enabled: input.enabled } : {}),
              ...(input.list !== undefined ? { list: input.list } : {}),
              ...(input.extraLists !== undefined ? { extraLists: [...new Set(input.extraLists)] } : {}),
              ...(input.autoUpdate !== undefined ? { autoUpdate: input.autoUpdate } : {}),
              ...(input.allowDomains !== undefined ? { allowDomainsText: toText(input.allowDomains) } : {}),
              ...(input.blockDomains !== undefined ? { blockDomainsText: toText(input.blockDomains) } : {}),
            }
          })
          break
        }
        case 'adblock_refresh': {
          state.adblock.updatedAt = Math.floor(Date.now() / 1000)
          state.adblock.count = state.adblock.enabled ? 241_832 : 0
          state.adblock.applied = state.adblock.enabled
          state.adblock.sources = state.adblock.extraLists.includes('doh')
            ? [{ id: state.adblock.list, label: state.adblock.list.toUpperCase(), count: 241_000, version: '2026.1230', updatedAt: state.adblock.updatedAt }, { id: 'doh', label: 'Чужие DoH-серверы', count: 2_500, version: '2026.1230', updatedAt: state.adblock.updatedAt }]
            : [{ id: state.adblock.list, label: state.adblock.list.toUpperCase(), count: 241_832, version: '2026.1230', updatedAt: state.adblock.updatedAt }]
          state.dirty = false
          saved = clone(state)
          result = touch('Списки обновлены и применены')
          break
        }
        case 'set_doh': {
          const input = (params.doh ?? params ?? {}) as { enabled?: boolean; httpPort?: number; httpsPort?: number; clientIp?: string; serverUrl?: string }
          const nextEnabled = input.enabled ?? state.doh.enabled
          const nextPort = input.httpsPort ?? state.doh.httpsPort
          const nextClient = input.clientIp ?? state.doh.clientIp ?? ''
          const nextCustom = input.serverUrl ?? state.doh.customServerUrl ?? ''
          state.doh = {
            ...state.doh,
            enabled: nextEnabled,
            clientIp: nextClient,
            customServerUrl: nextCustom,
            httpPort: input.httpPort ?? state.doh.httpPort,
            httpsPort: nextPort,
            serverUrl: nextCustom || `https://${nextClient || '192.168.1.1'}:${nextPort}/cgi-bin/dns-query`,
            running: nextEnabled,
          }
          state.dirty = false
          saved = clone(state)
          result = touch(nextEnabled ? 'DoH включён' : 'DoH выключен')
          break
        }
        case 'save_rule': {
          const rule = params.rule as RouteRule
          result = mutate('Правило сохранено в черновике', () => {
            const index = state.rules.findIndex((item) => item.id === rule.id)
            if (index >= 0) state.rules[index] = rule
            else state.rules.splice(Math.max(0, state.rules.length - 1), 0, { ...rule, id: rule.id || uid() })
          })
          break
        }
        case 'delete_rule': {
          result = mutate('Правило удалено из черновика', () => {
            const rule = state.rules.find((item) => item.id === params.id)
            if (rule?.type === 'MATCH') throw new Error('Финальное правило MATCH удалить нельзя')
            state.rules = state.rules.filter((item) => item.id !== params.id)
          })
          break
        }
        case 'move_rule': {
          result = mutate('Порядок правил изменён', () => {
            const index = state.rules.findIndex((item) => item.id === params.id)
            const direction = params.direction === 'up' ? -1 : 1
            const target = index + direction
            if (index < 0 || target < 0 || target >= state.rules.length || state.rules[index].type === 'MATCH' || state.rules[target].type === 'MATCH') return
            ;[state.rules[index], state.rules[target]] = [state.rules[target], state.rules[index]]
          })
          break
        }
        case 'save_user_list': {
          const list = params.list as UserList
          result = mutate('Список маршрутизации сохранён в черновике', () => {
            const entry = { ...list, id: list.id || `u-${Date.now()}` }
            const index = state.userLists.findIndex((item) => item.id === entry.id)
            if (index >= 0) state.userLists[index] = entry
            else state.userLists.push(entry)
          })
          break
        }
        case 'delete_user_list': {
          result = mutate('Список удалён из черновика', () => {
            state.userLists = state.userLists.filter((item) => item.id !== params.id)
          })
          break
        }
        case 'move_user_list': {
          result = mutate('Порядок списков изменён', () => {
            const index = state.userLists.findIndex((item) => item.id === params.id)
            const target = index + (params.direction === 'up' ? -1 : 1)
            if (index < 0 || target < 0 || target >= state.userLists.length) return
            ;[state.userLists[index], state.userLists[target]] = [state.userLists[target], state.userLists[index]]
          })
          break
        }
        case 'save': {
          state.dirty = false
          saved = clone(state)
          result = touch('Конфигурация сохранена без перезапуска')
          break
        }
        case 'apply': {
          state.applying = true
          await delay(450)
          state.applying = false
          state.dirty = false
          state.service.state = state.settings.enabled ? 'running' : 'stopped'
          state.adblock.applied = state.adblock.enabled
          state.adblock.count = state.adblock.enabled ? 241_832 : 0
          state.adblock.allowCount = state.adblock.enabled ? 15 + (state.adblock.allowDomainsText ? state.adblock.allowDomainsText.split('\n').filter(Boolean).length : 0) : 15
          saved = clone(state)
          result = touch('Изменения проверены и применены')
          break
        }
        case 'revert': {
          const dirty = state.dirty
          state.settings = clone(saved.settings)
          state.dns = clone(saved.dns)
          state.adblock = clone(saved.adblock)
          state.rules = clone(saved.rules)
          state.subscriptions = clone(saved.subscriptions)
          state.amneziawg = clone(saved.amneziawg)
          state.proxies = clone(saved.proxies)
          state.groups = clone(saved.groups)
          state.dirty = false
          result = touch(dirty ? 'Черновик отклонён' : 'Изменений для отклонения нет', 'info')
          break
        }
        case 'validate': {
          const failed = state.rules.at(-1)?.type !== 'MATCH'
          state.diagnostics = state.diagnostics.map((item) => item.id === 'config' ? { ...item, status: failed ? 'failed' : 'passed', checkedAt: now(), detail: failed ? 'Отсутствует финальный MATCH' : 'Схема 1, ссылки и финальный MATCH корректны' } : item)
          result = touch(failed ? 'Проверка выявила ошибку' : 'Конфигурация прошла проверку', failed ? 'error' : 'success')
          break
        }
        case 'diagnostics': {
          state.diagnostics = state.diagnostics.map((item): Diagnostic => ({ ...item, status: item.id === 'gateway' ? 'not-run' : 'passed', checkedAt: now() }))
          result = touch('Диагностика завершена')
          break
        }
        case 'import_proxy': {
          const link = String(params.link ?? '')
          if (!link.includes('://')) throw new Error('Некорректная share link')
          const name = `Imported-${state.proxies.length}`
          result = mutate(`Узел ${name} добавлен в черновик`, () => {
            state.proxies.push({ id: name, name, protocol: 'vless', server: 'imported.purrwall.example', latency: null, healthy: null, udp: false })
            const group = state.groups.find((item) => item.kind === 'select')
            if (group) group.proxies.push(name)
          })
          break
        }
        case 'amnezia_premium_login': {
          result = touch('Подписка Amnezia Premium активна: устройств 6/7 — выберите страну для добавления')
          if (state.amneziaPremium) {
            state.amneziaPremium.storedKey = true
            state.amneziaPremium.hasCatalog = true
            state.amneziaPremium.activeDeviceCount = 6
          }
          result = { ...result, snapshot: clone(state) }
          break
        }
        case 'amnezia_premium_catalog': {
          result = touch('Данные подписки обновлены')
          break
        }
        case 'amnezia_premium_import': {
          const code = String(params.countryCode ?? 'nl').toUpperCase()
          const name = `${code}-Premium`
          const item = { id: name, name, interfaceName: code, server: 'awg.example', port: 51820, countryCode: code, mtu: 1280, hasObfuscation: true }
          result = mutate(`AmneziaWG регион ${name} добавлен в черновик`, () => {
            state.amneziawg.push(item)
            state.proxies.push({ id: name, name, protocol: 'wireguard', server: 'awg.example', latency: 38, healthy: true, udp: true })
            const g = state.groups.find((g) => g.name === 'VPN')
            if (g) g.proxies.push(name)
          })
          if (state.amneziaPremium && !(state.amneziaPremium.issuedConfigs ?? []).some((i) => i.countryCode.toLowerCase() === code.toLowerCase())) {
            state.amneziaPremium.activeDeviceCount = Math.min(state.amneziaPremium.maxDeviceCount, state.amneziaPremium.activeDeviceCount + 1)
          }
          result = { ...result, snapshot: clone(state) }
          break
        }
        case 'amnezia_premium_clear': {
          if (state.amneziaPremium) {
            state.amneziaPremium.storedKey = false
            state.amneziaPremium.hasCatalog = false
            state.amneziaPremium.countries = []
            state.amneziaPremium.issuedConfigs = []
            state.amneziaPremium.managed = null
          }
          result = touch('Подписка удалена с роутера. Ваши .conf и туннели сохранены')
          break
        }
        case 'amnezia_premium_switch': {
          const codeRaw = String(params.countryCode ?? 'in')
          const code = codeRaw.toLowerCase()
          const label = state.amneziaPremium?.countries.find((c) => c.code === code)?.name || code.toUpperCase()
          const prev = state.amneziaPremium?.managed
          const profileName = prev?.profileName || `Premium-${code.toUpperCase().slice(0, 2)}`
          const interfaceName = prev?.interfaceName || code.toUpperCase().slice(0, 2)
          result = mutate(`Регион ${label} выбран`, () => {
            const idx = state.amneziawg.findIndex((a) => a.name === profileName)
            const item = { id: profileName, name: profileName, interfaceName, server: 'awg.example', port: 51820, countryCode: code.toUpperCase(), mtu: 1280, hasObfuscation: true }
            if (idx >= 0) state.amneziawg[idx] = item
            else state.amneziawg.push(item)
            if (!state.groups.some((g) => g.name === 'VPN')) {
              state.groups.push({ id: 'group-vpn', name: 'VPN', kind: 'select', active: profileName, proxies: [profileName, 'DIRECT'] })
            }
            const g = state.groups.find((g) => g.name === 'VPN')!
            if (!g.proxies.includes(profileName)) g.proxies.push(profileName)
            g.active = profileName
          })
          if (state.amneziaPremium) {
            const ownedBefore = prev?.portalOwnedSlot ?? false
            state.amneziaPremium.managed = { countryCode: code, profileName, interfaceName, lastDownloaded: now(), portalOwnedSlot: true }
            const exists = (state.amneziaPremium.issuedConfigs ?? []).some((i) => i.countryCode.toLowerCase() === code)
            if (!exists) {
              state.amneziaPremium.issuedConfigs = [...(state.amneziaPremium.issuedConfigs ?? []), { countryCode: code, lastDownloaded: now(), portalUpdatedAt: now(), sourceType: 'country_config' }]
            }
            if (ownedBefore && prev && prev.countryCode !== code) {
              state.amneziaPremium.issuedConfigs = (state.amneziaPremium.issuedConfigs ?? []).filter((i) => i.countryCode.toLowerCase() !== prev.countryCode.toLowerCase())
              state.amneziaPremium.activeDeviceCount = Math.max(0, state.amneziaPremium.activeDeviceCount - 1)
            } else if (!exists) {
              state.amneziaPremium.activeDeviceCount = Math.min(state.amneziaPremium.maxDeviceCount, state.amneziaPremium.activeDeviceCount + 1)
            }
          }
          result = { ...result, premiumSwitched: true, profileName, snapshot: clone(state) }
          break
        }
        case 'amnezia_premium_revoke': {
          const code = String(params.countryCode ?? '').toLowerCase()
          result = touch(`Конфигурация страны ${code} отозвана — слот освобождён`)
          if (state.amneziaPremium) {
            state.amneziaPremium.issuedConfigs = (state.amneziaPremium.issuedConfigs ?? []).filter((i) => i.countryCode.toLowerCase() !== code)
            state.amneziaPremium.activeDeviceCount = Math.max(0, state.amneziaPremium.activeDeviceCount - 1)
          }
          result = { ...result, snapshot: clone(state) }
          break
        }
        case 'import_amneziawg': {
          const content = String(params.content ?? '')
          if (!content.includes('[Interface]') && !content.startsWith('vpn://')) throw new Error('Ожидается .conf или vpn:// ссылка')
          const base = String(params.name || 'AWG-Region').trim().replace(/\s+/g, '-')
          let name = base
          let n = 2
          while (state.proxies.some((p) => p.name === name)) { name = `${base}-${n}`; n += 1 }
          const item = { id: name, name, interfaceName: `pwawg${(state.amneziawg.length + 1).toString(16).padStart(6, '0')}`, server: 'awg.example', port: 51820, countryCode: 'NL', mtu: 1280, hasObfuscation: content.includes('Jc =') }
          result = mutate(`AmneziaWG регион ${name} добавлен в черновик`, () => {
            state.amneziawg.push(item)
            state.proxies.push({ id: name, name, protocol: 'wireguard', server: 'awg.example', latency: 38, healthy: true, udp: true })
            let group = state.groups.find((g) => g.name === 'VPN')
            if (!group) { group = { id: 'group-vpn', name: 'VPN', kind: 'select', active: name, proxies: [] }; state.groups.push(group) }
            group.proxies.push(name)
            if (!group.active) group.active = name
          })
          break
        }
        case 'delete_amneziawg': {
          const name = String(params.name ?? '')
          result = mutate(`AmneziaWG регион ${name} удалён из черновика`, () => {
            state.amneziawg = state.amneziawg.filter((a) => a.name !== name)
            state.proxies = state.proxies.filter((p) => p.name !== name)
            const vpn = state.groups.find((g) => g.name === 'VPN')
            if (vpn) vpn.proxies = vpn.proxies.filter((x) => x !== name)
          })
          break
        }
        case 'save_subscription': {
          const name = String(params.name ?? '').trim()
          if (!name) throw new Error('Укажите имя подписки')
          result = mutate(`Подписка ${name} сохранена в черновике`, () => {
            const interval = params.interval == null ? null : Number(params.interval)
            const item = state.subscriptions.find((entry) => entry.name === name)
            const next = { name, interval, proxy: params.proxy ? String(params.proxy) : null }
            if (item) Object.assign(item, next)
            else state.subscriptions.push(next)
          })
          break
        }
        case 'delete_subscription': {
          const name = String(params.name)
          result = mutate(`Подписка ${name} удалена из черновика`, () => {
            state.subscriptions = state.subscriptions.filter((entry) => entry.name !== name)
          })
          break
        }
        case 'check_updates': {
          state.updates = {
            lastCheckedAt: now(),
            lastCheckedEpoch: Math.floor(Date.now() / 1000),
            purrwall: { current: '0.1.0', latest: '0.1.0', updateAvailable: false, assetName: null, error: state.settings.purrwallRepo ? null : 'URL репозитория PurrWall не задан — укажите его в настройках обновлений' },
            meow: { current: '0.33.3', latest: '0.34.1', updateAvailable: true, assetName: 'meow-v0.34.1-aarch64-unknown-linux-musl.tar.gz', error: null },
          }
          result = touch('Проверка обновлений завершена (установка выполняется только вручную)')
          break
        }
        case 'update_meow': {
          state.updates.meow.current = state.updates.meow.latest
          state.updates.meow.updateAvailable = false
          state.updates.meow.error = null
          result = touch(`Ядро Meow обновлено до версии ${state.updates.meow.current}`)
          break
        }
        case 'update_purrwall': {
          state.updates.purrwall.current = state.updates.purrwall.latest
          state.updates.purrwall.updateAvailable = false
          result = touch(`PurrWall обновлён до версии ${state.updates.purrwall.current}`)
          break
        }
        default:
          throw new Error(`Preview не поддерживает метод ${method}`)
      }
      return clone(result) as T
    },
  }
}
