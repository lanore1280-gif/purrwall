export type ServiceState = 'running' | 'stopped' | 'degraded'
export type Severity = 'success' | 'info' | 'warning' | 'error'
export type ProxyProtocol = 'vless' | 'shadowsocks' | 'trojan' | 'vmess' | 'hysteria2' | 'wireguard' | 'direct' | 'reject'

export interface TrafficPoint {
  time: string
  download: number
  upload: number
}

export interface ProxyNode {
  id: string
  name: string
  protocol: ProxyProtocol
  server: string
  latency: number | null
  healthy: boolean | null
  udp: boolean
}

export interface ProxyGroup {
  id: string
  name: string
  kind: 'select' | 'url-test' | 'fallback'
  active: string
  proxies: string[]
}

export interface RouteRule {
  id: string
  type: 'DOMAIN' | 'DOMAIN-SUFFIX' | 'DOMAIN-KEYWORD' | 'IP-CIDR' | 'DST-PORT' | 'RULE-SET' | 'MATCH'
  value: string
  target: string
  noResolve: boolean
  listId?: string | null
}

export type UserListInputMode = 'disabled' | 'dynamic' | 'text'

export interface UserList {
  id: string
  name: string
  enabled: boolean
  target: string
  communityLists: string[]
  domainListType?: UserListInputMode
  domains?: string[]
  domainsText: string
  subnetListType?: UserListInputMode
  subnets?: string[]
  subnetsText: string
  noResolve: boolean
}

export interface CommunityListOption {
  id: string
  label: string
}

export interface Client {
  id: string
  address: string
  name: string
  connections: number
  download: number
  upload: number
  target: string
  lastSeen: string
}

export interface Diagnostic {
  id: string
  label: string
  status: 'passed' | 'failed' | 'running' | 'not-run'
  detail: string
  checkedAt: string | null
}

export interface AppEvent {
  id: string
  time: string
  severity: Severity
  message: string
}

export interface PurrwallSettings {
  enabled: boolean
  vpnEnabled?: boolean
  autoReconnect?: boolean
  allowLan: boolean
  ipv6: boolean
  transparentProxy: boolean
  tcpMode: 'redirect' | 'tproxy'
  udp: boolean
  dnsHijack: boolean
  killSwitch: boolean
  logLevel: 'error' | 'warn' | 'info' | 'debug' | 'trace'
  mixedPort: number
  apiPort: number
  routingMark: number
  fixMtu: boolean
  mtu: number
  dnsTunnelIsolation: boolean
  blockLanDoh: boolean
  utlsFingerprint: boolean
  utlsProfile: 'chrome' | 'random'
  tlsFragment: boolean
  blockQuic: boolean
  blockIpv6Leak: boolean
  autoCheckUpdates: boolean
  autoUpdateMeow: boolean
  autoUpdatePurrwall: boolean
  purrwallRepo: string
  meowRepo: string
}

export interface UpdateComponentStatus {
  current: string
  latest: string
  updateAvailable: boolean
  assetName: string | null
  error: string | null
}

export interface UpdatesStatus {
  lastCheckedAt: string | null
  lastCheckedEpoch: number
  purrwall: UpdateComponentStatus
  meow: UpdateComponentStatus
}

export interface RouterStats {
  model: string
  cpuModel: string
  cpuCores: number
  cpuUsagePercent: number | null
  loadAverage: number[]
  temperatureC: number | null
  ramTotalMb: number
  ramUsedMb: number
  ramPercent: number
  flashTotalMb: number
  flashUsedMb: number
  flashPercent: number
  dnsServer?: string
  dnsPingMs?: number | null
}

export interface DnsSettings {
  enabled: boolean
  mode: 'fake-ip' | 'redir-host'
  listen: string
  fakeIpRange: string
  nameservers: string[]
}

export interface SubscriptionItem {
  name: string
  interval: number | null
  proxy: string | null
}

export interface AppSnapshot {
  revision: number
  updatedAt: string
  dirty: boolean
  applying: boolean
  service: {
    state: ServiceState
    backend: string
    version: string
    uptimeSeconds: number
  }
  traffic: {
    download: number
    upload: number
    connections: number
    wanInterface?: string
    history: TrafficPoint[]
  }
  proxies: ProxyNode[]
  groups: ProxyGroup[]
  rules: RouteRule[]
  userLists: UserList[]
  communityCatalog: CommunityListOption[]
  clients: Client[]
  diagnostics: Diagnostic[]
  events: AppEvent[]
  settings: PurrwallSettings
  updates: UpdatesStatus
  updateJob?: UpdateJobState | null
  router: RouterStats
  dns: DnsSettings
  subscriptions: SubscriptionItem[]
  amneziawg: AmneziaWgItem[]
}

export interface AmneziaWgItem {
  id: string
  name: string
  interfaceName: string
  server: string
  port: number
  countryCode: string | null
  mtu: number
  hasObfuscation: boolean
}

export interface MutationResult {
  message: string
  snapshot: AppSnapshot
}

export interface PurrwallApi {
  readonly mode: 'preview' | 'luci'
  getSnapshot(signal?: AbortSignal): Promise<AppSnapshot>
  call<T = MutationResult>(method: string, params?: Record<string, unknown>, signal?: AbortSignal): Promise<T>
}

export interface UpdateJobState {
  kind: string
  running: boolean
  done: boolean
  percent: number
  stage: string
  bytesDone: number
  bytesTotal: number
  error: string | null
  updatedEpoch: number
}
