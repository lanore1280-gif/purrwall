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

export interface AdblockCatalogItem {
  id: string
  label: string
  description: string
}

export interface AdblockSourceStat {
  id: string
  label: string
  count: number
  version: string
  updatedAt: number
}

export interface AdblockJobState {
  running: boolean
  done: boolean
  percent: number
  stage: string
  error: string | null
}

export interface AdblockStats {
  last1h: number
  last24h: number
  week: number
  topDevices: { ip: string; name: string; count: number }[]
}

export interface AdblockState {
  stats?: AdblockStats
  enabled: boolean
  list: string
  extraLists: string[]
  autoUpdate: boolean
  allowDomainsText: string
  blockDomainsText: string
  applied: boolean
  count: number
  allowCount: number
  updatedAt: number
  sources: AdblockSourceStat[]
  presets: AdblockCatalogItem[]
  extraCatalog: AdblockCatalogItem[]
  availMemKb: number
  lastWarning: string
  job?: AdblockJobState | null
}

export interface AdblockInput {
  enabled: boolean
  list: string
  extraLists: string[]
  autoUpdate: boolean
  allowDomains: string[] | string
  blockDomains: string[] | string
}

export interface AdblockCheckResult {
  domain: string
  state: 'blocked' | 'allowed' | 'clean' | 'off' | 'invalid'
  message: string
  source?: string
  by?: string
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
  adblock: AdblockState
  doh: DohState
  subscriptions: SubscriptionItem[]
  amneziawg: AmneziaWgItem[]
  amneziaPremium?: AmneziaPremiumState
  applyJob?: AdblockJobState | null
  features?: PurrwallFeatures
  kernel?: KernelInfo
  dnsPriority?: {
    running?: boolean
    total?: number
    reachable?: boolean
    activeIndex?: number | null
    activeServer?: string | null
    failover?: boolean
    pingMs?: number | null
    lastError?: string | null
    updatedEpoch?: number
  }
}

export interface DohActivityState {
  queriesTotal: number
  okQueries: number
  lastQueryEpoch: number
  secondsSinceLast: number | null
  lastClientIp: string
  lastDomain: string
  activeNow: boolean
}

export interface DohState {
  enabled: boolean
  clientIp?: string
  clientHostKind?: 'private' | 'public' | 'hostname' | 'empty'
  customServerUrl?: string
  lanIp?: string
  wanIp?: string
  wanGateway?: string
  doubleNat?: boolean
  warnings?: string[]
  activity?: DohActivityState
  httpPort: number
  httpsPort: number
  serverUrl: string
  lanServerUrl?: string
  httpServerUrl: string
  profileUrl: string
  httpsProfileUrl?: string
  serverAddresses?: string[]
  lanProfileUrl?: string
  caUrl: string
  running: boolean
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

export interface KernelProfileOption {
  id: string
  label: string
  hint: string
  available?: boolean
  approxMb?: number
  packageMb?: number
}

export interface KernelInfo {
  profile: string
  label: string
  hint: string
  source: string
  version: string
  binaryMb: number
  rssMb?: number | null
  profiles?: KernelProfileOption[]
}

export interface PurrwallFeatures {
  lite: boolean
  adblockStats: boolean
  dohServer: boolean
  dnsPriorityDaemon: boolean
  watchdog: boolean
  kernelProfile: string
}

export interface MutationResult {
  message: string
  snapshot: AppSnapshot
  premiumCatalogLoaded?: boolean
  premiumSwitched?: boolean
  premiumSwitchedInstant?: boolean
  profileName?: string
  dnsProbe?: { server: string; ok: boolean; pingMs: number | null }[]
}

export interface AmneziaPremiumCountry {
  code: string
  name: string
  protocols?: string[] | null
}

export interface AmneziaPremiumIssuedConfig {
  countryCode: string
  lastDownloaded: string
  portalUpdatedAt: string
  sourceType: string
}

export interface AmneziaPremiumManaged {
  countryCode: string
  profileName: string
  interfaceName: string
  lastDownloaded: string
  portalOwnedSlot: boolean
}

export interface AmneziaPremiumState {
  managed?: AmneziaPremiumManaged | null
  storedKey: boolean
  hasCatalog: boolean
  planName: string
  subscriptionEndDate: string
  activeDeviceCount: number
  maxDeviceCount: number
  countries: AmneziaPremiumCountry[]
  issuedConfigs?: AmneziaPremiumIssuedConfig[] | null
  mirrorUrl: string
  updatedEpoch: number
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
