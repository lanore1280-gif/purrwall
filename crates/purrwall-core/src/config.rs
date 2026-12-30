use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub backend: BackendKind,
    #[serde(default)]
    pub general: GeneralConfig,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub transparent_proxy: TransparentProxyConfig,
    #[serde(default)]
    pub proxies: Vec<Proxy>,
    #[serde(default)]
    pub proxy_providers: Vec<ProxyProvider>,
    #[serde(default)]
    pub subscriptions: Vec<Subscription>,
    #[serde(default)]
    pub proxy_groups: Vec<ProxyGroup>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub rule_providers: std::collections::BTreeMap<String, RuleProvider>,
    #[serde(default)]
    pub user_lists: Vec<crate::userlists::UserList>,
    #[serde(default)]
    pub amneziawg: Vec<crate::amneziawg::AmneziaWgProfile>,
    #[serde(default, alias = "dpi_bypass")]
    pub network_compat: NetworkCompatConfig,
    #[serde(default)]
    pub updates: UpdatesConfig,
    #[serde(default)]
    pub adblock: crate::adblock::AdblockConfig,
    #[serde(default)]
    pub doh: crate::doh::DohConfig,
}

/// Release discovery settings. Installation is ALWAYS manual via LuCI buttons.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdatesConfig {
    #[serde(default = "default_true")]
    pub auto_check: bool,
    #[serde(default)]
    pub auto_update_meow: bool,
    #[serde(default)]
    pub auto_update_purrwall: bool,
    #[serde(default)]
    pub purrwall_repo: String,
    #[serde(default = "default_meow_repo")]
    pub meow_repo: String,
}

impl Default for UpdatesConfig {
    fn default() -> Self {
        Self {
            auto_check: true,
            auto_update_meow: false,
            auto_update_purrwall: false,
            purrwall_repo: default_purrwall_repo(),
            meow_repo: default_meow_repo(),
        }
    }
}

fn default_meow_repo() -> String {
    "https://github.com/madeye/meow-rs".to_owned()
}

fn default_purrwall_repo() -> String {
    "https://github.com/lanore1280-gif/purrwall".to_owned()
}

/// Optional network compatibility helpers, each independently switchable.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkCompatConfig {
    /// Strict DNS isolation: DoH upstreams resolved strictly via the proxy/tunnel.
    #[serde(default)]
    pub dns_tunnel_isolation: bool,
    /// Block third-party DoH (known public IPs on 443) and DoT (853) from LAN clients.
    #[serde(default)]
    pub block_lan_doh: bool,
    /// Select a uTLS profile (`chrome` or `random`) for TLS-capable proxies.
    #[serde(default)]
    pub utls_fingerprint: bool,
    #[serde(default = "default_utls_profile")]
    pub utls_profile: String,
    /// Reserved for TLS ClientHello fragmentation. Meow 0.33.3 does not implement it.
    #[serde(default)]
    pub tls_fragment: bool,
    /// Reject client UDP/443 (QUIC) towards non-local/non-upstream destinations so
    /// browsers immediately fall back to fast TCP TLS.
    #[serde(default)]
    pub block_quic: bool,
}

impl Default for NetworkCompatConfig {
    fn default() -> Self {
        Self {
            dns_tunnel_isolation: false,
            block_lan_doh: false,
            utls_fingerprint: false,
            utls_profile: default_utls_profile(),
            tls_fragment: false,
            block_quic: false,
        }
    }
}

fn default_utls_profile() -> String {
    "chrome".to_owned()
}

impl AppConfig {
    /// A syntactically valid, non-secret example. It is never applied automatically.
    pub fn example() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            backend: BackendKind::Meow,
            general: GeneralConfig::default(),
            dns: DnsConfig {
                listen: "0.0.0.0:1053".to_owned(),
                ..DnsConfig::default()
            },
            transparent_proxy: TransparentProxyConfig {
                enabled: true,
                transparent: true,
                ..TransparentProxyConfig::default()
            },
            proxies: vec![Proxy::Vless(VlessProxy {
                name: "edge-01".to_owned(),
                server: "edge.example.com".to_owned(),
                port: 443,
                uuid: "11111111-1111-4111-8111-111111111111".to_owned(),
                udp: false,
                security: VlessSecurity::Reality,
                flow: Some(VlessFlow::XtlsRprxVision),
                servername: Some("www.example.com".to_owned()),
                reality: Some(RealityConfig {
                    public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                    short_id: "0123456789abcdef".to_owned(),
                }),
                client_fingerprint: Some("chrome".to_owned()),
                network: VlessNetwork::Tcp,
                ws_opts: None,
                xhttp_opts: None,
            })],
            proxy_providers: Vec::new(),
            subscriptions: Vec::new(),
            proxy_groups: vec![ProxyGroup {
                name: "Proxy".to_owned(),
                kind: GroupType::Select,
                proxies: vec!["edge-01".to_owned(), "DIRECT".to_owned()],
                use_providers: Vec::new(),
                url: None,
                interval: None,
                tolerance: None,
            }],
            rules: vec![
                Rule::required(RuleKind::IpCidr, "192.168.0.0/16", "DIRECT")
                    .no_resolve(true),
                Rule::required(RuleKind::DomainSuffix, "example.com", "Proxy"),
                Rule::catch_all("Proxy"),
            ],
            rule_providers: Default::default(),
            adblock: Default::default(),
            doh: Default::default(),
            user_lists: Vec::new(),
            amneziawg: Vec::new(),
            network_compat: NetworkCompatConfig::default(),
            updates: UpdatesConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BackendKind {
    #[default]
    Meow,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneralConfig {
    #[serde(default = "default_mixed_port")]
    pub mixed_port: Option<u16>,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default = "default_bind_address")]
    pub bind_address: String,
    #[serde(default = "default_external_controller")]
    pub external_controller: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub log_level: LogLevel,
    #[serde(default)]
    pub ipv6: bool,
    #[serde(default = "default_routing_mark")]
    pub routing_mark: u32,
    /// TCP MSS / MTU ceiling for routed traffic and AmneziaWG interfaces.
    #[serde(default)]
    pub fix_mtu: bool,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// Limit forwarded IPv6 traffic from LAN when using an IPv4-only tunnel.
    #[serde(default)]
    pub block_ipv6_leak: bool,
}

impl GeneralConfig {
    pub const MIN_MTU: u16 = 576;
    pub const MAX_MTU: u16 = 1500;

    /// Maximum MTU allowed for managed interfaces when Fix MTU is enabled.
    pub fn mtu_ceiling(&self) -> Option<u16> {
        self.fix_mtu.then_some(self.mtu)
    }
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            mixed_port: default_mixed_port(),
            allow_lan: false,
            bind_address: default_bind_address(),
            external_controller: default_external_controller(),
            secret: String::new(),
            log_level: LogLevel::default(),
            ipv6: false,
            routing_mark: default_routing_mark(),
            fix_mtu: false,
            mtu: default_mtu(),
            block_ipv6_leak: false,
        }
    }
}

const fn default_mtu() -> u16 {
    1280
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsMode {
    #[default]
    FakeIp,
    RedirHost,
}

impl DnsMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FakeIp => "fake-ip",
            Self::RedirHost => "redir-host",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_dns_listen")]
    pub listen: String,
    #[serde(default)]
    pub enhanced_mode: DnsMode,
    #[serde(default = "default_fake_ip_range")]
    pub fake_ip_range: String,
    #[serde(default = "default_nameservers")]
    pub nameserver: Vec<String>,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: default_dns_listen(),
            enhanced_mode: DnsMode::default(),
            fake_ip_range: default_fake_ip_range(),
            nameserver: default_nameservers(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransparentProxyConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_tproxy_name")]
    pub name: String,
    #[serde(default = "default_tproxy_listen")]
    pub listen: String,
    #[serde(default = "default_tproxy_port")]
    pub port: u16,
    #[serde(default = "default_lan_interfaces")]
    pub interfaces: Vec<String>,
    #[serde(default)]
    pub dns_hijack: bool,
    #[serde(default)]
    pub kill_switch: bool,
    #[serde(default = "default_true")]
    pub udp: bool,
    /// Real TCP TPROXY instead of REDIRECT. Firewall remains controller-owned.
    #[serde(default)]
    pub transparent: bool,
    /// Coexist with OpenWrt Software/Hardware Flow Offloading: only DIRECT forwarded
    /// flows may enter fw4 flowtable; VPN tunnel interfaces get notrack.
    #[serde(default = "default_true")]
    pub flow_offload_compat: bool,
    /// Additional VPN kernel interfaces whose forwarded traffic must not be offloaded.
    #[serde(default)]
    pub vpn_interfaces: Vec<String>,
}

impl Default for TransparentProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            name: default_tproxy_name(),
            listen: default_tproxy_listen(),
            port: default_tproxy_port(),
            interfaces: default_lan_interfaces(),
            dns_hijack: false,
            kill_switch: false,
            udp: true,
            transparent: false,
            flow_offload_compat: true,
            vpn_interfaces: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Proxy {
    Vless(VlessProxy),
    #[serde(rename = "ss")]
    Shadowsocks(ShadowsocksProxy),
    Trojan(TrojanProxy),
    Vmess(VmessProxy),
    Hysteria2(Hysteria2Proxy),
    #[serde(rename = "direct")]
    Direct(DirectProxy),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectProxy {
    pub name: String,
    #[serde(default)]
    pub interface_name: Option<String>,
    #[serde(default = "default_true")]
    pub udp: bool,
}

impl Proxy {
    pub fn name(&self) -> &str {
        match self {
            Self::Vless(proxy) => &proxy.name,
            Self::Shadowsocks(proxy) => &proxy.name,
            Self::Trojan(proxy) => &proxy.name,
            Self::Vmess(proxy) => &proxy.name,
            Self::Direct(proxy) => &proxy.name,
            Self::Hysteria2(proxy) => &proxy.name,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowsocksProxy {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub cipher: String,
    pub password: String,
    #[serde(default = "default_true")]
    pub udp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrojanProxy {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub password: String,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub skip_cert_verify: bool,
    #[serde(default = "default_true")]
    pub udp: bool,
    #[serde(default)]
    pub network: TcpWsNetwork,
    #[serde(default)]
    pub ws_opts: Option<WebSocketOptions>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmessProxy {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub uuid: String,
    #[serde(default)]
    pub cipher: VmessCipher,
    #[serde(default = "default_true")]
    pub udp: bool,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub servername: Option<String>,
    #[serde(default)]
    pub skip_cert_verify: bool,
    #[serde(default)]
    pub network: TcpWsNetwork,
    #[serde(default)]
    pub ws_opts: Option<WebSocketOptions>,
    #[serde(default)]
    pub client_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2Proxy {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub password: String,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub skip_cert_verify: bool,
    #[serde(default = "default_true")]
    pub udp: bool,
    #[serde(default)]
    pub up: Option<String>,
    #[serde(default)]
    pub down: Option<String>,
    #[serde(default)]
    pub obfs: Option<Hysteria2Obfs>,
    #[serde(default)]
    pub obfs_password: Option<String>,
    #[serde(default)]
    pub ports: Option<String>,
    #[serde(default)]
    pub hop_interval: Option<String>,
    #[serde(default = "default_true")]
    pub fast_open: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TcpWsNetwork {
    #[default]
    Tcp,
    #[serde(rename = "ws")]
    WebSocket,
}

impl TcpWsNetwork {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::WebSocket => "ws",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSocketOptions {
    #[serde(default = "default_ws_path")]
    pub path: String,
    #[serde(default)]
    pub headers: std::collections::BTreeMap<String, String>,
}

fn default_ws_path() -> String {
    "/".to_owned()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VmessCipher {
    #[default]
    Auto,
    Aes128Gcm,
    Chacha20Poly1305,
    None,
}

impl VmessCipher {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Chacha20Poly1305 => "chacha20-poly1305",
            Self::None => "none",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Hysteria2Obfs {
    Salamander,
    Gecko,
}

impl Hysteria2Obfs {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Salamander => "salamander",
            Self::Gecko => "gecko",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VlessProxy {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub uuid: String,
    #[serde(default = "default_true")]
    pub udp: bool,
    #[serde(default)]
    pub security: VlessSecurity,
    #[serde(default)]
    pub flow: Option<VlessFlow>,
    #[serde(default)]
    pub servername: Option<String>,
    #[serde(default)]
    pub reality: Option<RealityConfig>,
    #[serde(default)]
    pub client_fingerprint: Option<String>,
    #[serde(default)]
    pub network: VlessNetwork,
    #[serde(default)]
    pub ws_opts: Option<WebSocketOptions>,
    #[serde(default)]
    pub xhttp_opts: Option<XHttpOptions>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum VlessNetwork {
    #[default]
    #[serde(rename = "tcp")]
    Tcp,
    #[serde(rename = "ws")]
    WebSocket,
    #[serde(rename = "xhttp")]
    XHttp,
}

impl VlessNetwork {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::WebSocket => "ws",
            Self::XHttp => "xhttp",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XHttpOptions {
    #[serde(default = "default_ws_path")]
    pub path: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default = "default_xhttp_mode")]
    pub mode: String,
    #[serde(default)]
    pub headers: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub x_padding_bytes: Option<String>,
}

fn default_xhttp_mode() -> String {
    "stream-one".to_owned()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VlessSecurity {
    #[default]
    None,
    Tls,
    Reality,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VlessFlow {
    #[serde(rename = "xtls-rprx-vision")]
    XtlsRprxVision,
}

impl VlessFlow {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::XtlsRprxVision => "xtls-rprx-vision",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealityConfig {
    pub public_key: String,
    #[serde(default)]
    pub short_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GroupType {
    Select,
    UrlTest,
    Fallback,
}

impl GroupType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Select => "select",
            Self::UrlTest => "url-test",
            Self::Fallback => "fallback",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyProvider {
    pub name: String,
    /// Only HTTP providers are accepted; remote external executables are never enabled.
    #[serde(rename = "type")]
    pub kind: ProviderKind,
    pub url: String,
    pub path: String,
    #[serde(default)]
    pub interval: u64,
    #[serde(default)]
    pub proxy: Option<String>,
    #[serde(default)]
    pub health_check: HealthCheck,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    Http,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthCheck {
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    pub url: String,
    #[serde(default = "default_health_interval")]
    pub interval: u64,
    #[serde(default = "default_health_timeout")]
    pub timeout: u64,
}

impl Default for HealthCheck {
    fn default() -> Self {
        Self {
            enable: false,
            url: String::new(),
            interval: default_health_interval(),
            timeout: default_health_timeout(),
        }
    }
}

const fn default_health_interval() -> u64 { 300 }
const fn default_health_timeout() -> u64 { 5000 }

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subscription {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub interval: Option<u64>,
    #[serde(default)]
    pub proxy: Option<String>,
    #[serde(default = "default_true")]
    pub prepend_rules: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyGroup {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: GroupType,
    pub proxies: Vec<String>,
    #[serde(default, rename = "use")]
    pub use_providers: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub interval: Option<u64>,
    #[serde(default)]
    pub tolerance: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING-KEBAB-CASE")]
pub enum RuleKind {
    Domain,
    DomainSuffix,
    DomainKeyword,
    IpCidr,
    DstPort,
    RuleSet,
    Match,
}

impl RuleKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "DOMAIN",
            Self::DomainSuffix => "DOMAIN-SUFFIX",
            Self::DomainKeyword => "DOMAIN-KEYWORD",
            Self::IpCidr => "IP-CIDR",
            Self::DstPort => "DST-PORT",
            Self::RuleSet => "RULE-SET",
            Self::Match => "MATCH",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleProvider {
    #[serde(rename = "type")]
    pub kind: ProviderKind,
    pub behavior: RuleBehavior,
    pub format: RuleProviderFormat,
    pub url: String,
    pub path: String,
    #[serde(default = "default_rule_provider_interval")]
    pub interval: u64,
}

const fn default_rule_provider_interval() -> u64 { 86_400 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleBehavior {
    Domain,
    Ipcidr,
}

impl RuleBehavior {
    pub const fn as_str(self) -> &'static str {
        match self { Self::Domain => "domain", Self::Ipcidr => "ipcidr" }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleProviderFormat {
    Mrs,
    Text,
}

impl RuleProviderFormat {
    pub const fn as_str(self) -> &'static str {
        match self { Self::Mrs => "mrs", Self::Text => "text" }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(rename = "type")]
    pub kind: RuleKind,
    #[serde(default)]
    pub value: Option<String>,
    pub target: String,
    #[serde(default)]
    pub no_resolve: bool,
    /// Internal ownership tag: rules materialized from `user_lists` are managed
    /// by their list card, never edited individually via rule RPCs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_id: Option<String>,
}

impl Rule {
    pub fn required(kind: RuleKind, value: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            kind,
            value: Some(value.into()),
            target: target.into(),
            no_resolve: false,
            list_id: None,
        }
    }

    pub fn catch_all(target: impl Into<String>) -> Self {
        Self {
            kind: RuleKind::Match,
            value: None,
            target: target.into(),
            no_resolve: false,
            list_id: None,
        }
    }

    pub fn no_resolve(mut self, enabled: bool) -> Self {
        self.no_resolve = enabled;
        self
    }
}

const fn default_true() -> bool {
    true
}

const fn default_mixed_port() -> Option<u16> {
    Some(7890)
}

fn default_bind_address() -> String {
    "127.0.0.1".to_owned()
}

fn default_external_controller() -> String {
    "127.0.0.1:9090".to_owned()
}

const fn default_routing_mark() -> u32 {
    9527
}

fn default_dns_listen() -> String {
    "127.0.0.1:1053".to_owned()
}

fn default_fake_ip_range() -> String {
    "198.18.0.0/16".to_owned()
}

fn default_nameservers() -> Vec<String> {
    vec!["1.1.1.1".to_owned(), "8.8.8.8".to_owned()]
}

fn default_lan_interfaces() -> Vec<String> {
    vec!["br-lan".to_owned()]
}

fn default_tproxy_name() -> String {
    "tproxy-lan".to_owned()
}

fn default_tproxy_listen() -> String {
    "0.0.0.0".to_owned()
}

const fn default_tproxy_port() -> u16 {
    7893
}

#[cfg(test)]
mod network_compat_alias_tests {
    use super::AppConfig;

    #[test]
    fn legacy_network_compat_alias_loads() {
        let mut value = serde_json::to_value(AppConfig::example()).unwrap();
        let obj = value.as_object_mut().unwrap();
        let section = obj.remove("network_compat").unwrap();
        obj.insert("dpi_bypass".to_owned(), section);
        let loaded: AppConfig = serde_json::from_value(value).unwrap();
        assert_eq!(loaded.network_compat.utls_profile, AppConfig::example().network_compat.utls_profile);
        assert_eq!(loaded.network_compat.block_quic, AppConfig::example().network_compat.block_quic);
    }
}
