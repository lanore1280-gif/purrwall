use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

use crate::config::{
    AppConfig, DnsMode, GroupType, Proxy, ProxyGroup, RuleKind, SCHEMA_VERSION, TcpWsNetwork,
    VlessFlow, VlessNetwork, VlessSecurity, WebSocketOptions,
};
use crate::error::{Result, ValidationError};

pub fn validate(config: &AppConfig) -> Result<()> {
    let mut normalized = config.clone();
    crate::userlists::materialize_user_lists(&mut normalized)?;
    let config = &normalized;
    let mut validator = Validator::default();
    validator.validate_general(config);
    validator.validate_dns(config);
    validator.validate_transparent_proxy(config);
    validator.validate_proxies_and_groups(config);
    validator.validate_remote_sources(config);
    validator.validate_amneziawg_profiles(config);
    validator.validate_rule_providers(config);
    validator.validate_rules(config);

    if validator.errors.is_empty() {
        Ok(())
    } else {
        Err(validator.errors.into())
    }
}

#[derive(Default)]
struct Validator {
    errors: Vec<ValidationError>,
}

impl Validator {
    fn error(&mut self, path: impl Into<String>, message: impl Into<String>) {
        self.errors.push(ValidationError::new(path, message));
    }

    fn validate_doh(&mut self, config: &AppConfig) {
        let d = &config.doh;
        if d.http_port == 0 || d.https_port == 0 || d.http_port == d.https_port {
            self.error("doh.ports", "HTTP and HTTPS DoH ports must be non-zero and distinct");
        }
        let dns_port = config.dns.listen.rsplit(':').next().and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
        let api_port = config.general.external_controller.parse::<std::net::SocketAddr>().ok().map(|s| s.port()).unwrap_or(0);
        let mixed_port = config.general.mixed_port.unwrap_or(0);
        for p in [d.http_port, d.https_port] {
            if p == 80 || p == 443 || p == dns_port || p == api_port || p == mixed_port || p == config.transparent_proxy.port {
                self.error("doh.ports", format!("DoH port {p} conflicts with another service port"));
            }
        }
        if d.enabled && !(config.dns.enabled || config.network_compat.dns_tunnel_isolation) {
            self.error("doh.enabled", "DoH forwarding requires built-in DNS to be enabled");
        }
        let chost = d.client_ip.trim();
        if !chost.is_empty() && (chost.len() > 253 || !chost.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))) {
            self.error("doh.client_ip", "IP/hostname must contain only letters, digits, dot, hyphen or colon (no slashes or spaces)");
        }
        let url = d.server_url.trim();
        if !url.is_empty() && (!url.starts_with("https://") || url.chars().any(|c| c.is_whitespace() || c.is_control() || c == '\'' || c == '"' || c == '<' || c == '>')) {
            self.error("doh.server_url", "custom DoH URL must start with https:// and contain no whitespace or angle brackets");
        }
    }

    fn validate_general(&mut self, config: &AppConfig) {
        if config.schema_version != SCHEMA_VERSION {
            self.error(
                "schema_version",
                format!("expected {SCHEMA_VERSION}, got {}", config.schema_version),
            );
        }

        if config.general.routing_mark == 0 {
            self.error(
                "general.routing_mark",
                "must be non-zero so controller firewall can exclude Meow sockets",
            );
        }

        if !(crate::config::GeneralConfig::MIN_MTU..=crate::config::GeneralConfig::MAX_MTU)
            .contains(&config.general.mtu)
        {
            self.error(
                "general.mtu",
                format!("MTU must be in {}..={} range", crate::config::GeneralConfig::MIN_MTU, crate::config::GeneralConfig::MAX_MTU),
            );
        }

        let compat = &config.network_compat;
        if compat.utls_profile != "chrome" && compat.utls_profile != "random" {
            self.error("network_compat.utls_profile", "must be chrome or random");
        }
        if compat.tls_fragment {
            self.error(
                "network_compat.tls_fragment",
                "TLS ClientHello fragmentation is not supported by Meow 0.33.3",
            );
        }
        if compat.dns_tunnel_isolation && !config.dns.enabled {
            self.error("network_compat.dns_tunnel_isolation", "requires dns.enabled=true");
        }
        if config.adblock.enabled && !config.dns.enabled {
            self.error("adblock.enabled", "requires dns.enabled=true (ad blocking runs inside Meow DNS)");
        }
        if let Err(message) = config.adblock.normalized() {
            self.error("adblock", message);
        }
        self.validate_doh(config);

        for (field, repo) in [("updates.purrwall_repo", &config.updates.purrwall_repo), ("updates.meow_repo", &config.updates.meow_repo)] {
            if repo.is_empty() { continue; }
            if !(repo.starts_with("https://") || repo.starts_with("http://"))
                || repo.chars().any(|c| c.is_whitespace() || c == '\'' || c == '"' || c.is_control())
            {
                self.error(field, "must be an http(s) URL without whitespace or quotes");
            }
        }

        if config.general.secret.chars().any(char::is_control) {
            self.error("general.secret", "must not contain control characters");
        }

        if let Some(port) = config.general.mixed_port
            && port == 0
        {
            self.error("general.mixed_port", "port must be in 1..=65535");
        }

        match config.general.bind_address.parse::<IpAddr>() {
            Ok(address) => {
                if config.general.allow_lan && address.is_loopback() {
                    self.error(
                        "general.bind_address",
                        "allow_lan=true requires a non-loopback bind address",
                    );
                }
            }
            Err(_) => self.error("general.bind_address", "must be an IP address"),
        }

        match config.general.external_controller.parse::<SocketAddr>() {
            Ok(address) if address.port() != 0 && (!address.ip().is_loopback() && config.general.secret.is_empty()) => {
                self.error("general.secret", "a non-empty API secret is required for a non-loopback external_controller");
            }
            Ok(address) if address.port() != 0 => {}
            Ok(_) => self.error("general.external_controller", "port must not be zero"),
            Err(_) => self.error(
                "general.external_controller",
                "must be a numeric socket address, for example 127.0.0.1:9090",
            ),
        }
    }

    fn validate_dns(&mut self, config: &AppConfig) {
        if !config.dns.enabled {
            return;
        }

        match config.dns.listen.parse::<SocketAddr>() {
            Ok(address) if address.is_ipv6() && !config.general.ipv6 => self.error("dns.listen", "an IPv6 DNS listener requires general.ipv6=true"),
            Ok(address) if address.port() != 0 => {}
            Ok(_) => self.error("dns.listen", "port must not be zero"),
            Err(_) => self.error(
                "dns.listen",
                "must be a numeric socket address, for example 0.0.0.0:1053",
            ),
        }

        if config.dns.nameserver.is_empty() {
            self.error("dns.nameserver", "at least one upstream is required");
        }
        for (index, server) in config.dns.nameserver.iter().enumerate() {
            if server.trim().is_empty() || server.chars().any(char::is_whitespace) {
                self.error(
                    format!("dns.nameserver[{index}]"),
                    "must be non-empty and contain no whitespace",
                );
            }
        }

        if config.dns.enhanced_mode == DnsMode::FakeIp {
            match parse_cidr(&config.dns.fake_ip_range) {
                Some((IpAddr::V4(_), _)) => {}
                Some((IpAddr::V6(_), _)) => self.error(
                    "dns.fake_ip_range",
                    "MVP supports only an IPv4 fake-ip range",
                ),
                None => self.error(
                    "dns.fake_ip_range",
                    "must be an IPv4 CIDR, for example 198.18.0.0/16",
                ),
            }
        }
    }

    fn validate_transparent_proxy(&mut self, config: &AppConfig) {
        let tproxy = &config.transparent_proxy;
        if !tproxy.enabled {
            return;
        }

        if tproxy.name.trim().is_empty() {
            self.error("transparent_proxy.name", "must not be empty");
        }
        if tproxy.interfaces.is_empty() {
            self.error("transparent_proxy.interfaces", "at least one LAN interface is required");
        }
        for (index, interface) in tproxy.interfaces.iter().enumerate() {
            if interface.is_empty() || interface.len() > 15
                || !interface.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':'))
            {
                self.error(format!("transparent_proxy.interfaces[{index}]"), "must be a safe Linux interface name of at most 15 bytes");
            }
        }
        if tproxy.dns_hijack && !config.dns.enabled {
            self.error("transparent_proxy.dns_hijack", "requires dns.enabled=true");
        }
        if config.general.routing_mark == u32::MAX {
            self.error("general.routing_mark", "must leave room for the gateway fwmark (routing_mark + 1)");
        }
        if tproxy.port == 0 {
            self.error("transparent_proxy.port", "port must be in 1..=65535");
        }

        match tproxy.listen.parse::<IpAddr>() {
            Ok(address) if !address.is_unspecified() => self.error(
                "transparent_proxy.listen",
                "LAN gateway listener must use a wildcard address (0.0.0.0 or ::)",
            ),
            Ok(IpAddr::V6(_)) if !config.general.ipv6 => self.error(
                "transparent_proxy.listen",
                "an IPv6 listener requires general.ipv6=true",
            ),
            Ok(_) => {}
            Err(_) => self.error("transparent_proxy.listen", "must be an IP address"),
        }

        if config.general.mixed_port == Some(tproxy.port) {
            self.error(
                "transparent_proxy.port",
                "must differ from general.mixed_port",
            );
        }
        if config.general.external_controller.parse::<SocketAddr>().ok()
            == tproxy
                .listen
                .parse::<IpAddr>()
                .ok()
                .map(|ip| SocketAddr::new(ip, tproxy.port))
        {
            self.error(
                "transparent_proxy.port",
                "must differ from the external controller endpoint",
            );
        }
        if tproxy.flow_offload_compat {
            for iface in &tproxy.vpn_interfaces {
                if !valid_interface_name(iface) {
                    self.error("transparent_proxy.vpn_interfaces", format!("invalid interface name '{iface}'"));
                }
            }
        }
        if tproxy.dns_hijack {
            if let Ok(address) = config.dns.listen.parse::<SocketAddr>() {
                if address.ip().is_loopback() || address.port() == 53 {
                    self.error("transparent_proxy.dns_hijack", "requires a non-loopback DNS listener on a port other than 53");
                }
                if config.general.ipv6 && !address.is_ipv6() {
                    self.error("transparent_proxy.dns_hijack", "with IPv6 enabled requires dns.listen to use :: so both families are served");
                }
            }
        }

        if config.dns.enabled
            && config.dns.listen.parse::<SocketAddr>().ok()
            == tproxy
                .listen
                .parse::<IpAddr>()
                .ok()
                .map(|ip| SocketAddr::new(ip, tproxy.port))
        {
            self.error(
                "transparent_proxy.port",
                "must differ from the DNS listener endpoint",
            );
        }
    }

    fn validate_proxies_and_groups(&mut self, config: &AppConfig) {
        let mut targets = BTreeSet::new();
        targets.insert("DIRECT".to_owned());
        targets.insert("REJECT".to_owned());

        for (index, proxy) in config.proxies.iter().enumerate() {
            let path = format!("proxies[{index}]");
            let name = proxy.name();
            self.validate_name(&path, name, &mut targets);

            match proxy {
                Proxy::Vless(proxy) => {
                    if proxy.server.trim().is_empty()
                        || proxy.server.chars().any(char::is_whitespace)
                        || proxy.server.contains("://")
                    {
                        self.error(
                            format!("{path}.server"),
                            "must be a hostname or IP without scheme and whitespace",
                        );
                    }
                    if proxy.port == 0 {
                        self.error(format!("{path}.port"), "port must be in 1..=65535");
                    }
                    if !is_uuid(&proxy.uuid) {
                        self.error(
                            format!("{path}.uuid"),
                            "must have canonical UUID form 8-4-4-4-12",
                        );
                    }

                    if proxy.udp && proxy.flow == Some(VlessFlow::XtlsRprxVision) {
                        self.error(
                            format!("{path}.udp"),
                            "Vision without Mux cannot provide UDP; set udp=false",
                        );
                    }

                    match proxy.network {
                        VlessNetwork::Tcp => {
                            if proxy.ws_opts.is_some() {
                                self.error(format!("{path}.ws_opts"), "requires network='ws'");
                            }
                            if proxy.xhttp_opts.is_some() {
                                self.error(format!("{path}.xhttp_opts"), "requires network='xhttp'");
                            }
                        }
                        VlessNetwork::WebSocket => {
                            if proxy.flow.is_some() {
                                self.error(format!("{path}.flow"), "Vision flow requires network='tcp'");
                            }
                            if proxy.xhttp_opts.is_some() {
                                self.error(format!("{path}.xhttp_opts"), "requires network='xhttp'");
                            }
                            let ws = proxy.ws_opts.clone().unwrap_or_default();
                            if !ws.path.starts_with('/') || ws.path.chars().any(char::is_whitespace) {
                                self.error(format!("{path}.ws_opts.path"), "must be an absolute path without whitespace");
                            }
                            if ws.headers.keys().any(|key| key.trim().is_empty() || key.contains(['\r', '\n'])) {
                                self.error(format!("{path}.ws_opts.headers"), "header names must be non-empty single-line strings");
                            }
                        }
                        VlessNetwork::XHttp => {
                            if proxy.flow.is_some() {
                                self.error(format!("{path}.flow"), "XHTTP does not support Vision flow");
                            }
                            if proxy.ws_opts.is_some() {
                                self.error(format!("{path}.ws_opts"), "requires network='ws'");
                            }
                            let x = proxy.xhttp_opts.clone().unwrap_or_else(default_xhttp_options);
                            if x.mode != "stream-one" {
                                self.error(format!("{path}.xhttp_opts.mode"), "Meow supports only XHTTP mode 'stream-one'");
                            }
                            if !x.path.starts_with('/') || x.path.chars().any(char::is_whitespace) {
                                self.error(format!("{path}.xhttp_opts.path"), "must be an absolute path without whitespace");
                            }
                            if x.host.as_deref().is_some_and(|h| h.trim().is_empty() || h.chars().any(char::is_whitespace)) {
                                self.error(format!("{path}.xhttp_opts.host"), "must be non-empty and contain no whitespace");
                            }
                            if x.headers.keys().any(|key| key.trim().is_empty() || key.contains(['\r', '\n'])) {
                                self.error(format!("{path}.xhttp_opts.headers"), "header names must be non-empty single-line strings");
                            }
                        }
                    }

                    match proxy.security {
                        VlessSecurity::None => {
                            if proxy.reality.is_some() {
                                self.error(
                                    format!("{path}.reality"),
                                    "requires security='reality'",
                                );
                            }
                            if proxy.servername.is_some() {
                                self.error(
                                    format!("{path}.servername"),
                                    "is only valid with TLS or REALITY",
                                );
                            }
                            if proxy.client_fingerprint.is_some() {
                                self.error(
                                    format!("{path}.client_fingerprint"),
                                    "is only valid with TLS or REALITY",
                                );
                            }
                            if proxy.flow == Some(VlessFlow::XtlsRprxVision) {
                                self.error(
                                    format!("{path}.flow"),
                                    "Vision flow requires TLS or REALITY",
                                );
                            }
                        }
                        VlessSecurity::Tls | VlessSecurity::Reality => {
                            if !valid_optional_hostname(proxy.servername.as_deref()) {
                                self.error(
                                    format!("{path}.servername"),
                                    "a non-empty SNI without whitespace is required",
                                );
                            }
                            if proxy
                                .client_fingerprint
                                .as_deref()
                                .is_some_and(|value| value.trim().is_empty())
                            {
                                self.error(
                                    format!("{path}.client_fingerprint"),
                                    "must not be empty when present",
                                );
                            }
                        }
                    }

                    match (&proxy.security, &proxy.reality) {
                        (VlessSecurity::Reality, None) => {
                            self.error(format!("{path}.reality"), "is required for REALITY");
                        }
                        (VlessSecurity::Tls, Some(_)) => {
                            self.error(
                                format!("{path}.reality"),
                                "must be omitted when security='tls'",
                            );
                        }
                        (VlessSecurity::Reality, Some(reality)) => {
                            if proxy.client_fingerprint.as_deref().map(str::trim).unwrap_or("").is_empty() {
                                self.error(
                                    format!("{path}.client_fingerprint"),
                                    "REALITY requires client_fingerprint (for example 'chrome') in Meow",
                                );
                            }
                            if reality.public_key.trim().is_empty() {
                                self.error(
                                    format!("{path}.reality.public_key"),
                                    "must not be empty",
                                );
                            }
                            if reality.short_id.len() > 16
                                || reality.short_id.len() % 2 != 0
                                || !reality.short_id.bytes().all(|byte| byte.is_ascii_hexdigit())
                            {
                                self.error(
                                    format!("{path}.reality.short_id"),
                                    "must be an even-length hex string of at most 16 characters",
                                );
                            }
                        }
                        _ => {}
                    }
                }
                Proxy::Shadowsocks(proxy) => {
                    self.validate_endpoint(&path, &proxy.server, proxy.port);
                    if proxy.cipher.trim().is_empty() {
                        self.error(format!("{path}.cipher"), "must not be empty");
                    }
                    if proxy.password.is_empty() {
                        self.error(format!("{path}.password"), "must not be empty");
                    }
                }
                Proxy::Trojan(proxy) => {
                    self.validate_endpoint(&path, &proxy.server, proxy.port);
                    if proxy.password.is_empty() {
                        self.error(format!("{path}.password"), "must not be empty");
                    }
                    self.validate_ws(&path, proxy.network, proxy.ws_opts.as_ref());
                    self.validate_optional_name(&path, "sni", proxy.sni.as_deref());
                }
                Proxy::Vmess(proxy) => {
                    self.validate_endpoint(&path, &proxy.server, proxy.port);
                    if !is_uuid(&proxy.uuid) {
                        self.error(format!("{path}.uuid"), "must have canonical UUID form 8-4-4-4-12");
                    }
                    self.validate_ws(&path, proxy.network, proxy.ws_opts.as_ref());
                    self.validate_optional_name(&path, "servername", proxy.servername.as_deref());
                }
                Proxy::Hysteria2(proxy) => {
                    self.validate_endpoint(&path, &proxy.server, proxy.port);
                    if proxy.password.is_empty() {
                        self.error(format!("{path}.password"), "must not be empty");
                    }
                    self.validate_optional_name(&path, "sni", proxy.sni.as_deref());
                    match (proxy.obfs, proxy.obfs_password.as_deref()) {
                        (Some(_), Some(password)) if !password.is_empty() => {}
                        (Some(_), _) => self.error(format!("{path}.obfs_password"), "is required when obfs is enabled"),
                        (None, Some(_)) => self.error(format!("{path}.obfs_password"), "requires obfs to be set"),
                        (None, None) => {}
                    }
                    for (field, value) in [("up", &proxy.up), ("down", &proxy.down), ("ports", &proxy.ports), ("hop_interval", &proxy.hop_interval)] {
                        if value.as_deref().is_some_and(|value| value.trim().is_empty()) {
                            self.error(format!("{path}.{field}"), "must not be empty when present");
                        }
                    }
                }
                Proxy::Direct(proxy) => {
                    if let Some(iface) = &proxy.interface_name {
                        if !valid_interface_name(iface) {
                            self.error(format!("{path}.interface_name"), "must be a valid Linux interface name (1..=15 chars)");
                        }
                    }
                }
            }
        }

        for (index, profile) in config.amneziawg.iter().enumerate() {
            let path = format!("amneziawg[{index}]");
            self.validate_name(&path, &profile.name, &mut targets);
        }

        let providers = config.proxy_providers.iter().map(|provider| provider.name.as_str()).collect::<BTreeSet<_>>();
        let mut groups = BTreeMap::new();
        for (index, group) in config.proxy_groups.iter().enumerate() {
            let path = format!("proxy_groups[{index}]");
            self.validate_name(&path, &group.name, &mut targets);
            if groups.insert(group.name.as_str(), group).is_some() {
                // The duplicate was already reported by validate_name.
            }
            if group.proxies.is_empty() && group.use_providers.is_empty() {
                self.error(format!("{path}.proxies"), "at least one member or provider is required");
            }
            for provider in &group.use_providers {
                if !providers.contains(provider.as_str()) {
                    self.error(format!("{path}.use"), format!("unknown proxy provider '{provider}'"));
                }
            }

            if group.kind == GroupType::UrlTest {
                match group.url.as_deref() {
                    Some(url)
                        if (url.starts_with("http://") || url.starts_with("https://"))
                            && !url.chars().any(char::is_whitespace) => {}
                    _ => self.error(
                        format!("{path}.url"),
                        "url-test requires an HTTP(S) URL",
                    ),
                }
                if group.interval.unwrap_or(0) == 0 {
                    self.error(
                        format!("{path}.interval"),
                        "url-test requires a non-zero interval in seconds",
                    );
                }
            }
        }

        for (index, group) in config.proxy_groups.iter().enumerate() {
            for (member_index, member) in group.proxies.iter().enumerate() {
                if !targets.contains(member) {
                    self.error(
                        format!("proxy_groups[{index}].proxies[{member_index}]"),
                        format!("unknown target '{member}'"),
                    );
                }
            }
        }

        let mut visited = BTreeSet::new();
        let mut visiting = BTreeSet::new();
        let mut stack = Vec::new();
        for group in &config.proxy_groups {
            self.visit_group(
                &group.name,
                &groups,
                &mut visited,
                &mut visiting,
                &mut stack,
            );
        }
    }

    fn validate_endpoint(&mut self, path: &str, server: &str, port: u16) {
        if server.trim().is_empty() || server.chars().any(char::is_whitespace) || server.contains("://") {
            self.error(format!("{path}.server"), "must be a hostname or IP without scheme and whitespace");
        }
        if port == 0 {
            self.error(format!("{path}.port"), "port must be in 1..=65535");
        }
    }

    fn validate_optional_name(&mut self, path: &str, field: &str, value: Option<&str>) {
        if value.is_some_and(|value| value.trim().is_empty() || value.chars().any(char::is_whitespace)) {
            self.error(format!("{path}.{field}"), "must be non-empty and contain no whitespace");
        }
    }

    fn validate_ws(&mut self, path: &str, network: TcpWsNetwork, options: Option<&WebSocketOptions>) {
        match (network, options) {
            (TcpWsNetwork::Tcp, Some(_)) => self.error(format!("{path}.ws_opts"), "requires network='ws'"),
            (TcpWsNetwork::WebSocket, Some(options)) => {
                if !options.path.starts_with('/') || options.path.chars().any(char::is_whitespace) {
                    self.error(format!("{path}.ws_opts.path"), "must be an absolute path without whitespace");
                }
                if options.headers.keys().any(|key| key.trim().is_empty() || key.contains(['\r', '\n'])) {
                    self.error(format!("{path}.ws_opts.headers"), "header names must be non-empty single-line strings");
                }
            }
            _ => {}
        }
    }

    fn validate_remote_sources(&mut self, config: &AppConfig) {
        let targets = config.proxies.iter().map(|proxy| proxy.name())
            .chain(config.proxy_groups.iter().map(|group| group.name.as_str()))
            .chain(["DIRECT"]).collect::<BTreeSet<_>>();
        let mut names = BTreeSet::new();
        for (index, provider) in config.proxy_providers.iter().enumerate() {
            let path = format!("proxy_providers[{index}]");
            if provider.name.trim().is_empty() || provider.name.chars().any(char::is_whitespace) {
                self.error(format!("{path}.name"), "must be non-empty and contain no whitespace");
            }
            if !names.insert(provider.name.as_str()) {
                self.error(format!("{path}.name"), "provider names must be unique");
            }
            if !valid_http_url(&provider.url) {
                self.error(format!("{path}.url"), "an HTTP(S) subscription URL is required");
            }
            let safe_path = (provider.path.starts_with("providers/") || provider.path.starts_with("./providers/"))
                && !provider.path.contains("..") && !provider.path.contains('\\');
            if !safe_path {
                self.error(format!("{path}.path"), "must be a relative path inside providers/ without '..'");
            }
            if let Some(proxy) = &provider.proxy && !targets.contains(proxy.as_str()) {
                self.error(format!("{path}.proxy"), format!("unknown fetch target '{proxy}'"));
            }
            let health = &provider.health_check;
            if health.enable && !valid_http_url(&health.url) {
                self.error(format!("{path}.health_check.url"), "enabled health check requires an HTTP(S) URL");
            }
            if health.interval == 0 || health.timeout == 0 {
                self.error(format!("{path}.health_check"), "interval and timeout must be non-zero");
            }
        }
        let mut subscription_names = BTreeSet::new();
        for (index, subscription) in config.subscriptions.iter().enumerate() {
            let path = format!("subscriptions[{index}]");
            if subscription.name.trim().is_empty() || subscription.name.chars().any(|ch| ch.is_whitespace() || ch == ',') || subscription.name.chars().any(char::is_control) || !subscription_names.insert(subscription.name.as_str()) {
                self.error(format!("{path}.name"), "must be non-empty and unique");
            }
            if !valid_http_url(&subscription.url) {
                self.error(format!("{path}.url"), "an HTTP(S) subscription URL is required");
            }
            if subscription.interval == Some(0) {
                self.error(format!("{path}.interval"), "omit interval for one-shot fetch or use a non-zero interval");
            }
            if let Some(proxy) = &subscription.proxy && !targets.contains(proxy.as_str()) {
                self.error(format!("{path}.proxy"), format!("unknown fetch target '{proxy}'"));
            }
        }
    }

    fn validate_name(
        &mut self,
        path: &str,
        name: &str,
        targets: &mut BTreeSet<String>,
    ) {
        if name.trim().is_empty() || name.chars().any(char::is_whitespace) || name.contains(',') || name.chars().any(char::is_control) {
            self.error(format!("{path}.name"), "must be non-empty, contain no whitespace, comma or control characters");
        }
        if name == "DIRECT" || name == "REJECT" {
            self.error(format!("{path}.name"), "reserved built-in target name");
        } else if !targets.insert(name.to_owned()) {
            self.error(
                format!("{path}.name"),
                "must be unique across proxies and proxy groups",
            );
        }
    }

    fn visit_group<'a>(
        &mut self,
        name: &'a str,
        groups: &BTreeMap<&'a str, &'a ProxyGroup>,
        visited: &mut BTreeSet<&'a str>,
        visiting: &mut BTreeSet<&'a str>,
        stack: &mut Vec<&'a str>,
    ) {
        if visited.contains(name) {
            return;
        }
        if !visiting.insert(name) {
            if let Some(position) = stack.iter().position(|entry| *entry == name) {
                let cycle = stack[position..]
                    .iter()
                    .copied()
                    .chain(std::iter::once(name))
                    .collect::<Vec<_>>()
                    .join(" -> ");
                self.error("proxy_groups", format!("dependency cycle: {cycle}"));
            }
            return;
        }

        stack.push(name);
        if let Some(group) = groups.get(name) {
            for member in &group.proxies {
                if groups.contains_key(member.as_str()) {
                    self.visit_group(member, groups, visited, visiting, stack);
                }
            }
        }
        stack.pop();
        visiting.remove(name);
        visited.insert(name);
    }

    fn validate_amneziawg_profiles(&mut self, config: &AppConfig) {
        let mut interfaces = BTreeSet::new();
        for (index, profile) in config.amneziawg.iter().enumerate() {
            let path = format!("amneziawg[{index}]");
            let mut messages = Vec::new();
            crate::amneziawg::validate_amneziawg(profile, &mut messages);
            for message in messages {
                self.error(&path, message);
            }
            if !interfaces.insert(profile.interface_name()) {
                self.error(format!("{path}.interface_name"), "kernel interface name collision between AmneziaWG profiles");
            }
        }
    }

    fn validate_rule_providers(&mut self, config: &AppConfig) {
        for (key, provider) in &config.rule_providers {
            let path = format!("rule_providers.{key}");
            if key.trim().is_empty() || key.chars().any(char::is_whitespace) || key.contains(',') || key.chars().any(char::is_control) {
                self.error(&path, "rule provider key must be non-empty without whitespace or comma");
            }
            if !valid_http_url(&provider.url) {
                self.error(format!("{path}.url"), "an HTTP(S) rule provider URL is required");
            }
            let safe_path = (provider.path.starts_with("rule-providers/") || provider.path.starts_with("./rule-providers/"))
                && !provider.path.contains("..") && !provider.path.contains('\\') && !provider.path.chars().any(char::is_whitespace);
            if !safe_path {
                self.error(format!("{path}.path"), "must be a relative path inside rule-providers/ without '..'");
            }
            if provider.interval == 0 {
                self.error(format!("{path}.interval"), "rule provider interval must be non-zero");
            }
        }
    }

    fn validate_rules(&mut self, config: &AppConfig) {
        if config.rules.is_empty() {
            self.error("rules", "at least a final MATCH rule is required");
            return;
        }

        let targets = config
            .proxies
            .iter()
            .map(|proxy| proxy.name())
            .chain(config.amneziawg.iter().map(|profile| profile.name.as_str()))
            .chain(config.proxy_groups.iter().map(|group| group.name.as_str()))
            .chain(["DIRECT", "REJECT"])
            .collect::<BTreeSet<_>>();

        let last_index = config.rules.len() - 1;
        for (index, rule) in config.rules.iter().enumerate() {
            let path = format!("rules[{index}]");
            if !targets.contains(rule.target.as_str()) {
                self.error(
                    format!("{path}.target"),
                    format!("unknown target '{}'", rule.target),
                );
            }

            if rule.kind == RuleKind::Match {
                if index != last_index {
                    self.error(&path, "MATCH is only allowed as the final rule");
                }
                if rule.value.is_some() {
                    self.error(format!("{path}.value"), "MATCH does not take a value");
                }
                if rule.no_resolve {
                    self.error(format!("{path}.no_resolve"), "MATCH does not support no_resolve");
                }
                continue;
            }

            let value = rule.value.as_deref().unwrap_or_default();
            if value.trim().is_empty() {
                self.error(format!("{path}.value"), "this rule type requires a value");
                continue;
            }

            match rule.kind {
                RuleKind::Domain | RuleKind::DomainSuffix | RuleKind::DomainKeyword => {
                    if value.chars().any(char::is_whitespace) || value.contains(',') || value.chars().any(char::is_control) {
                        self.error(format!("{path}.value"), "domain pattern contains whitespace, comma or control characters");
                    }
                    if rule.no_resolve {
                        self.error(
                            format!("{path}.no_resolve"),
                            "no_resolve is only valid for IP-CIDR in this MVP",
                        );
                    }
                }
                RuleKind::IpCidr => {
                    if parse_cidr(value).is_none() {
                        self.error(format!("{path}.value"), "must be a valid IP CIDR");
                    }
                    if config.dns.enabled
                        && config.dns.enhanced_mode == DnsMode::FakeIp
                        && value == config.dns.fake_ip_range
                        && rule.target == "DIRECT"
                    {
                        self.error(
                            &path,
                            "DIRECT rule for the fake-ip range would break domain routing",
                        );
                    }
                }
                RuleKind::DstPort => {
                    if !matches!(value.parse::<u16>(), Ok(port) if port != 0) {
                        self.error(format!("{path}.value"), "must be a port in 1..=65535");
                    }
                    if rule.no_resolve {
                        self.error(
                            format!("{path}.no_resolve"),
                            "no_resolve is only valid for IP-CIDR in this MVP",
                        );
                    }
                }
                RuleKind::RuleSet => {
                    if value.chars().any(char::is_whitespace) || value.contains(',') || value.chars().any(char::is_control) {
                        self.error(format!("{path}.value"), "rule provider key contains whitespace, comma or control characters");
                    }
                    match config.rule_providers.get(value) {
                        None => self.error(format!("{path}.value"), format!("unknown rule provider '{value}'")),
                        Some(provider) => {
                            if rule.no_resolve && provider.behavior != crate::config::RuleBehavior::Ipcidr {
                                self.error(format!("{path}.no_resolve"), "no_resolve on RULE-SET requires an ipcidr provider");
                            }
                        }
                    }
                }
                RuleKind::Match => unreachable!(),
            }
        }

        if config.rules[last_index].kind != RuleKind::Match {
            self.error(
                format!("rules[{last_index}]"),
                "last rule must be MATCH to prevent an implicit DIRECT fallback",
            );
        }
    }
}

fn default_xhttp_options() -> crate::config::XHttpOptions {
    crate::config::XHttpOptions {
        path: "/".to_owned(),
        host: None,
        mode: "stream-one".to_owned(),
        headers: BTreeMap::new(),
        x_padding_bytes: None,
    }
}

fn valid_interface_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 15
        && value.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn valid_http_url(value: &str) -> bool {
    (value.starts_with("https://") || value.starts_with("http://"))
        && value.len() > value.find("://").unwrap() + 3
        && !value.chars().any(char::is_whitespace)
}

fn valid_optional_hostname(value: Option<&str>) -> bool {
    value.is_some_and(|value| {
        !value.trim().is_empty() && !value.chars().any(char::is_whitespace)
    })
}

fn is_uuid(value: &str) -> bool {
    let segments = [8, 4, 4, 4, 12];
    let mut rest = value;
    for (index, expected) in segments.into_iter().enumerate() {
        if rest.len() < expected {
            return false;
        }
        let (segment, tail) = rest.split_at(expected);
        if !segment.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return false;
        }
        if index + 1 < segments.len() {
            let Some(next) = tail.strip_prefix('-') else {
                return false;
            };
            rest = next;
        } else {
            rest = tail;
        }
    }
    rest.is_empty()
}

fn parse_cidr(value: &str) -> Option<(IpAddr, u8)> {
    let (address, prefix) = value.split_once('/')?;
    if prefix.contains('/') {
        return None;
    }
    let address = address.parse::<IpAddr>().ok()?;
    let prefix = prefix.parse::<u8>().ok()?;
    let maximum = if address.is_ipv4() { 32 } else { 128 };
    (prefix <= maximum).then_some((address, prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_validation_is_canonical() {
        assert!(is_uuid("11111111-1111-4111-8111-111111111111"));
        assert!(!is_uuid("11111111111141118111111111111111"));
        assert!(!is_uuid("g1111111-1111-4111-8111-111111111111"));
    }

    #[test]
    fn cidr_validation_checks_prefix_width() {
        assert!(parse_cidr("192.168.0.0/16").is_some());
        assert!(parse_cidr("192.168.0.0/33").is_none());
        assert!(parse_cidr("::/128").is_some());
        assert!(parse_cidr("::/129").is_none());
        assert!(parse_cidr("192.168.0.0").is_none());
    }
}
