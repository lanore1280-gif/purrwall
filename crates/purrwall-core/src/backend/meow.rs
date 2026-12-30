use serde_json::{Map, Value, json};

use super::Backend;
use crate::config::{
    AppConfig, BackendKind, DirectProxy, DnsMode, Hysteria2Proxy, Proxy, ProxyGroup, Rule, RuleKind,
    ShadowsocksProxy, Subscription, TrojanProxy, VlessNetwork, VlessProxy, VlessSecurity, VmessProxy,
    WebSocketOptions, XHttpOptions,
};

/// Selector group that switches AmneziaWG regions live via Meow API without a restart.
pub const VPN_GROUP_NAME: &str = "VPN";
use crate::error::Result;
use crate::validate::validate;

#[derive(Debug, Default)]
pub struct MeowBackend;

impl Backend for MeowBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Meow
    }

    fn render(&self, config: &AppConfig) -> Result<String> {
        let mut prepared = config.clone();
        crate::userlists::materialize_user_lists(&mut prepared)?;
        validate(&prepared)?;
        let document = to_document(&prepared);
        // JSON is valid YAML 1.2 and is accepted by Meow. Keeping the output in
        // JSON avoids a native YAML dependency in the small OpenWrt binary.
        Ok(serde_json::to_string_pretty(&document)?)
    }
}

fn to_document(config: &AppConfig) -> Value {
    let mut root = Map::new();
    if let Some(port) = config.general.mixed_port {
        root.insert("mixed-port".to_owned(), json!(port));
    }
    root.insert("allow-lan".to_owned(), json!(config.general.allow_lan));
    root.insert(
        "bind-address".to_owned(),
        json!(config.general.bind_address),
    );
    root.insert("mode".to_owned(), json!("rule"));
    root.insert(
        "log-level".to_owned(),
        json!(config.general.log_level.as_str()),
    );
    root.insert("ipv6".to_owned(), json!(config.general.ipv6));
    root.insert(
        "external-controller".to_owned(),
        json!(config.general.external_controller),
    );
    root.insert("secret".to_owned(), json!(config.general.secret));
    root.insert(
        "routing-mark".to_owned(),
        json!(config.general.routing_mark),
    );
    root.insert("strict".to_owned(), json!(true));

    if config.transparent_proxy.enabled {
        let tproxy = &config.transparent_proxy;
        // Meow's `::` listener binds dual-stack TCP and an IPv4 + V6ONLY UDP
        // pair itself. A second wildcard listener on the same port would clash.
        let listen = if config.general.ipv6 { "::" } else { &tproxy.listen };
        root.insert("listeners".to_owned(), json!([{
            "name": tproxy.name,
            "type": "tproxy",
            "listen": listen,
            "port": tproxy.port,
            "firewall": false,
            "transparent": tproxy.transparent,
            "udp": tproxy.transparent && tproxy.udp
        }]));
        // Official Meow TPROXY gateway recipe: recover domain names from TLS SNI
        // and HTTP Host without overriding the original destination address.
        root.insert("sniffer".to_owned(), json!({
            "enable": true,
            "override-destination": false,
            "sniff": {
                "TLS": { "ports": [443] },
                "HTTP": { "ports": [80] }
            }
        }));
    }

    let compat = &config.network_compat;
    let dns_enabled = config.dns.enabled || compat.dns_tunnel_isolation;
    let mut dns = Map::new();
    dns.insert("enable".to_owned(), json!(dns_enabled));
    if dns_enabled {
        dns.insert("listen".to_owned(), json!(config.dns.listen));
        dns.insert(
            "enhanced-mode".to_owned(),
            json!(config.dns.enhanced_mode.as_str()),
        );
        if config.dns.enhanced_mode == DnsMode::FakeIp {
            dns.insert(
                "fake-ip-range".to_owned(),
                json!(config.dns.fake_ip_range),
            );
        }
        if compat.dns_tunnel_isolation {
            // Meow treats `#fragment` on encrypted DNS URLs as TLS SNI (not a
            // proxy tag), which breaks certificate verification. Proxy routing
            // of DoH must use the `?proxy=<tag>` query parameter instead.
            let tag = url_encode_query_value(&dns_tunnel_target(config));
            let entries: Vec<String> = if config.dns.nameserver.is_empty() {
                vec!["1.1.1.1".to_owned(), "8.8.8.8".to_owned()]
            } else {
                config.dns.nameserver.clone()
            };
            let list: Vec<String> = entries.iter().map(|entry| tunnel_nameserver_entry(entry, &tag)).collect();
            dns.insert("nameserver".to_owned(), json!(list));
            dns.insert("respect-rules".to_owned(), json!(true));
            dns.insert("default-nameserver".to_owned(), json!(["1.1.1.1", "8.8.8.8"]));
            dns.insert("proxy-server-nameserver".to_owned(), json!(["1.1.1.1", "8.8.8.8"]));
        } else {
            dns.insert("nameserver".to_owned(), json!(config.dns.nameserver));
        }
        if config.adblock.enabled {
            // DNS-level filtering inside Meow's port-1053 listener: allow-listed
            // domains (and subdomains) forward to normal upstream DNS, everything
            // in the merged ad-block provider gets a clean NODATA response.
            dns.insert("response-rules".to_owned(), json!([
                { "match": format!("rule-set:{}", crate::adblock::ALLOW_PROVIDER), "action": "forward" },
                { "match": format!("rule-set:{}", crate::adblock::BLOCK_PROVIDER), "action": "nodata" },
            ]));
        }
    }
    root.insert("dns".to_owned(), Value::Object(dns));

    if compat.utls_fingerprint {
        root.insert("global-client-fingerprint".to_owned(), json!(compat.utls_profile));
    }

    // Interface-bound direct leaves get wrapper groups (see below), so skip them here.
    let mut all_proxies: Vec<Value> = config.proxies.iter()
        .filter(|p| !matches!(p, Proxy::Direct(d) if d.interface_name.is_some()))
        .map(proxy_to_value)
        .collect();
    if compat.utls_fingerprint {
        for item in &mut all_proxies {
            if let Some(obj) = item.as_object_mut() {
                let kind = obj.get("type").and_then(Value::as_str).unwrap_or("");
                if matches!(kind, "vless" | "vmess" | "ss") {
                    obj.insert("client-fingerprint".to_owned(), json!(compat.utls_profile));
                }
            }
        }
    }
    root.insert("proxies".to_owned(), Value::Array(all_proxies.clone()));
    if !config.proxy_providers.is_empty() {
        let providers = config.proxy_providers.iter().map(|provider| {
            let health = &provider.health_check;
            (provider.name.clone(), json!({
                "type": "http",
                "url": provider.url,
                "path": provider.path,
                "interval": provider.interval,
                "proxy": provider.proxy,
                "health-check": {
                    "enable": health.enable,
                    "url": health.url,
                    "interval": health.interval,
                    "timeout": health.timeout,
                }
            }))
        }).collect::<Map<_, _>>();
        root.insert("proxy-providers".to_owned(), Value::Object(providers));
    }
    if !config.subscriptions.is_empty() {
        root.insert(
            "subscriptions".to_owned(),
            Value::Array(config.subscriptions.iter().map(subscription_to_value).collect()),
        );
    }
    // Meow 0.33's DirectAdapter hardcodes name() == "DIRECT", so a `direct` leaf
    // cannot be selected in a selector group under its map key. Solution proven on
    // live Meow: bind the leaf's sockets via WrappedProxy `interface-name` scope and
    // expose each region as a hidden 1-member `select` group named after the region
    // (groups have their own unique `name()`), then select those region groups in `VPN`.
    let mut if_leaves: Vec<Value> = Vec::new();
    let mut region_wrappers: Vec<Value> = Vec::new();
    let mut vpn_members: Vec<String> = Vec::new();
    let mut push_region = |name: &str, ifname: &str| {
        if vpn_members.iter().any(|n| n == name) { return; }
        let leaf_name = format!("pw-if-{}", ifname);
        if_leaves.push(json!({
            "name": leaf_name,
            "type": "direct",
            "interface-name": ifname,
        }));
        region_wrappers.push(json!({
            "name": name,
            "type": "select",
            "proxies": [leaf_name],
            "hidden": true,
        }));
        vpn_members.push(name.to_owned());
    };
    for profile in &config.amneziawg {
        push_region(&profile.name, &profile.interface_name());
    }
    for proxy in &config.proxies {
        if let Proxy::Direct(d) = proxy {
            if let Some(ifname) = d.interface_name.as_deref().filter(|s| !s.trim().is_empty()) {
                push_region(&d.name, ifname);
            }
        }
    }
    all_proxies.extend(if_leaves);
    root.insert("proxies".to_owned(), Value::Array(all_proxies));

    let mut normal_groups: Vec<Value> = config.proxy_groups.iter()
        .filter(|g| g.name != VPN_GROUP_NAME)
        .map(group_to_value)
        .collect();
    let existing_vpn_group = config.proxy_groups.iter().find(|g| g.name == VPN_GROUP_NAME);
    let mut groups: Vec<Value> = Vec::new();
    if !vpn_members.is_empty() || existing_vpn_group.is_some() {
        let members = if vpn_members.is_empty() {
            existing_vpn_group.map(|g| g.proxies.clone()).unwrap_or_else(|| vec!["DIRECT".to_owned()])
        } else {
            let mut m = vpn_members.clone();
            m.push("DIRECT".to_owned());
            m
        };
        groups.push(json!({
            "name": VPN_GROUP_NAME,
            "type": "select",
            "proxies": members,
        }));
    }
    groups.append(&mut normal_groups);
    groups.extend(region_wrappers);
    if groups.iter().any(|g| g.get("name").and_then(Value::as_str) == Some(VPN_GROUP_NAME)) {
        groups.push(json!({
            "name": crate::amneziawg::VPN_ROUTE_GROUP,
            "type": "select",
            "proxies": [VPN_GROUP_NAME, "DIRECT", "REJECT"],
            "hidden": true,
        }));
    }
    root.insert("proxy-groups".to_owned(), Value::Array(groups));
    if !config.rule_providers.is_empty() || config.adblock.enabled {
        let mut providers: Map<String, Value> = config.rule_providers.iter().map(|(key, provider)| {
            (key.clone(), json!({
                "type": provider.kind,
                "behavior": provider.behavior.as_str(),
                "format": provider.format.as_str(),
                "url": provider.url,
                "path": provider.path,
                "interval": provider.interval,
            }))
        }).collect();
        if config.adblock.enabled {
            providers.insert(crate::adblock::BLOCK_PROVIDER.to_owned(), json!({
                "type": "file", "behavior": "domain", "format": "mrs", "path": crate::adblock::BLOCK_REL_PATH,
            }));
            providers.insert(crate::adblock::ALLOW_PROVIDER.to_owned(), json!({
                "type": "file", "behavior": "domain", "format": "mrs", "path": crate::adblock::ALLOW_REL_PATH,
            }));
        }
        root.insert("rule-providers".to_owned(), Value::Object(providers));
    }
    root.insert(
        "rules".to_owned(),
        Value::Array(
            config
                .rules
                .iter()
                .map(|rule| json!(rule_to_string(rule)))
                .collect(),
        ),
    );

    Value::Object(root)
}

/// Percent-encode a tag for use inside a URL query parameter value.
fn url_encode_query_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Attach proxy routing tag to a DNS entry (`?proxy=` for DoH URLs, `#PROXY` for plain/DoT).
pub fn tunnel_nameserver_entry(entry: &str, tag_encoded: &str) -> String {
    if entry.starts_with("https://") || entry.starts_with("http://") {
        if entry.contains("proxy=") {
            return entry.to_owned();
        }
        let sep = if entry.contains('?') { '&' } else { '?' };
        format!("{entry}{sep}proxy={tag_encoded}")
    } else if entry.starts_with("tls://") {
        format!("{entry}#{tag_encoded}")
    } else {
        let base = entry.split('#').next().unwrap_or(entry);
        format!("{base}#{tag_encoded}")
    }
}

/// Pick an existing proxy or group to carry tunneled DoH requests via Meow tags.
fn dns_tunnel_target(config: &AppConfig) -> String {
    let usable = |name: &str| !name.is_empty() && !name.contains('#') && !name.contains('\n');
    for preferred in [VPN_GROUP_NAME, "Proxy"] {
        if config.proxy_groups.iter().any(|g| g.name == preferred && usable(&g.name)) {
            return preferred.to_owned();
        }
        if config.amneziawg.iter().any(|p| p.name == preferred && usable(&p.name)) {
            return preferred.to_owned();
        }
    }
    if let Some(group) = config.proxy_groups.iter().find(|g| usable(&g.name)) {
        return group.name.clone();
    }
    if let Some(proxy) = config.proxies.iter().find(|p| !matches!(p, Proxy::Direct(_)) && usable(p.name())) {
        return proxy.name().to_owned();
    }
    if let Some(profile) = config.amneziawg.iter().find(|p| usable(&p.name)) {
        return profile.name.clone();
    }
    "GLOBAL".to_owned()
}

fn proxy_to_value(proxy: &Proxy) -> Value {
    match proxy {
        Proxy::Vless(proxy) => vless_to_value(proxy),
        Proxy::Shadowsocks(proxy) => shadowsocks_to_value(proxy),
        Proxy::Trojan(proxy) => trojan_to_value(proxy),
        Proxy::Vmess(proxy) => vmess_to_value(proxy),
        Proxy::Hysteria2(proxy) => hysteria2_to_value(proxy),
        Proxy::Direct(proxy) => direct_to_value(proxy),
    }
}

fn direct_to_value(proxy: &DirectProxy) -> Value {
    let mut output = Map::new();
    output.insert("name".to_owned(), json!(proxy.name));
    output.insert("type".to_owned(), json!("direct"));
    output.insert("udp".to_owned(), json!(proxy.udp));
    if let Some(iface) = &proxy.interface_name {
        output.insert("interface-name".to_owned(), json!(iface));
    }
    Value::Object(output)
}

fn common_fields(output: &mut Map<String, Value>, name: &str, kind: &str, server: &str, port: u16, udp: bool) {
    output.insert("name".to_owned(), json!(name));
    output.insert("type".to_owned(), json!(kind));
    output.insert("server".to_owned(), json!(server));
    output.insert("port".to_owned(), json!(port));
    output.insert("udp".to_owned(), json!(udp));
}

fn shadowsocks_to_value(proxy: &ShadowsocksProxy) -> Value {
    let mut output = Map::new();
    common_fields(&mut output, &proxy.name, "ss", &proxy.server, proxy.port, proxy.udp);
    output.insert("cipher".to_owned(), json!(proxy.cipher));
    output.insert("password".to_owned(), json!(proxy.password));
    Value::Object(output)
}

fn trojan_to_value(proxy: &TrojanProxy) -> Value {
    let mut output = Map::new();
    common_fields(&mut output, &proxy.name, "trojan", &proxy.server, proxy.port, proxy.udp);
    output.insert("password".to_owned(), json!(proxy.password));
    output.insert("sni".to_owned(), json!(proxy.sni));
    output.insert("skip-cert-verify".to_owned(), json!(proxy.skip_cert_verify));
    output.insert("network".to_owned(), json!(proxy.network.as_str()));
    if let Some(options) = &proxy.ws_opts {
        output.insert("ws-opts".to_owned(), json!(options));
    }
    Value::Object(output)
}

fn vmess_to_value(proxy: &VmessProxy) -> Value {
    let mut output = Map::new();
    common_fields(&mut output, &proxy.name, "vmess", &proxy.server, proxy.port, proxy.udp);
    output.insert("uuid".to_owned(), json!(proxy.uuid));
    output.insert("cipher".to_owned(), json!(proxy.cipher.as_str()));
    output.insert("tls".to_owned(), json!(proxy.tls));
    output.insert("servername".to_owned(), json!(proxy.servername));
    output.insert("skip-cert-verify".to_owned(), json!(proxy.skip_cert_verify));
    output.insert("network".to_owned(), json!(proxy.network.as_str()));
    output.insert("client-fingerprint".to_owned(), json!(proxy.client_fingerprint));
    if let Some(options) = &proxy.ws_opts {
        output.insert("ws-opts".to_owned(), json!(options));
    }
    Value::Object(output)
}

fn hysteria2_to_value(proxy: &Hysteria2Proxy) -> Value {
    let mut output = Map::new();
    common_fields(&mut output, &proxy.name, "hysteria2", &proxy.server, proxy.port, proxy.udp);
    output.insert("password".to_owned(), json!(proxy.password));
    output.insert("sni".to_owned(), json!(proxy.sni));
    output.insert("skip-cert-verify".to_owned(), json!(proxy.skip_cert_verify));
    output.insert("up".to_owned(), json!(proxy.up));
    output.insert("down".to_owned(), json!(proxy.down));
    output.insert("obfs".to_owned(), json!(proxy.obfs.map(|value| value.as_str())));
    output.insert("obfs-password".to_owned(), json!(proxy.obfs_password));
    output.insert("ports".to_owned(), json!(proxy.ports));
    output.insert("hop-interval".to_owned(), json!(proxy.hop_interval));
    output.insert("fast-open".to_owned(), json!(proxy.fast_open));
    Value::Object(output)
}

fn vless_to_value(proxy: &VlessProxy) -> Value {
    let mut output = Map::new();
    output.insert("name".to_owned(), json!(proxy.name));
    output.insert("type".to_owned(), json!("vless"));
    output.insert("server".to_owned(), json!(proxy.server));
    output.insert("port".to_owned(), json!(proxy.port));
    output.insert("uuid".to_owned(), json!(proxy.uuid));
    output.insert("udp".to_owned(), json!(proxy.udp));
    output.insert("network".to_owned(), json!(proxy.network.as_str()));
    match proxy.network {
        VlessNetwork::Tcp => {}
        VlessNetwork::WebSocket => {
            let ws = proxy.ws_opts.clone().unwrap_or_else(|| WebSocketOptions {
                path: "/".to_owned(),
                headers: Default::default(),
            });
            output.insert("ws-opts".to_owned(), json!(ws));
        }
        VlessNetwork::XHttp => {
            let x = proxy.xhttp_opts.clone().unwrap_or_else(default_xhttp_options_value);
            let mut xmap = Map::new();
            xmap.insert("path".to_owned(), json!(x.path));
            xmap.insert("mode".to_owned(), json!(x.mode));
            if let Some(host) = &x.host { xmap.insert("host".to_owned(), json!(host)); }
            if !x.headers.is_empty() { xmap.insert("headers".to_owned(), json!(x.headers)); }
            if let Some(pad) = &x.x_padding_bytes { xmap.insert("x-padding-bytes".to_owned(), json!(pad)); }
            output.insert("xhttp-opts".to_owned(), Value::Object(xmap));
        }
    }
    output.insert(
        "tls".to_owned(),
        json!(proxy.security != VlessSecurity::None),
    );

    if let Some(flow) = proxy.flow {
        output.insert("flow".to_owned(), json!(flow.as_str()));
    }
    if let Some(servername) = &proxy.servername {
        output.insert("servername".to_owned(), json!(servername));
    }
    if let Some(fingerprint) = &proxy.client_fingerprint {
        output.insert("client-fingerprint".to_owned(), json!(fingerprint));
    }
    if let Some(reality) = &proxy.reality {
        output.insert(
            "reality-opts".to_owned(),
            json!({
                "public-key": reality.public_key,
                "short-id": reality.short_id
            }),
        );
    }

    Value::Object(output)
}

fn subscription_to_value(subscription: &Subscription) -> Value {
    let mut output = Map::new();
    output.insert("name".to_owned(), json!(subscription.name));
    output.insert("url".to_owned(), json!(subscription.url));
    output.insert("prepend-rules".to_owned(), json!(subscription.prepend_rules));
    if let Some(interval) = subscription.interval {
        output.insert("interval".to_owned(), json!(interval));
    }
    if let Some(proxy) = &subscription.proxy {
        output.insert("proxy".to_owned(), json!(proxy));
    }
    Value::Object(output)
}

fn group_to_value(group: &ProxyGroup) -> Value {
    let mut output = Map::new();
    output.insert("name".to_owned(), json!(group.name));
    output.insert("type".to_owned(), json!(group.kind.as_str()));
    output.insert("proxies".to_owned(), json!(group.proxies));
    if !group.use_providers.is_empty() {
        output.insert("use".to_owned(), json!(group.use_providers));
    }
    if let Some(url) = &group.url {
        output.insert("url".to_owned(), json!(url));
    }
    if let Some(interval) = group.interval {
        output.insert("interval".to_owned(), json!(interval));
    }
    if let Some(tolerance) = group.tolerance {
        output.insert("tolerance".to_owned(), json!(tolerance));
    }
    Value::Object(output)
}

fn default_xhttp_options_value() -> XHttpOptions {
    XHttpOptions {
        path: "/".to_owned(),
        host: None,
        mode: "stream-one".to_owned(),
        headers: Default::default(),
        x_padding_bytes: None,
    }
}

fn rule_to_string(rule: &Rule) -> String {
    if rule.kind == RuleKind::Match {
        return format!("MATCH,{}", rule.target);
    }

    let target = if rule.list_id.is_some() && rule.target == VPN_GROUP_NAME {
        crate::amneziawg::VPN_ROUTE_GROUP
    } else {
        rule.target.as_str()
    };
    let mut output = format!(
        "{},{},{}",
        rule.kind.as_str(),
        rule.value.as_deref().unwrap_or_default(),
        target
    );
    if rule.no_resolve {
        output.push_str(",no-resolve");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adblock_enabled_adds_local_file_providers_and_dns_response_rules() {
        let mut config = AppConfig::example();
        assert!(config.dns.enabled, "example config uses built-in DNS");
        let off_doc: Value = serde_json::from_str(&MeowBackend.render(&config).unwrap()).unwrap();
        assert!(off_doc["dns"].get("response-rules").is_none());
        assert!(off_doc["rule-providers"].as_object().map(|m| !m.contains_key(crate::adblock::BLOCK_PROVIDER)).unwrap_or(true));

        config.adblock.enabled = true;
        config.adblock.extra_lists = vec!["doh".to_owned()];
        let doc: Value = serde_json::from_str(&MeowBackend.render(&config).unwrap()).unwrap();
        let rr = doc["dns"]["response-rules"].as_array().expect("response-rules array");
        assert_eq!(rr.len(), 2);
        assert_eq!(rr[0]["action"], "forward", "allow provider must forward before block rule");
        assert_eq!(rr[1]["action"], "nodata");
        assert_eq!(doc["rule-providers"][crate::adblock::BLOCK_PROVIDER]["type"], "file");
        assert_eq!(doc["rule-providers"][crate::adblock::BLOCK_PROVIDER]["format"], "mrs");
        assert_eq!(doc["rule-providers"][crate::adblock::ALLOW_PROVIDER]["path"], crate::adblock::ALLOW_REL_PATH);
        // Final MATCH rule untouched by adblock DNS rules.
        let rules = doc["rules"].as_array().unwrap();
        assert!(rules.last().unwrap().as_str().unwrap().starts_with("MATCH,"));
    }

    #[test]
    fn adblock_requires_dns_enabled_in_validation() {
        let mut config = AppConfig::example();
        config.dns.enabled = false;
        config.adblock.enabled = true;
        assert!(MeowBackend.render(&config).is_err());
    }

    #[test]
    fn example_renders_expected_meow_shape() {
        let yaml = MeowBackend.render(&AppConfig::example()).unwrap();
        let document: serde_json::Value = serde_json::from_str(&yaml).unwrap();

        assert_eq!(document["mode"], "rule");
        assert_eq!(document["strict"], true);
        assert_eq!(document["routing-mark"], 9527);
        assert_eq!(document["listeners"][0]["firewall"], false);
        assert_eq!(document["listeners"][0]["udp"], true);
        assert_eq!(document["proxies"][0]["type"], "vless");
        assert_eq!(document["proxies"][0]["tls"], true);
        assert_eq!(
            document["proxies"][0]["reality-opts"]["short-id"],
            "0123456789abcdef"
        );
        assert_eq!(document["rules"].as_array().unwrap().last().unwrap(), "MATCH,Proxy");
    }

    #[test]
    fn rendering_is_deterministic() {
        let config = AppConfig::example();
        let first = MeowBackend.render(&config).unwrap();
        let second = MeowBackend.render(&config).unwrap();
        assert_eq!(first, second);
    }

    #[test]
    fn disabled_tproxy_omits_listener() {
        let mut config = AppConfig::example();
        config.transparent_proxy.enabled = false;
        let yaml = MeowBackend.render(&config).unwrap();
        let document: serde_json::Value = serde_json::from_str(&yaml).unwrap();
        assert!(document.get("listeners").is_none());
    }

    #[test]
    fn network_compat_renders_dns_isolation_and_utls_without_touching_stored_proxies() {
        let mut config = AppConfig::example();
        config.proxies.push(Proxy::Trojan(TrojanProxy {
            name: "tj".to_owned(),
            server: "tj.example.com".to_owned(),
            port: 443,
            password: "pw".to_owned(),
            sni: None,
            skip_cert_verify: false,
            udp: true,
            network: crate::config::TcpWsNetwork::Tcp,
            ws_opts: None,
        }));
        config.proxy_groups[0].proxies.push("tj".to_owned());
        let baseline = MeowBackend.render(&config).unwrap();

        config.network_compat.dns_tunnel_isolation = true;
        config.network_compat.utls_fingerprint = true;
        config.network_compat.utls_profile = "random".to_owned();
        let rendered = MeowBackend.render(&config).unwrap();
        let doc: Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(doc["dns"]["respect-rules"], true);
        assert_eq!(doc["dns"]["default-nameserver"][0], "1.1.1.1");
        assert_eq!(doc["dns"]["proxy-server-nameserver"][1], "8.8.8.8");
        assert_eq!(doc["dns"]["nameserver"], json!([format!("1.1.1.1#{}", dns_tunnel_target(&config)), format!("8.8.8.8#{}", dns_tunnel_target(&config))]));
        assert_eq!(doc["global-client-fingerprint"], "random");
        assert_eq!(doc["proxies"][0]["client-fingerprint"], "random");
        assert!(doc["proxies"][1].get("client-fingerprint").is_none(), "trojan rejects client-fingerprint key in meow");

        // Disabling restores per-proxy stored fingerprints and plain DNS.
        config.network_compat.dns_tunnel_isolation = false;
        config.network_compat.utls_fingerprint = false;
        assert_eq!(MeowBackend.render(&config).unwrap(), baseline);
    }

    #[test]
    fn tproxy_enables_sniffer_and_doh_proxy_tag_is_url_encoded() {
        let mut config = AppConfig::example();
        config.transparent_proxy.enabled = true;
        config.network_compat.dns_tunnel_isolation = true;
        assert_eq!(url_encode_query_value("My Tag+1/2"), "My%20Tag%2B1%2F2");
        let rendered = MeowBackend.render(&config).unwrap();
        let doc: Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(doc["sniffer"]["enable"], true);
        assert_eq!(doc["sniffer"]["override-destination"], false);
        assert_eq!(doc["sniffer"]["sniff"]["TLS"]["ports"][0], 443);
        let tag = dns_tunnel_target(&config);
        // Default user list is plain IPs 1.1.1.1 / 8.8.8.8 -> rendered with #TAG proxy routing.
        assert_eq!(doc["dns"]["nameserver"], json!([format!("1.1.1.1#{tag}"), format!("8.8.8.8#{tag}")]));
        // DoH URLs in user priority list get ?proxy=<tag> in the user's order.
        config.dns.nameserver = vec!["https://dns.example/dns-query".into(), "https://1.1.1.1/dns-query".into()];
        let rendered2 = MeowBackend.render(&config).unwrap();
        let doc2: Value = serde_json::from_str(&rendered2).unwrap();
        let expected_suffix = format!("?proxy={}", url_encode_query_value(&tag));
        let ns2 = doc2["dns"]["nameserver"].as_array().unwrap();
        assert_eq!(ns2[0].as_str().unwrap(), format!("https://dns.example/dns-query{expected_suffix}"));
        assert_eq!(ns2[1].as_str().unwrap(), format!("https://1.1.1.1/dns-query{expected_suffix}"));
    }

    #[test]
    fn amneziawg_renders_interface_leafs_and_selectable_wrapper_groups() {
        let mut config = AppConfig::example();
        config.amneziawg.push(crate::amneziawg::parse_amneziawg_conf(
            "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.9.0.2/32\n[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = 37.235.244.224:1855\n",
            Some("NL"),
        ).unwrap());
        crate::amneziawg::ensure_vpn_group(&mut config);
        let rendered = MeowBackend.render(&config).unwrap();
        let doc: Value = serde_json::from_str(&rendered).unwrap();
        let groups = doc["proxy-groups"].as_array().unwrap();
        let vpn = groups.iter().find(|g| g["name"] == "VPN").unwrap();
        let vpn_proxies: Vec<&str> = vpn["proxies"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        assert_eq!(vpn_proxies, vec!["NL", "DIRECT"]);
        assert_eq!(groups[0]["name"], "VPN", "VPN selector group should come first");
        let wrapper = groups.iter().find(|g| g["name"] == "NL").unwrap();
        assert_eq!(wrapper["hidden"], true);
        let leaf_name = wrapper["proxies"][0].as_str().unwrap().to_owned();
        let proxies = doc["proxies"].as_array().unwrap();
        assert!(!proxies.iter().any(|p| p["name"] == "NL"), "raw direct leaf must not claim region key name");
        assert!(proxies.iter().any(|p| p["name"] == leaf_name && p["type"] == "direct" && p["interface-name"] == wrapper["name"].as_str().map(|n| crate::amneziawg::AmneziaWgProfile { name: n.to_owned(), ..config.amneziawg[0].clone() }.interface_name()).unwrap()));
    }

    #[test]
    fn invalid_mtu_utls_profile_and_tls_fragment_are_rejected() {
        let mut config = AppConfig::example();
        assert!(!config.general.fix_mtu && config.general.mtu == 1280);
        assert_eq!(config.general.mtu_ceiling(), None);
        config.general.fix_mtu = true;
        assert_eq!(config.general.mtu_ceiling(), Some(1280));
        for bad in [0, 575, 1501] {
            config.general.mtu = bad;
            assert!(validate(&config).is_err(), "MTU {bad} must fail");
        }
        config.general.mtu = 1500;
        assert!(validate(&config).is_ok());
        config.general.mtu = 576;
        assert!(validate(&config).is_ok());

        config.network_compat.utls_profile = "randomized".to_owned();
        assert!(validate(&config).is_err(), "meow expects 'random', not 'randomized'");
        config.network_compat.utls_profile = "chrome".to_owned();
        config.network_compat.tls_fragment = true;
        assert!(validate(&config).is_err(), "meow 0.33.3 has no TLS fragment support");

        config.network_compat.tls_fragment = false;
        config.network_compat.dns_tunnel_isolation = true;
        config.dns.enabled = false;
        assert!(validate(&config).is_err(), "dns isolation requires enabled DNS");
    }
}
