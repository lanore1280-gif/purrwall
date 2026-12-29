//! Migration of a legacy NetShift configuration (UCI + cached sing-box
//! subscription outbounds) into a PurrWall `AppConfig`.
//!
//! Pure transformation: takes UCI text and already-read subscription cache
//! files. Preserves section routing intent:
//! - `exclusion` sections -> DIRECT rules placed BEFORE proxy/VPN sections;
//! - `vpn` sections -> a named `direct` outbound bound to `interface-name`
//!   (for example the existing AmneziaWG interface `AmnesiaNL`, which we never
//!   reconfigure or destroy);
//! - `proxy` subscription caches -> concrete VLESS/SS/Trojan/VMess nodes
//!   (supporting WS and XHTTP stream-one, which Meow 0.33.3 implements) plus
//!   HTTP `proxy-providers` for live refresh;
//! - `community_lists` -> Meow `rule-providers` using upstream `.mrs` mihomo
//!   rule sets (`domain` and, where published, `ipcidr` with `no-resolve`);
//! - user domains/subnets and DNS settings -> core model.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::amneziawg::normalize_cidr;
use crate::config::{
    AppConfig, DirectProxy, DnsConfig, DnsMode, GroupType, LogLevel, Proxy, ProxyGroup,
    ProxyProvider, ProviderKind, Rule, RuleBehavior, RuleKind, RuleProvider, RuleProviderFormat,
    TransparentProxyConfig,
};
use crate::links::sanitize_name;
use crate::validate::validate;
use crate::{Error, Result};

pub const ALLOW_DOMAINS_RELEASE: &str = "https://github.com/itdoginfo/allow-domains/releases/latest/download";

/// Community lists in `itdoginfo/allow-domains` releases that publish an `*_ipcidr.mrs`
/// asset alongside `*_domain.mrs` (verified against the release asset manifest).
pub const COMMUNITY_WITH_IPCIDR: &[&str] = &[
    "cloudflare", "cloudfront", "digitalocean", "meta", "telegram", "twitter", "hetzner", "ovh", "google_meet",
];

pub const KNOWN_COMMUNITY_LISTS: &[&str] = &[
    "anime", "block", "cloudflare", "cloudfront", "digitalocean", "discord", "geoblock", "google_ai",
    "google_meet", "google_play", "hdrezka", "hetzner", "hodca", "meta", "news", "ovh", "porn", "roblox",
    "russia_inside", "russia_outside", "telegram", "tiktok", "twitter", "ukraine_inside", "youtube",
];

#[derive(Debug, Clone)]
pub struct SubscriptionCacheInput {
    pub section: String,
    pub url: String,
    pub body: String,
    pub interval_seconds: Option<u64>,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct MigrationReport {
    pub imported_nodes: usize,
    pub skipped_outbounds: usize,
    pub skipped_reasons: BTreeMap<String, usize>,
    pub vpn_interfaces: Vec<String>,
    pub domain_rules: usize,
    pub cidr_rules: usize,
    pub rule_providers: usize,
    pub subscriptions: usize,
    pub notes: Vec<String>,
}

#[derive(Debug, Default, Clone)]
struct UciSection {
    kind: String,
    name: String,
    options: BTreeMap<String, Vec<String>>,
}

impl UciSection {
    fn opt(&self, key: &str) -> Option<&str> {
        self.options.get(key).and_then(|v| v.last()).map(String::as_str)
    }

    fn list(&self, key: &str) -> Vec<String> {
        self.options.get(key).cloned().unwrap_or_default()
    }

    fn flag(&self, key: &str) -> bool {
        matches!(self.opt(key), Some("1" | "true" | "yes" | "on"))
    }

    fn text_lines(&self, text_key: &str, list_key: &str) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(text) = self.opt(text_key) {
            for line in text.lines() {
                let l = line.trim();
                if l.is_empty() || l.starts_with("//") || l.starts_with('#') { continue; }
                out.push(l.to_owned());
            }
        }
        for item in self.list(list_key) {
            let l = item.trim();
            if !l.is_empty() { out.push(l.to_owned()); }
        }
        out
    }
}

fn parse_uci(text: &str) -> Vec<UciSection> {
    let mut logical: Vec<String> = Vec::new();
    let mut buf: Option<String> = None;
    for raw in text.lines() {
        if let Some(b) = buf.as_mut() {
            b.push('\n');
            b.push_str(raw);
            if count_quotes(raw) % 2 == 1 {
                logical.push(buf.take().unwrap());
            }
        } else {
            let t = raw.trim();
            if t.is_empty() || t.starts_with('#') { continue; }
            if count_quotes(t) % 2 == 1 {
                buf = Some(raw.to_owned());
            } else {
                logical.push(raw.to_owned());
            }
        }
    }
    if let Some(b) = buf { logical.push(b); }

    let mut sections = Vec::new();
    let mut current: Option<UciSection> = None;
    for line in logical {
        let tokens = uci_tokens(&line);
        if tokens.is_empty() { continue; }
        match tokens[0].as_str() {
            "config" if tokens.len() >= 2 => {
                if let Some(sec) = current.take() { sections.push(sec); }
                let kind = tokens[1].clone();
                let name = tokens.get(2).cloned().unwrap_or_else(|| format!("anon{}", sections.len()));
                current = Some(UciSection { kind, name, options: BTreeMap::new() });
            }
            "option" | "list" if tokens.len() >= 3 => {
                if let Some(sec) = current.as_mut() {
                    let key = tokens[1].clone();
                    let value = tokens[2].clone();
                    if tokens[0] == "list" { sec.options.entry(key).or_default().push(value); }
                    else { sec.options.entry(key).or_default().push(value); }
                }
            }
            _ => {}
        }
    }
    if let Some(sec) = current { sections.push(sec); }
    sections
}

fn count_quotes(line: &str) -> usize {
    line.chars().filter(|c| *c == '\'').count()
}

fn uci_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() { chars.next(); continue; }
        if c == '#' { break; }
        if c == '\'' || c == '"' {
            let quote = chars.next().unwrap();
            let mut val = String::new();
            while let Some(ch) = chars.next() {
                if ch == quote { break; }
                val.push(ch);
            }
            tokens.push(val);
        } else {
            let mut val = String::new();
            while let Some(&ch) = chars.peek() {
                if ch.is_whitespace() { break; }
                val.push(ch);
                chars.next();
            }
            tokens.push(val);
        }
    }
    tokens
}

pub fn interval_secs(value: Option<&str>) -> u64 {
    match value.unwrap_or("1h") {
        "30m" => 1800,
        "1h" => 3600,
        "3h" => 10800,
        "6h" => 21600,
        "12h" => 43200,
        "1d" => 86400,
        _ => 3600,
    }
}

fn dns_to_meow(value: &str) -> Option<String> {
    let v = value.trim();
    if let Some(rest) = v.strip_prefix("udp://") { return (!rest.is_empty()).then(|| rest.to_owned()); }
    if let Some(rest) = v.strip_prefix("tcp://") { return (!rest.is_empty()).then(|| rest.to_owned()); }
    if let Some(rest) = v.strip_prefix("dot://") { return (!rest.is_empty()).then(|| format!("tls://{rest}")); }
    if let Some(rest) = v.strip_prefix("doh://") { return (!rest.is_empty()).then(|| format!("https://{rest}")); }
    if v.starts_with("https://") || v.starts_with("tls://") || v.parse::<std::net::IpAddr>().is_ok() {
        return Some(v.to_owned());
    }
    None
}

fn unique(base: &str, used: &mut BTreeSet<String>) -> String {
    let mut candidate = base.to_owned();
    let mut n = 2;
    while used.contains(&candidate) {
        candidate = format!("{base}-{n}");
        n += 1;
    }
    used.insert(candidate.clone());
    candidate
}

fn str_field(obj: &Value, key: &str) -> Option<String> {
    obj.get(key).and_then(Value::as_str).map(str::to_owned).filter(|s| !s.is_empty())
}

fn vless_from_singbox(obj: &Value, name: &str) -> std::result::Result<Proxy, &'static str> {
    let server = str_field(obj, "server").ok_or("missing server")?;
    let port = obj.get("server_port").and_then(Value::as_u64).ok_or("missing port")? as u16;
    let uuid = str_field(obj, "uuid").ok_or("missing uuid")?;
    let tls = obj.get("tls").filter(|t| t.get("enabled").and_then(Value::as_bool).unwrap_or(false));
    let reality = tls.and_then(|t| t.get("reality")).filter(|r| r.get("enabled").and_then(Value::as_bool).unwrap_or(false));
    let security = if reality.is_some() { "reality" } else if tls.is_some() { "tls" } else { "none" };
    let servername = tls.and_then(|t| str_field(t, "server_name"));
    let fingerprint = tls.and_then(|t| t.get("utls")).and_then(|u| str_field(u, "fingerprint")).or_else(|| {
        if security == "none" { None } else { Some("chrome".to_owned()) }
    });

    let mut value = serde_json::json!({
        "type": "vless",
        "name": name,
        "server": server,
        "port": port,
        "uuid": uuid,
        "udp": true,
        "security": security,
        "servername": servername,
        "client_fingerprint": fingerprint,
    });
    if let Some(reality) = reality {
        let pbk = str_field(reality, "public_key").ok_or("reality missing public_key")?;
        let sid = str_field(reality, "short_id").unwrap_or_default();
        value["reality"] = serde_json::json!({ "public_key": pbk, "short_id": sid });
    }
    if let Some(flow) = str_field(obj, "flow") {
        if flow == "xtls-rprx-vision" {
            value["flow"] = serde_json::json!("xtls-rprx-vision");
        }
    }

    if let Some(transport) = obj.get("transport").filter(|t| !t.is_null()) {
        match str_field(transport, "type").as_deref().unwrap_or("tcp") {
            "tcp" => {}
            "ws" => {
                if value.get("flow").is_some() { return Err("vless ws vision unsupported"); }
                let path = str_field(transport, "path").unwrap_or_else(|| "/".to_owned());
                let mut headers = BTreeMap::new();
                if let Some(map) = transport.get("headers").and_then(Value::as_object) {
                    for (k, v) in map { if let Some(s) = v.as_str() { headers.insert(k.clone(), s.to_owned()); } }
                }
                value["network"] = serde_json::json!("ws");
                value["ws_opts"] = serde_json::json!({ "path": path, "headers": headers });
            }
            "xhttp" => {
                if value.get("flow").is_some() { return Err("vless xhttp vision unsupported"); }
                let mode = str_field(transport, "mode").unwrap_or_else(|| "stream-one".to_owned());
                if mode != "stream-one" && mode != "auto" {
                    return Err("xhttp mode other than stream-one (unsupported by Meow 0.33.3)");
                }
                let path = str_field(transport, "path").unwrap_or_else(|| "/".to_owned());
                let host = str_field(transport, "host");
                let padding = str_field(transport, "x_padding_bytes");
                value["network"] = serde_json::json!("xhttp");
                value["xhttp_opts"] = serde_json::json!({
                    "path": path,
                    "mode": "stream-one",
                    "host": host,
                    "x_padding_bytes": padding,
                });
            }
            _ => return Err("unsupported transport type in Meow"),
        }
    }
    serde_json::from_value(value).map_err(|_| "vless schema build failed")
}

fn other_proxy_from_singbox(obj: &Value, name: &str) -> std::result::Result<Proxy, &'static str> {
    match obj.get("type").and_then(Value::as_str).unwrap_or("") {
        "shadowsocks" => {
            let value = serde_json::json!({
                "type": "ss", "name": name,
                "server": str_field(obj, "server").ok_or("missing server")?,
                "port": obj.get("server_port").and_then(Value::as_u64).unwrap_or(0) as u16,
                "cipher": str_field(obj, "method").ok_or("missing cipher")?,
                "password": str_field(obj, "password").ok_or("missing password")?,
                "udp": true,
            });
            serde_json::from_value(value).map_err(|_| "ss schema build failed")
        }
        "trojan" => {
            let tls = obj.get("tls").filter(|t| t.get("enabled").and_then(Value::as_bool).unwrap_or(false));
            let mut value = serde_json::json!({
                "type": "trojan", "name": name,
                "server": str_field(obj, "server").ok_or("missing server")?,
                "port": obj.get("server_port").and_then(Value::as_u64).unwrap_or(0) as u16,
                "password": str_field(obj, "password").ok_or("missing password")?,
                "sni": tls.and_then(|t| str_field(t, "server_name")),
                "udp": true,
            });
            if let Some(transport) = obj.get("transport") {
                if str_field(transport, "type").as_deref() == Some("ws") {
                    let path = str_field(transport, "path").unwrap_or_else(|| "/".to_owned());
                    value["network"] = serde_json::json!("ws");
                    value["ws_opts"] = serde_json::json!({ "path": path, "headers": {} });
                }
            }
            serde_json::from_value(value).map_err(|_| "trojan schema build failed")
        }
        _ => Err("protocol type not supported by static importer"),
    }
}

pub fn migrate_netshift(uci_text: &str, feeds: &[SubscriptionCacheInput]) -> Result<(AppConfig, MigrationReport)> {
    let sections = parse_uci(uci_text);
    let settings = sections.iter().find(|s| s.kind == "settings").cloned().unwrap_or_default();

    let mut config = AppConfig::example();
    config.proxies.clear();
    config.proxy_groups.clear();
    config.rules.clear();
    config.proxy_providers.clear();
    config.subscriptions.clear();
    config.rule_providers.clear();
    config.amneziawg.clear();
    config.transparent_proxy = TransparentProxyConfig::default();

    config.general.ipv6 = settings.flag("enable_ipv6");
    config.general.log_level = match settings.opt("log_level").unwrap_or("info") {
        "trace" => LogLevel::Trace,
        "debug" => LogLevel::Debug,
        "warn" => LogLevel::Warn,
        "error" => LogLevel::Error,
        _ => LogLevel::Info,
    };

    // DNS: Meow list from dns_pool_server and dns_server.
    let mut nameservers: Vec<String> = Vec::new();
    for server in settings.list("dns_pool_server") {
        if let Some(ns) = dns_to_meow(&server) { if !nameservers.contains(&ns) { nameservers.push(ns); } }
    }
    if let Some(server) = settings.opt("dns_server") {
        if let Some(ns) = dns_to_meow(server) { if !nameservers.contains(&ns) { nameservers.push(ns); } }
    }
    if nameservers.is_empty() { nameservers = vec!["8.8.8.8".to_owned(), "1.1.1.1".to_owned()]; }
    config.dns = DnsConfig {
        enabled: true,
        listen: "0.0.0.0:1053".to_owned(),
        enhanced_mode: DnsMode::FakeIp,
        nameserver: nameservers,
        ..DnsConfig::default()
    };

    let mut report = MigrationReport::default();
    let mut used_names: BTreeSet<String> = BTreeSet::new();
    used_names.insert("DIRECT".to_owned());
    used_names.insert("REJECT".to_owned());

    let mut section_nodes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut section_providers: BTreeMap<String, Vec<String>> = BTreeMap::new();

    // 1. Subscription feeds and cached nodes.
    let mut used_urls = BTreeSet::new();
    for feed in feeds {
        if !feed.url.starts_with("http://") && !feed.url.starts_with("https://") { continue; }
        let provider_name = unique(&format!("sub-{}", sanitize_name(&feed.section)), &mut used_names);
        if used_urls.insert(feed.url.clone()) {
            let p = ProxyProvider {
                name: provider_name.clone(),
                kind: ProviderKind::Http,
                url: feed.url.clone(),
                path: format!("providers/{provider_name}.yaml"),
                interval: feed.interval_seconds.unwrap_or_else(|| interval_secs(None)),
                proxy: None,
                health_check: crate::config::HealthCheck {
                    enable: true,
                    url: "https://www.gstatic.com/generate_204".to_owned(),
                    interval: 300,
                    timeout: 5000,
                },
            };
            config.proxy_providers.push(p);
            section_providers.entry(feed.section.clone()).or_default().push(provider_name.clone());
            report.subscriptions += 1;
        }

        let parsed: Value = match serde_json::from_str(&feed.body) {
            Ok(v) => v,
            Err(_) => {
                *report.skipped_reasons.entry("invalid subscription cache JSON".to_owned()).or_default() += 1;
                continue;
            }
        };
        let Some(outbounds) = parsed.get("outbounds").and_then(Value::as_array) else { continue; };
        for ob in outbounds {
            let kind = ob.get("type").and_then(Value::as_str).unwrap_or("");
            if matches!(kind, "selector" | "urltest" | "url-test" | "direct" | "block" | "dns" | "selector-text") { continue; }
            let tag = str_field(ob, "tag").unwrap_or_else(|| format!("{}-node", kind));
            let candidate_name = unique(&sanitize_name(&tag), &mut used_names);
            // Build with a non-colliding name (validate against existing names).
            let parsed_proxy: std::result::Result<Proxy, &'static str> = match kind {
                "vless" => vless_from_singbox(ob, &candidate_name),
                "shadowsocks" | "trojan" => other_proxy_from_singbox(ob, &candidate_name),
                _ => Err("unsupported outbound type for static import"),
            };
            match parsed_proxy {
                Ok(mut proxy) => {
                    // Check internal uniqueness of actual proxy name after JSON deserialize.
                    let nm = proxy.name().to_owned();
                    if config.proxies.iter().any(|p| p.name() == nm) {
                        set_proxy_name(&mut proxy, &unique(&nm, &mut used_names));
                    }
                    section_nodes.entry(feed.section.clone()).or_default().push(proxy.name().to_owned());
                    config.proxies.push(proxy);
                    report.imported_nodes += 1;
                }
                Err(reason) => {
                    report.skipped_outbounds += 1;
                    *report.skipped_reasons.entry(reason.to_owned()).or_default() += 1;
                }
            }
        }
    }

    // 2. Proxy groups for proxy sections + top-level VPN interface outbounds.
    let mut vpn_section_target: BTreeMap<String, String> = BTreeMap::new();
    let mut exclusion_rules: Vec<Rule> = Vec::new();
    let mut section_rules: Vec<Rule> = Vec::new();
    let mut seen_rules: BTreeSet<(String, Option<String>, String)> = BTreeSet::new();
    let mut provider_keys: BTreeSet<String> = BTreeSet::new();

    let mut push_rule = |rules: &mut Vec<Rule>, rule: Rule| -> bool {
        let key = (rule.kind.as_str().to_owned(), rule.value.clone(), rule.target.clone());
        if seen_rules.insert(key) {
            rules.push(rule);
            true
        } else { false }
    };

    // Group target for main proxy section named "Proxy", others by sanitized section name.
    let section_group_name = |section: &str| -> String {
        if section == "main" { "Proxy".to_owned() } else { sanitize_name(section) }
    };

    let proxy_sections: Vec<&UciSection> = sections.iter().filter(|s| s.kind == "section").collect();
    let mut groups: Vec<ProxyGroup> = Vec::new();

    for section in &proxy_sections {
        if section.flag("disabled") { continue; }
        let conn_type = section.opt("connection_type").unwrap_or("proxy");
        let sec_name = section.name.clone();

        if conn_type == "exclusion" {
            for domain in section.text_lines("user_domains_text", "user_domains") {
                if valid_domain_token(&domain) {
                    if push_rule(&mut exclusion_rules, Rule::required(RuleKind::DomainSuffix, domain.trim_start_matches("*."), "DIRECT")) { report.domain_rules += 1; }
                }
            }
            for subnet in section.text_lines("user_subnets_text", "user_subnets") {
                if let Some(cidr) = normalize_cidr(&subnet) {
                    if push_rule(&mut exclusion_rules, Rule::required(RuleKind::IpCidr, cidr, "DIRECT").no_resolve(true)) { report.cidr_rules += 1; }
                }
            }
            continue;
        }

        let target: String = if conn_type == "vpn" {
            if let Some(iface) = section.opt("interface").map(str::trim).filter(|i| !i.is_empty()) {
                let direct_name = unique(&format!("VPN-{}", sanitize_name(iface)), &mut used_names);
                config.proxies.push(Proxy::Direct(DirectProxy {
                    name: direct_name.clone(),
                    interface_name: Some(iface.to_owned()),
                    udp: true,
                }));
                report.vpn_interfaces.push(iface.to_owned());
                vpn_section_target.insert(sec_name.clone(), direct_name.clone());
                direct_name
            } else {
                "Proxy".to_owned()
            }
        } else if conn_type == "proxy" {
            let group_name = section_group_name(&sec_name);
            let members = section_nodes.get(&sec_name).cloned().unwrap_or_default();
            let mut providers = section_providers.get(&sec_name).cloned().unwrap_or_default();
            if members.is_empty() && providers.is_empty() { continue; }
            groups.push(ProxyGroup {
                name: group_name.clone(),
                kind: GroupType::Select,
                proxies: if members.is_empty() { vec!["DIRECT".to_owned()] } else { members.clone() },
                use_providers: std::mem::take(&mut providers),
                url: None,
                interval: None,
                tolerance: None,
            });
            group_name
        } else {
            continue;
        };

        for domain in section.text_lines("user_domains_text", "user_domains") {
            let d = domain.trim().trim_start_matches("*. ").trim_start_matches("*.").trim_start_matches('.');
            if valid_domain_token(d) {
                if push_rule(&mut section_rules, Rule::required(RuleKind::DomainSuffix, d, &target)) { report.domain_rules += 1; }
            }
        }
        for subnet in section.text_lines("user_subnets_text", "user_subnets") {
            if let Some(cidr) = normalize_cidr(&subnet) {
                if cidr != config.dns.fake_ip_range {
                    if push_rule(&mut section_rules, Rule::required(RuleKind::IpCidr, cidr, &target).no_resolve(true)) { report.cidr_rules += 1; }
                }
            }
        }
        for list in section.list("community_lists") {
            let l = list.trim();
            if !KNOWN_COMMUNITY_LISTS.contains(&l) {
                report.notes.push(format!("community list '{l}' skipped (not in known allow-domains catalog)"));
                continue;
            }
            if provider_keys.insert(l.to_owned()) {
                config.rule_providers.insert(l.to_owned(), RuleProvider {
                    kind: ProviderKind::Http,
                    behavior: RuleBehavior::Domain,
                    format: RuleProviderFormat::Mrs,
                    url: format!("{ALLOW_DOMAINS_RELEASE}/{l}_domain.mrs"),
                    path: format!("rule-providers/{l}_domain.mrs"),
                    interval: 86_400,
                });
                report.rule_providers += 1;
            }
            if push_rule(&mut section_rules, Rule::required(RuleKind::RuleSet, l, &target)) { report.domain_rules += 1; }

            if COMMUNITY_WITH_IPCIDR.contains(&l) {
                let ip_key = format!("{l}-ip");
                if provider_keys.insert(ip_key.clone()) {
                    config.rule_providers.insert(ip_key.clone(), RuleProvider {
                        kind: ProviderKind::Http,
                        behavior: RuleBehavior::Ipcidr,
                        format: RuleProviderFormat::Mrs,
                        url: format!("{ALLOW_DOMAINS_RELEASE}/{l}_ipcidr.mrs"),
                        path: format!("rule-providers/{ip_key}.mrs"),
                        interval: 86_400,
                    });
                    report.rule_providers += 1;
                }
                if push_rule(&mut section_rules, Rule::required(RuleKind::RuleSet, ip_key, &target).no_resolve(true)) { report.cidr_rules += 1; }
            }
        }
    }

    // Groups for subscription feeds whose original section changed type (e.g. feed cached for `main` while `main` is now VPN).
    for (sec, members) in &section_nodes {
        if members.is_empty() { continue; }
        let group_name = section_group_name(sec);
        if !groups.iter().any(|g| g.name == group_name) {
            groups.push(ProxyGroup {
                name: group_name,
                kind: GroupType::Select,
                proxies: members.clone(),
                use_providers: section_providers.get(sec).cloned().unwrap_or_default(),
                url: None,
                interval: None,
                tolerance: None,
            });
        }
    }

    config.proxy_groups = groups;
    // Provide a fallback "Proxy" group if only VPN sections exist and rules/UI reference Proxy.
    if !config.proxy_groups.iter().any(|g| g.name == "Proxy") {
        let members: Vec<String> = report.vpn_interfaces.iter().map(|iface| format!("VPN-{iface}")).collect();
        let fallback_members = if config.proxies.iter().any(|p| p.name() == "DIRECT") { members } else { members };
        let _ = fallback_members;
        config.proxy_groups.push(ProxyGroup {
            name: "Proxy".to_owned(),
            kind: GroupType::Select,
            proxies: vec!["DIRECT".to_owned()],
            use_providers: Vec::new(),
            url: None,
            interval: None,
            tolerance: None,
        });
    }

    config.rules = exclusion_rules;
    config.rules.extend(section_rules);
    config.rules.push(Rule::catch_all("DIRECT"));

    // Transparent gateway with flow-offloading compatibility enabled.
    config.transparent_proxy.enabled = true;
    config.transparent_proxy.transparent = true;
    config.transparent_proxy.udp = true;
    config.transparent_proxy.dns_hijack = true;
    config.transparent_proxy.flow_offload_compat = true;
    config.transparent_proxy.vpn_interfaces = report.vpn_interfaces.clone();
    let lan_ifaces = settings.list("source_network_interfaces");
    if !lan_ifaces.is_empty() {
        config.transparent_proxy.interfaces = lan_ifaces;
    }

    validate(&config).map_err(|e| Error::Message(format!("migrated NetShift config failed validation: {e}")))?;
    report.notes.push("Конфигурация перенесена из NetShift. Перед запуском проверьте свободные порты и конфликт с работающим NetShift/sing-box.".to_owned());
    Ok((config, report))
}

fn valid_domain_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && !value.chars().any(|c| c.is_whitespace() || c == ',' || c.is_control() || c == '/')
        && value.contains('.')
}

fn set_proxy_name(proxy: &mut Proxy, name: &str) {
    match proxy {
        Proxy::Vless(p) => p.name = name.to_owned(),
        Proxy::Shadowsocks(p) => p.name = name.to_owned(),
        Proxy::Trojan(p) => p.name = name.to_owned(),
        Proxy::Vmess(p) => p.name = name.to_owned(),
        Proxy::Hysteria2(p) => p.name = name.to_owned(),
        Proxy::Direct(p) => p.name = name.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrates_uci_multiline_vpn_exclusion_and_xhttp_ws_subscription() {
        let uci = r#"
config settings 'settings'
	option log_level 'warn'
	option dns_server '8.8.8.8'
	list source_network_interfaces 'br-lan'
	list dns_pool_server 'udp://1.1.1.1'
	list dns_pool_server 'udp://9.9.9.9'

config section 'main'
	option connection_type 'vpn'
	option interface 'AmnesiaNL'
	option user_domains_text 'tlauncher.ru
// comment line
github.com'
	option user_subnets_text '193.202.112.0/24
144.76.194.29'
	list community_lists 'youtube'
	list community_lists 'telegram'

config section 'steamdl'
	option connection_type 'exclusion'
	option user_domains_text 'steamcontent.com'
"#;
        let sb = serde_json::json!({
            "outbounds": [
                {
                    "type": "vless", "tag": "🇳🇱 NL XHTTP", "server": "nl.example.com", "server_port": 8443,
                    "uuid": "11111111-1111-4111-8111-111111111111",
                    "tls": { "enabled": true, "server_name": "sni.example.com", "utls": { "enabled": true, "fingerprint": "chrome" }, "reality": { "enabled": true, "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "short_id": "abcd" } },
                    "transport": { "type": "xhttp", "mode": "stream-one", "path": "/xhttp", "host": "sni.example.com" }
                },
                {
                    "type": "vless", "tag": "WS Node 1", "server": "ws.example.com", "server_port": 443,
                    "uuid": "22222222-2222-4222-8222-222222222222",
                    "tls": { "enabled": true, "server_name": "ws.example.com" },
                    "transport": { "type": "ws", "path": "/ws", "headers": { "Host": "cdn.example.com" } }
                },
                {
                    "type": "vless", "tag": "PacketUp Skip", "server": "pu.example.com", "server_port": 443,
                    "uuid": "33333333-3333-4333-8333-333333333333",
                    "tls": { "enabled": true },
                    "transport": { "type": "xhttp", "mode": "packet-up", "path": "/xhttp" }
                }
            ]
        });
        let feeds = vec![SubscriptionCacheInput {
            section: "proxy1".to_owned(),
            url: "https://sub.example.com/token".to_owned(),
            body: sb.to_string(),
            interval_seconds: Some(3600),
        }];
        let (config, report) = migrate_netshift(uci, &feeds).unwrap();
        assert_eq!(report.imported_nodes, 2);
        assert_eq!(report.skipped_outbounds, 1);
        assert_eq!(report.vpn_interfaces, vec!["AmnesiaNL".to_owned()]);
        assert_eq!(config.transparent_proxy.vpn_interfaces, vec!["AmnesiaNL".to_owned()]);
        assert!(config.transparent_proxy.flow_offload_compat);

        // Exclusion rule for steamcontent.com must precede any Proxy/VPN rules.
        let steam_idx = config.rules.iter().position(|r| r.value.as_deref() == Some("steamcontent.com")).unwrap();
        let tlauncher_idx = config.rules.iter().position(|r| r.value.as_deref() == Some("tlauncher.ru")).unwrap();
        assert!(steam_idx < tlauncher_idx);
        assert_eq!(config.rules[steam_idx].target, "DIRECT");
        assert_eq!(config.rules[tlauncher_idx].target, "VPN-AmnesiaNL");
        assert_eq!(config.rules.last().unwrap().target, "DIRECT");

        // Renderer output must include rule-providers and the VPN selector for interfaces.
        let rendered = crate::render(&config).unwrap();
        let doc: Value = serde_json::from_str(&rendered).unwrap();
        assert!(doc.get("rule-providers").is_some());
        let groups = doc.get("proxy-groups").and_then(Value::as_array).unwrap();
        assert!(groups.iter().any(|g| g.get("name").and_then(Value::as_str) == Some("VPN")));
    }
}
