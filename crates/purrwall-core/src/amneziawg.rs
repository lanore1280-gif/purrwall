//! AmneziaWG profiles, `.conf` (INI) parser and `vpn://` share-link parser.
//!
//! Pure data & parsing only: no process execution, no network and no shell.
//! Private/preshared keys never appear in error messages.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

use crate::links::{base64_decode, percent_decode, sanitize_name};
use crate::{Error, Result};

pub const DEFAULT_AWG_MTU: u16 = 1280;
/// Hidden Meow selector gate for user-list rules targeting `VPN`: members VPN / DIRECT / REJECT.
/// Flipping this selector switches lists between tunnel, direct and blocked WITHOUT restarting Meow.
pub const VPN_ROUTE_GROUP: &str = "VPN-ROUTE";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AmneziaWgObfuscation {
    pub jc: u32,
    pub jmin: u32,
    pub jmax: u32,
    pub s1: u32,
    pub s2: u32,
    pub h1: u32,
    pub h2: u32,
    pub h3: u32,
    pub h4: u32,
    #[serde(default)]
    pub i1: Option<String>,
    #[serde(default)]
    pub i2: Option<String>,
    #[serde(default)]
    pub i3: Option<String>,
    #[serde(default)]
    pub i4: Option<String>,
    #[serde(default)]
    pub i5: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AmneziaWgProfile {
    /// Unique outbound/group name (no whitespace or comma, per core naming rules).
    pub name: String,
    pub server: String,
    pub port: u16,
    pub private_key: String,
    pub public_key: String,
    #[serde(default)]
    pub preshared_key: Option<String>,
    pub addresses: Vec<String>,
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default = "default_allowed_ips")]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub persistent_keepalive: Option<u16>,
    #[serde(default)]
    pub obfuscation: Option<AmneziaWgObfuscation>,
    #[serde(default)]
    pub country_code: Option<String>,
    /// AmneziaWG 3.x range keepalive such as `25-35` (mutually exclusive with scalar keepalive).
    #[serde(default)]
    pub keepalive_range: Option<String>,
    /// Extra `[Interface]` keys preserved verbatim (AWG 3.x: S3, S4, HeaderProtectionKey,
    /// RekeyAfterTime, ContentPaddingAddition, etc.) as `(KeyName, value)` pairs.
    #[serde(default)]
    pub extra_iface_params: Vec<(String, String)>,
    /// Explicit netifd UCI interface name shown in LuCI «Сеть → Интерфейсы» (<=15 ASCII chars).
    #[serde(default)]
    pub interface: Option<String>,
}

const fn default_mtu() -> u16 { DEFAULT_AWG_MTU }

/// Validate/clean a UCI interface name (LuCI «Интерфейсы» name = Linux device name).
/// Only ASCII letters, digits and `_`, max 15 chars, not a reserved system interface.
pub fn sanitize_interface_name(raw: &str) -> Option<String> {
    let cleaned: String = raw.trim().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
    if cleaned.is_empty() { return None; }
    let mut name: String = cleaned.chars().take(15).collect();
    if name.starts_with(|c: char| c.is_ascii_digit()) {
        name = format!("awg{name}");
        name = name.chars().take(15).collect();
    }
    let reserved = ["wan", "wan6", "lan", "loopback", "eth0", "eth1", "br-lan", "lo"];
    if reserved.iter().any(|r| r.eq_ignore_ascii_case(&name)) {
        name = format!("awg_{name}");
        name = name.chars().take(15).collect();
    }
    if name.is_empty() { None } else { Some(name) }
}

fn default_allowed_ips() -> Vec<String> {
    vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()]
}

impl AmneziaWgProfile {
    /// Netifd UCI interface name (= kernel device name) shown in LuCI «Интерфейсы».
    /// Uses explicit `interface` override or clean ASCII derived from `name` (e.g. `NL`, `EE`).
    pub fn interface_name(&self) -> String {
        if let Some(explicit) = self.interface.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(clean) = sanitize_interface_name(explicit) {
                return clean;
            }
        }
        sanitize_interface_name(&self.name).unwrap_or_else(|| {
            let mut hash: u32 = 0x811c_9dc5;
            for byte in self.name.as_bytes() {
                hash ^= u32::from(*byte);
                hash = hash.wrapping_mul(0x0100_0193);
            }
            format!("awg{:06x}", hash & 0x00ff_ffff)
        })
    }

    /// Config accepted by `awg setconf`: WireGuard keys plus AmneziaWG obfuscation
    /// parameters. `Address` and `DNS` are deliberately omitted because `awg` rejects them.
    pub fn to_setconf(&self) -> String {
        let mut out = String::new();
        out.push_str("[Interface]\nPrivateKey = ");
        out.push_str(self.private_key.trim());
        out.push('\n');
        if let Some(obfs) = &self.obfuscation {
            out.push_str(&format!(
                "Jc = {}\nJmin = {}\nJmax = {}\nS1 = {}\nS2 = {}\nH1 = {}\nH2 = {}\nH3 = {}\nH4 = {}\n",
                obfs.jc, obfs.jmin, obfs.jmax, obfs.s1, obfs.s2, obfs.h1, obfs.h2, obfs.h3, obfs.h4
            ));
            for (key, value) in [("I1", &obfs.i1), ("I2", &obfs.i2), ("I3", &obfs.i3), ("I4", &obfs.i4), ("I5", &obfs.i5)] {
                if let Some(v) = value.as_deref().filter(|v| !v.trim().is_empty()) {
                    out.push_str(&format!("{key} = {v}\n"));
                }
            }
        }
        for (key, value) in &self.extra_iface_params {
            let low = key.to_ascii_lowercase();
            if core_iface_param_key(&low) || !valid_extra_param(key, value) {
                continue;
            }
            out.push_str(&format!("{key} = {value}\n"));
        }

        out.push_str("\n[Peer]\nPublicKey = ");
        out.push_str(self.public_key.trim());
        out.push('\n');
        if let Some(psk) = self.preshared_key.as_deref().filter(|v| !v.trim().is_empty()) {
            out.push_str("PresharedKey = ");
            out.push_str(psk.trim());
            out.push('\n');
        }
        if !self.allowed_ips.is_empty() {
            out.push_str(&format!("AllowedIPs = {}\n", self.allowed_ips.join(", ")));
        }
        out.push_str(&format!("Endpoint = {}:{}\n", format_host(&self.server), self.port));
        if let Some(range) = self.keepalive_range.as_deref().filter(|v| !v.trim().is_empty()) {
            if let Some((lo, hi)) = parse_u16_range(range) {
                out.push_str(&format!("PersistentKeepalive = {lo}-{hi}\n"));
            }
        } else if let Some(keepalive) = self.persistent_keepalive.filter(|value| *value > 0) {
            out.push_str(&format!("PersistentKeepalive = {keepalive}\n"));
        }
        out
    }
}

/// Ensure the explicit `VPN` select group exists and tracks AWG / interface-direct
/// outbound names plus `DIRECT` last. Materializing it into `proxy_groups` lets
/// rules (including `MATCH -> VPN`) and user lists target `VPN` directly, so region
/// switching via Meow selector never restarts Meow.
pub fn ensure_vpn_group(config: &mut crate::config::AppConfig) {
    use crate::config::{GroupType, Proxy, ProxyGroup};
    let mut members: Vec<String> = Vec::new();
    for profile in &config.amneziawg {
        if !members.contains(&profile.name) { members.push(profile.name.clone()); }
    }
    for proxy in &config.proxies {
        if let Proxy::Direct(d) = proxy {
            if d.interface_name.is_some() && !members.contains(&d.name) { members.push(d.name.clone()); }
        }
    }
    if members.is_empty() { return; }
    members.push("DIRECT".to_owned());
    if let Some(group) = config.proxy_groups.iter_mut().find(|g| g.name == "VPN") {
        if group.kind == GroupType::Select {
            group.proxies = members;
        }
    } else {
        config.proxy_groups.push(ProxyGroup {
            name: "VPN".to_owned(),
            kind: GroupType::Select,
            proxies: members,
            use_providers: Vec::new(),
            url: None,
            interval: None,
            tolerance: None,
        });
    }
}

pub fn format_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_owned() }
}

fn core_iface_param_key(lower: &str) -> bool {
    matches!(
        lower,
        "privatekey" | "address" | "dns" | "mtu" | "jc" | "jmin" | "jmax" | "s1" | "s2"
            | "h1" | "h2" | "h3" | "h4" | "i1" | "i2" | "i3" | "i4" | "i5"
    )
}

fn valid_extra_param(key: &str, value: &str) -> bool {
    !key.is_empty()
        && key.len() <= 32
        && key.chars().all(|c| c.is_ascii_alphanumeric())
        && !value.trim().is_empty()
        && !value.chars().any(|c| c.is_control())
}

fn parse_u16_range(value: &str) -> Option<(u16, u16)> {
    let (a, b) = value.trim().split_once('-')?;
    let lo = a.trim().parse::<u16>().ok()?;
    let hi = b.trim().parse::<u16>().ok()?;
    (lo <= hi && lo > 0).then_some((lo, hi))
}

pub fn normalize_cidr(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() { return None; }
    if let Some((ip, prefix)) = value.split_once('/') {
        let ip_parsed: std::net::IpAddr = ip.parse().ok()?;
        let max = if ip_parsed.is_ipv4() { 32_u32 } else { 128_u32 };
        let width = prefix.parse::<u32>().ok()?;
        if width > max { return None; }
        Some(format!("{ip}/{width}"))
    } else {
        let ip: std::net::IpAddr = value.parse().ok()?;
        Some(format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }))
    }
}

pub fn validate_amneziawg(profile: &AmneziaWgProfile, errors: &mut Vec<String>) {
    if profile.name.trim().is_empty()
        || profile.name.chars().any(char::is_whitespace)
        || profile.name.contains(',')
        || profile.name.chars().any(char::is_control)
    {
        errors.push("name must be non-empty without whitespace or comma".to_owned());
    }
    if profile.server.trim().is_empty()
        || profile.server.chars().any(char::is_whitespace)
        || profile.server.contains("://")
        || profile.server.contains('[')
    {
        errors.push("server must be a hostname or IP without scheme".to_owned());
    }
    if profile.port == 0 {
        errors.push("port must be in 1..=65535".to_owned());
    }
    for (field, value) in [
        ("private_key", &profile.private_key),
        ("public_key", &profile.public_key),
    ] {
        match decode_key(value) {
            Some(_) => {}
            None => errors.push(format!("{field} must be base64 encoding of 32 bytes")),
        }
    }
    if let Some(psk) = profile.preshared_key.as_deref().filter(|v| !v.is_empty()) {
        if decode_key(psk).is_none() {
            errors.push("preshared_key must be base64 encoding of 32 bytes".to_owned());
        }
    }
    if profile.addresses.is_empty() || profile.addresses.iter().any(|a| normalize_cidr(a).is_none()) {
        errors.push("addresses must contain at least one valid IP or CIDR".to_owned());
    }
    if profile.mtu < 576 {
        errors.push("mtu must be between 576 and 65535".to_owned());
    }
    for cidr in &profile.allowed_ips {
        if normalize_cidr(cidr).is_none() {
            errors.push("allowed_ips entries must be valid IP CIDR ranges".to_owned());
            break;
        }
    }
    if let Some(range) = profile.keepalive_range.as_deref().filter(|v| !v.trim().is_empty()) {
        if parse_u16_range(range).is_none() {
            errors.push("keepalive_range must be a positive range like 25-35".to_owned());
        }
    }
    for (key, value) in &profile.extra_iface_params {
        if !valid_extra_param(key, value) || core_iface_param_key(&key.to_ascii_lowercase()) {
            errors.push(format!("invalid extra AmneziaWG interface parameter near {key}"));
        }
    }
    if let Some(cc) = &profile.country_code {
        if cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_alphabetic()) {
            errors.push("country_code must be a two-letter ISO code".to_owned());
        }
    }
    if let Some(obfs) = &profile.obfuscation {
        if obfs.jmin > obfs.jmax {
            errors.push("obfuscation Jmin must be <= Jmax".to_owned());
        }
        for (name, v) in [("I1", &obfs.i1), ("I2", &obfs.i2), ("I3", &obfs.i3), ("I4", &obfs.i4), ("I5", &obfs.i5)] {
            if let Some(v) = v {
                if v.chars().any(|c| c == '\n' || c == '\r' || c.is_control()) {
                    errors.push(format!("obfuscation {name} must be single-line"));
                }
            }
        }
    }
}

pub fn decode_key(value: &str) -> Option<Vec<u8>> {
    let decoded = base64_decode(value.trim()).ok()?;
    if decoded.len() == 32 { Some(decoded) } else { None }
}

/// Parse an AmneziaWG / WireGuard `.conf` INI file.
pub fn parse_amneziawg_conf(text: &str, fallback_name: Option<&str>) -> Result<AmneziaWgProfile> {
    if text.len() > 64 * 1024 {
        return Err(Error::Message("AmneziaWG config exceeds 64 KiB limit".to_owned()));
    }
    let text = text.trim_start_matches('\u{feff}');
    let mut section = String::new();
    let mut iface: BTreeMap<String, String> = BTreeMap::new();
    let mut iface_case: BTreeMap<String, String> = BTreeMap::new();
    let mut peer: BTreeMap<String, String> = BTreeMap::new();

    for raw_line in text.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() { continue; }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let (key, value) = line.split_once('=').ok_or_else(|| Error::Message("invalid AmneziaWG config line without '='".to_owned()))?;
        let orig_key = key.trim().to_owned();
        let key = orig_key.to_ascii_lowercase();
        let value = value.trim();
        if value.is_empty() || value.chars().any(|c| c == '\0' || c == '\r') {
            return Err(Error::Message(format!("invalid value for {key} in AmneziaWG config")));
        }
        match section.as_str() {
            "interface" => {
                if key == "address" || key == "dns" {
                    let entry = iface.entry(key).or_default();
                    if !entry.is_empty() { entry.push(','); }
                    entry.push_str(value);
                } else {
                    iface_case.insert(key.clone(), orig_key.clone());
                    iface.insert(key, value.to_owned());
                }
            }
            "peer" => {
                if key == "allowedips" {
                    let entry = peer.entry(key).or_default();
                    if !entry.is_empty() { entry.push(','); }
                    entry.push_str(value);
                } else {
                    peer.insert(key, value.to_owned());
                }
            }
            _ => return Err(Error::Message("AmneziaWG config has a key outside [Interface]/[Peer]".to_owned())),
        }
    }

    let get_iface = |k: &str| iface.get(k).map(String::as_str).unwrap_or("");
    let private_key = get_iface("privatekey").to_owned();
    if private_key.is_empty() {
        return Err(Error::Message("AmneziaWG [Interface] is missing PrivateKey".to_owned()));
    }
    let public_key = peer.get("publickey").cloned().unwrap_or_default();
    if public_key.is_empty() {
        return Err(Error::Message("AmneziaWG [Peer] is missing PublicKey".to_owned()));
    }

    let endpoint = peer.get("endpoint").map(String::as_str).unwrap_or("");
    if endpoint.is_empty() {
        return Err(Error::Message("AmneziaWG [Peer] is missing Endpoint".to_owned()));
    }
    let (server, port) = parse_endpoint(endpoint)?;

    let addresses: Vec<String> = get_iface("address")
        .split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .filter_map(normalize_cidr)
        .collect();
    if addresses.is_empty() {
        return Err(Error::Message("AmneziaWG [Interface] has no valid Address".to_owned()));
    }

    let obfs_keys = ["jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"];
    let has_any_obfs = obfs_keys.iter().any(|k| iface.contains_key(*k));
    let obfuscation = if has_any_obfs {
        let req_u32 = |k: &str| -> Result<u32> {
            iface.get(k)
                .ok_or_else(|| Error::Message(format!("AmneziaWG obfuscation is incomplete: missing {k}")))
                .and_then(|v| v.parse::<u32>().map_err(|_| Error::Message(format!("invalid numeric obfuscation value {k}"))))
        };
        let opt_i = |k: &str| iface.get(k).cloned();
        Some(AmneziaWgObfuscation {
            jc: req_u32("jc")?, jmin: req_u32("jmin")?, jmax: req_u32("jmax")?,
            s1: req_u32("s1")?, s2: req_u32("s2")?,
            h1: req_u32("h1")?, h2: req_u32("h2")?, h3: req_u32("h3")?, h4: req_u32("h4")?,
            i1: opt_i("i1"), i2: opt_i("i2"), i3: opt_i("i3"), i4: opt_i("i4"), i5: opt_i("i5"),
        })
    } else {
        None
    };

    let allowed_ips: Vec<String> = peer.get("allowedips")
        .map(|s| s.split(',').map(str::trim).filter(|v| !v.is_empty()).map(str::to_owned).collect())
        .filter(|v: &Vec<String>| !v.is_empty())
        .unwrap_or_else(default_allowed_ips);

    let dns: Vec<String> = get_iface("dns").split(',').map(str::trim).filter(|v| !v.is_empty()).map(str::to_owned).collect();
    let keepalive_raw = peer.get("persistentkeepalive").map(String::as_str).unwrap_or("").trim();
    let (persistent_keepalive, keepalive_range) = if keepalive_raw.is_empty() {
        (None, None)
    } else if let Ok(n) = keepalive_raw.parse::<u16>() {
        (if n > 0 { Some(n) } else { None }, None)
    } else if parse_u16_range(keepalive_raw).is_some() {
        (None, Some(keepalive_raw.to_owned()))
    } else {
        return Err(Error::Message(format!("Некорректный PersistentKeepalive «{keepalive_raw}» (ожидается число или диапазон вида 25-35)")));
    };

    let extra_iface_params: Vec<(String, String)> = iface.keys()
        .filter(|k| !core_iface_param_key(k))
        .filter_map(|k| {
            let value = iface.get(k)?.trim().to_owned();
            let key = iface_case.get(k).cloned().unwrap_or_else(|| k.clone());
            valid_extra_param(&key, &value).then_some((key, value))
        })
        .collect();

    let mut profile = AmneziaWgProfile {
        name: sanitize_name(fallback_name.filter(|v| !v.trim().is_empty()).unwrap_or(&server)),
        server,
        port,
        private_key,
        public_key,
        preshared_key: peer.get("presharedkey").cloned(),
        addresses,
        dns,
        mtu: get_iface("mtu").parse::<u16>().ok().filter(|m| *m >= 576).unwrap_or(DEFAULT_AWG_MTU),
        allowed_ips,
        persistent_keepalive,
        obfuscation,
        country_code: fallback_name.and_then(detect_country_code),
        keepalive_range,
        extra_iface_params,
        interface: None,
    };
    profile.name = sanitize_name(&profile.name).chars().take(64).collect();
    let mut errs = Vec::new();
    validate_amneziawg(&profile, &mut errs);
    if !errs.is_empty() {
        return Err(Error::Message(format!("invalid AmneziaWG profile: {}", errs.join("; "))));
    }
    Ok(profile)
}

/// Parse AmneziaVPN `vpn://` share links.
///
/// Amnezia encodes a JSON payload in base64 (standard or url-safe, sometimes URI-encoded).
/// Supported shapes:
/// - `{"config": "[Interface]...", ...}` or `{"hostName": ..., "config": ...}`
/// - `{"containers":[{"protocol":"amnezia-awg"|"awg", "config":"[Interface]..."}]}`
/// - `{"containers":[{"awg":{"config":"[Interface]..."}}]}`
/// - raw base64-encoded `.conf` text under `vpn://`
pub fn decode_vpn_json(uri: &str) -> Result<(Value, Option<String>)> {
    const MAX_DECOMPRESSED: usize = 4 * 1024 * 1024;
    let trimmed = uri.trim();
    if trimmed.len() > 128 * 1024 {
        return Err(Error::Message("Ссылка слишком большая (больше 128 КБ)".to_owned()));
    }
    let rest = trimmed.split_once("://").map(|(s, r)| {
        if matches!(s.to_ascii_lowercase().as_str(), "vpn" | "amneziawg" | "awg" | "wireguard" | "wg") {
            Ok(r)
        } else {
            Err(Error::Message("Ожидается ссылка vpn:// (или amneziawg://)".to_owned()))
        }
    }).transpose()?
        .ok_or_else(|| Error::Message("Ожидается ссылка vpn://".to_owned()))?;
    let (payload_part, fragment_label) = match rest.split_once('#') {
        Some((body, frag)) => (body, percent_decode(frag, false).ok().filter(|s| !s.trim().is_empty())),
        None => (rest, None),
    };
    let decoded_b64 = if payload_part.contains('%') {
        percent_decode(payload_part, false)?
    } else {
        payload_part.to_owned()
    };
    let compact: String = decoded_b64.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = base64_decode(&compact).map_err(|_| Error::Message("Содержимое ссылки не является корректным Base64".to_owned()))?;

    // Amnezia shares links either as raw UTF-8 JSON or compressed with Qt
    // `qCompress` (4-byte BE length + zlib), plain zlib or raw deflate.
    let try_text = |candidate: Vec<u8>| -> Option<String> {
        String::from_utf8(candidate).ok().filter(|s| {
            let t = s.trim();
            t.starts_with('{') || t.contains("[Interface]")
        })
    };
    let mut resolved_text: Option<String> = try_text(bytes.clone());
    if resolved_text.is_none() && bytes.len() > 6 {
        let declared = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        if declared > 0 && declared <= MAX_DECOMPRESSED {
            if let Ok(inflated) = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&bytes[4..], MAX_DECOMPRESSED) {
                resolved_text = try_text(inflated);
            }
        }
    }
    if resolved_text.is_none() {
        if let Ok(inflated) = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&bytes, MAX_DECOMPRESSED) {
            resolved_text = try_text(inflated);
        }
    }
    if resolved_text.is_none() {
        if let Ok(inflated) = miniz_oxide::inflate::decompress_to_vec_with_limit(&bytes, MAX_DECOMPRESSED) {
            resolved_text = try_text(inflated);
        }
    }
    let text = resolved_text.or_else(|| String::from_utf8(bytes).ok())
        .ok_or_else(|| Error::Message("Не удалось распаковать ссылку vpn://".to_owned()))?;
    let trimmed_text = text.trim();
    let value: Value = if trimmed_text.starts_with('{') {
        serde_json::from_str(trimmed_text).map_err(|_| Error::Message("JSON внутри ссылки повреждён и не читается".to_owned()))?
    } else {
        serde_json::json!({ "config": trimmed_text })
    };
    Ok((value, fragment_label))
}

/// Finds a WireGuard/AmneziaWG `.conf` text inside an Amnezia JSON payload
/// (also applying `dns1` / `dns2` placeholders like official clients).
pub fn extract_ini_from_json(value: &Value) -> Option<String> {
    let preferred_containers = select_container_values(value);
    let mut ini_candidates: Vec<String> = Vec::new();
    for item in &preferred_containers {
        collect_ini_candidates(item, &mut ini_candidates, 0);
        if ini_candidates.iter().any(|s| s.contains("[Interface]")) { break; }
    }
    if ini_candidates.iter().all(|s| !s.contains("[Interface]")) {
        collect_ini_candidates(value, &mut ini_candidates, 0);
    }
    let mut ini = ini_candidates.into_iter().find(|s| s.contains("[Interface]"))?;
    let dns1 = value.get("dns1").and_then(Value::as_str).unwrap_or("");
    let dns2 = value.get("dns2").and_then(Value::as_str).unwrap_or("");
    if !dns1.is_empty() { ini = ini.replace("$PRIMARY_DNS", dns1); }
    if !dns2.is_empty() { ini = ini.replace("$SECONDARY_DNS", dns2); }
    Some(ini)
}

/// True when a decoded `vpn://` JSON is an Amnezia Premium subscription key
/// (`api_config` + `auth_data.api_key`) rather than a single exported config.
pub fn is_premium_subscription_value(value: &Value) -> bool {
    let st = value.get("api_config").and_then(|c| c.get("service_type")).and_then(Value::as_str);
    if st == Some("amnezia-premium") { return true; }
    if value.get("auth_data").and_then(|a| a.get("api_key")).and_then(Value::as_str).map(|s| !s.trim().is_empty()).unwrap_or(false) {
        return true;
    }
    if value.get("api_endpoint").and_then(Value::as_str).is_some() && value.get("api_key").and_then(Value::as_str).is_some() {
        return true;
    }
    false
}

pub fn parse_vpn_uri(uri: &str, fallback_name: Option<&str>) -> Result<AmneziaWgProfile> {
    let trimmed = uri.trim();
    if trimmed.contains("[Interface]") && !trimmed.contains("://") {
        return parse_amneziawg_conf(trimmed, fallback_name);
    }
    let (value, fragment_label) = decode_vpn_json(trimmed)?;
    let label = fallback_name.map(str::to_owned).or(fragment_label).or_else(|| {
        ["description", "name", "profileName"].iter().find_map(|k| value.get(*k).and_then(Value::as_str).map(str::to_owned))
    });

    // Select AWG-capable containers first (respecting `defaultContainer`), never an
    // unrelated OpenVPN/other protocol config from the same multi-container export.
    let preferred_containers = select_container_values(&value);
    let mut ini_candidates: Vec<String> = Vec::new();
    for item in &preferred_containers {
        collect_ini_candidates(item, &mut ini_candidates, 0);
        if ini_candidates.iter().any(|s| s.contains("[Interface]")) {
            break;
        }
    }
    let ini = ini_candidates.into_iter().find(|s| s.contains("[Interface]"))
        .ok_or_else(|| Error::Message("Внутри ссылки не найден конфиг AmneziaWG/WireGuard ([Interface])".to_owned()))?;

    let label = label.or_else(|| value.get("hostName").and_then(Value::as_str).map(str::to_owned));
    let mut profile = parse_amneziawg_conf(&ini, label.as_deref())?;

    // Apply explicit metadata overrides when present (Amnezia exports split host/port/mtu out).
    let host_name = value.get("hostName").and_then(Value::as_str).or_else(|| value.get("hostname").and_then(Value::as_str));
    if let Some(h) = host_name.map(str::trim).filter(|h| !h.is_empty() && !h.contains(' ') && !h.contains("://")) {
        profile.server = h.to_owned();
    }
    if let Some(p) = preferred_containers.iter().chain(std::iter::once(&value)).find_map(|v| find_u64_field(v, "port", 0)) {
        if let Ok(port) = u16::try_from(p) {
            if port > 0 { profile.port = port; }
        }
    }
    if let Some(m) = preferred_containers.iter().chain(std::iter::once(&value)).find_map(|v| find_u64_field(v, "mtu", 0)) {
        if (576..=65535).contains(&m) {
            profile.mtu = m as u16;
        }
    }
    if profile.country_code.is_none() {
        profile.country_code = label.as_deref().and_then(detect_country_code).or_else(|| detect_country_code(&profile.server));
    }
    let mut errs = Vec::new();
    validate_amneziawg(&profile, &mut errs);
    if !errs.is_empty() {
        return Err(Error::Message(format!("invalid vpn:// AmneziaWG profile: {}", errs.join("; "))));
    }
    Ok(profile)
}

fn scalar_u64(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
}

fn find_u64_field(value: &Value, key: &str, depth: usize) -> Option<u64> {
    if depth > 4 { return None; }
    match value {
        Value::Object(map) => {
            if let Some(n) = map.get(key).and_then(scalar_u64) {
                return Some(n);
            }
            for sub in ["awg", "wireguard", "amnezia-awg"] {
                if let Some(child) = map.get(sub) {
                    if let Some(n) = find_u64_field(child, key, depth + 1) { return Some(n); }
                }
            }
            for sub in ["last_config", "lastConfig"] {
                if let Some(Value::String(s)) = map.get(sub) {
                    if let Ok(parsed) = serde_json::from_str::<Value>(s) {
                        if let Some(n) = find_u64_field(&parsed, key, depth + 1) { return Some(n); }
                    }
                } else if let Some(child) = map.get(sub) {
                    if let Some(n) = find_u64_field(child, key, depth + 1) { return Some(n); }
                }
            }
            None
        }
        _ => None,
    }
}

fn container_kind_score(item: &Value, default_container: Option<&str>) -> u8 {
    let cname = item.get("container").and_then(Value::as_str).unwrap_or("");
    let proto = item.get("protocol").and_then(Value::as_str).unwrap_or("");
    if let Some(def) = default_container {
        if !def.is_empty() && cname.eq_ignore_ascii_case(def) { return 0; }
    }
    if item.get("awg").is_some() || cname.to_ascii_lowercase().contains("awg") || proto.to_ascii_lowercase().contains("awg") { return 1; }
    if item.get("wireguard").is_some() || cname.eq_ignore_ascii_case("wireguard") || proto.eq_ignore_ascii_case("wireguard") { return 2; }
    3
}

fn select_container_values(value: &Value) -> Vec<Value> {
    let default_container = value.get("defaultContainer").and_then(Value::as_str);
    if let Some(containers) = value.get("containers").and_then(Value::as_array) {
        let mut ordered: Vec<(u8, usize, &Value)> = containers.iter().enumerate()
            .map(|(i, item)| (container_kind_score(item, default_container), i, item))
            .collect();
        ordered.sort_by_key(|(score, idx, _)| (*score, *idx));
        let good: Vec<Value> = ordered.iter().filter(|(score, _, _)| *score < 3).map(|(_, _, v)| (*v).clone()).collect();
        if !good.is_empty() { return good; }
    }
    vec![value.clone()]
}

fn collect_ini_candidates(value: &Value, out: &mut Vec<String>, depth: usize) {
    if depth > 7 { return; }
    match value {
        Value::String(s) => {
            if s.trim_start().starts_with('{') {
                // Amnezia `awg.last_config` is a JSON-encoded string: {"config":"...","mtu":"...","port":"..."}.
                // Check JSON BEFORE substring [Interface], because escaped JSON also contains that substring.
                if let Ok(parsed) = serde_json::from_str::<Value>(s) {
                    collect_ini_candidates(&parsed, out, depth + 1);
                }
            } else if s.contains("[Interface]") {
                out.push(s.clone());
            } else if s.len() >= 80 && !s.chars().any(char::is_whitespace) {
                // Some exports store base64 of the INI text in `config`.
                if let Ok(bytes) = base64_decode(s) {
                    if let Ok(text) = String::from_utf8(bytes) {
                        if text.contains("[Interface]") { out.push(text); }
                    }
                }
            }
        }
        Value::Array(items) => {
            let mut ordered: Vec<&Value> = items.iter().collect();
            ordered.sort_by_key(|item| container_kind_score(item, None));
            for item in ordered { collect_ini_candidates(item, out, depth + 1); }
        }
        Value::Object(map) => {
            for key in ["config", "last_config", "lastConfig", "awg", "amnezia-awg", "wireguard", "containers", "configData"] {
                if let Some(child) = map.get(key) { collect_ini_candidates(child, out, depth + 1); }
            }
        }
        _ => {}
    }
}

fn parse_endpoint(value: &str) -> Result<(String, u16)> {
    let value = value.trim();
    if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or_else(|| Error::Message("invalid IPv6 endpoint brackets".to_owned()))?;
        let port = tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()).filter(|p| *p > 0)
            .ok_or_else(|| Error::Message("endpoint port is invalid".to_owned()))?;
        Ok((host.to_owned(), port))
    } else {
        let (host, port_str) = value.rsplit_once(':').ok_or_else(|| Error::Message("Endpoint must be host:port".to_owned()))?;
        let port = port_str.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| Error::Message("Endpoint port is invalid".to_owned()))?;
        Ok((host.to_owned(), port))
    }
}

/// Country flag emoji from an ISO 3166-1 alpha-2 code.
pub fn country_flag_emoji(code: &str) -> String {
    let letters: Vec<char> = code.trim().chars().filter(|c| c.is_ascii_alphabetic()).map(|c| c.to_ascii_uppercase()).collect();
    if letters.len() != 2 { return String::new(); }
    letters.iter().map(|c| char::from_u32(0x1F1E6 + (u32::from(*c) - u32::from('A'))).unwrap_or(' ')).collect()
}

/// Best-effort ISO code from a name containing a flag emoji or common country word.
pub fn detect_country_code(name: &str) -> Option<String> {
    let chars: Vec<char> = name.chars().collect();
    for w in chars.windows(2) {
        let a = u32::from(w[0]);
        let b = u32::from(w[1]);
        if (0x1F1E6..=0x1F1FF).contains(&a) && (0x1F1E6..=0x1F1FF).contains(&b) {
            let c1 = (b'A' + (a - 0x1F1E6) as u8) as char;
            let c2 = (b'A' + (b - 0x1F1E6) as u8) as char;
            return Some(format!("{c1}{c2}"));
        }
    }
    let lower = name.to_lowercase();
    const KNOWN: &[(&str, &str)] = &[
        ("netherlands", "NL"), ("нидерланды", "NL"), ("nederland", "NL"),
        ("germany", "DE"), ("германия", "DE"), ("frankfurt", "DE"),
        ("finland", "FI"), ("финляндия", "FI"), ("helsinki", "FI"),
        ("sweden", "SE"), ("швеция", "SE"), ("stockholm", "SE"),
        ("estonia", "EE"), ("эстония", "EE"), ("tallinn", "EE"),
        ("poland", "PL"), ("польша", "PL"), ("warsaw", "PL"), ("warszawa", "PL"),
        ("turkey", "TR"), ("türkiye", "TR"), ("турция", "TR"), ("istanbul", "TR"),
        ("usa", "US"), ("united states", "US"), ("сша", "US"),
        ("united kingdom", "GB"), ("london", "GB"), ("великобритания", "GB"), ("англия", "GB"),
        ("france", "FR"), ("франция", "FR"), ("paris", "FR"),
        ("switzerland", "CH"), ("швейцария", "CH"), ("zurich", "CH"),
        ("austria", "AT"), ("австрия", "AT"), ("vienna", "AT"),
        ("czech", "CZ"), ("чехия", "CZ"), ("prague", "CZ"),
        ("spain", "ES"), ("испания", "ES"), ("madrid", "ES"),
        ("italy", "IT"), ("италия", "IT"), ("milan", "IT"),
        ("romania", "RO"), ("румыния", "RO"), ("bucharest", "RO"),
        ("latvia", "LV"), ("латвия", "LV"), ("riga", "LV"),
        ("moldova", "MD"), ("молдова", "MD"),
        ("russia", "RU"), ("россия", "RU"), ("moscow", "RU"),
        ("singapore", "SG"), ("сингапур", "SG"),
        ("japan", "JP"), ("япония", "JP"), ("tokyo", "JP"),
        ("hong kong", "HK"), ("hong-kong", "HK"), ("гонконг", "HK"),
        ("kazakhstan", "KZ"), ("казахстан", "KZ"), ("almaty", "KZ"),
        ("armenia", "AM"), ("армения", "AM"),
        ("serbia", "RS"), ("сербия", "RS"), ("belgrade", "RS"),
        ("israel", "IL"), ("израиль", "IL"),
        ("canada", "CA"), ("канада", "CA"),
        ("albania", "AL"), ("албания", "AL"),
        ("india", "IN"), ("индия", "IN"),
        ("uae", "AE"), ("dubai", "AE"),
    ];
    KNOWN.iter().find(|(needle, _)| lower.contains(needle)).map(|(_, code)| (*code).to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_CONF: &str = r#"
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.8.1.2/32, 2001:db8::2/128
DNS = 1.1.1.1, 1.0.0.1
MTU = 1280
Jc = 5
Jmin = 40
Jmax = 70
S1 = 120
S2 = 140
H1 = 111111111
H2 = 222222222
H3 = 333333333
H4 = 444444444
I1 = <r 2><b 0x8580000100010000000000000c0a080102000001>

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
PresharedKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = nl.example.org:51820
PersistentKeepalive = 25
"#;

    #[test]
    fn parses_conf_with_obfuscation_and_builds_clean_setconf() {
        let profile = parse_amneziawg_conf(SAMPLE_CONF, Some("🇳🇱 Netherlands NL-1")).unwrap();
        assert_eq!(profile.country_code.as_deref(), Some("NL"));
        assert_eq!(profile.server, "nl.example.org");
        assert_eq!(profile.port, 51820);
        assert_eq!(profile.addresses, vec!["10.8.1.2/32", "2001:db8::2/128"]);
        assert_eq!(profile.mtu, 1280);
        let ifname = profile.interface_name();
        assert!(ifname.len() <= 15 && ifname.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'), "clean interface name: {ifname}");

        let setconf = profile.to_setconf();
        assert!(setconf.contains("Jc = 5\n") && setconf.contains("H4 = 444444444\n"));
        assert!(setconf.contains("I1 = "));
        assert!(setconf.contains("Endpoint = nl.example.org:51820\n"));
        assert!(setconf.contains("PresharedKey = "));
        assert!(!setconf.contains("Address ="), "awg setconf must not receive Address");
        assert!(!setconf.contains("DNS ="), "awg setconf must not receive DNS");
    }

    #[test]
    fn parses_vpn_uri_json_containers_base64url_and_raw_ini() {
        let payload = serde_json::json!({
            "description": "Amnezia DE",
            "hostName": "de.example.org",
            "containers": [{
                "protocol": "amnezia-awg",
                "awg": { "config": SAMPLE_CONF.replace("nl.example.org", "override.example") }
            }, {
                "protocol": "openvpn",
                "config": "[Interface]\nPrivateKey = wrong"
            }]
        });
        let b64 = url_safe_b64(&serde_json::to_vec(&payload).unwrap());
        let profile = parse_vpn_uri(&format!("vpn://{b64}"), None).unwrap();
        assert_eq!(profile.server, "de.example.org");
        assert!(profile.obfuscation.is_some());

        // Raw base64 INI under vpn://
        let raw_b64 = base64_encode(SAMPLE_CONF.as_bytes());
        let p2 = parse_vpn_uri(&format!("vpn://{raw_b64}"), Some("Test-Region")).unwrap();
        assert_eq!(p2.name, "Test-Region");

        // URI-encoded base64 with %3D padding
        let std_b64 = base64_encode(SAMPLE_CONF.as_bytes()).replace('=', "%3D").replace('+', "%2B").replace('/', "%2F");
        let p3 = parse_vpn_uri(&format!("vpn://{std_b64}"), None).unwrap();
        assert_eq!(p3.port, 51820);
    }

    #[test]
    fn rejects_bad_keys_without_leaking_private_key() {
        let bad = SAMPLE_CONF.replace("PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "PrivateKey = super-secret-key");
        let err = parse_amneziawg_conf(&bad, None).unwrap_err().to_string();
        assert!(!err.contains("super-secret-key"));
    }

    fn sample_awg31_conf() -> String {
        format!(r#"[Interface]
Address = 100.110.241.134/32
DNS = 100.64.0.1, 8.8.4.4
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Jc = 7
Jmin = 10
Jmax = 80
S1 = 645
S2 = 1097
S3 = 411
S4 = 12
H1 = 1
H2 = 2
H3 = 3
H4 = 4
HeaderProtectionKey = IM0hW5Q5a62YuAB2OydZPgu/7ai6tRqpaeT0K9O4+XY=
RekeyAfterTime = 100-120
RekeyTimeout = 3-8
RejectAfterTime = 150-180
KeepaliveTimeout = 7-13
MaxHandshakeAttempts = 15-20
ContentPaddingAddition = 10-100
I1 = <b 0x000100002112a442><r 12>
I2 = <b 0x000300082112a442><r 12><b 0x0019000411000000>
RandomTrailers = off
DisableCookies = false

[Peer]
PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
PresharedKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 37.235.244.224:1855
PersistentKeepalive = 25-35
"#)
    }

    fn assert_awg31_lossless(profile: &AmneziaWgProfile) {
        assert_eq!(profile.server, "37.235.244.224");
        assert_eq!(profile.port, 1855);
        assert_eq!(profile.keepalive_range.as_deref(), Some("25-35"));
        assert_eq!(profile.persistent_keepalive, None);
        let setconf = profile.to_setconf();
        for expected in [
            "Jc = 7", "S3 = 411", "S4 = 12",
            "HeaderProtectionKey = IM0hW5Q5a62YuAB2OydZPgu/7ai6tRqpaeT0K9O4+XY=",
            "RekeyAfterTime = 100-120", "RekeyTimeout = 3-8", "RejectAfterTime = 150-180",
            "KeepaliveTimeout = 7-13", "MaxHandshakeAttempts = 15-20", "ContentPaddingAddition = 10-100",
            "I1 = <b 0x000100002112a442><r 12>",
            "I2 = <b 0x000300082112a442><r 12><b 0x0019000411000000>",
            "RandomTrailers = off", "DisableCookies = false",
            "PersistentKeepalive = 25-35", "Endpoint = 37.235.244.224:1855",
        ] {
            assert!(setconf.contains(expected), "setconf missing `{expected}`:\n{setconf}");
        }
        assert!(!setconf.contains("Address ="), "Address must not go to awg setconf");
        assert!(!setconf.contains("DNS ="), "DNS must not go to awg setconf");
    }

    #[test]
    fn parses_amneziawg_31_all_fields_and_emits_lossless_setconf() {
        let profile = parse_amneziawg_conf(&sample_awg31_conf(), Some("EE")).unwrap();
        assert_awg31_lossless(&profile);
        let mut errs = Vec::new();
        validate_amneziawg(&profile, &mut errs);
        assert!(errs.is_empty(), "errs: {errs:?}");
        assert!(parse_amneziawg_conf(&sample_awg31_conf().replace("25-35", "abc-1"), None).is_err());
    }

    #[test]
    fn parses_vpn_uri_qcompress_zlib_and_nested_last_config() {
        let ini = sample_awg31_conf();
        let inner = serde_json::json!({"config": ini, "mtu": "1380", "port": "1855"});
        let outer = serde_json::json!({
            "containers": [
                {"container": "wireguard", "wireguard": {"config": SAMPLE_CONF}},
                {"container": "awg", "awg": {"last_config": inner.to_string()}}
            ],
            "defaultContainer": "awg",
            "description": "EE Premium"
        });
        let json_bytes = serde_json::to_vec(&outer).unwrap();

        // 1. Official Amnezia qCompress: 4-byte BE uncompressed size + zlib stream, base64url no padding.
        let compressed = miniz_oxide::deflate::compress_to_vec_zlib(&json_bytes, 6);
        let mut qcompress = (json_bytes.len() as u32).to_be_bytes().to_vec();
        qcompress.extend_from_slice(&compressed);
        let link = format!("vpn://{}", url_safe_b64(&qcompress));
        let profile = parse_vpn_uri(&link, None).unwrap();
        assert_awg31_lossless(&profile);
        assert_eq!(profile.mtu, 1380, "mtu from last_config string must override");

        // 2. Plain zlib without qCompress prefix and standard base64 with %3D padding.
        let pct = base64_encode(&compressed).replace('=', "%3D").replace('+', "%2B").replace('/', "%2F");
        let p2 = parse_vpn_uri(&format!("vpn://{pct}"), Some("CustomName".into())).unwrap();
        assert_awg31_lossless(&p2);

        // 3. Uncompressed base64 JSON still works.
        let raw_b64 = url_safe_b64(&json_bytes);
        let p3 = parse_vpn_uri(&format!("amneziawg://{raw_b64}"), None).unwrap();
        assert_awg31_lossless(&p3);
    }

    fn url_safe_b64(bytes: &[u8]) -> String {
        base64_encode(bytes).replace('+', "-").replace('/', "_").trim_end_matches('=').to_owned()
    }

    fn base64_encode(bytes: &[u8]) -> String {
        const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let v = (u32::from(chunk[0]) << 16) | (chunk.get(1).map_or(0, |b| u32::from(*b)) << 8) | chunk.get(2).map_or(0, |b| u32::from(*b));
            out.push(TABLE[((v >> 18) & 63) as usize] as char);
            out.push(TABLE[((v >> 12) & 63) as usize] as char);
            if chunk.len() > 1 { out.push(TABLE[((v >> 6) & 63) as usize] as char); } else { out.push('='); }
            if chunk.len() > 2 { out.push(TABLE[(v & 63) as usize] as char); } else { out.push('='); }
        }
        out
    }
}
