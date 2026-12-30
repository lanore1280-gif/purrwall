//! SmartDNS companion for the existing PurrWall DoH endpoint.
//!
//! Public DoH clients receive the router's WAN address only for names present in
//! enabled, non-DIRECT user lists. The relay accepts those clients' TLS connections,
//! reads SNI without decrypting TLS, and asks Meow's loopback mixed port to connect
//! to that domain. Meow therefore remains the single routing/VPN decision point.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use purrwall_core::AppConfig;
use purrwall_core::config::RuleKind;
use sha2::Digest;

use crate::uci::ServiceSettings;

pub const SMARTDNS_RELAY_PORT: u16 = 8444;
const MEOW_MIXED_PORT: u16 = 7890;
const CACHE_TTL_SECS: u64 = 300;
const CLIENT_AUTH_TTL_SECS: i64 = 21_600;
const MAX_CONNECTIONS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
enum DomainPattern {
    Exact(String),
    Subdomains(String),
    DomainAndSubdomains(String),
}

impl DomainPattern {
    fn matches(&self, host: &str) -> bool {
        match self {
            Self::Exact(domain) => host == domain,
            Self::Subdomains(domain) => host.strip_suffix(domain).is_some_and(|left| left.ends_with('.')),
            Self::DomainAndSubdomains(domain) => {
                host == domain || host.strip_suffix(domain).is_some_and(|left| left.ends_with('.'))
            }
        }
    }

    fn cache_line(&self) -> String {
        match self {
            Self::Exact(domain) => format!("E {domain}"),
            Self::Subdomains(domain) => format!("D {domain}"),
            Self::DomainAndSubdomains(domain) => format!("S {domain}"),
        }
    }
}

fn now_epoch() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn normalize_host(raw: &str) -> Option<String> {
    let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 || !host.is_ascii() { return None; }
    if !host.split('.').all(|label| {
        !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return None;
    }
    Some(host)
}

fn list_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let body = line.split_once("//").map(|(before, _)| before).unwrap_or(line);
        out.extend(body.split(|c: char| c.is_whitespace() || c == ',' || c == ';')
            .map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned));
    }
    out
}

fn explicit_list_match(config: &AppConfig, host: &str) -> bool {
    for list in &config.user_lists {
        if !list.enabled || matches!(list.target.as_str(), "DIRECT" | "REJECT") { continue; }
        let tokens = match list.domain_list_type.as_str() {
            "text" => list_tokens(&list.domains_text),
            "dynamic" => list.domains.iter().flat_map(|row| list_tokens(row)).collect(),
            _ => Vec::new(),
        };
        for token in tokens {
            let Ok((kind, value)) = purrwall_core::userlists::parse_domain_token(&token) else { continue };
            let matched = match kind {
                RuleKind::Domain => host == value,
                RuleKind::DomainSuffix => host == value || host.strip_suffix(&value).is_some_and(|left| left.ends_with('.')),
                RuleKind::DomainKeyword => host.contains(&value),
                _ => false,
            };
            if matched { return true; }
        }
    }
    false
}

fn cache_path(settings: &ServiceSettings) -> PathBuf {
    Path::new(&settings.state_dir).join("smartdns-domains.txt")
}

fn cache_lock_path(settings: &ServiceSettings) -> PathBuf {
    Path::new(&settings.state_dir).join("smartdns-domains.lock")
}

fn parse_cache(raw: &str) -> Vec<DomainPattern> {
    raw.lines().filter_map(|line| {
        let (kind, domain) = line.split_once(' ')?;
        let domain = normalize_host(domain)?;
        match kind {
            "E" => Some(DomainPattern::Exact(domain)),
            "D" => Some(DomainPattern::Subdomains(domain)),
            "S" => Some(DomainPattern::DomainAndSubdomains(domain)),
            _ => None,
        }
    }).collect()
}

/// Parses the text emitted by Meow's own `convert-ruleset domain mrs` command.
/// Keeping this conversion in Meow guarantees that SmartDNS and the VPN engine
/// interpret the same binary providers, including their exact/suffix semantics.
fn parse_mrs_text(raw: &str) -> Result<Vec<DomainPattern>, String> {
    let mut patterns = Vec::new();
    for line in raw.lines() {
        let entry = line.trim();
        if entry.is_empty() || entry.starts_with('#') || entry.starts_with("//") { continue; }
        let (kind, raw_domain) = if let Some(rest) = entry.strip_prefix("+.") {
            (0, rest)
        } else if let Some(rest) = entry.strip_prefix('.') {
            (1, rest)
        } else if entry.starts_with("*.") {
            return Err(format!("unsupported single-level wildcard in Meow MRS output: {entry}"));
        } else {
            (2, entry)
        };
        let domain = normalize_host(raw_domain).ok_or_else(|| format!("invalid domain in Meow MRS output: {entry}"))?;
        patterns.push(match kind {
            0 => DomainPattern::DomainAndSubdomains(domain),
            1 => DomainPattern::Subdomains(domain),
            _ => DomainPattern::Exact(domain),
        });
    }
    if patterns.is_empty() { return Err("Meow MRS conversion returned no domains".to_owned()); }
    Ok(patterns)
}

#[cfg(unix)]
fn decode_mrs(path: &Path) -> Result<Vec<DomainPattern>, String> {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("provider.mrs");
    let tmp = std::env::temp_dir().join(format!("purrwall-smartdns-{}-{name}.txt", std::process::id()));
    let result = (|| {
        let output = Command::new("/usr/bin/meow")
            .arg("convert-ruleset").arg("domain").arg("mrs").arg(path).arg(&tmp)
            .stdin(Stdio::null()).output().map_err(|e| format!("start Meow MRS converter: {e}"))?;
        if !output.status.success() {
            return Err(format!("Meow could not decode {}: {}", path.display(), String::from_utf8_lossy(&output.stderr).trim()));
        }
        let raw = fs::read_to_string(&tmp).map_err(|e| format!("read Meow conversion for {}: {e}", path.display()))?;
        parse_mrs_text(&raw).map_err(|e| format!("{}: {e}", path.display()))
    })();
    let _ = fs::remove_file(&tmp);
    result
}

#[cfg(unix)]
fn refresh_cache(settings: &ServiceSettings, config: &AppConfig) -> Result<usize, String> {
    let mut unique = BTreeSet::new();
    for list in &config.user_lists {
        if !list.enabled || matches!(list.target.as_str(), "DIRECT" | "REJECT") { continue; }
        for community in &list.community_lists {
            let path = Path::new(&settings.working_dir).join("rule-providers")
                .join(format!("ul-{}-d-{}.mrs", list.id, community));
            if !path.is_file() {
                return Err(format!("enabled community provider is missing: {}", path.display()));
            }
            let patterns = decode_mrs(&path)?;
            for pattern in patterns { unique.insert(pattern.cache_line()); }
        }
    }
    let mut body = String::new();
    for line in &unique {
        body.push_str(line);
        body.push('\n');
    }
    let path = cache_path(settings);
    if let Some(parent) = path.parent() { fs::create_dir_all(parent).map_err(|e| format!("mkdir SmartDNS cache: {e}"))?; }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, body).map_err(|e| format!("write SmartDNS cache: {e}"))?;
    fs::rename(&tmp, &path).map_err(|e| format!("replace SmartDNS cache: {e}"))?;
    Ok(unique.len())
}

#[cfg(unix)]
fn cache_is_fresh(path: &Path) -> bool {
    fs::metadata(path).and_then(|m| m.modified()).ok()
        .and_then(|mtime| mtime.elapsed().ok())
        .is_some_and(|age| age <= Duration::from_secs(CACHE_TTL_SECS))
}

#[cfg(unix)]
fn ensure_cache(settings: &ServiceSettings, config: &AppConfig) {
    let path = cache_path(settings);
    if cache_is_fresh(&path) { return; }
    let lock = cache_lock_path(settings);
    let Ok(_guard) = fs::OpenOptions::new().write(true).create_new(true).open(&lock) else { return };
    let _ = refresh_cache(settings, config);
    let _ = fs::remove_file(lock);
}

fn community_match_from_raw(raw: &str, host: &str) -> bool {
    parse_cache(raw).iter().any(|pattern| pattern.matches(host))
}

#[cfg(unix)]
fn load_config(settings: &ServiceSettings) -> Option<AppConfig> {
    serde_json::from_str(&fs::read_to_string(&settings.config_path).ok()?).ok()
}

#[cfg(unix)]
pub fn domain_uses_vpn_list(settings: &ServiceSettings, raw_host: &str) -> bool {
    let Some(host) = normalize_host(raw_host) else { return false };
    let Some(config) = load_config(settings) else { return false };
    if explicit_list_match(&config, &host) { return true; }
    ensure_cache(settings, &config);
    fs::read_to_string(cache_path(settings)).ok()
        .is_some_and(|raw| community_match_from_raw(&raw, &host))
}

#[cfg(not(unix))]
pub fn domain_uses_vpn_list(_settings: &ServiceSettings, _raw_host: &str) -> bool { false }

fn hex_digest(bytes: &[u8]) -> String {
    sha2::Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn access_token(settings: &ServiceSettings) -> String {
    let etc = Path::new(&settings.config_path).parent().unwrap_or_else(|| Path::new("/etc/purrwall"));
    let secret = fs::read(etc.join("doh-ca.secret")).unwrap_or_default();
    hex_digest(&secret)[..32].to_owned()
}

pub fn personal_server_url(base: &str, token: &str) -> String {
    format!("{}/{}", base.trim_end_matches('/'), token)
}

pub fn request_has_access_token(settings: &ServiceSettings) -> bool {
    let path = std::env::var("PATH_INFO").unwrap_or_default();
    let expected = format!("/{}", access_token(settings));
    path == expected || path == format!("{expected}/")
}

fn client_file(client_ip: &str) -> PathBuf {
    PathBuf::from("/tmp/purrwall-smartdns-clients").join(&hex_digest(client_ip.as_bytes())[..32])
}

#[cfg(unix)]
pub fn authorize_client(client_ip: &str) {
    if client_ip.parse::<std::net::IpAddr>().is_err() { return; }
    let path = client_file(client_ip);
    if let Some(parent) = path.parent() { let _ = fs::create_dir_all(parent); }
    let _ = fs::write(path, (now_epoch() + CLIENT_AUTH_TTL_SECS).to_string());
}

#[cfg(unix)]
pub fn client_is_authorized(client_ip: &str) -> bool {
    fs::read_to_string(client_file(client_ip)).ok()
        .and_then(|raw| raw.trim().parse::<i64>().ok())
        .is_some_and(|expiry| expiry >= now_epoch())
}

#[cfg(not(unix))]
pub fn client_is_authorized(_client_ip: &str) -> bool { false }

#[cfg(unix)]
pub fn wan_ipv4() -> Option<Ipv4Addr> {
    let output = Command::new("ip").args(["-4", "-o", "addr", "show", "scope", "global"]).output().ok()?;
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 { continue; }
        let device = fields[1].trim_end_matches(':');
        if !(device.starts_with("wan") || device == "pppoe-wan" || device == "eth0") { continue; }
        if let Some(ip) = fields[3].split('/').next().and_then(|s| s.parse::<Ipv4Addr>().ok()) {
            if !ip.is_private() && !ip.is_loopback() && !ip.is_link_local() { return Some(ip); }
        }
    }
    None
}

/// Returns (normalized name, qtype, question end offset) for a one-question DNS message.
pub fn dns_question(query: &[u8]) -> Option<(String, u16, usize)> {
    if query.len() < 17 || u16::from_be_bytes([query[4], query[5]]) != 1 { return None; }
    let mut labels = Vec::new();
    let mut offset = 12usize;
    loop {
        let len = *query.get(offset)? as usize;
        offset += 1;
        if len == 0 { break; }
        if len > 63 || offset + len > query.len() { return None; }
        labels.push(std::str::from_utf8(&query[offset..offset + len]).ok()?);
        offset += len;
    }
    if offset + 4 > query.len() { return None; }
    let qtype = u16::from_be_bytes([query[offset], query[offset + 1]]);
    let host = normalize_host(&labels.join("."))?;
    Some((host, qtype, offset + 4))
}

fn dns_response_with_question(query: &[u8], question_end: usize, answers: &[u8], answer_count: u16) -> Option<Vec<u8>> {
    if query.len() < question_end || question_end < 12 { return None; }
    let mut out = Vec::with_capacity(question_end + answers.len());
    out.extend_from_slice(&query[..2]);
    out.extend_from_slice(&0x8180u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&answer_count.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&query[12..question_end]);
    out.extend_from_slice(answers);
    Some(out)
}

pub fn relay_a_response(query: &[u8], address: Ipv4Addr) -> Option<Vec<u8>> {
    let (_, qtype, end) = dns_question(query)?;
    if qtype != 1 { return None; }
    let mut answer = Vec::with_capacity(16);
    answer.extend_from_slice(&0xc00cu16.to_be_bytes());
    answer.extend_from_slice(&1u16.to_be_bytes());
    answer.extend_from_slice(&1u16.to_be_bytes());
    answer.extend_from_slice(&30u32.to_be_bytes());
    answer.extend_from_slice(&4u16.to_be_bytes());
    answer.extend_from_slice(&address.octets());
    dns_response_with_question(query, end, &answer, 1)
}

pub fn empty_dns_response(query: &[u8]) -> Option<Vec<u8>> {
    let (_, _, end) = dns_question(query)?;
    dns_response_with_question(query, end, &[], 0)
}

fn socks5_connect(domain: &str, port: u16) -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect_timeout(&format!("127.0.0.1:{MEOW_MIXED_PORT}").parse().unwrap(), Duration::from_secs(8))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    stream.write_all(&[5, 1, 0])?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting)?;
    if greeting != [5, 0] { return Err(std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "Meow SOCKS5 authentication rejected")); }
    let host = domain.as_bytes();
    if host.len() > 255 { return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "SNI too long")); }
    let mut request = vec![5, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host);
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request)?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head)?;
    if head[0] != 5 || head[1] != 0 {
        return Err(std::io::Error::new(std::io::ErrorKind::ConnectionRefused, format!("Meow SOCKS5 reply {}", head[1])));
    }
    let address_len = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            len[0] as usize
        }
        _ => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid SOCKS5 address type")),
    };
    let mut remainder = vec![0u8; address_len + 2];
    stream.read_exact(&mut remainder)?;
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)?;
    Ok(stream)
}

fn take_u16(data: &[u8], offset: &mut usize) -> Option<u16> {
    if *offset + 2 > data.len() { return None; }
    let value = u16::from_be_bytes([data[*offset], data[*offset + 1]]);
    *offset += 2;
    Some(value)
}

/// Extracts the first DNS host_name from a TLS ClientHello. No TLS keys or
/// certificate processing are involved: the original ClientHello is relayed intact.
pub fn tls_sni(data: &[u8]) -> Option<String> {
    if data.len() < 5 || data[0] != 22 { return None; }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if data.len() < 5 + record_len || record_len < 4 { return None; }
    let hello = &data[5..5 + record_len];
    if hello[0] != 1 { return None; }
    let hello_len = ((hello[1] as usize) << 16) | ((hello[2] as usize) << 8) | hello[3] as usize;
    if hello_len + 4 > hello.len() { return None; }
    let body = &hello[4..4 + hello_len];
    let mut offset = 34usize; // legacy_version + random
    if offset >= body.len() { return None; }
    let session_len = body[offset] as usize;
    offset += 1 + session_len;
    let cipher_len = take_u16(body, &mut offset)? as usize;
    offset = offset.checked_add(cipher_len)?;
    if offset >= body.len() { return None; }
    let compression_len = body[offset] as usize;
    offset += 1 + compression_len;
    let extensions_len = take_u16(body, &mut offset)? as usize;
    if offset + extensions_len > body.len() { return None; }
    let extensions_end = offset + extensions_len;
    while offset + 4 <= extensions_end {
        let kind = take_u16(body, &mut offset)?;
        let len = take_u16(body, &mut offset)? as usize;
        if offset + len > extensions_end { return None; }
        if kind == 0 {
            let extension = &body[offset..offset + len];
            let mut pos = 2usize; // server_name_list length
            while pos + 3 <= extension.len() {
                let name_type = extension[pos];
                let name_len = u16::from_be_bytes([extension[pos + 1], extension[pos + 2]]) as usize;
                pos += 3;
                if pos + name_len > extension.len() { return None; }
                if name_type == 0 {
                    return normalize_host(std::str::from_utf8(&extension[pos..pos + name_len]).ok()?);
                }
                pos += name_len;
            }
        }
        offset += len;
    }
    None
}

#[cfg(unix)]
fn handle_connection(mut client: TcpStream, settings: &ServiceSettings) -> std::io::Result<()> {
    let peer = client.peer_addr()?.ip().to_string();
    if !client_is_authorized(&peer) {
        if peer.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_private()) {
            eprintln!("purrwall smartdns: LAN test client {peer} is not authorized");
        }
        return Ok(());
    }
    client.set_read_timeout(Some(Duration::from_secs(10)))?;
    client.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut initial = Vec::with_capacity(8192);
    let mut buffer = [0u8; 4096];
    let host = loop {
        let count = client.read(&mut buffer)?;
        if count == 0 { return Ok(()); }
        initial.extend_from_slice(&buffer[..count]);
        if let Some(host) = tls_sni(&initial) { break host; }
        if initial.len() >= 65_536 { return Ok(()); }
        if initial.len() >= 5 {
            let record_len = u16::from_be_bytes([initial[3], initial[4]]) as usize;
            if initial.len() >= record_len + 5 {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "complete TLS ClientHello has no usable SNI"));
            }
        }
    };
    if !domain_uses_vpn_list(settings, &host) { return Ok(()); }
    let mut upstream = socks5_connect(&host, 443)?;
    upstream.write_all(&initial)?;
    client.set_read_timeout(None)?;
    client.set_write_timeout(None)?;
    let mut upstream_reader = upstream.try_clone()?;
    let mut client_writer = client.try_clone()?;
    let downstream = std::thread::spawn(move || {
        let copied = std::io::copy(&mut upstream_reader, &mut client_writer);
        let _ = client_writer.shutdown(std::net::Shutdown::Both);
        copied
    });
    let upstream_copy = std::io::copy(&mut client, &mut upstream);
    let _ = upstream.shutdown(std::net::Shutdown::Both);
    let downstream_copy = downstream.join().map_err(|_| std::io::Error::other("SmartDNS relay thread panicked"))?;
    upstream_copy?;
    downstream_copy?;
    Ok(())
}

#[cfg(unix)]
pub fn serve(settings: &ServiceSettings) -> Result<(), String> {
    let listener = TcpListener::bind(("0.0.0.0", SMARTDNS_RELAY_PORT)).map_err(|e| format!("bind SmartDNS {SMARTDNS_RELAY_PORT}: {e}"))?;
    let active = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        let Ok(client) = incoming else { continue };
        if active.load(Ordering::Relaxed) >= MAX_CONNECTIONS { continue; }
        active.fetch_add(1, Ordering::Relaxed);
        let active = Arc::clone(&active);
        let settings = settings.clone();
        std::thread::spawn(move || {
            if let Err(error) = handle_connection(client, &settings) {
                eprintln!("purrwall smartdns: connection failed: {error}");
            }
            active.fetch_sub(1, Ordering::Relaxed);
        });
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn serve(_settings: &ServiceSettings) -> Result<(), String> {
    Err("SmartDNS relay runs only on OpenWrt".to_owned())
}

#[cfg(unix)]
pub fn ensure_running(_settings: &ServiceSettings) -> Result<(), String> {
    if TcpStream::connect_timeout(&format!("127.0.0.1:{SMARTDNS_RELAY_PORT}").parse().unwrap(), Duration::from_millis(150)).is_ok() {
        return Ok(());
    }
    let executable = std::env::current_exe().map_err(|e| format!("current purrwall executable: {e}"))?;
    let stderr = fs::OpenOptions::new().create(true).append(true).open("/tmp/purrwall-smartdns.log")
        .map(Stdio::from).unwrap_or_else(|_| Stdio::null());
    Command::new(executable).arg("smartdns-serve")
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(stderr)
        .spawn().map_err(|e| format!("start SmartDNS relay: {e}"))?;
    Ok(())
}

#[cfg(not(unix))]
pub fn ensure_running(_settings: &ServiceSettings) -> Result<(), String> { Ok(()) }

#[cfg(unix)]
pub fn refresh(settings: &ServiceSettings) -> Result<usize, String> {
    let config = load_config(settings).ok_or_else(|| "could not load PurrWall config".to_owned())?;
    refresh_cache(settings, &config)
}

#[cfg(not(unix))]
pub fn refresh(_settings: &ServiceSettings) -> Result<usize, String> { Ok(0) }

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut out = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out
    }

    fn client_hello(host: &str) -> Vec<u8> {
        let name = host.as_bytes();
        let mut server_name = vec![0];
        server_name.extend_from_slice(&(name.len() as u16).to_be_bytes());
        server_name.extend_from_slice(name);
        let mut extension = ((server_name.len() + 2) as u16).to_be_bytes().to_vec();
        extension.extend_from_slice(&server_name);
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0x42; 32]);
        body.push(0); // session id
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.extend_from_slice(&[1, 0]); // one null compression
        body.extend_from_slice(&((extension.len() + 4) as u16).to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&(extension.len() as u16).to_be_bytes());
        body.extend_from_slice(&extension);
        let mut hello = vec![1, 0, 0, 0];
        hello[1..4].copy_from_slice(&[
            ((body.len() >> 16) & 0xff) as u8,
            ((body.len() >> 8) & 0xff) as u8,
            (body.len() & 0xff) as u8,
        ]);
        hello.extend_from_slice(&body);
        let mut record = vec![22, 3, 1];
        record.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        record.extend_from_slice(&hello);
        record
    }

    #[test]
    fn parses_sni_without_changing_client_hello() {
        let hello = client_hello("WWW.ChatGPT.com");
        assert_eq!(tls_sni(&hello).as_deref(), Some("www.chatgpt.com"));
        assert_eq!(tls_sni(&hello[..hello.len() - 1]), None);
    }

    #[test]
    fn relay_and_empty_dns_answers_keep_transaction_and_question() {
        let q = query("chatgpt.com", 1);
        let answer = relay_a_response(&q, Ipv4Addr::new(185, 39, 114, 83)).unwrap();
        assert_eq!(&answer[..2], &[0x12, 0x34]);
        assert_eq!(&answer[6..8], &[0, 1]);
        assert_eq!(&answer[answer.len() - 4..], &[185, 39, 114, 83]);
        let empty = empty_dns_response(&query("chatgpt.com", 28)).unwrap();
        assert_eq!(&empty[6..8], &[0, 0]);
    }

    #[test]
    fn meow_mrs_text_preserves_exact_and_suffix_entries() {
        let raw = "+.youtube.com\n.full.example\nfull.example\n";
        let patterns = parse_mrs_text(raw).unwrap();
        assert!(patterns.iter().any(|p| p.matches("youtube.com")));
        assert!(patterns.iter().any(|p| p.matches("www.youtube.com")));
        assert!(patterns.iter().any(|p| p.matches("www.full.example")));
        assert!(!patterns.iter().any(|p| matches!(p, DomainPattern::Subdomains(_)) && p.matches("full.example")));
        assert!(!patterns.iter().any(|p| matches!(p, DomainPattern::Exact(_)) && p.matches("www.full.example")));
    }

    #[test]
    fn real_youtube_provider_conversion_has_expected_domains() {
        // Captured from `meow convert-ruleset domain mrs ul-u1-d-youtube.mrs`.
        let raw = "+.ggpht.com\n+.googlevideo.com\n+.youtube.com\n+.youtu.be\n";
        let patterns = parse_mrs_text(raw).unwrap();
        assert!(patterns.iter().any(|p| p.matches("www.youtube.com")));
        assert!(patterns.iter().any(|p| p.matches("youtu.be")));
        assert!(!patterns.iter().any(|p| p.matches("example.com")));
    }

    #[test]
    fn cache_patterns_cover_subdomains_only_for_suffix_rules() {
        let raw = "S google.com\nE gemini.google\n";
        assert!(community_match_from_raw(raw, "mail.google.com"));
        assert!(community_match_from_raw(raw, "gemini.google"));
        assert!(!community_match_from_raw(raw, "www.gemini.google"));
        assert!(!community_match_from_raw(raw, "example.com"));
    }

    #[test]
    fn personal_urls_have_one_secret_path_component() {
        assert_eq!(personal_server_url("https://example.com/dns-query/", "abc"), "https://example.com/dns-query/abc");
    }
}
