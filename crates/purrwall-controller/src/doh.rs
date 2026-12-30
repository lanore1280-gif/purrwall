//! DoH HTTP/HTTPS server on top of OpenWrt's stock `uhttpd` + Rust CGI gateway.
//!
//! Architecture:
//! - `/etc/init.d/purrwall-doh` (procd) runs `purrwall doh-serve`, which execs a
//!   dedicated `uhttpd -f` instance on its own HTTP and HTTPS ports (separate from
//!   LuCI's ports 80/443, so toggling DoH never interrupts LuCI or Meow).
//! - `uhttpd` terminates TLS and invokes `<docroot>/cgi-bin/dns-query`, which calls
//!   `purrwall doh-cgi`. The CGI forwards the raw RFC 8484 DNS wire message over UDP
//!   to Meow (`config.dns.listen` port) and returns `application/dns-message`.
//! - Because packets go through Meow's DNS listener, `response-rules` (adblock)
//!   apply to DoH clients too.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Value, json};

use sha2::Digest;

use purrwall_core::AppConfig;
use purrwall_core::doh::{DohConfig, build_mobileconfig_full, decode_base64_any, encode_base64};

use crate::uci::ServiceSettings;

pub const INIT_DOH_PATH: &str = "/etc/init.d/purrwall-doh";
pub const INIT_DOH_H2_PATH: &str = "/etc/init.d/purrwall-doh-h2";

#[derive(Debug, Clone)]
pub struct DohPaths {
    pub docroot: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
    pub ca_cert: PathBuf,
    pub ca_secret: PathBuf,
    pub sig_file: PathBuf,
    pub nginx_cert: PathBuf,
    pub nginx_key: PathBuf,
}

pub fn paths(settings: &ServiceSettings) -> DohPaths {
    let etc_dir = Path::new(&settings.config_path).parent().unwrap_or_else(|| Path::new("/etc/purrwall")).to_path_buf();
    DohPaths {
        docroot: Path::new(&settings.working_dir).join("doh"),
        cert: etc_dir.join("doh.crt"),
        key: etc_dir.join("doh.key"),
        ca_cert: etc_dir.join("doh-ca.crt"),
        ca_secret: etc_dir.join("doh-ca.secret"),
        sig_file: etc_dir.join("doh-cert-meta.txt"),
        nginx_cert: etc_dir.join("doh-nginx.crt"),
        nginx_key: etc_dir.join("doh-nginx.key"),
    }
}

fn uci_get(args: &[&str]) -> Option<String> {
    #[cfg(unix)]
    {
        if let Ok(out) = std::process::Command::new("uci").args(args).output() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if out.status.success() && !s.is_empty() { return Some(s); }
        }
    }
    let _ = args;
    None
}

fn uci_set(args: &[&str]) -> bool {
    #[cfg(unix)]
    {
        return std::process::Command::new("uci").args(args).output().map(|o| o.status.success()).unwrap_or(false);
    }
    #[cfg(not(unix))]
    {
        let _ = args;
        true
    }
}

pub fn sync_doh_firewall(https_port: u16, enabled: bool) -> Result<(), String> {
    let current = uci_get(&["-q", "get", "firewall.purrwall_doh_https.dest_port"]);
    let target = if enabled { Some(https_port.to_string()) } else { None };
    let redirect_want = enabled && https_port != 443;
    let current_redir = uci_get(&["-q", "get", "firewall.purrwall_doh_wan443.dest_port"]);
    let redir_target = if redirect_want { Some(crate::smartdns::SMARTDNS_RELAY_PORT.to_string()) } else { None };
    if current == target && current_redir == redir_target { return Ok(()); }
    let port_str = https_port.to_string();
    if enabled {
        let _ = uci_set(&["set", "firewall.purrwall_doh_https=rule"]);
        let _ = uci_set(&["set", "firewall.purrwall_doh_https.src=wan"]);
        let _ = uci_set(&["set", "firewall.purrwall_doh_https.proto=tcp"]);
        let _ = uci_set(&["set", &format!("firewall.purrwall_doh_https.dest_port={port_str}")]);
        let _ = uci_set(&["set", "firewall.purrwall_doh_https.target=ACCEPT"]);
        let _ = uci_set(&["set", "firewall.purrwall_doh_https.name=PurrWall-DoH-HTTPS"]);
        if redirect_want {
            let _ = uci_set(&["set", "firewall.purrwall_doh_wan443=redirect"]);
            let _ = uci_set(&["set", "firewall.purrwall_doh_wan443.name=PurrWall-SmartDNS-443"]);
            let _ = uci_set(&["set", "firewall.purrwall_doh_wan443.src=wan"]);
            let _ = uci_set(&["set", "firewall.purrwall_doh_wan443.proto=tcp"]);
            let _ = uci_set(&["set", "firewall.purrwall_doh_wan443.src_dport=443"]);
            let _ = uci_set(&["set", &format!("firewall.purrwall_doh_wan443.dest_port={}", crate::smartdns::SMARTDNS_RELAY_PORT)]);
            let _ = uci_set(&["set", "firewall.purrwall_doh_wan443.target=DNAT"]);
        } else {
            let _ = uci_set(&["-q", "delete", "firewall.purrwall_doh_wan443"]);
        }
    } else {
        let _ = uci_set(&["-q", "delete", "firewall.purrwall_doh_https"]);
        let _ = uci_set(&["-q", "delete", "firewall.purrwall_doh_wan443"]);
    }
    let _ = uci_set(&["commit", "firewall"]);
    #[cfg(unix)]
    {
        let _ = std::process::Command::new("/etc/init.d/firewall").arg("reload").output();
    }
    Ok(())
}

fn now_epoch() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(1_800_000_000)
}

fn random_32() -> [u8; 32] {
    #[cfg(unix)]
    {
        if let Ok(mut f) = fs::File::open("/dev/urandom") {
            let mut b = [0u8; 32];
            if std::io::Read::read_exact(&mut f, &mut b).is_ok() { return b; }
        }
    }
    sha2::Sha256::digest(format!("{:?}-{}", std::time::SystemTime::now(), std::process::id()).as_bytes()).into()
}

fn find_valid_secret() -> [u8; 32] {
    loop {
        let b = random_32();
        if purrwall_core::doh_cert::key_from_secret(b).is_some() { return b; }
    }
}

fn ensure_root_ca(p: &DohPaths) -> Result<[u8; 32], String> {
    let existing_secret: Option<[u8; 32]> = fs::read(&p.ca_secret).ok().and_then(|b| b.try_into().ok());
    if let (Some(sec), Ok(ca_crt)) = (existing_secret, fs::read(&p.ca_cert)) {
        if ca_crt.len() > 200 { return Ok(sec); }
    }
    let sec = find_valid_secret();
    let (ca_cert, _) = purrwall_core::doh_cert::generate_root_ca(&sec, now_epoch(), sec)
        .ok_or_else(|| "не удалось сгенерировать корневой CA DoH".to_owned())?;
    write_atomic_file(&p.ca_secret, &sec, 0o600)?;
    write_atomic_file(&p.ca_cert, &ca_cert, 0o644)?;
    Ok(sec)
}

pub fn lan_ip() -> String {
    #[cfg(unix)]
    {
        if let Ok(out) = std::process::Command::new("uci").args(["-q", "get", "network.lan.ipaddr"]).output() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            let s = s.split('/').next().unwrap_or(&s).trim();
            if s.parse::<std::net::Ipv4Addr>().is_ok() { return s.to_owned(); }
        }
    }
    "192.168.1.1".to_owned()
}

fn write_atomic_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let _ = mode;
    if let Some(parent) = path.parent() { fs::create_dir_all(parent).map_err(|e| format!("mkdir {parent:?}: {e}"))?; }
    let tmp = path.with_file_name(format!(".{}.tmp.{}", path.file_name().and_then(|s| s.to_str()).unwrap_or("f"), std::process::id()));
    fs::write(&tmp, bytes).map_err(|e| format!("запись {path:?}: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)).map_err(|e| format!("chmod {path:?}: {e}"))?;
    }
    fs::rename(&tmp, path).map_err(|e| format!("rename {path:?}: {e}"))?;
    Ok(())
}

fn pem_block(label: &str, der: &[u8]) -> Vec<u8> {
    let encoded = encode_base64(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out.into_bytes()
}

pub fn h2_nginx_config_path(settings: &ServiceSettings) -> PathBuf {
    Path::new(&settings.working_dir).join("doh").join("h2-nginx.conf")
}

/// HTTP/2 TLS termination for iOS encrypted DNS. uhttpd remains the CGI backend
/// over plain loopback/LAN HTTP; nginx supplies ALPN `h2` and keeps TLS local.
pub fn ensure_h2_nginx_config(settings: &ServiceSettings, cfg: &DohConfig) -> Result<PathBuf, String> {
    let p = paths(settings);
    let path = h2_nginx_config_path(settings);
    let config = format!(
        "worker_processes 1;\npid /tmp/purrwall-doh-h2.pid;\nerror_log /tmp/purrwall-doh-h2-error.log warn;\n\
         events {{ worker_connections 256; }}\n\
         http {{\n  access_log off;\n  client_body_temp_path /tmp/purrwall-nginx-body;\n  proxy_temp_path /tmp/purrwall-nginx-proxy;\n\
         fastcgi_temp_path /tmp/purrwall-nginx-fastcgi;\n  uwsgi_temp_path /tmp/purrwall-nginx-uwsgi;\n  scgi_temp_path /tmp/purrwall-nginx-scgi;\n\
         server {{\n    listen 0.0.0.0:{https_port} ssl;\n    http2 on;\n    server_tokens off;\n\
         ssl_certificate {cert};\n    ssl_certificate_key {key};\n    ssl_protocols TLSv1.2 TLSv1.3;\n\
         client_max_body_size 32k;\n    location / {{\n      proxy_pass http://127.0.0.1:{http_port};\n\
         proxy_http_version 1.1;\n      proxy_set_header Connection \"\";\n      proxy_set_header Host $http_host;\n\
         proxy_set_header Cookie PurrWallClientIP=$remote_addr;\n      proxy_connect_timeout 5s;\n\
         proxy_read_timeout 20s;\n      proxy_send_timeout 20s;\n    }}\n  }}\n}}\n",
        https_port = cfg.https_port,
        http_port = cfg.http_port,
        cert = p.nginx_cert.to_string_lossy().replace('\\', "/"),
        key = p.nginx_key.to_string_lossy().replace('\\', "/"),
    );
    write_atomic_file(&path, config.as_bytes(), 0o644)?;
    Ok(path)
}

pub fn ensure_doh_assets(settings: &ServiceSettings, cfg: &DohConfig) -> Result<DohPaths, String> {
    let p = paths(settings);
    let cgi_dir = p.docroot.join("cgi-bin");
    fs::create_dir_all(&cgi_dir).map_err(|e| format!("создание каталога DoH: {e}"))?;
    write_atomic_file(&cgi_dir.join("dns-query"), b"#!/bin/sh\nexec /usr/bin/purrwall doh-cgi\n", 0o755)?;
    write_atomic_file(&cgi_dir.join("profile"), b"#!/bin/sh\nexec /usr/bin/purrwall doh-profile-cgi\n", 0o755)?;

    let ca_secret = ensure_root_ca(&p)?;
    let ca_cert_der = fs::read(&p.ca_cert).map_err(|e| format!("чтение CA DoH: {e}"))?;
    let lan = lan_ip();
    let custom = cfg.client_ip.trim().to_owned();
    let sans = public_san_entries(&custom);
    let sslip_name = custom.parse::<std::net::Ipv4Addr>().ok().map(|ip| format!("{ip}.sslip.io")).unwrap_or_default();
    // v6: public-only SAN. Never embed LAN/private addresses in the WAN leaf.
    let sig = format!("v6-public-only|{custom}|{sslip_name}");
    let sig_matches = fs::read_to_string(&p.sig_file).map(|s| s == sig).unwrap_or(false);

    if !sig_matches || !p.cert.is_file() || !p.key.is_file() {
        let sans = sans.clone();
        let srv_secret = find_valid_secret();
        let leaf_cert = purrwall_core::doh_cert::generate_server_cert(&srv_secret, now_epoch(), srv_secret, ca_secret, &sans)
            .ok_or_else(|| "не удалось сгенерировать сертификат сервера DoH".to_owned())?;
        let leaf_key = purrwall_core::doh_cert::leaf_private_key_der(srv_secret)
            .ok_or_else(|| "не удалось получить ключ сервера DoH".to_owned())?;
        write_atomic_file(&p.cert, &leaf_cert, 0o644)?;
        write_atomic_file(&p.key, &leaf_key, 0o600)?;
        write_atomic_file(&p.sig_file, sig.as_bytes(), 0o644)?;
    }

    let base_server_url = cfg.effective_server_url(&lan);
    let server_addrs = wan_profile_server_addresses(&base_server_url, &cfg.server_addresses(&lan));
    // The CA authenticates the server; this unguessable URL path authenticates the
    // installed DNS profile and lets the relay authorize the client's public IP.
    let server_url = crate::smartdns::personal_server_url(&base_server_url, &crate::smartdns::access_token(settings));
    let mobileconfig = build_mobileconfig_full(&server_url, &server_addrs, &ca_cert_der, now_epoch());
    write_atomic_file(&p.docroot.join("purrwall-doh.mobileconfig"), mobileconfig.as_bytes(), 0o644)?;
    write_atomic_file(&p.docroot.join("purrwall-doh-ca.crt"), &ca_cert_der, 0o644)?;
    write_atomic_file(&p.docroot.join("purrwall-doh-ca.der"), &ca_cert_der, 0o644)?;
    let leaf_der = fs::read(&p.cert).map_err(|e| format!("чтение leaf DoH для PEM: {e}"))?;
    let key_der = fs::read(&p.key).map_err(|e| format!("чтение ключа DoH для PEM: {e}"))?;
    write_atomic_file(&p.nginx_cert, &pem_block("CERTIFICATE", &leaf_der), 0o644)?;
    write_atomic_file(&p.nginx_key, &pem_block("EC PRIVATE KEY", &key_der), 0o600)?;
    ensure_h2_nginx_config(settings, cfg)?;
    Ok(p)
}

pub fn sync_doh_service(settings: &ServiceSettings, cfg: &DohConfig) -> Result<(), String> {
    #[cfg(unix)]
    {
        let init = Path::new(INIT_DOH_PATH);
        if !init.is_file() { return Ok(()); }
        if cfg.enabled {
            if !Path::new(INIT_DOH_H2_PATH).is_file() {
                return Err("не установлена служба HTTP/2 для DoH (purrwall-doh-h2)".to_owned());
            }
            ensure_doh_assets(settings, cfg)?;
            let check = std::process::Command::new("/usr/sbin/nginx")
                .args(["-t", "-c", &h2_nginx_config_path(settings).to_string_lossy()]).output()
                .map_err(|e| format!("проверка nginx для DoH: {e}"))?;
            if !check.status.success() {
                return Err(format!("конфигурация nginx DoH невалидна: {}", String::from_utf8_lossy(&check.stderr).trim()));
            }
            sync_doh_firewall(cfg.https_port, true)?;
            // The stock uhttpd instance serves only HTTP/CGI; nginx owns public HTTPS + h2.
            let _ = std::process::Command::new(INIT_DOH_PATH).arg("enable").output();
            let out = std::process::Command::new(INIT_DOH_PATH).arg("restart").output()
                .map_err(|e| format!("запуск purrwall-doh: {e}"))?;
            if !out.status.success() {
                return Err(format!("purrwall-doh restart не выполнен: {}", String::from_utf8_lossy(&out.stderr).trim()));
            }
            let h2 = std::process::Command::new(INIT_DOH_H2_PATH).arg("enable").output();
            let _ = h2;
            let out = std::process::Command::new(INIT_DOH_H2_PATH).arg("restart").output()
                .map_err(|e| format!("запуск purrwall-doh-h2: {e}"))?;
            if !out.status.success() {
                return Err(format!("purrwall-doh-h2 restart не выполнен: {}", String::from_utf8_lossy(&out.stderr).trim()));
            }
            // procd restarts asynchronously: wait until nginx binds public HTTPS.
            for _ in 0..30 {
                if TcpStream::connect_timeout(&format!("127.0.0.1:{}", cfg.https_port).parse().unwrap(), Duration::from_millis(150)).is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(120));
            }
        } else {
            let _ = std::process::Command::new(INIT_DOH_H2_PATH).arg("stop").output();
            let _ = std::process::Command::new(INIT_DOH_H2_PATH).arg("disable").output();
            let _ = std::process::Command::new(INIT_DOH_PATH).arg("stop").output();
            let _ = std::process::Command::new(INIT_DOH_PATH).arg("disable").output();
            let _ = sync_doh_firewall(cfg.https_port, false);
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (settings, cfg);
        Ok(())
    }
}

/// `ServerAddresses` for the WAN `.mobileconfig`: pin IP literals only.
///
/// A hostname-based ServerURL (for example `<wan-ip>.sslip.io`) must NOT carry a
/// pinned address: the WAN IP is dynamic, and a profile with the old address turns
/// into a dead resolver on every network (Wi-Fi and cellular) after the lease
/// changes. With `ServerAddresses` omitted iOS bootstraps the hostname through the
/// network resolver and follows IP changes by itself. The LAN profile keeps its
/// explicit LAN address because `purrwall.local` must not be resolved via mDNS/DNS.
pub fn public_san_entries(custom: &str) -> Vec<String> {
    let custom = custom.trim();
    if custom.is_empty() { return Vec::new(); }
    let is_public = match custom.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => !is_non_public_ipv4(ip),
        Ok(std::net::IpAddr::V6(ip)) => !(ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local() || ip.is_unspecified()),
        Err(_) => true, // public DNS name
    };
    if !is_public { return Vec::new(); }
    let mut out = vec![custom.to_owned()];
    if let Ok(ip) = custom.parse::<std::net::Ipv4Addr>() {
        out.push(format!("{ip}.sslip.io"));
    }
    out
}

pub fn wan_profile_server_addresses(server_url: &str, configured: &[String]) -> Vec<String> {
    if purrwall_core::doh::url_host(server_url).parse::<std::net::IpAddr>().is_ok() {
        configured.to_vec()
    } else {
        Vec::new()
    }
}

/// Refresh DoH assets after WAN events (hotplug `ifup`).
///
/// The leaf certificate embeds the WAN IP and its `<ip>.sslip.io` SAN, so it has to
/// be regenerated when the provider hands out a new address. uhttpd is restarted
/// only when the certificate signature inputs actually changed; otherwise this is a
/// cheap no-op. Does nothing when DoH is disabled.
pub fn refresh_doh_on_wan_change(settings: &ServiceSettings) -> Result<(), String> {
    #[cfg(unix)]
    {
        let raw = fs::read_to_string(&settings.config_path).map_err(|e| format!("чтение config.json: {e}"))?;
        let config: AppConfig = serde_json::from_str(&raw).map_err(|e| format!("разбор config.json: {e}"))?;
        if !config.doh.enabled || !Path::new(INIT_DOH_PATH).is_file() { return Ok(()); }
        let p = paths(settings);
        let before = fs::read_to_string(&p.sig_file).unwrap_or_default();
        let config_path = h2_nginx_config_path(settings);
        let before_config = fs::read_to_string(&config_path).unwrap_or_default();
        sync_doh_firewall(config.doh.https_port, true)?;
        ensure_doh_assets(settings, &config.doh)?;
        let after = fs::read_to_string(&p.sig_file).unwrap_or_default();
        let after_config = fs::read_to_string(&config_path).unwrap_or_default();
        if (before != after || before_config != after_config) && Path::new(INIT_DOH_H2_PATH).is_file() {
            let _ = std::process::Command::new(INIT_DOH_H2_PATH).arg("restart").output();
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = settings;
        Ok(())
    }
}

pub fn doh_serve(settings: &ServiceSettings) -> Result<(), String> {
    let raw = fs::read_to_string(&settings.config_path).map_err(|e| format!("чтение config.json: {e}"))?;
    let config: AppConfig = serde_json::from_str(&raw).map_err(|e| format!("разбор config.json: {e}"))?;
    if !config.doh.enabled { return Err("DoH выключен в конфигурации".to_owned()); }
    let p = ensure_doh_assets(settings, &config.doh)?;
    #[cfg(unix)]
    crate::smartdns::ensure_running(settings)?;
    let http_arg = format!("0.0.0.0:{}", config.doh.http_port);
    let args = [
        "-f", "-h", &p.docroot.to_string_lossy(),
        "-x", "/cgi-bin", "-D", "-t", "10", "-T", "15", "-n", "32", "-N", "64", "-k", "20",
        "-p", &http_arg,
    ];
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = std::process::Command::new("/usr/sbin/uhttpd").args(args).exec();
        Err(format!("не удалось запустить uhttpd для DoH: {err}"))
    }
    #[cfg(not(unix))]
    {
        let _ = args;
        Err("DoH-сервер запускается только на OpenWrt".to_owned())
    }
}

pub fn build_cgi_http_response(status: u16, reason: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let head = format!(
        "Status: {status} {reason}\r\nContent-Type: {content_type}\r\nCache-Control: no-store\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut out = Vec::with_capacity(head.len() + body.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body);
    out
}

pub fn url_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h = u8::from_str_radix(&text[i + 1..i + 3], 16);
            if let Ok(v) = h { out.push(v); i += 3; continue; }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn extract_cgi_query(method: &str, query_string: &str, body: &[u8]) -> Result<Vec<u8>, (u16, &'static str, String)> {
    let dns_bytes = if method.eq_ignore_ascii_case("POST") {
        body.to_vec()
    } else if method.eq_ignore_ascii_case("GET") {
        let encoded = query_string.split('&').find_map(|part| part.strip_prefix("dns="))
            .ok_or((400, "Bad Request", "GET /cgi-bin/dns-query requires base64url 'dns' parameter".to_owned()))?;
        let decoded_param = url_decode(encoded).replace(' ', "+");
        decode_base64_any(&decoded_param).map_err(|e| (400, "Bad Request", format!("invalid base64url: {e}")))?
    } else {
        return Err((405, "Method Not Allowed", "only GET and POST are supported".to_owned()));
    };
    if dns_bytes.len() < 12 || dns_bytes.len() > 16_384 {
        return Err((400, "Bad Request", "DNS message length must be 12..16384 bytes".to_owned()));
    }
    Ok(dns_bytes)
}

fn meow_dns_port(settings: &ServiceSettings) -> u16 {
    dns_runtime_config(settings).0
}

fn dns_runtime_config(settings: &ServiceSettings) -> (u16, String) {
    fs::read_to_string(&settings.config_path).ok()
        .and_then(|raw| serde_json::from_str::<AppConfig>(&raw).ok())
        .map(|c| {
            let port = c.dns.listen.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()).unwrap_or(1053);
            (port, c.dns.fake_ip_range)
        })
        .unwrap_or_else(|| (1053, "198.18.0.0/16".to_owned()))
}

/// Parses `a.b.c.d/nn` into (network, mask) for fake-ip detection.
pub fn parse_ipv4_cidr(range: &str) -> Option<(u32, u32)> {
    let (ip, prefix) = range.trim().split_once('/')?;
    let octets: Vec<u8> = ip.split('.').map(|p| p.parse::<u8>().ok()).collect::<Option<Vec<_>>>()?;
    if octets.len() != 4 { return None; }
    let bits: u8 = prefix.trim().parse().ok()?;
    if bits > 32 { return None; }
    let addr = u32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]]);
    let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
    Some((addr & mask, mask))
}

fn skip_dns_name(msg: &[u8], mut i: usize) -> Option<usize> {
    while i < msg.len() {
        let len = msg[i];
        if len & 0xc0 == 0xc0 { return Some(i + 2); }
        i += 1;
        if len == 0 { return Some(i); }
        i += len as usize;
    }
    None
}

/// True when any A record of the answer sits inside Meow's fake-ip pool.
pub fn dns_answer_uses_fake_ip(resp: &[u8], range: &str) -> bool {
    let Some((network, mask)) = parse_ipv4_cidr(range) else { return false };
    if resp.len() < 12 { return false; }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut i = 12usize;
    for _ in 0..qd {
        let Some(next) = skip_dns_name(resp, i) else { return false };
        i = next + 4;
    }
    for _ in 0..an {
        let Some(next) = skip_dns_name(resp, i) else { return false };
        i = next;
        if i + 10 > resp.len() { return false; }
        let rtype = u16::from_be_bytes([resp[i], resp[i + 1]]);
        let rdlen = u16::from_be_bytes([resp[i + 8], resp[i + 9]]) as usize;
        i += 10;
        if i + rdlen > resp.len() { return false; }
        if rtype == 1 && rdlen == 4 {
            let addr = u32::from_be_bytes([resp[i], resp[i + 1], resp[i + 2], resp[i + 3]]);
            if addr & mask == network { return true; }
        }
        i += rdlen;
    }
    false
}

/// Fake-ip addresses (198.18.0.0/16) are meaningful only for LAN clients whose
/// traffic the router itself intercepts. A phone that talks DoH over LTE receives
/// the same answer but has no route to it, so every site looks "offline" even
/// though TLS and DNS both work. Re-resolve such names through a public resolver
/// and hand out real addresses. Answers that Meow already blocks (0.0.0.0 /
/// NXDOMAIN for adblock) contain no fake-ip and pass through unchanged.
fn resolve_via_public_upstream(query: &[u8]) -> Option<Vec<u8>> {
    for server in ["1.1.1.1:53", "8.8.8.8:53"] {
        let attempt = (|| -> std::io::Result<Vec<u8>> {
            let sock = UdpSocket::bind("0.0.0.0:0")?;
            sock.set_read_timeout(Some(Duration::from_millis(2500)))?;
            sock.send_to(query, server)?;
            let mut buf = [0u8; 8192];
            for _ in 0..4 {
                let (n, _) = sock.recv_from(&mut buf)?;
                if n >= 2 && buf[..2] == query[..2] { return Ok(buf[..n].to_vec()); }
            }
            Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "no matching upstream DNS response"))
        })();
        if let Ok(resp) = attempt { return Some(resp); }
    }
    None
}

/// Only WAN clients need real addresses: a LAN client sits behind the router's
/// TPROXY, where fake-ip is what lets Meow apply the domain routing lists (VPN /
/// DIRECT). Replacing fake-ip for LAN clients would silently turn VPN-listed
/// sites into DIRECT ones on the home Wi-Fi.
pub fn doh_client_needs_real_addresses(remote_addr: &str) -> bool {
    let ip = remote_addr.trim();
    if let Ok(v4) = ip.parse::<std::net::Ipv4Addr>() {
        return !is_non_public_ipv4(v4);
    }
    if let Ok(v6) = ip.parse::<std::net::Ipv6Addr>() {
        return !(v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local());
    }
    true
}

#[cfg(unix)]
fn replace_fake_ip_answer(settings: &ServiceSettings, query: &[u8], resp: Vec<u8>, remote_addr: &str) -> Vec<u8> {
    if !doh_client_needs_real_addresses(remote_addr) { return resp; }
    let (_, range) = dns_runtime_config(settings);
    let uses_fake_ip = dns_answer_uses_fake_ip(&resp, &range);
    if let Some((host, qtype, _)) = crate::smartdns::dns_question(query)
        && crate::smartdns::domain_uses_vpn_list(settings, &host)
    {
        // A listed HTTPS site is directed to the WAN SNI relay, which passes the
        // untouched TLS stream to Meow's domain rules. Keep adblock/NXDOMAIN answers.
        if qtype == 1 && uses_fake_ip {
            if let Some(wan_ip) = crate::smartdns::wan_ipv4()
                && let Some(answer) = crate::smartdns::relay_a_response(query, wan_ip)
            {
                return answer;
            }
        }
        // Do not let AAAA or HTTPS/SVCB hints bypass the IPv4 relay. Suppressing
        // HTTPS records also avoids ECH hiding the SNI needed by the relay.
        if matches!(qtype, 28 | 65) && resp.len() >= 12 && resp[3] & 0x0f == 0 {
            if let Some(answer) = crate::smartdns::empty_dns_response(query) { return answer; }
        }
    }
    if !uses_fake_ip { return resp; }
    resolve_via_public_upstream(query).unwrap_or(resp)
}

/// nginx connects to the CGI backend from loopback and supplies the real peer in
/// a dedicated cookie (uhttpd strips custom X-* headers). Only that loopback hop may assert it; direct CGI
/// calls and untrusted LAN headers cannot impersonate another client address.
fn client_ip_from_proxy_cookie(raw: Option<&str>) -> Option<String> {
    raw?.split(';').map(str::trim).find_map(|part| part.strip_prefix("PurrWallClientIP=")).map(str::to_owned)
}

pub fn effective_doh_client_ip(direct: &str, forwarded: Option<&str>) -> String {
    let direct_loopback = direct.trim().parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if direct_loopback {
        if let Some(value) = forwarded.and_then(|value| value.trim().parse::<std::net::IpAddr>().ok()) {
            return value.to_string();
        }
    }
    direct.to_owned()
}

pub fn doh_cgi_run(settings: &ServiceSettings) -> (u16, &'static str, &'static str, Vec<u8>) {
    let method = std::env::var("REQUEST_METHOD").unwrap_or_else(|_| "GET".into());
    let qs = std::env::var("QUERY_STRING").unwrap_or_default();
    #[cfg(unix)]
    let client_ip = effective_doh_client_ip(
        &std::env::var("REMOTE_ADDR").unwrap_or_else(|_| "unknown".into()),
        client_ip_from_proxy_cookie(std::env::var("HTTP_COOKIE").ok().as_deref()).as_deref(),
    );
    let mut body = Vec::new();
    if method.eq_ignore_ascii_case("POST") {
        let len = std::env::var("CONTENT_LENGTH").ok().and_then(|s| s.trim().parse::<usize>().ok()).unwrap_or(0);
        if len > 16_384 {
            return (413, "Payload Too Large", "text/plain", b"DNS message too large".to_vec());
        }
        let mut limited = std::io::stdin().take(len as u64);
        if limited.read_to_end(&mut body).is_err() || body.len() != len {
            return (400, "Bad Request", "text/plain", b"could not read full request body".to_vec());
        }
    }
    if method.eq_ignore_ascii_case("GET") && !qs.split('&').any(|part| part.starts_with("dns=")) {
        let msg = "PurrWall DoH is RUNNING / PurrWall DoH РАБОТАЕТ.\r\n\r\nЭто служебный адрес DNS-over-HTTPS, а не сайт: он отвечает только на DNS-запросы с параметром ?dns=... (RFC 8484).\r\nЧтобы включить DoH на iPhone, скачайте профиль по адресу /cgi-bin/profile и активируйте его в разделе: Настройки → Основные → VPN, DNS и управление устройством → DNS.\r\n";
        return (200, "OK", "text/plain; charset=utf-8", msg.as_bytes().to_vec());
    }
    #[cfg(unix)]
    if doh_client_needs_real_addresses(&client_ip) && !crate::smartdns::request_has_access_token(settings) {
        return (403, "Forbidden", "text/plain; charset=utf-8", b"This DoH endpoint requires the personal URL from the installed PurrWall profile".to_vec());
    }
    let query = match extract_cgi_query(&method, &qs, &body) {
        Ok(q) => q,
        Err((st, reason, msg)) => return (st, reason, "text/plain", msg.into_bytes()),
    };
    let port = meow_dns_port(settings);
    let result = (|| -> std::io::Result<Vec<u8>> {
        let sock = UdpSocket::bind("127.0.0.1:0")?;
        sock.set_read_timeout(Some(Duration::from_millis(4000)))?;
        sock.send_to(&query, ("127.0.0.1", port))?;
        let mut buf = [0u8; 8192];
        for _ in 0..4 {
            let (n, _) = sock.recv_from(&mut buf)?;
            if n >= 2 && buf[..2] == query[..2] { return Ok(buf[..n].to_vec()); }
        }
        Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "no matching DNS response id"))
    })();
    #[cfg(unix)]
    let last_domain = crate::adblock_stats::parse_dns_payload(&query).unwrap_or_default();
    match result {
        Ok(resp) => {
            #[cfg(unix)]
            let resp = replace_fake_ip_answer(settings, &query, resp, &client_ip);
            #[cfg(unix)]
            if doh_client_needs_real_addresses(&client_ip) { crate::smartdns::authorize_client(&client_ip); }
            #[cfg(unix)]
            record_activity(true, &client_ip, &last_domain);
            (200, "OK", "application/dns-message", resp)
        }
        Err(e) => {
            #[cfg(unix)]
            record_activity(false, &client_ip, &last_domain);
            (502, "Bad Gateway", "text/plain", format!("upstream DNS timeout/error: {e}").into_bytes())
        }
    }
}

pub fn doh_cgi_main(settings: &ServiceSettings) {
    let (status, reason, ctype, body) = doh_cgi_run(settings);
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(&build_cgi_http_response(status, reason, ctype, &body));
    let _ = out.flush();
}

fn activity_file() -> PathBuf { PathBuf::from("/tmp/purrwall-doh-activity.json") }

#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DohActivity {
    pub queries_total: u64,
    pub ok_queries: u64,
    pub last_query_epoch: i64,
    pub last_client_ip: String,
    pub last_domain: String,
}

#[cfg(unix)]
fn record_activity(ok: bool, client_ip: &str, domain: &str) {
    let mut a: DohActivity = fs::read(activity_file()).ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or_default();
    a.queries_total += 1;
    if ok { a.ok_queries += 1; }
    a.last_query_epoch = now_epoch();
    a.last_client_ip = client_ip.to_owned();
    a.last_domain = domain.to_owned();
    if let Ok(raw) = serde_json::to_vec(&a) {
        let _ = write_atomic_file(&activity_file(), &raw, 0o644);
    }
}

pub fn activity_view() -> Value {
    let a: DohActivity = fs::read(activity_file()).ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or_default();
    let now = now_epoch();
    let seconds_since = if a.last_query_epoch > 0 { Some(now.saturating_sub(a.last_query_epoch).max(0)) } else { None };
    let active_now = seconds_since.map(|s| s <= 15).unwrap_or(false);
    json!({
        "queriesTotal": a.queries_total,
        "okQueries": a.ok_queries,
        "lastQueryEpoch": a.last_query_epoch,
        "secondsSinceLast": seconds_since,
        "lastClientIp": a.last_client_ip,
        "lastDomain": a.last_domain,
        "activeNow": active_now,
    })
}

pub fn doh_profile_cgi_main(settings: &ServiceSettings) {
    let qs = std::env::var("QUERY_STRING").unwrap_or_default();
    let wants_lan = qs.split('&').any(|part| part == "lan=1");
    if wants_lan {
        let cfg = fs::read_to_string(&settings.config_path).ok()
            .and_then(|raw| serde_json::from_str::<AppConfig>(&raw).ok())
            .map(|c| c.doh).unwrap_or_default();
        let ip = lan_ip();
        let server_url = cfg.lan_server_url(&ip);
        let server_addrs = cfg.lan_server_addresses(&ip);
        let p = paths(settings);
        if let (Ok(_), Ok(ca_der)) = (ensure_doh_assets(settings, &cfg), fs::read(&p.ca_cert)) {
            let xml = build_mobileconfig_full(&server_url, &server_addrs, &ca_der, now_epoch());
            let mut out = std::io::stdout().lock();
            let head = format!(
                "Status: 200 OK\r\nContent-Type: application/x-apple-aspen-config\r\nContent-Disposition: attachment; filename=\"purrwall-doh-lan.mobileconfig\"\r\nContent-Length: {}\r\n\r\n",
                xml.len()
            );
            let _ = out.write_all(head.as_bytes());
            let _ = out.write_all(xml.as_bytes());
            let _ = out.flush();
            return;
        }
    }
    let path = paths(settings).docroot.join("purrwall-doh.mobileconfig");
    match fs::read(&path) {
        Ok(bytes) => {
            let mut out = std::io::stdout().lock();
            let head = format!(
                "Status: 200 OK\r\nContent-Type: application/x-apple-aspen-config\r\nContent-Disposition: attachment; filename=\"purrwall-doh.mobileconfig\"\r\nContent-Length: {}\r\n\r\n",
                bytes.len()
            );
            let _ = out.write_all(head.as_bytes());
            let _ = out.write_all(&bytes);
            let _ = out.flush();
        }
        Err(_) => {
            let mut out = std::io::stdout().lock();
            let body = b"Profile is not ready - enable DoH first";
            let head = format!("Status: 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n", body.len());
            let _ = out.write_all(head.as_bytes());
            let _ = out.write_all(body);
            let _ = out.flush();
        }
    }
}

fn is_non_public_ipv4(ip: std::net::Ipv4Addr) -> bool {
    ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified()
        || ip.octets()[0] == 0
        || (ip.octets()[0] == 100 && (64..=127).contains(&ip.octets()[1])) // CGNAT 100.64/10
        || ip.octets()[0] == 169 && ip.octets()[1] == 254
}

fn client_host_kind(host: &str) -> &'static str {
    let h = host.trim();
    if h.is_empty() { return "empty"; }
    if let Ok(v4) = h.parse::<std::net::Ipv4Addr>() {
        return if is_non_public_ipv4(v4) { "private" } else { "public" };
    }
    if let Ok(v6) = h.parse::<std::net::Ipv6Addr>() {
        return if v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local() { "private" } else { "public" };
    }
    "hostname"
}

fn wan_info() -> (String, String, bool) {
    let mut wan_ip = String::new();
    let mut gw = String::new();
    #[cfg(unix)]
    {
        if let Ok(out) = std::process::Command::new("ip").args(["-4", "-o", "addr", "show", "scope", "global"]).output() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() < 4 { continue; }
                let dev = parts[1].trim_end_matches(':');
                if dev.starts_with("wan") || dev == "eth0" || dev == "pppoe-wan" {
                    if let Some(addr) = parts[3].split('/').next() {
                        wan_ip = addr.to_owned();
                        break;
                    }
                }
            }
        }
        if let Ok(out) = std::process::Command::new("ip").args(["route", "show", "default", "dev", "wan"]).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            let parts: Vec<&str> = text.split_whitespace().collect();
            if let Some(pos) = parts.iter().position(|p| *p == "via") {
                if let Some(g) = parts.get(pos + 1) { gw = (*g).to_owned(); }
            }
        }
    }
    let double_nat = wan_ip.parse::<std::net::Ipv4Addr>().map(is_non_public_ipv4).unwrap_or(false);
    (wan_ip, gw, double_nat)
}

pub fn snapshot_doh(settings: &ServiceSettings, cfg: &DohConfig) -> Value {
    let ip = lan_ip();
    let server_url = cfg.effective_server_url(&ip);
    let lan_server_url = cfg.lan_server_url(&ip);
    let port = cfg.https_port;
    let running = cfg.enabled && TcpStream::connect_timeout(&format!("127.0.0.1:{port}").parse().unwrap(), Duration::from_millis(300)).is_ok();
    let (wan_ip, wan_gw, double_nat) = wan_info();
    let kind = client_host_kind(&cfg.client_ip);
    let mut warnings: Vec<String> = Vec::new();
    if cfg.enabled {
        if kind == "private" {
            warnings.push(format!("Адрес {} — частный (локальный). Из мобильного интернета (LTE/5G) телефон НЕ сможет его найти — пакеты уйдут внутрь сети оператора. Он работает только в домашней Wi-Fi или при VPN-соединении с домашней сетью.", cfg.client_ip.trim()));
        }
        if double_nat {
            let gw_show = if wan_gw.is_empty() { "вышестоящем роутере".to_owned() } else { format!("вышестоящем роутере ({wan_gw})") };
            warnings.push(format!("Роутер стоит за двойным NAT: его WAN-адрес {wan_ip} частный, публичный внешний IP принадлежит {gw_show}. Чтобы DoH работал из мобильного интернета, на {gw_show} нужен проброс внешнего TCP-порта (например 443 или 9443) на {wan_ip}:{port}. Без проброса пакеты на публичный IP не попадут на этот роутер."));
        }
    }
    let _ = settings;
    let rest = server_url.trim().split_once("://").map(|x| x.1).unwrap_or(server_url.trim());
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let https_profile_url = format!("https://{authority}/cgi-bin/profile");
    let server_addresses = cfg.server_addresses(&ip);
    json!({
        "enabled": cfg.enabled,
        "clientIp": cfg.client_ip,
        "clientHostKind": kind,
        "customServerUrl": cfg.server_url,
        "lanIp": ip,
        "wanIp": wan_ip,
        "wanGateway": wan_gw,
        "doubleNat": double_nat,
        "httpPort": cfg.http_port,
        "httpsPort": cfg.https_port,
        "serverUrl": server_url,
        "lanServerUrl": lan_server_url,
        "httpServerUrl": format!("http://{}:{}/cgi-bin/dns-query", ip, cfg.http_port),
        "profileUrl": cfg.profile_download_url(&ip),
        "httpsProfileUrl": https_profile_url,
        "serverAddresses": server_addresses,
        "lanProfileUrl": cfg.lan_profile_download_url(&ip),
        "caUrl": cfg.ca_download_url(&ip),
        "warnings": warnings,
        "running": running,
        "activity": activity_view(),
    })
}


#[cfg(test)]
mod tests {
    use super::{client_ip_from_proxy_cookie, dns_answer_uses_fake_ip, effective_doh_client_ip, parse_ipv4_cidr, public_san_entries, wan_profile_server_addresses};

    fn dns_answer(a_record: [u8; 4]) -> Vec<u8> {
        let mut msg = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        msg.extend_from_slice(b"\x07example\x03com\x00");
        msg.extend_from_slice(&[0, 1, 0, 1]);
        msg.extend_from_slice(&[0xc0, 0x0c]);
        msg.extend_from_slice(&[0, 1, 0, 1]);
        msg.extend_from_slice(&[0, 0, 0, 1]);
        msg.extend_from_slice(&[0, 4]);
        msg.extend_from_slice(&a_record);
        msg
    }

    #[test]
    fn fake_ip_answers_are_detected_but_real_and_blocked_are_not() {
        assert!(dns_answer_uses_fake_ip(&dns_answer([198, 18, 0, 84]), "198.18.0.0/16"));
        assert!(!dns_answer_uses_fake_ip(&dns_answer([142, 250, 74, 110]), "198.18.0.0/16"));
        assert!(!dns_answer_uses_fake_ip(&dns_answer([0, 0, 0, 0]), "198.18.0.0/16"), "adblock null answer");
        assert!(!dns_answer_uses_fake_ip(&dns_answer([198, 19, 0, 1]), "198.18.0.0/16"));
        assert!(dns_answer_uses_fake_ip(&dns_answer([198, 19, 0, 1]), "198.18.0.0/15"));
        assert!(!dns_answer_uses_fake_ip(&[0u8; 4], "198.18.0.0/16"));
    }

    #[test]
    fn only_loopback_proxy_may_forward_the_real_client_ip() {
        assert_eq!(effective_doh_client_ip("127.0.0.1", Some("198.51.100.44")), "198.51.100.44");
        assert_eq!(effective_doh_client_ip("192.168.1.55", Some("198.51.100.44")), "192.168.1.55");
        assert_eq!(effective_doh_client_ip("127.0.0.1", Some("not-an-ip")), "127.0.0.1");
        assert_eq!(client_ip_from_proxy_cookie(Some("other=1; PurrWallClientIP=198.51.100.8")).as_deref(), Some("198.51.100.8"));
    }

    #[test]
    fn cidr_parser_validates_input() {
        assert_eq!(parse_ipv4_cidr("198.18.0.0/16"), Some((u32::from_be_bytes([198, 18, 0, 0]), 0xffff0000)));
        assert_eq!(parse_ipv4_cidr("198.18.0.0/33"), None);
        assert_eq!(parse_ipv4_cidr("not-an-ip/16"), None);
        assert_eq!(parse_ipv4_cidr("198.18.0.0"), None);
    }

    #[test]
    fn public_certificate_sans_never_include_lan_addresses() {
        assert!(public_san_entries("192.168.1.1").is_empty());
        assert_eq!(public_san_entries("203.0.113.10"), vec!["203.0.113.10", "203.0.113.10.sslip.io"]);
    }

    #[test]
    fn wan_profile_does_not_pin_dynamic_ip_for_hostname_url() {
        let configured = vec!["203.0.113.10".to_owned()];
        let out = wan_profile_server_addresses("https://203.0.113.10.sslip.io/cgi-bin/dns-query", &configured);
        assert!(out.is_empty(), "hostname URL must not pin a dynamic WAN IP");
    }

    #[test]
    fn wan_profile_keeps_ip_literal_urls() {
        let configured = vec!["192.168.1.1".to_owned()];
        let out = wan_profile_server_addresses("https://192.168.1.1:8443/cgi-bin/dns-query", &configured);
        assert_eq!(out, configured);
    }

    #[test]
    fn mobileconfig_omits_server_addresses_only_for_hostname_profiles() {
        let wan = purrwall_core::doh::build_mobileconfig_full(
            "https://203.0.113.10.sslip.io/cgi-bin/dns-query",
            &wan_profile_server_addresses("https://203.0.113.10.sslip.io/cgi-bin/dns-query", &["203.0.113.10".to_owned()]),
            &[1, 2, 3],
            1,
        );
        assert!(!wan.contains("ServerAddresses"));
        assert!(wan.contains("203.0.113.10.sslip.io"));

        let lan = purrwall_core::doh::build_mobileconfig_full(
            "https://purrwall.local:8443/cgi-bin/dns-query",
            &["192.168.1.1".to_owned()],
            &[1, 2, 3],
            1,
        );
        assert!(lan.contains("ServerAddresses"));
        assert!(lan.contains("192.168.1.1"));
    }
}
