//! Priority-ordered DNS for the VPN tunnel with automatic failover and ping checks.
//!
//! Meow queries its `dns.nameserver` list concurrently rather than strictly in
//! priority order. The `dns-priority-daemon` (a separate procd instance, never
//! blocking adblock stats) probes the rendered tunnel DNS list from top to bottom
//! and applies the first reachable server through Meow's runtime API
//! (`PATCH /configs` -> HTTP 204, no Meow restart). If the top server stops
//! responding, the next reachable one takes over; when it recovers, the daemon
//! switches back to the higher-priority server automatically.

use std::fs;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::rpc::MeowClient;
use crate::uci::ServiceSettings;

pub const MAX_DNS_SERVERS: usize = 16;

fn now_epoch() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Validates and deduplicates a user-supplied priority list (order preserved: index 0 = highest priority).
pub fn normalize_servers(servers: &[String]) -> Result<Vec<String>, String> {
    if servers.len() > MAX_DNS_SERVERS {
        return Err(format!("Можно добавить не более {MAX_DNS_SERVERS} DNS-серверов"));
    }
    let mut out: Vec<String> = Vec::new();
    for raw in servers {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        validate_server_entry(s)?;
        if !out.iter().any(|existing| existing == s) {
            out.push(s.to_owned());
        }
    }
    Ok(out)
}

pub fn validate_server_entry(s: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > 200 || s.chars().any(char::is_whitespace) || s.chars().any(char::is_control) {
        return Err(format!("Некорректный DNS-адрес «{s}»: без пробелов и переносов, до 200 символов"));
    }
    if s.starts_with("https://") || s.starts_with("http://") || s.starts_with("tls://") {
        let rest = s.split_once("://").map(|x| x.1).unwrap_or("");
        if rest.split(['/', '?', '#']).next().unwrap_or("").is_empty() {
            return Err(format!("В URL DNS не указан хост: {s}"));
        }
        return Ok(());
    }
    if s.parse::<IpAddr>().is_ok() || s.parse::<std::net::SocketAddr>().is_ok() {
        return Ok(());
    }
    return Err(format!("Укажите IP-адрес DNS (например 1.1.1.1 или 77.88.8.8) или полную ссылку https://…/dns-query: «{s}»"));
}


/// Renders one user DNS entry for Meow's `nameserver` when DNS goes via the VPN tunnel.
/// Encrypted DNS (DoH) uses `?proxy=<tag>` (fragment `#` would be parsed as TLS SNI);
/// plain UDP/DoT keeps `#PROXY` proxy routing.
pub fn render_tunnel_nameserver(entry: &str, tag_encoded: &str) -> String {
    if entry.contains("#") && !entry.starts_with("http") {
        // Already has an explicit tag: replace fragment cleanly.
        let base = entry.split('#').next().unwrap_or(entry);
        return format!("{base}#{tag_encoded}");
    }
    if entry.starts_with("https://") || entry.starts_with("http://") {
        if entry.contains("proxy=") {
            return entry.to_owned();
        }
        let sep = if entry.contains('?') { '&' } else { '?' };
        format!("{entry}{sep}proxy={tag_encoded}")
    } else if entry.starts_with("tls://") {
        format!("{entry}#{tag_encoded}")
    } else {
        format!("{entry}#{tag_encoded}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeTarget {
    pub host: String,
    pub port: u16,
    pub plain_dns: bool,
}

pub fn parse_probe_target(entry: &str) -> Result<ProbeTarget, String> {
    // Rendered Meow entries may carry `#PROXY` (plain/DoT) or `?proxy=...` (DoH):
    // validate and parse the bare resolver address without routing tags.
    let bare_entry = entry.split(['#', '?']).next().unwrap_or(entry);
    validate_server_entry(bare_entry)?;
    let (plain_dns, default_port, after_scheme) = if let Some(rest) = entry.strip_prefix("https://") {
        (false, 443, rest)
    } else if let Some(rest) = entry.strip_prefix("http://") {
        (false, 80, rest)
    } else if let Some(rest) = entry.strip_prefix("tls://") {
        (false, 853, rest)
    } else {
        (true, 53, entry)
    };
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or(after_scheme);
    if let Some(bracket_end) = authority.strip_prefix('[').and_then(|r| r.find(']')).map(|i| i + 1) {
        let host = authority[1..bracket_end].to_owned();
        let port = authority.get(bracket_end + 1..).and_then(|s| s.strip_prefix(':')).and_then(|p| p.parse::<u16>().ok()).unwrap_or(default_port);
        return Ok(ProbeTarget { host, port, plain_dns });
    }
    if authority.matches(':').count() == 1 {
        let (h, p) = authority.split_once(':').unwrap_or((authority, ""));
        if !h.is_empty() && !p.is_empty() {
            if let Ok(port) = p.parse::<u16>() {
                return Ok(ProbeTarget { host: h.to_owned(), port, plain_dns });
            }
        }
    }
    if authority.is_empty() { return Err(format!("Не удалось разобрать адрес DNS: {entry}")); }
    Ok(ProbeTarget { host: authority.to_owned(), port: default_port, plain_dns })
}

fn build_dns_query(qname: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    let id: u16 = (now_epoch() as u16) ^ (std::process::id() as u16);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&[0u8; 6]); // ANCOUNT, NSCOUNT, ARCOUNT = 0
    for label in qname.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // root
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    pkt
}

fn resolve_socket_addrs(host: &str, port: u16) -> Vec<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return vec![SocketAddr::new(ip, port)];
    }
    let mut addrs: Vec<SocketAddr> = (host, port).to_socket_addrs().map(|it| it.take(4).collect()).unwrap_or_default();
    addrs.dedup();
    addrs
}

/// Probes a DNS entry and returns `(reachable, rtt_ms)`.
/// Plain DNS performs a real UDP DNS `A` query (RTT = actual DNS response time);
/// DoH/DoT URLs check TCP reachability of the resolver endpoint (TCP handshake RTT).
pub fn probe_server(entry: &str, timeout_ms: u64) -> (bool, Option<u64>) {
    let target = match parse_probe_target(entry) {
        Ok(t) => t,
        Err(_) => return (false, None),
    };
    let timeout = Duration::from_millis(timeout_ms.clamp(200, 4_000));
    let deadline = Instant::now() + timeout;

    if target.plain_dns {
        let bind_addr = if target.host.contains(':') { "[::]:0" } else { "0.0.0.0:0" };
        let sock = match UdpSocket::bind(bind_addr) {
            Ok(s) => s,
            Err(_) => return (false, None),
        };
        let rem = deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(150));
        if sock.set_read_timeout(Some(rem)).is_err() || sock.set_write_timeout(Some(rem)).is_err() {
            return (false, None);
        }
        for addr in resolve_socket_addrs(&target.host, target.port) {
            let pkt = build_dns_query("example.com");
            let started = Instant::now();
            if sock.send_to(&pkt, addr).is_err() { continue; }
            let mut buf = [0u8; 1500];
            match sock.recv(&mut buf) {
                Ok(n) if n >= 12 => {
                    let qr_ok = buf[2] & 0x80 != 0;
                    if qr_ok {
                        let rtt = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                        return (true, Some(rtt.max(1)));
                    }
                }
                _ => continue,
            }
        }
        return (false, None);
    }

    let addrs = resolve_socket_addrs(&target.host, target.port);
    for addr in addrs {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() { break; }
        let started = Instant::now();
        if let Ok(stream) = TcpStream::connect_timeout(&addr, rem) {
            drop(stream);
            let rtt = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
            return (true, Some(rtt.max(1)));
        }
    }
    (false, None)
}

pub fn probe_many_parallel(servers: &[String], timeout_ms: u64) -> Vec<Value> {
    let (tx, rx) = mpsc::channel();
    let count = servers.len();
    thread::scope(|scope| {
        for (idx, server) in servers.iter().enumerate() {
            let tx = tx.clone();
            let server = server.clone();
            scope.spawn(move || {
                let (ok, ping_ms) = probe_server(&server, timeout_ms);
                let _ = tx.send((idx, ok, ping_ms));
            });
        }
        drop(tx);
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(200, 4_000)) + Duration::from_millis(1500);
        let mut slots: Vec<Option<(bool, Option<u64>)>> = vec![None; count];
        let mut received = 0usize;
        while received < count {
            let now = Instant::now();
            if now >= deadline { break; }
            let wait = deadline.saturating_duration_since(now).min(Duration::from_millis(500));
            match rx.recv_timeout(wait) {
                Ok((idx, ok, ping_ms)) => { slots[idx] = Some((ok, ping_ms)); received += 1; }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        let results = servers.iter().enumerate().map(|(idx, server)| {
            let (ok, ping_ms) = slots[idx].unwrap_or((false, None));
            json!({ "server": server, "ok": ok, "pingMs": ping_ms })
        }).collect();
        results
    })
}

fn status_path(settings: &ServiceSettings) -> PathBuf {
    Path::new(&settings.working_dir).join("dns-priority-status.json")
}

fn state_path(settings: &ServiceSettings) -> PathBuf {
    Path::new(&settings.working_dir).join("dns-priority-state.json")
}

fn write_json(path: &Path, value: &Value) {
    if let Some(parent) = path.parent() { let _ = fs::create_dir_all(parent); }
    if let Ok(raw) = serde_json::to_vec(value) {
        let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
        if fs::write(&tmp, raw).is_ok() { let _ = fs::rename(&tmp, path); }
    }
}

pub fn status_view(settings: &ServiceSettings) -> Value {
    let mut v: Value = fs::read(status_path(settings)).ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_else(|| json!({}));
    let updated = v.get("updatedEpoch").and_then(Value::as_u64).unwrap_or(0);
    let running = now_epoch().saturating_sub(updated) < 45;
    if let Some(obj) = v.as_object_mut() {
        obj.insert("running".to_owned(), json!(running));
    }
    v
}

fn current_meow_pid() -> Option<u32> {
    for entry in fs::read_dir("/proc").ok()?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit()) { continue; }
        if let Ok(cmd) = fs::read(entry.path().join("cmdline")) {
            let exe = cmd.split(|b| *b == 0).next().unwrap_or(&[]);
            if exe == b"/usr/bin/meow" || exe.ends_with(b"/meow") {
                if let Ok(pid) = name.parse::<u32>() { return Some(pid); }
            }
        }
    }
    None
}

fn write_status(settings: &ServiceSettings, active: Option<(usize, &str, Option<u64>)>, total: usize, last_error: Option<&str>) {
    let now = now_epoch();
    let mut obj = serde_json::Map::new();
    obj.insert("total".to_owned(), json!(total));
    obj.insert("running".to_owned(), json!(true));
    obj.insert("updatedEpoch".to_owned(), json!(now));
    match active {
        Some((idx, server, ping)) => {
            obj.insert("reachable".to_owned(), json!(true));
            obj.insert("activeIndex".to_owned(), json!(idx));
            obj.insert("activeServer".to_owned(), json!(server));
            obj.insert("failover".to_owned(), json!(idx > 0));
            obj.insert("pingMs".to_owned(), json!(ping));
        }
        None => {
            obj.insert("reachable".to_owned(), json!(false));
            obj.insert("activeIndex".to_owned(), Value::Null);
            obj.insert("activeServer".to_owned(), Value::Null);
            obj.insert("failover".to_owned(), json!(false));
            obj.insert("pingMs".to_owned(), Value::Null);
        }
    }
    obj.insert("lastError".to_owned(), json!(last_error));
    write_json(&status_path(settings), &Value::Object(obj));
}

pub fn run_dns_priority_daemon(settings: &ServiceSettings) -> Result<(), String> {
    thread::sleep(Duration::from_secs(8));
    loop {
        let tick = || -> Result<(), String> {
            let meow_json_path = Path::new(&settings.state_dir).join("current.meow.json");
            let raw = fs::read_to_string(&meow_json_path).map_err(|e| format!("чтение current.meow.json: {e}"))?;
            let doc: Value = serde_json::from_str(&raw).map_err(|e| format!("разбор current.meow.json: {e}"))?;
            let dns = doc.get("dns").cloned().unwrap_or(Value::Null);
            let enabled = dns.get("enable").and_then(Value::as_bool).unwrap_or(false);
            let nameservers: Vec<String> = dns.get("nameserver").and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).map(str::to_owned).collect())
                .unwrap_or_default();
            if !enabled || nameservers.is_empty() {
                write_status(settings, None, 0, Some("Встроенный DNS выключен или список пуст"));
                thread::sleep(Duration::from_secs(15));
                return Ok(());
            }

            let controller = doc.get("external-controller").and_then(Value::as_str).unwrap_or("127.0.0.1:9090");
            let secret = doc.get("secret").and_then(Value::as_str).unwrap_or("").to_owned();
            let pid = current_meow_pid();

            // Probe in priority order and stop at the FIRST reachable server:
            // top of the user's list always wins whenever it responds.
            let mut winner: Option<(usize, String, Option<u64>)> = None;
            for (idx, server) in nameservers.iter().enumerate() {
                let (ok, ping) = probe_server(server, 1_800);
                if ok {
                    winner = Some((idx, server.clone(), ping));
                    break;
                }
            }

            let state: Value = fs::read(state_path(settings)).ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_else(|| json!({}));
            let last_winner = state.get("lastWinner").and_then(Value::as_str).map(str::to_owned);
            let last_pid = state.get("lastMeowPid").and_then(Value::as_u64).map(|v| v as u32);

            match winner {
                Some((idx, win_entry, ping)) => {
                    let meow_changed = last_pid != pid;
                    let need_apply = last_winner.as_deref() != Some(win_entry.as_str()) || meow_changed;
                    if need_apply {
                        let client = MeowClient::from_parts(controller, secret.clone(), Duration::from_millis(3_000)).map_err(|e| e.to_string())?;
                        let (status, body) = client.patch("/configs", &json!({ "dns": { "nameserver": [win_entry.clone()] } }))
                            .map_err(|e| format!("PATCH /configs: {e}"))?;
                        if !(200..300).contains(&status) {
                            let msg = format!("Meow API вернул HTTP {status} при выборе DNS: {body}");
                            write_status(settings, Some((idx, &win_entry, ping)), nameservers.len(), Some(&msg));
                            thread::sleep(Duration::from_secs(8));
                            return Ok(());
                        }
                        write_json(&state_path(settings), &json!({ "lastWinner": win_entry, "lastMeowPid": pid }));
                    }
                    write_status(settings, Some((idx, &win_entry, ping)), nameservers.len(), None);
                }
                None => {
                    write_status(settings, None, nameservers.len(), Some("Ни один сервер из списка не ответил на проверку"));
                }
            }
            thread::sleep(Duration::from_secs(10));
            Ok(())
        };
        if let Err(_e) = tick() {
            // Never exit on transient errors: procd would restart us, but sleeping in-loop is quieter.
            thread::sleep(Duration::from_secs(12));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket as UdpListener;

    #[test]
    fn normalize_validates_and_dedups_preserving_priority() {
        let list = vec![" 8.8.8.8 ".into(), "1.1.1.1".into(), "8.8.8.8".into(), "https://cloudflare-dns.com/dns-query".into()];
        assert_eq!(normalize_servers(&list).unwrap(), vec!["8.8.8.8", "1.1.1.1", "https://cloudflare-dns.com/dns-query"]);
        assert!(validate_server_entry("1.1.1.1; rm -rf /").is_err());
        assert!(validate_server_entry("evil.example.com").is_err(), "plain entry must be an IP, not hostname");
        assert!(validate_server_entry("https://example.com/dns-query").is_ok());
        assert!(validate_server_entry("2001:4860:4860::8888").is_ok());
    }

    #[test]
    fn render_tunnel_nameserver_handles_doh_and_plain() {
        assert_eq!(render_tunnel_nameserver("https://1.1.1.1/dns-query", "VPN"), "https://1.1.1.1/dns-query?proxy=VPN");
        assert_eq!(render_tunnel_nameserver("https://example.com/dns-query?dnssec=1", "My%20VPN"), "https://example.com/dns-query?dnssec=1&proxy=My%20VPN");
        assert_eq!(render_tunnel_nameserver("1.1.1.1", "VPN"), "1.1.1.1#VPN");
        assert_eq!(render_tunnel_nameserver("tls://1.1.1.1", "VPN"), "tls://1.1.1.1#VPN");
    }

    #[test]
    fn parse_probe_target_extracts_hosts_and_ports() {
        let t1 = parse_probe_target("https://1.1.1.1/dns-query?proxy=VPN").unwrap();
        assert_eq!(t1, ProbeTarget { host: "1.1.1.1".into(), port: 443, plain_dns: false });
        let t2 = parse_probe_target("9.9.9.9:5353#VPN").unwrap();
        assert_eq!(t2, ProbeTarget { host: "9.9.9.9".into(), port: 5353, plain_dns: true });
        let t3 = parse_probe_target("[2001:4860:4860::8888]:53").unwrap();
        assert_eq!(t3.host, "2001:4860:4860::8888");
        assert_eq!(t3.port, 53);
    }

    #[test]
    fn plain_dns_probe_measures_real_udp_query() {
        let listener = UdpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let handle = thread::spawn(move || {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = listener.recv_from(&mut buf) {
                if n < 12 { return; }
                let mut resp = Vec::with_capacity(n + 16);
                resp.extend_from_slice(&buf[0..2]); // ID
                resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD, RA, NOERROR
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&[0u8; 4]);
                resp.extend_from_slice(&buf[12..n]); // echo question
                resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 203, 0, 113, 7]);
                let _ = listener.send_to(&resp, peer);
            }
        });
        let entry = format!("127.0.0.1:{}", addr.port());
        let (ok, ping) = probe_server(&entry, 2_000);
        handle.join().unwrap();
        assert!(ok && ping.is_some(), "local UDP DNS responder must answer");
    }
}
