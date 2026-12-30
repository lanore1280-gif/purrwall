//! Passive DNS-block statistics for the AdBlock section and Overview card.
//!
//! Runs a detached procd-tracked daemon (`purrwall adblock-stats-daemon`) with a
//! non-destructive AF_PACKET tap and kernel BPF filter (IPv4 + UDP only) on the LAN
//! bridge. It never rewrites, queues or delays packets: it only counts DNS queries
//! whose QNAME matches the active block list (and is not allowlisted), bucketed in
//! 5-minute windows, per client IP, persisted to `state_dir/adblock-stats.json`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use purrwall_core::adblock::normalize_domain;

use crate::uci::ServiceSettings;

pub const BUCKET_SECS: u64 = 300;
pub const HOUR_SECS: u64 = 3_600;
pub const DAY_SECS: u64 = 86_400;
pub const WEEK_SECS: u64 = 7 * DAY_SECS;
const MAX_CLIENTS_PER_BUCKET: usize = 256;
#[cfg(unix)]
const LEASES_PATH: &str = "/tmp/dhcp.leases";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Bucket {
    #[serde(default)]
    pub total: u64,
    #[serde(default)]
    pub clients: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StatsStore {
    #[serde(default)]
    pub buckets: BTreeMap<u64, Bucket>,
    #[serde(default)]
    pub names: BTreeMap<String, String>,
}

fn now_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn stats_path(settings: &ServiceSettings) -> PathBuf {
    Path::new(&settings.state_dir).join("adblock-stats.json")
}

fn read_store(path: &Path) -> StatsStore {
    fs::read(path)
        .ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or_default()
}

#[cfg(unix)]
fn write_store_atomic(path: &Path, store: &StatsStore) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let raw = serde_json::to_vec(store)?;
    let tmp = path.with_file_name(format!("adblock-stats.json.tmp.{}", std::process::id()));
    fs::write(&tmp, raw)?;
    fs::rename(&tmp, path)
}

pub fn parse_dhcp_leases(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 { continue; }
        let ip = fields[2];
        let host = fields[3];
        if ip.parse::<std::net::Ipv4Addr>().is_err() { continue; }
        if host.is_empty() || host == "*" || host.len() > 64 { continue; }
        if !host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' ')) { continue; }
        out.insert(ip.to_owned(), host.to_owned());
    }
    out
}

pub fn record_hit(store: &mut StatsStore, now: u64, src_ip: &str) {
    let key = (now / BUCKET_SECS) * BUCKET_SECS;
    let bucket = store.buckets.entry(key).or_default();
    bucket.total += 1;
    if bucket.clients.contains_key(src_ip) || bucket.clients.len() < MAX_CLIENTS_PER_BUCKET {
        *bucket.clients.entry(src_ip.to_owned()).or_insert(0) += 1;
    }
}

pub fn prune_old(store: &mut StatsStore, now: u64) {
    let min_key = now.saturating_sub(WEEK_SECS + BUCKET_SECS);
    store.buckets.retain(|key, _| *key >= min_key);
    let live_ips: HashSet<&str> = store.buckets.values()
        .flat_map(|b| b.clients.keys().map(String::as_str))
        .collect();
    store.names.retain(|ip, _| live_ips.contains(ip.as_str()));
}

pub fn stats_summary(store: &StatsStore, now: u64) -> Value {
    let sum_from = |min_key: u64| -> u64 {
        store.buckets.iter().filter(|(k, _)| **k >= min_key).map(|(_, b)| b.total).sum()
    };
    let last_1h = sum_from(now.saturating_sub(HOUR_SECS));
    let last_24h = sum_from(now.saturating_sub(DAY_SECS));
    let week = sum_from(now.saturating_sub(WEEK_SECS));

    let mut top_map: BTreeMap<String, u64> = BTreeMap::new();
    for b in store.buckets.iter().filter(|(k, _)| **k >= now.saturating_sub(DAY_SECS)).map(|(_, b)| b) {
        for (ip, count) in &b.clients {
            *top_map.entry(ip.clone()).or_insert(0) += count;
        }
    }
    let mut ranked: Vec<(String, u64)> = top_map.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let top_devices: Vec<Value> = ranked.into_iter().take(3).map(|(ip, count)| {
        let name = store.names.get(&ip).cloned().unwrap_or_else(|| ip.clone());
        json!({ "ip": ip, "name": name, "count": count })
    }).collect();

    json!({
        "last1h": last_1h,
        "last24h": last_24h,
        "week": week,
        "topDevices": top_devices,
    })
}

pub fn stats_view(settings: &ServiceSettings) -> Value {
    let store = read_store(&stats_path(settings));
    stats_summary(&store, now_epoch())
}

/// Extracts `(src_ipv4, qname)` from an IPv4/UDP DNS query frame arriving at dst port 53.
pub fn parse_dns_query_frame(frame: &[u8]) -> Option<(String, String)> {
    if frame.len() < 14 { return None; }
    let eth_type = u16::from_be_bytes([frame[12], frame[13]]);
    let l3 = if eth_type == 0x0800 {
        14usize
    } else if eth_type == 0x8100 && frame.len() >= 18 && u16::from_be_bytes([frame[16], frame[17]]) == 0x0800 {
        18usize
    } else {
        return None;
    };
    if frame.len() < l3 + 20 { return None; }
    let vihl = frame[l3];
    if vihl >> 4 != 4 { return None; }
    let ihl = ((vihl & 0x0f) as usize) * 4;
    if ihl < 20 || frame.len() < l3 + ihl + 8 { return None; }
    if frame[l3 + 9] != 17 { return None; } // UDP
    let frag = u16::from_be_bytes([frame[l3 + 6], frame[l3 + 7]]);
    if frag & 0x1fff != 0 { return None; }
    let u = l3 + ihl;
    let dst_port = u16::from_be_bytes([frame[u + 2], frame[u + 3]]);
    if dst_port != 53 { return None; }
    let src_ip = std::net::Ipv4Addr::new(frame[l3 + 12], frame[l3 + 13], frame[l3 + 14], frame[l3 + 15]).to_string();
    parse_dns_payload(&frame[u + 8..]).map(|d| (src_ip, d))
}

pub fn parse_dns_payload(d: &[u8]) -> Option<String> {
    if d.len() < 12 { return None; }
    let flags = u16::from_be_bytes([d[2], d[3]]);
    if flags & 0x8000 != 0 { return None; } // must be a query (QR=0)
    let qd = u16::from_be_bytes([d[4], d[5]]);
    if qd < 1 { return None; }
    let mut pos = 12usize;
    let mut labels: Vec<&str> = Vec::new();
    for _ in 0..32 {
        if pos >= d.len() { return None; }
        let len = d[pos] as usize;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 { return None; } // compression pointers not expected in question head
        if len > 63 || pos + 1 + len > d.len() { return None; }
        let label = std::str::from_utf8(&d[pos + 1..pos + 1 + len]).ok()?;
        if !label.is_ascii() { return None; }
        labels.push(label);
        pos += 1 + len;
    }
    if labels.is_empty() { return None; }
    let joined = labels.join(".").to_lowercase();
    normalize_domain(&joined)
}

pub fn domain_is_blocked(block: &HashSet<String>, domain: &str) -> bool {
    let mut cur = domain;
    loop {
        if block.contains(cur) { return true; }
        match cur.find('.') {
            Some(idx) => cur = &cur[idx + 1..],
            None => return false,
        }
    }
}

#[cfg(unix)]
fn load_block_set(settings: &ServiceSettings) -> HashSet<String> {
    let path = Path::new(&settings.working_dir).join("adblock/block.txt");
    fs::read_to_string(path)
        .map(|text| text.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned).collect())
        .unwrap_or_default()
}

#[cfg(unix)]
fn block_mtime(settings: &ServiceSettings) -> Option<std::time::SystemTime> {
    fs::metadata(Path::new(&settings.working_dir).join("adblock/block.txt")).ok()?.modified().ok()
}

#[cfg(unix)]
fn adblock_enabled(settings: &ServiceSettings) -> bool {
    fs::read_to_string(&settings.config_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<purrwall_core::AppConfig>(&raw).ok())
        .map(|c| c.adblock.enabled)
        .unwrap_or(false)
}

#[cfg(unix)]
fn bpf_filter_udp_v4() -> Vec<libc::sock_filter> {
    // ldh [12]; jeq ETHERTYPE_IP else drop; ldb [23]; jeq IPPROTO_UDP else drop; accept; drop
    vec![
        libc::sock_filter { code: 0x28, jt: 0, jf: 0, k: 12 },
        libc::sock_filter { code: 0x15, jt: 0, jf: 3, k: 0x0800 },
        libc::sock_filter { code: 0x30, jt: 0, jf: 0, k: 23 },
        libc::sock_filter { code: 0x15, jt: 0, jf: 1, k: 17 },
        libc::sock_filter { code: 0x06, jt: 0, jf: 0, k: 0xffff },
        libc::sock_filter { code: 0x06, jt: 0, jf: 0, k: 0 },
    ]
}

#[cfg(unix)]
fn open_packet_socket(iface: &str) -> Result<i32, String> {
    use std::ffi::CString;
    let c_if = CString::new(iface).map_err(|e| e.to_string())?;
    unsafe {
        let idx = libc::if_nametoindex(c_if.as_ptr());
        if idx == 0 { return Err(format!("сетевой интерфейс {iface} не найден")); }
        let fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_NONBLOCK, u16::to_be(0x0800) as i32);
        if fd < 0 { return Err(format!("socket(AF_PACKET): {}", std::io::Error::last_os_error())); }

        let mut addr: libc::sockaddr_ll = std::mem::zeroed();
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = u16::to_be(0x0800);
        addr.sll_ifindex = idx as i32;
        let bind_rc = libc::bind(fd, &addr as *const libc::sockaddr_ll as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_ll>() as u32);
        if bind_rc != 0 {
            let err = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(format!("bind AF_PACKET на {iface}: {err}"));
        }

        let filter = bpf_filter_udp_v4();
        let prog = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_ptr() as *mut libc::sock_filter,
        };
        if libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &prog as *const _ as *const libc::c_void, std::mem::size_of::<libc::sock_fprog>() as u32) != 0 {
            let err = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(format!("SO_ATTACH_FILTER: {err}"));
        }
        let rcvbuf: libc::c_int = 2 * 1024 * 1024;
        let _ = libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &rcvbuf as *const _ as *const libc::c_void, std::mem::size_of::<libc::c_int>() as u32);
        Ok(fd)
    }
}

#[cfg(unix)]
fn run_capture_loop(settings: &ServiceSettings, iface: &str) -> Result<(), String> {
    use std::time::Duration;
    let fd = open_packet_socket(iface)?;
    let path = stats_path(settings);
    let mut store = read_store(&path);
    let mut block = load_block_set(settings);
    let mut last_mtime = block_mtime(settings);
    let mut enabled = adblock_enabled(settings);
    let mut dirty = false;
    let mut buf = vec![0u8; 65_536];
    let mut last_flush = std::time::Instant::now();
    let mut last_housekeep = std::time::Instant::now();

    loop {
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let rc = unsafe { libc::poll(&mut pfd, 1, 1000) };
        if rc > 0 && pfd.revents & libc::POLLIN != 0 {
            loop {
                let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
                if n <= 0 { break; }
                let frame = &buf[..n as usize];
                if let Some((src_ip, domain)) = parse_dns_query_frame(frame) {
                    if enabled && domain_is_blocked(&block, &domain) {
                        record_hit(&mut store, now_epoch(), &src_ip);
                        dirty = true;
                    }
                }
            }
        }

        if last_housekeep.elapsed() >= Duration::from_secs(10) {
            last_housekeep = std::time::Instant::now();
            enabled = adblock_enabled(settings);
            let mt = block_mtime(settings);
            if mt != last_mtime {
                block = load_block_set(settings);
                last_mtime = mt;
            }
            let leases = fs::read_to_string(LEASES_PATH).map(|t| parse_dhcp_leases(&t)).unwrap_or_default();
            if !leases.is_empty() {
                for (ip, host) in leases { store.names.insert(ip, host); }
                dirty = true;
            }
        }

        if dirty && last_flush.elapsed() >= Duration::from_secs(20) {
            prune_old(&mut store, now_epoch());
            let _ = write_store_atomic(&path, &store);
            dirty = false;
            last_flush = std::time::Instant::now();
        }
    }
}

pub fn run_stats_daemon(settings: &ServiceSettings, iface: &str) -> Result<(), String> {
    #[cfg(unix)]
    {
        run_capture_loop(settings, iface)
    }
    #[cfg(not(unix))]
    {
        let _ = (settings, iface);
        Err("adblock stats capture поддерживается только на Linux/OpenWrt".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame_for(domain: &str, src: [u8; 4], dst_port: u16, qr: u8) -> Vec<u8> {
        let mut f = vec![0u8; 14];
        f[12] = 0x08; f[13] = 0x00;
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2] = 0; // total len filled below
        ip[9] = 17;
        ip[12..16].copy_from_slice(&src);
        ip[16..20].copy_from_slice(&[192, 168, 1, 1]);
        let mut udp = Vec::new();
        udp.extend_from_slice(&40000u16.to_be_bytes());
        udp.extend_from_slice(&dst_port.to_be_bytes());
        udp.extend_from_slice(&[0, 0, 0, 0]);
        let mut dns = Vec::new();
        dns.extend_from_slice(&0x1234u16.to_be_bytes());
        dns.extend_from_slice(&((qr as u16) << 15 | 0x0100).to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        for label in domain.split('.') { dns.push(label.len() as u8); dns.extend_from_slice(label.as_bytes()); }
        dns.push(0);
        dns.extend_from_slice(&[0, 1, 0, 1]);
        let total = (20 + udp.len() + dns.len()) as u16;
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        f.extend_from_slice(&ip);
        f.extend_from_slice(&udp);
        f.extend_from_slice(&dns);
        f
    }

    #[test]
    fn frame_parser_extracts_only_valid_dns_queries() {
        let f = frame_for("ADS.Example.com", [192, 168, 1, 50], 53, 0);
        assert_eq!(parse_dns_query_frame(&f), Some(("192.168.1.50".into(), "ads.example.com".into())));
        // DNS response (QR=1) ignored, wrong port ignored, truncated ignored
        assert_eq!(parse_dns_query_frame(&frame_for("ads.example.com", [192, 168, 1, 50], 53, 1)), None);
        assert_eq!(parse_dns_query_frame(&frame_for("ads.example.com", [192, 168, 1, 50], 443, 0)), None);
        assert_eq!(parse_dns_query_frame(&f[..40]), None);
    }

    #[test]
    fn suffix_matching_and_windows_and_top3_work() {
        let mut block = HashSet::new();
        block.insert("doubleclick.net".to_owned());
        block.insert("ads.example".to_owned());
        assert!(domain_is_blocked(&block, "sub.doubleclick.net"));
        assert!(domain_is_blocked(&block, "a.b.doubleclick.net"));
        assert!(!domain_is_blocked(&block, "doubleclick.net.evil.com"));
        assert!(!domain_is_blocked(&block, "clean.example"));

        let now = 10_000_000u64;
        let mut s = StatsStore::default();
        record_hit(&mut s, now - 1800, "192.168.1.10"); // 30 min ago -> all windows
        record_hit(&mut s, now - 1800, "192.168.1.10");
        record_hit(&mut s, now - 2 * 3600, "192.168.1.20"); // 2h ago -> 24h & week
        record_hit(&mut s, now - 3 * 86_400, "192.168.1.10"); // 3d ago -> week only
        record_hit(&mut s, now - 20 * 86_400, "192.168.1.99"); // pruned
        prune_old(&mut s, now);
        s.names.insert("192.168.1.10".into(), "HOME-PC".into());
        let v = stats_summary(&s, now);
        assert_eq!(v["last1h"], 2);
        assert_eq!(v["last24h"], 3);
        assert_eq!(v["week"], 4);
        let top = v["topDevices"].as_array().unwrap();
        assert_eq!(top.len(), 2);
        assert_eq!(top[0]["name"], "HOME-PC");
        assert_eq!(top[0]["count"], 2);
    }

    #[test]
    fn dhcp_lease_names_parse_safely() {
        let m = parse_dhcp_leases("1798600000 aa:bb:cc:dd:ee:01 192.168.1.100 HOME-PC 01:aa\n1798600000 aa:bb:cc:dd:ee:02 192.168.1.101 * *\n");
        assert_eq!(m.get("192.168.1.100").map(String::as_str), Some("HOME-PC"));
        assert!(!m.contains_key("192.168.1.101"));
    }
}
