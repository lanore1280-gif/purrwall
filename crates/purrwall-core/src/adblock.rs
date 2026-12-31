//! DNS-level ad/tracker blocking catalog and pure list-processing functions.
//!
//! Domain lists are downloaded by the router itself at runtime from public upstream
//! sources (HaGeZi DNS Blocklists and Tachyon Lists). List payloads are NOT bundled
//! inside the PurrWall archive or repository. Blocking is applied inside Meow's DNS
//! server (`response-rules` + local `file` domain providers), without touching
//! dnsmasq configuration or firewall rules.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};

pub const BLOCK_PROVIDER: &str = "pw-adblock";
pub const ALLOW_PROVIDER: &str = "pw-adblock-allow";
pub const BLOCK_REL_PATH: &str = "adblock/block.mrs";
pub const ALLOW_REL_PATH: &str = "adblock/allow.mrs";
/// Cache reuse window for ordinary config apply (12h, like external blocklist managers).
pub const CACHE_TTL_SECS: u64 = 43_200;
/// Daily auto-refresh interval.
pub const AUTO_UPDATE_INTERVAL_SECS: u64 = 86_400;
pub const MAX_CUSTOM_DOMAINS: usize = 2_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    HageziDnsmasq,
    PlainDomain,
}

#[derive(Debug, Clone, Copy)]
pub struct SourceSpec {
    pub id: &'static str,
    pub label: &'static str,
    pub kind: SourceKind,
    pub remote_name: &'static str,
    pub min_count: usize,
    pub description: &'static str,
}

pub const PRESETS: &[SourceSpec] = &[
    SourceSpec { id: "light", label: "Light", kind: SourceKind::HageziDnsmasq, remote_name: "light.txt", min_count: 20_000, description: "Лёгкий базовый фильтр: основные рекламные и трекерные домены." },
    SourceSpec { id: "multi", label: "Multi", kind: SourceKind::HageziDnsmasq, remote_name: "multi.txt", min_count: 60_000, description: "Сбалансированный список рекламы, трекеров и метрик с низким числом ложных срабатываний." },
    SourceSpec { id: "pro", label: "Pro", kind: SourceKind::HageziDnsmasq, remote_name: "pro.txt", min_count: 60_000, description: "Расширенная защита от рекламы и трекеров. Рекомендуемый уровень для домашней сети." },
    SourceSpec { id: "proplus", label: "Pro++", kind: SourceKind::HageziDnsmasq, remote_name: "pro.plus.txt", min_count: 60_000, description: "Продвинутый список для более жёсткой фильтрации рекламных сетей." },
    SourceSpec { id: "ultimate", label: "Ultimate", kind: SourceKind::HageziDnsmasq, remote_name: "ultimate.txt", min_count: 60_000, description: "Максимальный уровень фильтрации. Отдельные рекламные виджеты или баннеры могут не загружаться." },
];

pub const EXTRA_SOURCES: &[SourceSpec] = &[
    SourceSpec { id: "tif", label: "Защита от фишинга (TIF mini)", kind: SourceKind::HageziDnsmasq, remote_name: "tif.mini.txt", min_count: 40_000, description: "Вредоносные и фишинговые домены из Threat Intelligence Feeds." },
    SourceSpec { id: "doh", label: "Чужие DoH-серверы", kind: SourceKind::HageziDnsmasq, remote_name: "doh.txt", min_count: 500, description: "Ограничивает обращения программ к внешним DNS-over-HTTPS резолверам, чтобы все запросы шли через DNS роутера." },
    SourceSpec { id: "android_ads", label: "Реклама в Android-приложениях", kind: SourceKind::PlainDomain, remote_name: "android_ads_block.lst", min_count: 500, description: "Рекламные SDK и баннеры в мобильных играх и приложениях Android." },
    SourceSpec { id: "mobile_telemetry", label: "Телеметрия смартфонов", kind: SourceKind::PlainDomain, remote_name: "telemetry_mobile_block.lst", min_count: 200, description: "Домены сбора аналитики и телеметрии мобильных систем." },
    SourceSpec { id: "win_telemetry", label: "Телеметрия Windows", kind: SourceKind::PlainDomain, remote_name: "win_spy.lst", min_count: 50, description: "Домены сбора диагностических данных Windows." },
    SourceSpec { id: "smarttv_ads", label: "Реклама Smart TV", kind: SourceKind::PlainDomain, remote_name: "xiaomi_smarttv_ads.lst", min_count: 10, description: "Рекламные и аналитические домены Smart TV и ТВ-приставок (в т.ч. Xiaomi TV)." },
    SourceSpec { id: "gambling", label: "Казино и азартные игры", kind: SourceKind::PlainDomain, remote_name: "gambling_block.lst", min_count: 15_000, description: "Домены онлайн-казино, букмекерских и азартных сайтов." },
];

/// Domains required by operating systems for connectivity checks and NTP time sync.
/// These are always included in the local allow provider so filtering never breaks
/// captive-portal detection or system clocks.
pub const BUILTIN_ALLOW_DOMAINS: &[&str] = &[
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "clients3.google.com",
    "captive.apple.com",
    "time.apple.com",
    "time.google.com",
    "time.windows.com",
    "www.msftconnecttest.com",
    "www.msftncsi.com",
    "detectportal.firefox.com",
    "nmcheck.gnome.org",
    "pool.ntp.org",
    "connect.rom.miui.com",
    "connectivitycheck.platform.hicloud.com",
    "connectivitycheck.cbg-app.huawei.com",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdblockConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_preset")]
    pub list: String,
    #[serde(default)]
    pub extra_lists: Vec<String>,
    #[serde(default = "default_true")]
    pub auto_update: bool,
    #[serde(default)]
    pub allow_domains: Vec<String>,
    #[serde(default)]
    pub block_domains: Vec<String>,
}

fn default_preset() -> String { "pro".to_owned() }
fn default_true() -> bool { true }

impl Default for AdblockConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            list: default_preset(),
            extra_lists: Vec::new(),
            auto_update: true,
            allow_domains: Vec::new(),
            block_domains: Vec::new(),
        }
    }
}

pub fn preset_spec(id: &str) -> Option<&'static SourceSpec> {
    PRESETS.iter().find(|item| item.id == id)
}

pub fn extra_spec(id: &str) -> Option<&'static SourceSpec> {
    EXTRA_SOURCES.iter().find(|item| item.id == id)
}

pub fn source_spec(id: &str) -> Option<&'static SourceSpec> {
    preset_spec(id).or_else(|| extra_spec(id))
}

impl AdblockConfig {
    /// Active upstream source ids in canonical order (preset first, then extras in catalog order).
    pub fn active_source_ids(&self) -> Vec<String> {
        let preset = preset_spec(&self.list).map(|s| s.id).unwrap_or("pro");
        let mut out = vec![preset.to_owned()];
        for spec in EXTRA_SOURCES {
            if self.extra_lists.iter().any(|id| id == spec.id) {
                out.push(spec.id.to_owned());
            }
        }
        out
    }

    pub fn normalized(&self) -> Result<Self, String> {
        if preset_spec(&self.list).is_none() {
            return Err(format!("неизвестный пресет списка «{}»", self.list));
        }
        if self.extra_lists.len() > EXTRA_SOURCES.len() {
            return Err("слишком много дополнительных списков".to_owned());
        }
        for id in &self.extra_lists {
            if extra_spec(id).is_none() {
                return Err(format!("неизвестный дополнительный список «{id}»"));
            }
        }
        if self.allow_domains.len() > MAX_CUSTOM_DOMAINS || self.block_domains.len() > MAX_CUSTOM_DOMAINS {
            return Err(format!("не более {MAX_CUSTOM_DOMAINS} собственных доменов в каждом списке"));
        }
        let allow_domains = normalize_domain_list(&self.allow_domains)?;
        let block_domains = normalize_domain_list(&self.block_domains)?;
        let extra_lists: Vec<String> = self.active_source_ids().into_iter().skip(1).collect();
        Ok(Self {
            enabled: self.enabled,
            list: self.list.clone(),
            extra_lists,
            auto_update: self.auto_update,
            allow_domains,
            block_domains,
        })
    }
}

pub fn normalize_domain(raw: &str) -> Option<String> {
    let mut s = raw.split('#').next().unwrap_or("").trim().to_owned();
    if let Some(token) = s.split_whitespace().next() {
        s = token.to_owned();
    }
    if let Some((_, rest)) = s.split_once("://") {
        s = rest.to_owned();
    }
    let cut = s.find(['/', '?', ':', '\\']).unwrap_or(s.len());
    s.truncate(cut);
    s = s.to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("*.") { s = rest.to_owned(); }
    if let Some(rest) = s.strip_prefix('.') { s = rest.to_owned(); }
    while s.ends_with('.') { s.pop(); }
    if s.len() < 3 || s.len() > 253 || !s.contains('.') || !s.is_ascii() {
        return None;
    }
    if s.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return None;
    }
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    }) {
        return None;
    }
    Some(s)
}

pub fn normalize_domain_list(items: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for item in items {
        let t = item.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let dom = normalize_domain(t).ok_or_else(|| format!("некорректный домен «{t}»"))?;
        if seen.insert(dom.clone()) {
            out.push(dom);
        }
    }
    out.sort();
    Ok(out)
}

/// Splits newline text from UI into domain lines.
pub fn split_domain_lines(text: &str) -> Vec<String> {
    text.lines().map(|l| l.trim().to_owned()).filter(|l| !l.is_empty()).collect()
}

pub fn builtin_allow_set() -> BTreeSet<String> {
    BUILTIN_ALLOW_DOMAINS.iter().map(|d| (*d).to_owned()).collect()
}

/// Parses a downloaded list body into normalized unique domains plus upstream `# Version:` tag.
pub fn parse_source_body(kind: SourceKind, body: &str) -> (BTreeSet<String>, String) {
    let mut set = BTreeSet::new();
    let mut version = String::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if version.is_empty() && trimmed.len() <= 80 {
            if let Some(rest) = trimmed.strip_prefix("# Version:").or_else(|| trimmed.strip_prefix("# version:")) {
                let cleaned: String = rest.trim().chars().take(40).filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-').collect();
                version = cleaned;
            }
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let candidate = match kind {
            SourceKind::HageziDnsmasq => {
                ["local=/", "address=/", "server=/"].iter().find_map(|p| trimmed.strip_prefix(p).and_then(|rest| rest.split('/').next())).unwrap_or("")
            }
            SourceKind::PlainDomain => trimmed.split_whitespace().next().unwrap_or(""),
        };
        if let Some(dom) = normalize_domain(candidate) {
            set.insert(dom);
        }
    }
    (set, version)
}

pub fn urls_for(spec: &SourceSpec) -> [String; 2] {
    match spec.kind {
        SourceKind::HageziDnsmasq => [
            format!("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/dnsmasq/{}", spec.remote_name),
            format!("https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/dnsmasq/{}", spec.remote_name),
        ],
        SourceKind::PlainDomain => [
            format!("https://raw.githubusercontent.com/Dushnilin/tachyon-lists/main/release/domains/{}", spec.remote_name),
            format!("https://cdn.jsdelivr.net/gh/Dushnilin/tachyon-lists@main/release/domains/{}", spec.remote_name),
        ],
    }
}

pub fn is_allowed_or_subdomain(domain: &str, allow: &BTreeSet<String>) -> Option<String> {
    is_allowed_or_subdomain_set(domain, allow)
}

fn is_allowed_or_subdomain_set(domain: &str, allow: &BTreeSet<String>) -> Option<String> {
    let mut cur = domain;
    loop {
        if allow.contains(cur) {
            return Some(cur.to_owned());
        }
        match cur.find('.') {
            Some(pos) => cur = &cur[pos + 1..],
            None => return None,
        }
    }
}

/// Builds final (block_set, allow_set) from merged source domains, custom block list and user allow list.
/// Subdomains of allow entries are never blocked; redundant subdomains of blocked parents are pruned.
pub fn build_lists<I, S>(source_domains: I, custom_block: &[String], custom_allow: &[String]) -> (BTreeSet<String>, BTreeSet<String>)
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut allow = builtin_allow_set();
    for d in custom_allow {
        if let Some(dom) = normalize_domain(d) {
            allow.insert(dom);
        }
    }
    let mut merged: HashSet<String> = HashSet::new();
    for item in source_domains {
        for d in item.as_ref().lines().map(str::trim).filter(|l| !l.is_empty()) {
            if let Some(dom) = normalize_domain(d) {
                if is_allowed_or_subdomain_set(&dom, &allow).is_none() {
                    merged.insert(dom);
                }
            }
        }
    }
    for d in custom_block {
        if let Some(dom) = normalize_domain(d) {
            if is_allowed_or_subdomain_set(&dom, &allow).is_none() {
                merged.insert(dom);
            }
        }
    }
    let mut sorted: Vec<String> = merged.iter().cloned().collect();
    sorted.sort();
    let mut pruned = BTreeSet::new();
    for domain in sorted {
        // A domain can be a suffix of another; a parent domain sorts lexicographically
        // either before or after depending on characters, so check against the full merged set.
        let mut cur = domain.as_str();
        let mut has_parent = false;
        while let Some(pos) = cur.find('.') {
            cur = &cur[pos + 1..];
            if merged.contains(cur) {
                has_parent = true;
                break;
            }
        }
        if !has_parent {
            pruned.insert(domain);
        }
    }
    (pruned, allow)
}

/// Encodes a domain set as an `.mrs` (version 1, type 0 = domain) file whose payload
/// is a zstd frame using raw (uncompressed) blocks — valid RFC 8878 framing decoded
/// natively by Meow's zstd library. Entries are prefixed with `+.` so both the exact
/// domain and all its subdomains match in Meow's domain behavior. Binary `.mrs` loads
/// ~5x faster than a giant `text` list on embedded ARM CPUs (verified on OpenWrt).
pub fn encode_domain_mrs(domains: &BTreeSet<String>) -> Vec<u8> {
    let mut inner = Vec::with_capacity(domains.iter().map(|d| d.len() + 4).sum());
    for d in domains {
        let len = d.len() + 2; // "+." + domain
        inner.extend_from_slice(&(len as u16).to_be_bytes());
        inner.extend_from_slice(b"+.");
        inner.extend_from_slice(d.as_bytes());
    }
    // Zstandard frame: magic 0xFD2FB528 (LE), FHD 0xA0 (FCS 4-byte LE + single-segment).
    let mut compressed = Vec::with_capacity(inner.len() + inner.len() / 131_072 * 3 + 16);
    compressed.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD, 0xA0]);
    compressed.extend_from_slice(&(inner.len() as u32).to_le_bytes());
    let chunk_size = 131_072usize; // max raw block size per zstd spec
    if inner.is_empty() {
        compressed.extend_from_slice(&[1, 0, 0]); // empty last raw block (size 0, last=1)
    } else {
        let mut pos = 0usize;
        while pos < inner.len() {
            let end = (pos + chunk_size).min(inner.len());
            let last = if end == inner.len() { 1u32 } else { 0u32 };
            let hdr = (((end - pos) as u32) << 3) | last;
            compressed.extend_from_slice(&hdr.to_le_bytes()[..3]);
            compressed.extend_from_slice(&inner[pos..end]);
            pos = end;
        }
    }
    let mut out = Vec::with_capacity(10 + compressed.len());
    out.extend_from_slice(b"MRS!");
    out.push(1); // version
    out.push(0); // type = domain
    out.extend_from_slice(&(domains.len() as u32).to_be_bytes());
    out.extend_from_slice(&compressed);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mrs_raw_zstd_frame_roundtrips_and_uses_plus_prefix() {
        let mut set = BTreeSet::new();
        for i in 0..25_000 { set.insert(format!("ads-domain-{i}.example")); }
        let bytes = encode_domain_mrs(&set);
        assert_eq!(&bytes[..4], b"MRS!");
        assert_eq!((bytes[4], bytes[5]), (1, 0));
        assert_eq!(u32::from_be_bytes(bytes[6..10].try_into().unwrap()) as usize, set.len());
        assert_eq!(&bytes[10..14], &[0x28, 0xB5, 0x2F, 0xFD]);
        assert_eq!(bytes[14], 0xA0);
        let fcs = u32::from_le_bytes(bytes[15..19].try_into().unwrap()) as usize;
        let mut pos = 19usize;
        let mut inner = Vec::new();
        loop {
            assert!(pos + 3 <= bytes.len(), "truncated block header");
            let h = bytes[pos] as u32 | ((bytes[pos + 1] as u32) << 8) | ((bytes[pos + 2] as u32) << 16);
            pos += 3;
            let last = h & 1;
            let size = (h >> 3) as usize;
            inner.extend_from_slice(&bytes[pos..pos + size]);
            pos += size;
            if last == 1 { break; }
        }
        assert_eq!(pos, bytes.len(), "no trailing bytes after last block");
        assert_eq!(inner.len(), fcs);
        // Decode u16 strings and verify +. prefix
        let mut ipos = 0usize;
        let mut count = 0;
        while ipos < inner.len() {
            let len = u16::from_be_bytes([inner[ipos], inner[ipos + 1]]) as usize;
            ipos += 2;
            let entry = std::str::from_utf8(&inner[ipos..ipos + len]).unwrap();
            assert!(entry.starts_with("+."));
            ipos += len;
            count += 1;
        }
        assert_eq!(count, set.len());
    }

    #[test]
    fn normalize_domain_handles_urls_wildcards_comments_and_rejects_ips() {
        assert_eq!(normalize_domain("https://*.Ads.Example.com:443/path?x=1 # note").as_deref(), Some("ads.example.com"));
        assert_eq!(normalize_domain(".DoubleClick.net.").as_deref(), Some("doubleclick.net"));
        assert_eq!(normalize_domain("192.168.1.10"), None);
        assert_eq!(normalize_domain("localhost"), None);
        assert_eq!(normalize_domain("bad..domain.com"), None);
        assert_eq!(normalize_domain("-bad.example.com"), None);
    }

    #[test]
    fn hagezi_dnsmasq_and_plain_parsers_extract_domains_and_version() {
        let raw = "# Title: Test\n# Version: 2026.1230.0100.00\nlocal=/ads.example.com/\nserver=/tracker.test/8.8.8.8\nnot a domain\n";
        let (set, ver) = parse_source_body(SourceKind::HageziDnsmasq, raw);
        assert_eq!(ver, "2026.1230.0100.00");
        assert!(set.contains("ads.example.com") && set.contains("tracker.test") && set.len() == 2);
        let (plain, _) = parse_source_body(SourceKind::PlainDomain, "# c\n0.avmarket.rs\nads.example\n");
        assert!(plain.contains("0.avmarket.rs") && plain.len() == 2);
    }

    #[test]
    fn build_lists_respects_allow_suffix_and_prunes_redundant_children() {
        let s1 = "ads.example.com\nsub.ads.example.com\nkeep.ads.example.com\nother.org\n".to_owned();
        let custom_block = vec!["keep.ads.example.com".to_owned(), "extra.net".to_owned()];
        let custom_allow = vec!["sub.ads.example.com".to_owned()];
        let (block, allow) = build_lists([s1], &custom_block, &custom_allow);
        assert!(block.contains("ads.example.com"));
        assert!(!block.contains("sub.ads.example.com"), "allowlisted subdomain must be removed");
        assert!(!block.contains("keep.ads.example.com"), "parent ads.example.com already covers child");
        assert!(block.contains("other.org") && block.contains("extra.net"));
        assert!(allow.contains("sub.ads.example.com") && allow.contains("captive.apple.com"));
    }

    #[test]
    fn normalized_config_rejects_unknown_ids_and_dedups_extras() {
        let mut cfg = AdblockConfig { extra_lists: vec!["doh".into(), "tif".into(), "doh".into()], ..Default::default() };
        let norm = cfg.normalized().unwrap();
        assert_eq!(norm.extra_lists, vec!["tif".to_owned(), "doh".to_owned()]);
        assert_eq!(norm.active_source_ids(), vec!["pro", "tif", "doh"]);
        cfg.list = "bogus".into();
        assert!(cfg.normalized().is_err());
    }
}
