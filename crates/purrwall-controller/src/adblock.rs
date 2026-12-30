//! Router-side adblock list download, caching, compilation and Meow integration.
//!
//! Heavy list files live under `<working_dir>/adblock/` (tmpfs RAM on OpenWrt) so
//! flash is never worn out. Atomic rename guarantees Meow never reads half a file.
//! Content refresh for an already-applied configuration uses Meow's rule-provider
//! API (`PUT /providers/rules/{name}`) and does not restart Meow.

use crate::rpc::MeowClient;
use crate::uci::ServiceSettings;
use purrwall_core::adblock::{
    ALLOW_PROVIDER, ALLOW_REL_PATH, AUTO_UPDATE_INTERVAL_SECS, BLOCK_PROVIDER, BLOCK_REL_PATH,
    CACHE_TTL_SECS, AdblockConfig, SourceSpec, build_lists, extra_spec, is_allowed_or_subdomain,
    normalize_domain, parse_source_body, preset_spec, source_spec, urls_for,
};
use purrwall_core::AppConfig;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, hash_map::DefaultHasher};
use std::fs::{self, OpenOptions};
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceStat {
    pub count: usize,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub updated_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdblockJobState {
    pub running: bool,
    pub done: bool,
    pub percent: u8,
    pub stage: String,
    pub error: Option<String>,
    pub updated_epoch: u64,
}

fn job_path(working_dir: &Path) -> PathBuf {
    working_dir.join("adblock-job.json")
}

pub fn read_adblock_job(working_dir: &Path) -> Option<AdblockJobState> {
    fs::read(job_path(working_dir)).ok().and_then(|raw| serde_json::from_slice(&raw).ok())
}

pub fn write_adblock_job(working_dir: &Path, job: &AdblockJobState) {
    if let Ok(bytes) = serde_json::to_vec(job) {
        let _ = atomic_write(&job_path(working_dir), &bytes);
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StatusFile {
    #[serde(default)]
    pub updated_epoch: u64,
    #[serde(default)]
    pub count: usize,
    #[serde(default)]
    pub allow_count: usize,
    #[serde(default)]
    pub sources: BTreeMap<String, SourceStat>,
    #[serde(default)]
    pub last_warning: String,
}

fn now_epoch() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn adblock_dir(settings: &ServiceSettings) -> PathBuf {
    Path::new(&settings.working_dir).join("adblock")
}

fn block_path(settings: &ServiceSettings) -> PathBuf {
    Path::new(&settings.working_dir).join(BLOCK_REL_PATH)
}

fn allow_path(settings: &ServiceSettings) -> PathBuf {
    Path::new(&settings.working_dir).join(ALLOW_REL_PATH)
}

fn sig_path(settings: &ServiceSettings) -> PathBuf {
    adblock_dir(settings).join("build.sig")
}

fn status_path(settings: &ServiceSettings) -> PathBuf {
    Path::new(&settings.state_dir).join("adblock.json")
}

fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_file_name(format!(
        "{}.tmp.{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("ab"),
        std::process::id()
    ));
    {
        let mut f = OpenOptions::new().create(true).truncate(true).write(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all().ok();
    }
    if cfg!(windows) {
        let _ = fs::remove_file(path);
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        e
    })
}

pub fn read_status(settings: &ServiceSettings) -> StatusFile {
    fs::read(status_path(settings))
        .ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or_default()
}

fn write_status(settings: &ServiceSettings, status: &StatusFile) {
    if let Ok(raw) = serde_json::to_vec_pretty(status) {
        let _ = atomic_write(&status_path(settings), &raw);
    }
}

struct BuildLock { path: PathBuf }

impl Drop for BuildLock {
    fn drop(&mut self) { let _ = fs::remove_file(&self.path); }
}

fn acquire_build_lock(settings: &ServiceSettings) -> Result<BuildLock, String> {
    let dir = adblock_dir(settings);
    fs::create_dir_all(&dir).map_err(|e| format!("не удалось создать каталог {dir:?}: {e}"))?;
    let path = dir.join("build.lock");
    for _ in 0..120 {
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(_) => return Ok(BuildLock { path }),
            Err(_) => {
                // Break abandoned locks older than 10 minutes.
                if let Ok(meta) = fs::metadata(&path) {
                    if let Ok(age) = meta.modified().and_then(|t| t.elapsed().map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))) {
                        if age > Duration::from_secs(600) { let _ = fs::remove_file(&path); continue; }
                    }
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        }
    }
    Err("другая операция со списками блокировщика ещё выполняется".to_owned())
}

fn file_mtime_epoch(path: &Path) -> u64 {
    fs::metadata(path).ok().and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0)
}

fn cached_source_path(settings: &ServiceSettings, id: &str) -> PathBuf {
    adblock_dir(settings).join("src").join(format!("{id}.txt"))
}

fn version_cache_path(settings: &ServiceSettings, id: &str) -> PathBuf {
    adblock_dir(settings).join("src").join(format!("{id}.ver"))
}

fn load_cached_source(settings: &ServiceSettings, spec: &SourceSpec) -> Option<(BTreeSet<String>, String, u64)> {
    let path = cached_source_path(settings, spec.id);
    let raw = fs::read_to_string(&path).ok()?;
    let set: BTreeSet<String> = raw.lines().filter_map(normalize_domain).collect();
    if set.len() < spec.min_count { return None; }
    let version = fs::read_to_string(version_cache_path(settings, spec.id)).unwrap_or_default().trim().to_owned();
    let updated = file_mtime_epoch(&path);
    Some((set, version, updated))
}

fn uclient_fetch(url: &str, dest: &Path, timeout_secs: u64) -> Result<(), String> {
    let bins = ["/usr/bin/uclient-fetch", "/bin/uclient-fetch", "uclient-fetch"];
    let mut last = String::from("uclient-fetch недоступен");
    for bin in bins {
        if bin != "uclient-fetch" && !Path::new(bin).exists() { continue; }
        let mut cmd = Command::new(bin);
        cmd.args(["-q", "-T", &timeout_secs.to_string(), "-O"]).arg(dest).arg(url);
        match cmd.output() {
            Ok(out) if out.status.success() && dest.metadata().map(|m| m.len() > 0).unwrap_or(false) => return Ok(()),
            Ok(out) => last = format!("uclient-fetch завершился с кодом {:?} ({url})", out.status.code()),
            Err(e) => last = format!("не удалось запустить uclient-fetch: {e}"),
        }
    }
    // Fallback for curl environments.
    if Command::new("curl").arg("--version").output().map(|o| o.status.success()).unwrap_or(false) {
        let out = Command::new("curl").args(["-fsSL", "--max-time", &timeout_secs.to_string(), "-o"]).arg(dest).arg(url).output();
        if matches!(out, Ok(ref o) if o.status.success()) && dest.metadata().map(|m| m.len() > 0).unwrap_or(false) {
            return Ok(());
        }
    }
    Err(last)
}

fn download_source_to(settings: &ServiceSettings, spec: &SourceSpec) -> std::result::Result<(BTreeSet<String>, String), String> {
    let tmp = adblock_dir(settings).join(format!("download-{}-{}.tmp", spec.id, std::process::id()));
    let mut errors = Vec::new();
    for url in urls_for(spec) {
        let _ = fs::remove_file(&tmp);
        match uclient_fetch(&url, &tmp, 150) {
            Ok(()) => match fs::read_to_string(&tmp) {
                Ok(body) => {
                    let (set, version) = parse_source_body(spec.kind, &body);
                    if set.len() >= spec.min_count {
                        let _ = fs::remove_file(&tmp);
                        return Ok((set, version));
                    }
                    errors.push(format!("{}: получено всего {} доменов (ожидалось >= {})", spec.label, set.len(), spec.min_count));
                }
                Err(e) => errors.push(format!("{}: ошибка чтения файла ({e})", spec.label)),
            },
            Err(e) => errors.push(format!("{}: {e}", url_host(&url))),
        }
        let _ = fs::remove_file(&tmp);
    }
    Err(errors.join("; "))
}

fn url_host(url: &str) -> String {
    url.split("://").nth(1).unwrap_or(url).split('/').next().unwrap_or(url).to_owned()
}

fn save_cached_source(settings: &ServiceSettings, id: &str, set: &BTreeSet<String>) -> Result<(), String> {
    let mut text = String::with_capacity(set.iter().map(|d| d.len() + 1).sum());
    for d in set { text.push_str(d); text.push('\n'); }
    atomic_write(&cached_source_path(settings, id), text.as_bytes())
        .map_err(|e| format!("не удалось сохранить кеш списка {id}: {e}"))
}

fn compute_signature(settings: &ServiceSettings, cfg: &AdblockConfig) -> String {
    let mut hasher = DefaultHasher::new();
    let norm = cfg.normalized().unwrap_or_else(|_| cfg.clone());
    serde_json::to_string(&norm).unwrap_or_default().hash(&mut hasher);
    for id in cfg.active_source_ids() {
        if let Some(spec) = source_spec(&id) {
            let p = cached_source_path(settings, spec.id);
            file_mtime_epoch(&p).hash(&mut hasher);
            fs::metadata(&p).map(|m| m.len()).unwrap_or(0).hash(&mut hasher);
        }
    }
    format!("{:016x}", hasher.finish())
}

/// Downloads missing/stale sources, merges with custom allow/block lists, atomically
/// writes `allow.txt` and `block.txt`, updates `build.sig` and status JSON.
pub fn build_lists_now(
    settings: &ServiceSettings,
    cfg: &AdblockConfig,
    force_download: bool,
    allow_network: bool,
    progress: Option<&dyn Fn(u8, &str)>,
) -> Result<StatusFile, String> {
    let _lock = acquire_build_lock(settings)?;
    fs::create_dir_all(adblock_dir(settings).join("src")).map_err(|e| format!("mkdir adblock: {e}"))?;
    let mut per_source: Vec<BTreeSet<String>> = Vec::new();
    let mut stats: BTreeMap<String, SourceStat> = BTreeMap::new();
    let mut warnings: Vec<String> = Vec::new();
    let now = now_epoch();
    let active_ids = cfg.active_source_ids();

    let total_sources = active_ids.len().max(1);
    for (idx, id) in active_ids.iter().enumerate() {
        let spec = source_spec(id).expect("catalog source id");
        if let Some(cb) = progress {
            let pct = 10 + ((idx as f64 * 55.0) / total_sources as f64).round() as u8;
            cb(pct.min(65), &format!("Источник {}/{}: {} — загрузка/чтение…", idx + 1, total_sources, spec.label));
        }
        let cached = load_cached_source(settings, spec);
        let cache_fresh = cached.as_ref().map(|(_, _, ts)| now.saturating_sub(*ts) < CACHE_TTL_SECS).unwrap_or(false);
        let need_download = force_download || cached.is_none() || !cache_fresh;
        if need_download && allow_network {
            match download_source_to(settings, spec) {
                Ok((set, version)) => {
                    save_cached_source(settings, spec.id, &set)?;
                    let _ = atomic_write(&version_cache_path(settings, spec.id), version.as_bytes());
                    let count = set.len();
                    per_source.push(set);
                    stats.insert(spec.id.to_owned(), SourceStat { count, version, updated_epoch: now });
                    continue;
                }
                Err(reason) => {
                    if let Some((set, ver, ts)) = cached {
                        let label = if id == &cfg.list { "основной список" } else { spec.label };
                        warnings.push(format!("{label}: обновление не удалось ({reason}) — оставлена прежняя копия"));
                        let count = set.len();
                        per_source.push(set);
                        stats.insert(spec.id.to_owned(), SourceStat { count, version: ver, updated_epoch: ts });
                        continue;
                    }
                    if id == &cfg.list {
                        return Err(format!("не удалось скачать основной список «{}»: {reason}", spec.label));
                    }
                    warnings.push(format!("{}: пока недоступен и пропущен ({reason})", spec.label));
                    continue;
                }
            }
        }
        if let Some((set, ver, ts)) = cached {
            let count = set.len();
            per_source.push(set);
            stats.insert(spec.id.to_owned(), SourceStat { count, version: ver, updated_epoch: ts });
        } else if id == &cfg.list {
            return Err(format!("основной список «{}» ещё не скачан на роутере — проверьте интернет", spec.label));
        }
    }
    if let Some(cb) = progress { cb(70, "Объединение доменов, учёт белого списка и очистка дублей…"); }

    let custom_block: Vec<String> = cfg.block_domains.clone();
    let custom_allow: Vec<String> = cfg.allow_domains.clone();
    let (block_set, allow_set) = build_lists(
        per_source.iter().flat_map(|set| set.iter()).map(String::as_str),
        &custom_block,
        &custom_allow,
    );

    if cfg.enabled && block_set.len() < 1_000 {
        return Err("после применения белого списка список блокировки получился слишком маленьким — проверьте белый список".to_owned());
    }

    let mut block_text = String::with_capacity(block_set.iter().map(|s| s.len() + 1).sum());
    for d in &block_set { block_text.push_str(d); block_text.push('\n'); }
    let mut allow_text = String::with_capacity(allow_set.iter().map(|s| s.len() + 1).sum());
    for d in &allow_set { allow_text.push_str(d); allow_text.push('\n'); }

    // Binary .mrs files are loaded by Meow in seconds instead of tens of seconds for
    // plain text lists; companion plain .txt files back fast `adblock_check` queries.
    let block_mrs = purrwall_core::adblock::encode_domain_mrs(&block_set);
    let allow_mrs = purrwall_core::adblock::encode_domain_mrs(&allow_set);
    atomic_write(&block_path(settings), &block_mrs).map_err(|e| format!("запись block.mrs: {e}"))?;
    atomic_write(&allow_path(settings), &allow_mrs).map_err(|e| format!("запись allow.mrs: {e}"))?;
    let txt_block = block_path(settings).with_extension("txt");
    let txt_allow = allow_path(settings).with_extension("txt");
    atomic_write(&txt_block, block_text.as_bytes()).map_err(|e| format!("запись block.txt: {e}"))?;
    atomic_write(&txt_allow, allow_text.as_bytes()).map_err(|e| format!("запись allow.txt: {e}"))?;
    atomic_write(&sig_path(settings), compute_signature(settings, cfg).as_bytes()).map_err(|e| format!("запись build.sig: {e}"))?;

    let status = StatusFile {
        updated_epoch: now,
        count: block_set.len(),
        allow_count: allow_set.len(),
        sources: stats,
        last_warning: warnings.join("; "),
    };
    write_status(settings, &status);
    Ok(status)
}

/// Transient override (in tmpfs `/tmp`) used during `store.apply` restarts so that
/// `init.d/purrwall` (`adblock ensure`) builds lists from the NEW target adblock
/// config instead of the still-uncommitted old `config.json` on disk.
fn pending_ensure_path() -> PathBuf { PathBuf::from("/tmp/purrwall-adblock-ensure.json") }

pub struct PendingEnsureGuard;

impl PendingEnsureGuard {
    pub fn install(cfg: &AdblockConfig) -> Self {
        let payload = serde_json::json!({ "epoch": now_epoch(), "adblock": cfg });
        if let Ok(raw) = serde_json::to_vec(&payload) {
            let _ = atomic_write(&pending_ensure_path(), &raw);
        }
        Self
    }
}

impl Drop for PendingEnsureGuard {
    fn drop(&mut self) { let _ = fs::remove_file(pending_ensure_path()); }
}

fn pending_ensure_cfg() -> Option<AdblockConfig> {
    let raw = fs::read(pending_ensure_path()).ok()?;
    let value: Value = serde_json::from_slice(&raw).ok()?;
    let epoch = value.get("epoch").and_then(Value::as_u64).unwrap_or(0);
    if now_epoch().saturating_sub(epoch) > 600 { return None; }
    let cfg: AdblockConfig = serde_json::from_value(value.get("adblock")?.clone()).ok()?;
    cfg.normalized().ok()
}

/// Entry point for `purrwall adblock ensure` (called by `init.d` before `meow -t`).
pub fn ensure_for_service(settings: &ServiceSettings) -> Result<(), String> {
    if let Some(cfg) = pending_ensure_cfg() {
        return ensure_files(settings, &cfg, true);
    }
    let raw = fs::read_to_string(&settings.config_path).map_err(|e| format!("чтение {}: {e}", settings.config_path))?;
    let config: AppConfig = serde_json::from_str(&raw).map_err(|e| format!("разбор config.json: {e}"))?;
    ensure_files(settings, &config.adblock, true)
}

/// Ensures compiled list files match the given config (fast no-op when signature matches).
pub fn ensure_files(settings: &ServiceSettings, cfg: &AdblockConfig, allow_network: bool) -> Result<(), String> {
    if !cfg.enabled { return Ok(()); }
    let sig = compute_signature(settings, cfg);
    let files_ready = block_path(settings).is_file() && allow_path(settings).is_file();
    if files_ready && fs::read_to_string(sig_path(settings)).ok().as_deref() == Some(sig.as_str()) {
        return Ok(());
    }
    build_lists_now(settings, cfg, false, allow_network, None).map(|_| ())
}

/// Reloads local file providers inside running Meow via API without restarting Meow.
pub fn hot_refresh_meow(client: &MeowClient) -> std::result::Result<(), String> {
    let client = client.clone().with_timeout(Duration::from_secs(45));
    for name in [ALLOW_PROVIDER, BLOCK_PROVIDER] {
        let path = format!("/providers/rules/{name}");
        let (status, body) = client.put(&path, &json!({})).map_err(|e| format!("обновление провайдера {name}: {e}"))?;
        if status != 200 && status != 204 {
            let msg = body.get("message").and_then(Value::as_str).unwrap_or("unknown error");
            return Err(format!("Meow API PUT {path} вернул HTTP {status}: {msg}"));
        }
    }
    Ok(())
}

pub fn running_config_has_adblock(settings: &ServiceSettings) -> bool {
    let path = Path::new(&settings.state_dir).join("current.meow.json");
    fs::read_to_string(path).map(|s| s.contains(BLOCK_PROVIDER)).unwrap_or(false)
}

/// Hourly cron hook: refreshes lists once per 24h if enabled and auto_update is on.
pub fn auto_tick(settings: &ServiceSettings) -> Result<bool, String> {
    let raw = fs::read_to_string(&settings.config_path).map_err(|e| format!("чтение {}: {e}", settings.config_path))?;
    let config: AppConfig = serde_json::from_str(&raw).map_err(|e| format!("разбор config.json: {e}"))?;
    if !config.adblock.enabled || !config.adblock.auto_update { return Ok(false); }
    let st = read_status(settings);
    let now = now_epoch();
    if st.updated_epoch > 0 && now.saturating_sub(st.updated_epoch) < AUTO_UPDATE_INTERVAL_SECS {
        return Ok(false);
    }
    build_lists_now(settings, &config.adblock, true, true, None)?;
    if running_config_has_adblock(settings) {
        if let Ok(client) = MeowClient::new(&config) {
            if let Err(w) = hot_refresh_meow(&client) {
                let mut st = read_status(settings);
                st.last_warning = format!("Списки обновлены на диске, но горячая перезагрузка Meow не удалась ({w}) — обновятся при следующем применении.");
                write_status(settings, &st);
            }
        }
    }
    Ok(true)
}

pub fn snapshot_view(settings: &ServiceSettings, cfg: &AdblockConfig) -> Value {
    let status = read_status(settings);
    let applied = cfg.enabled && block_path(settings).is_file() && allow_path(settings).is_file()
        && fs::read_to_string(sig_path(settings)).ok().as_deref() == Some(compute_signature(settings, cfg).as_str());
    let sources: Vec<Value> = cfg.active_source_ids().into_iter().filter_map(|id| {
        let spec = source_spec(&id)?;
        let st = status.sources.get(&id);
        Some(json!({
            "id": spec.id,
            "label": spec.label,
            "count": st.map(|s| s.count).unwrap_or(0),
            "version": st.map(|s| s.version.as_str()).unwrap_or(""),
            "updatedAt": st.map(|s| s.updated_epoch).unwrap_or(0),
        }))
    }).collect();
    let presets: Vec<Value> = purrwall_core::adblock::PRESETS.iter().map(|s| json!({
        "id": s.id, "label": s.label, "description": s.description,
    })).collect();
    let extra_catalog: Vec<Value> = purrwall_core::adblock::EXTRA_SOURCES.iter().map(|s| json!({
        "id": s.id, "label": s.label, "description": s.description,
    })).collect();
    json!({
        "enabled": cfg.enabled,
        "list": preset_spec(&cfg.list).map(|s| s.id).unwrap_or("pro"),
        "extraLists": cfg.extra_lists.iter().filter(|id| extra_spec(id).is_some()).collect::<Vec<_>>(),
        "autoUpdate": cfg.auto_update,
        "allowDomainsText": cfg.allow_domains.join("\n"),
        "blockDomainsText": cfg.block_domains.join("\n"),
        "applied": applied,
        "stats": crate::adblock_stats::stats_view(settings),
        "count": status.count,
        "allowCount": status.allow_count,
        "updatedAt": status.updated_epoch,
        "sources": sources,
        "presets": presets,
        "extraCatalog": extra_catalog,
        "availMemKb": available_mem_kb(),
        "lastWarning": status.last_warning,
        "job": read_adblock_job(Path::new(&settings.working_dir)),
    })
}

fn available_mem_kb() -> u64 {
    fs::read_to_string("/proc/meminfo").ok().and_then(|txt| {
        txt.lines().find(|l| l.starts_with("MemAvailable:")).and_then(|l| l.split_whitespace().nth(1)).and_then(|n| n.parse().ok())
    }).unwrap_or(0)
}

fn load_lines_set(path: &Path) -> BTreeSet<String> {
    // Companion plain-text file next to .mrs (or path itself when .txt passed).
    let txt = if path.extension().and_then(|e| e.to_str()) == Some("mrs") { path.with_extension("txt") } else { path.to_path_buf() };
    fs::read_to_string(txt).ok().map(|s| s.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned).collect()).unwrap_or_default()
}

fn match_suffix_set(domain: &str, set: &BTreeSet<String>) -> Option<String> {
    let mut cur = domain;
    loop {
        if set.contains(cur) { return Some(cur.to_owned()); }
        match cur.find('.') {
            Some(pos) => cur = &cur[pos + 1..],
            None => return None,
        }
    }
}

pub fn check_domain(settings: &ServiceSettings, cfg: &AdblockConfig, input: &str) -> Value {
    let dom = normalize_domain(input);
    let Some(domain) = dom else {
        return json!({ "domain": input, "state": "invalid", "message": "Введите домен без путей, например doubleclick.net" });
    };
    if !cfg.enabled {
        return json!({ "domain": domain, "state": "off", "message": "Блокировщик рекламы выключен в текущих настройках" });
    }
    let mut allow = load_lines_set(&allow_path(settings));
    if allow.is_empty() {
        allow = purrwall_core::adblock::builtin_allow_set();
        for a in &cfg.allow_domains { allow.insert(a.clone()); }
    }
    if let Some(hit) = is_allowed_or_subdomain(&domain, &allow) {
        return json!({ "domain": domain, "state": "allowed", "source": "Белый список", "by": hit, "message": format!("Разрешён белым списком ({hit})") });
    }
    let block = load_lines_set(&block_path(settings));
    if block.is_empty() {
        return json!({ "domain": domain, "state": "off", "message": "Списки ещё не собраны — сохраните и примените настройки" });
    }
    if let Some(hit) = match_suffix_set(&domain, &block) {
        let custom = cfg.block_domains.iter().any(|b| b == &hit);
        let source = if custom { "Собственный чёрный список" } else { preset_spec(&cfg.list).map(|s| s.label).unwrap_or("Списки блокировки") };
        return json!({ "domain": domain, "state": "blocked", "source": source, "by": hit, "message": format!("Блокируется · {source} ({hit})") });
    }
    json!({ "domain": domain, "state": "clean", "message": "Домен не входит в активные списки блокировки" })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_settings() -> (ServiceSettings, PathBuf) {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir().join(format!("pw-ab-test-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let settings = ServiceSettings {
            config_path: base.join("config.json").to_string_lossy().into_owned(),
            state_dir: base.join("state").to_string_lossy().into_owned(),
            working_dir: base.join("work").to_string_lossy().into_owned(),
            ..ServiceSettings::default()
        };
        (settings, base)
    }

    fn seed_source(settings: &ServiceSettings, id: &str, domains: &str) {
        let p = cached_source_path(settings, id);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, domains).unwrap();
    }

    #[test]
    fn offline_build_merges_allow_and_block_and_check_domain_works() {
        let (settings, base) = temp_settings();
        let big: String = (0..61_000).map(|i| format!("ads{i}.example\n")).collect();
        seed_source(&settings, "pro", &big);
        seed_source(&settings, "doh", &(0..1_000).map(|i| format!("doh{i}.example\n")).collect::<String>());
        let cfg = AdblockConfig {
            enabled: true, list: "pro".into(), extra_lists: vec!["doh".into()],
            allow_domains: vec!["ads12345.example".into()], block_domains: vec!["custom-ads.test".into()],
            ..Default::default()
        };
        let st = build_lists_now(&settings, &cfg, false, false, None).unwrap();
        assert!(st.count > 60_000 && st.sources.len() == 2);
        assert_eq!(check_domain(&settings, &cfg, "ads12345.example")["state"], "allowed");
        assert_eq!(check_domain(&settings, &cfg, "x.custom-ads.test")["state"], "blocked");
        assert_eq!(check_domain(&settings, &cfg, "ads1.example")["state"], "blocked");
        assert_eq!(check_domain(&settings, &cfg, "clean.example")["state"], "clean");
        let off = AdblockConfig { enabled: false, ..cfg.clone() };
        assert_eq!(check_domain(&settings, &off, "ads1.example")["state"], "off");
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn build_lock_and_corrupt_cache_rejected() {
        let (settings, base) = temp_settings();
        seed_source(&settings, "pro", "tiny.example\n"); // below min_count
        let cfg = AdblockConfig { enabled: true, ..Default::default() };
        let err = build_lists_now(&settings, &cfg, false, false, None).unwrap_err();
        assert!(err.contains("не скачан") || err.contains("не удалось скачать"), "unexpected error: {err}");
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn pending_ensure_override_prevents_stale_config_overwrite_during_restart() {
        let (settings, base) = temp_settings();
        let big: String = (0..61_000).map(|i| format!("ads{i}.example\n")).collect();
        seed_source(&settings, "pro", &big);
        let new_cfg = AdblockConfig {
            enabled: true, list: "pro".into(), allow_domains: vec![], block_domains: vec!["custom-block.example".into()],
            ..Default::default()
        };
        // Stage files for NEW config (as worker does before apply's service restart).
        build_lists_now(&settings, &new_cfg, false, false, None).unwrap();
        assert_eq!(check_domain(&settings, &new_cfg, "custom-block.example")["state"], "blocked");

        {
            let _guard = PendingEnsureGuard::install(&new_cfg);
            // Simulate init.d restart before live config.json is committed.
            ensure_for_service(&settings).unwrap();
            assert_eq!(check_domain(&settings, &new_cfg, "custom-block.example")["state"], "blocked");
            assert_eq!(check_domain(&settings, &new_cfg, "ads12345.example")["state"], "blocked");
            assert_eq!(read_status(&settings).allow_count, 15);
        }
        assert!(!pending_ensure_path().exists());
        let _ = fs::remove_dir_all(base);
    }
}
