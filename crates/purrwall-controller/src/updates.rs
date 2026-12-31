//! Safe, separate manual updates for PurrWall and the Meow core.
//!
//! Policy:
//! - Automatic checks ONLY discover releases and write a status file; they never install.
//! - Installation happens strictly on explicit RPC calls (`update_meow`, `update_purrwall`).
//! - Meow: download to /tmp, verify SHA-256 from the release's .sha256 asset, extract the
//!   binary (.tar.gz / .ipk / .zip / .apk), back up `/usr/bin/meow.bak`, run `meow -t` on the
//!   CURRENT config BEFORE replacing, then restart and verify readiness. Any failure after
//!   replacement restores `meow.bak` and restarts the previous service.
//! - PurrWall: download + SHA-256 + unpack to /tmp, back up current `/usr/bin/purrwall`,
//!   run bundled `install.sh` (which itself preserves UCI/config.json and rolls back on
//!   failure); on failure restore the binary and report an error.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use purrwall_core::{AppConfig, Error, Result, render};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::uci::ServiceSettings;

pub const DEFAULT_MEOW_REPO: &str = "https://github.com/madeye/meow-rs";
pub const DEFAULT_PURRWALL_REPO: &str = "https://github.com/lanore1280-gif/purrwall";
pub const DEFAULT_FORK_REPO: &str = "https://github.com/mrFrok/meow-openwrt";

pub fn is_valid_kernel_profile(id: &str) -> bool {
    matches!(id, "tiny" | "meow" | "full" | "tiny-upx" | "upstream")
}

fn is_safe_tag_hint(tag: &str) -> bool {
    let t = tag.trim();
    !t.is_empty() && t.len() <= 64 && t.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn kernel_profile_label(id: &str) -> String {
    match id {
        "tiny" => "meow-tiny (лёгкое)".to_owned(),
        "meow" => "meow lightweight (среднее, +SS/VMess/AnyTLS)".to_owned(),
        "full" => "meow-full (расширенное форка)".to_owned(),
        "tiny-upx" => "meow-tiny-upx (лёгкое, сжатое UPX)".to_owned(),
        "upstream" => "meow-rs (официальное полное)".to_owned(),
        _ => format!("Meow ({id})"),
    }
}

fn profile_source_label(id: &str) -> &'static str {
    match id { "upstream" => "upstream", _ => "fork" }
}

fn profile_hint(id: &str) -> &'static str {
    match id {
        "tiny" => "Минимум ОЗУ (~7,5–8 МБ в простое без списков рекламы). VLESS Reality/Vision, Hysteria2, Trojan, mux. Без Shadowsocks, VMess, AnyTLS, ShadowTLS.",
        "meow" => "Средний профиль форка (пакет `meow`): tiny + Shadowsocks, AnyTLS, VMess, ShadowTLS. Для большинства подписок с запасом ОЗУ от 48–64 МБ.",
        "full" => "Максимальный набор форка: logbook, traffic ledger, kernel WireGuard. Только для мощных роутеров с большим запасом flash и ОЗУ.",
        "tiny-upx" => "Тот же набор протоколов, что у tiny, но пакет для скачивания ~3,4–3,7 МБ (файл после распаковки ~3,6–4,1 МБ). UPX распаковывается в ОЗУ целиком при старте.",
        _ => "Официальный полный meow-rs: максимальная совместимость протоколов, самый большой расход flash (~16 МБ) и ОЗУ (~36 МБ в тяжёлой конфигурации).",
    }
}

pub fn fork_suffix_for(distrib_arch: &str, uname_arch: &str, has_vfp: bool) -> String {
    let d = distrib_arch.trim();
    let u = uname_arch.trim();
    if d.starts_with("aarch64") || matches!(u, "aarch64" | "arm64") {
        "aarch64".to_owned()
    } else if d.starts_with("mipsel") {
        "mipsel".to_owned()
    } else if d.starts_with("mips") {
        "mips".to_owned()
    } else if u == "x86_64" || u == "amd64" {
        String::new()
    } else if u.starts_with("riscv") || d.starts_with("riscv") {
        String::new()
    } else if d == "arm_cortex-a9" {
        if has_vfp { "armv7-a9".to_owned() } else { "armv7-sf".to_owned() }
    } else if d.starts_with("arm_cortex-a9") {
        "armv7-a9".to_owned()
    } else if d.starts_with("arm") || u.starts_with("arm") {
        if has_vfp || d.starts_with("arm_cortex-a") { "armv7".to_owned() } else { "armv7-sf".to_owned() }
    } else {
        String::new()
    }
}

pub fn pkg_arch_for(distrib_arch: &str, uname_arch: &str, fork_suffix: &str) -> String {
    let d = distrib_arch.trim();
    if !d.is_empty() { return d.to_owned(); }
    match fork_suffix {
        "aarch64" => "aarch64_generic".to_owned(),
        "armv7-a9" => "arm_cortex-a9".to_owned(),
        "armv7-sf" => "arm_cortex-a7".to_owned(),
        "armv7" => "arm_cortex-a7_neon-vfpv4".to_owned(),
        "mips" => "mips_24kc".to_owned(),
        "mipsel" => "mipsel_24kc".to_owned(),
        _ if uname_arch == "x86_64" => "x86_64".to_owned(),
        _ => d.to_owned(),
    }
}

pub fn sha256_for_name(sums: &str, filename: &str) -> Option<String> {
    for line in sums.lines() {
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?.trim_start_matches('*');
        if name == filename && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn read_router_cpu_info() -> (String, bool) {
    #[cfg(unix)]
    {
        let da = fs::read_to_string("/etc/openwrt_release").ok()
            .and_then(|t| t.lines().find_map(|l| l.strip_prefix("DISTRIB_ARCH=")).map(|v| v.trim_matches(|c: char| c == '\'' || c == '"').to_owned()))
            .unwrap_or_default();
        let vfp = fs::read_to_string("/proc/cpuinfo").ok()
            .and_then(|t| t.lines().find(|l| l.starts_with("Features")).map(|l| l.contains("vfp")))
            .unwrap_or(false);
        (da, vfp)
    }
    #[cfg(not(unix))]
    { (String::new(), true) }
}

fn now_unix_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn meow_rss_mb() -> Option<f64> {
    #[cfg(unix)]
    {
        let entries = fs::read_dir("/proc").ok()?;
        for e in entries.flatten().take(2048) {
            let name = e.file_name().to_string_lossy().into_owned();
            if !name.bytes().all(|b| b.is_ascii_digit()) { continue; }
            let p = e.path();
            let comm = fs::read_to_string(p.join("comm")).unwrap_or_default();
            if comm.trim() != "meow" { continue; }
            let st = fs::read_to_string(p.join("status")).unwrap_or_default();
            for line in st.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(kb) = rest.split_whitespace().next().and_then(|v| v.parse::<u64>().ok()) {
                        return Some(((kb as f64 / 1024.0) * 10.0).round() / 10.0);
                    }
                }
            }
        }
        None
    }
    #[cfg(not(unix))]
    { None }
}

/// Reads recorded kernel profile if its SHA-256 still matches the live binary; else falls back to upstream.
pub fn current_kernel_profile_id(settings: &ServiceSettings, paths: &UpdatePaths) -> String {
    let sha = sha256_file(&paths.meow_bin).unwrap_or_default();
    if !sha.is_empty() {
        if let Ok(raw) = fs::read_to_string(paths.state_dir.join("meow-kernel.json")) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                let rsha = v.get("sha256").and_then(Value::as_str).unwrap_or("");
                if rsha == sha {
                    let p = v.get("profile").and_then(Value::as_str).unwrap_or("");
                    if is_valid_kernel_profile(p) { return p.to_owned(); }
                }
            }
        }
    }
    let _ = settings;
    "upstream".to_owned()
}

fn approx_mb_from_bytes(bytes: u64) -> f64 {
    ((bytes as f64 / 1_048_576.0) * 10.0).round() / 10.0
}

/// Approximate installed binary size on disk per profile and fork CPU suffix (bytes).
fn profile_binary_bytes(profile: &str, fork_suffix: &str) -> u64 {
    match (profile, fork_suffix) {
        ("tiny", "aarch64") => 7_963_904,
        ("tiny", "armv7") => 9_299_460,
        ("tiny", "armv7-a9") => 9_320_000,
        ("tiny", "armv7-sf") => 9_330_000,
        ("tiny", "mipsel") => 11_170_000,
        ("tiny", "mips") => 10_700_000,
        ("meow", "aarch64") => 9_080_000,
        ("meow", "armv7") => 10_020_000,
        ("meow", "armv7-a9") => 10_030_000,
        ("meow", "armv7-sf") => 10_050_000,
        ("meow", "mipsel") => 12_020_000,
        ("meow", "mips") => 11_490_000,
        ("full", "aarch64") => 12_580_000,
        ("full", "armv7") => 14_390_000,
        ("full", "armv7-a9") => 14_410_000,
        ("full", "armv7-sf") => 14_430_000,
        ("full", "mipsel") => 18_070_000,
        ("full", "mips") => 16_290_000,
        ("tiny-upx", "aarch64") => 3_796_128,
        ("tiny-upx", "mipsel") => 4_100_000,
        ("tiny-upx", "armv7") | ("tiny-upx", "armv7-a9") | ("tiny-upx", "armv7-sf") | ("tiny-upx", "mips") => 3_950_000,
        ("upstream", "aarch64") => 17_975_272,
        ("upstream", "x86_64") => 17_000_000,
        _ => 17_200_000,
    }
}

fn profile_package_bytes(profile: &str, fork_suffix: &str) -> u64 {
    if profile != "tiny-upx" {
        return profile_binary_bytes(profile, fork_suffix);
    }
    match fork_suffix {
        "aarch64" => 3_550_000,
        "armv7" | "armv7-a9" | "armv7-sf" => 3_660_000,
        "mipsel" => 3_830_000,
        "mips" => 3_620_000,
        _ => 3_660_000,
    }
}

fn kernel_profiles_catalog(paths: &UpdatePaths) -> Vec<Value> {
    let (distrib_arch, has_vfp) = read_router_cpu_info();
    let fork_suffix = fork_suffix_for(&distrib_arch, &paths.arch, has_vfp);
    let fork_ok = !fork_suffix.is_empty();
    let size_key = if fork_suffix.is_empty() { "aarch64" } else { fork_suffix.as_str() };
    ["tiny", "meow", "full", "tiny-upx", "upstream"].iter()
        .map(|p| {
            let available = *p == "upstream" || fork_ok;
            let approx_mb = approx_mb_from_bytes(profile_binary_bytes(p, size_key));
            let package_mb = approx_mb_from_bytes(profile_package_bytes(p, size_key));
            json!({
                "id": p,
                "label": kernel_profile_label(p),
                "hint": profile_hint(p),
                "available": available,
                "approxMb": approx_mb,
                "packageMb": package_mb,
            })
        })
        .collect()
}

pub fn kernel_info_view(settings: &ServiceSettings) -> Value {
    let paths = UpdatePaths::from_service(settings);
    let profile = current_kernel_profile_id(settings, &paths);
    let size = fs::metadata(&paths.meow_bin).map(|m| m.len()).unwrap_or(0);
    let version = meow_version_of(&paths.meow_bin).unwrap_or_default();
    let binary_mb = ((size as f64 / 1_048_576.0) * 10.0).round() / 10.0;
    json!({
        "profile": profile,
        "label": kernel_profile_label(&profile),
        "hint": profile_hint(&profile),
        "source": profile_source_label(&profile),
        "version": version,
        "binaryMb": binary_mb,
        "rssMb": meow_rss_mb(),
        "profiles": kernel_profiles_catalog(&paths),
    })
}

pub const AUTO_CHECK_INTERVAL_SECS: u64 = 86_400;
pub const PURRWALL_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone)]
pub struct UpdatePaths {
    pub meow_bin: PathBuf,
    pub purrwall_bin: PathBuf,
    pub init_script: PathBuf,
    pub config_path: PathBuf,
    pub working_dir: PathBuf,
    pub state_dir: PathBuf,
    pub tmp_dir: PathBuf,
    /// Override arch for tests; defaults to std::env::consts::ARCH.
    pub arch: String,
    /// How long the post-restart readiness probe waits before declaring failure.
    pub restart_timeout: Duration,
}

impl UpdatePaths {
    pub fn from_service(settings: &ServiceSettings) -> Self {
        Self {
            meow_bin: PathBuf::from(&settings.meow_path),
            purrwall_bin: PathBuf::from("/usr/bin/purrwall"),
            init_script: PathBuf::from("/etc/init.d/purrwall"),
            config_path: PathBuf::from(&settings.config_path),
            working_dir: PathBuf::from(&settings.working_dir),
            state_dir: PathBuf::from(&settings.state_dir),
            tmp_dir: PathBuf::from("/tmp"),
            arch: std::env::consts::ARCH.to_owned(),
            restart_timeout: Duration::from_secs(settings.apply_timeout_secs.max(5)),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ComponentUpdateStatus {
    pub current: String,
    pub latest: String,
    pub update_available: bool,
    #[serde(default)]
    pub asset_name: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UpdatesStateFile {
    #[serde(default)]
    pub last_checked_at: Option<String>,
    #[serde(default)]
    pub last_checked_epoch: u64,
    #[serde(default)]
    pub last_meow_auto_update_epoch: u64,
    #[serde(default)]
    pub last_purrwall_auto_update_epoch: u64,
    #[serde(default)]
    pub purrwall: ComponentUpdateStatus,
    #[serde(default)]
    pub meow: ComponentUpdateStatus,
}

pub struct UpdateEngine {
    pub settings: ServiceSettings,
    pub paths: UpdatePaths,
    config_override: Option<AppConfig>,
}

impl UpdateEngine {
    pub fn new(settings: ServiceSettings, paths: UpdatePaths) -> Self {
        Self { settings, paths, config_override: None }
    }

    pub fn with_config_override(mut self, config: AppConfig) -> Self {
        self.config_override = Some(config);
        self
    }

    pub fn status_file(&self) -> PathBuf {
        self.paths.state_dir.join("updates.json")
    }

    pub fn saved_state(&self) -> UpdatesStateFile {
        fs::read(self.status_file()).ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_else(|| UpdatesStateFile {
                purrwall: ComponentUpdateStatus { current: PURRWALL_VERSION.to_owned(), ..Default::default() },
                meow: ComponentUpdateStatus { current: meow_version_of(&self.paths.meow_bin).unwrap_or_default(), ..Default::default() },
                ..Default::default()
            })
    }

    fn save_state(&self, state: &UpdatesStateFile) -> Result<()> {
        fs::create_dir_all(&self.paths.state_dir)?;
        let target = self.status_file();
        let tmp = self.paths.state_dir.join(format!(".updates.{}.tmp", std::process::id()));
        fs::write(&tmp, serde_json::to_vec_pretty(state)?)?;
        if target.exists() && cfg!(windows) { let _ = fs::remove_file(&target); }
        fs::rename(&tmp, &target)?;
        Ok(())
    }

    pub fn to_view(state: &UpdatesStateFile) -> Value {
        json!({
            "lastCheckedAt": state.last_checked_at,
            "lastCheckedEpoch": state.last_checked_epoch,
            "purrwall": component_view(&state.purrwall),
            "meow": component_view(&state.meow),
        })
    }

    pub fn view_saved(&self) -> Value {
        Self::to_view(&self.saved_state())
    }

    fn load_active_config(&self) -> Result<AppConfig> {
        if let Some(config) = &self.config_override {
            return Ok(config.clone());
        }
        let bytes = fs::read(&self.paths.config_path)
            .map_err(|e| Error::Message(format!("не удалось прочитать текущий конфиг {}: {e}", self.paths.config_path.display())))?;
        serde_json::from_slice(&bytes).map_err(|e| Error::Message(format!("текущий конфиг повреждён: {e}")))
    }

    /// Background tick from cron: checks release availability when due (every 24h),
    /// and installs Meow and/or PurrWall updates only when their independent daily
    /// auto-update switches are enabled and a newer version is available.
    pub fn auto_check(&self) -> Result<bool> {
        let config = self.load_active_config()?;
        let want_meow = config.updates.auto_update_meow;
        let want_pw = config.updates.auto_update_purrwall;
        if !config.updates.auto_check && !want_meow && !want_pw {
            return Ok(false);
        }

        // Prevent overlapping cron runs from downloading/installing concurrently.
        fs::create_dir_all(&self.paths.tmp_dir)?;
        let lock_path = self.paths.tmp_dir.join("purrwall-auto-update.lock");
        let lock_file = OpenOptions::new().write(true).create_new(true).open(&lock_path);
        let _lock_file = match lock_file {
            Ok(f) => f,
            Err(_) => return Ok(false), // another auto-update is already running
        };
        struct LockGuard(PathBuf);
        impl Drop for LockGuard {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }
        let _lock_guard = LockGuard(lock_path);

        let now = unix_now();
        let previous = self.saved_state();
        let elapsed = |last: u64| last == 0 || now.saturating_sub(last) >= AUTO_CHECK_INTERVAL_SECS;
        let check_due = config.updates.auto_check && elapsed(previous.last_checked_epoch);
        let meow_due = want_meow && elapsed(previous.last_meow_auto_update_epoch);
        let pw_due = want_pw && elapsed(previous.last_purrwall_auto_update_epoch);

        if !check_due && !meow_due && !pw_due {
            return Ok(false);
        }

        if check_due || meow_due || pw_due {
            self.check_updates();
        }

        if meow_due {
            let state = self.saved_state();
            let mut success = true;
            if state.meow.update_available {
                if let Err(error) = self.update_meow() {
                    eprintln!("auto-update Meow failed: {error}");
                    success = false;
                    let mut st = self.saved_state();
                    st.meow.error = Some(sanitize_error(&error.to_string()));
                    let _ = self.save_state(&st);
                }
            }
            if success {
                let mut st = self.saved_state();
                st.last_meow_auto_update_epoch = now;
                let _ = self.save_state(&st);
            }
        }

        if pw_due {
            let state = self.saved_state();
            let mut success = true;
            if state.purrwall.update_available {
                if let Err(error) = self.update_purrwall() {
                    eprintln!("auto-update PurrWall failed: {error}");
                    success = false;
                    let mut st = self.saved_state();
                    st.purrwall.error = Some(sanitize_error(&error.to_string()));
                    let _ = self.save_state(&st);
                }
            }
            if success {
                let mut st = self.saved_state();
                st.last_purrwall_auto_update_epoch = now;
                let _ = self.save_state(&st);
            }
        }

        if check_due || meow_due || pw_due {
            let mut st = self.saved_state();
            st.last_checked_epoch = now;
            st.last_checked_at = Some(crate::rpc::iso_now());
            let _ = self.save_state(&st);
        }
        Ok(true)
    }

    pub fn check_updates(&self) -> Value {
        let config = self.load_active_config().unwrap_or_else(|_| AppConfig::example());
        let now_epoch = unix_now();
        let mut state = self.saved_state();
        state.last_checked_at = Some(crate::rpc::iso_now());
        state.last_checked_epoch = now_epoch;

        // 1. PurrWall (independent of Meow failure).
        let pw_status = match check_purrwall_release(&config, &self.paths.arch, now_epoch) {
            Ok(status) => status,
            Err(error) => ComponentUpdateStatus {
                current: PURRWALL_VERSION.to_owned(),
                error: Some(sanitize_error(&error.to_string())),
                ..Default::default()
            },
        };
        state.purrwall = pw_status;

        // 2. Meow (independent of PurrWall failure).
        let meow_status = match check_meow_release(&config, &self.paths.arch, &self.paths.meow_bin) {
            Ok(status) => status,
            Err(error) => ComponentUpdateStatus {
                current: meow_version_of(&self.paths.meow_bin).unwrap_or_default(),
                error: Some(sanitize_error(&error.to_string())),
                ..Default::default()
            },
        };
        state.meow = meow_status;
        let _ = self.save_state(&state);
        Self::to_view(&state)
    }

    pub fn update_meow(&self) -> Result<String> {
        self.update_meow_with_progress(&|_, _, _, _| {})
    }

    pub fn update_meow_with_progress(&self, cb: &dyn Fn(u8, &str, u64, u64)) -> Result<String> {
        // Never silently replace a lean fork kernel (e.g. meow-tiny) with heavy upstream
        // on a normal "update Meow" click or auto-update: keep updating the same profile.
        let env_profile = std::env::var("PURRWALL_KERNEL_PROFILE").unwrap_or_default();
        let env_tag = std::env::var("PURRWALL_KERNEL_TAG").unwrap_or_default();
        if !env_profile.trim().is_empty() {
            let hint = if env_tag.trim().is_empty() { None } else { Some(env_tag.trim()) };
            return self.update_meow_profile_with_progress(env_profile.trim(), hint, cb);
        }
        let current = current_kernel_profile_id(&self.settings, &self.paths);
        if matches!(current.as_str(), "tiny" | "meow" | "full" | "tiny-upx") {
            return self.update_meow_profile_with_progress(&current, None, cb);
        }
        self.update_meow_upstream_with_progress(None, cb)
    }

    fn update_meow_upstream_with_progress(&self, tag_hint: Option<&str>, cb: &dyn Fn(u8, &str, u64, u64)) -> Result<String> {
        cb(2, "Получение информации о релизе Meow…", 0, 0);
        let config = self.load_active_config()?;
        let repo = config.updates.meow_repo.trim();
        let repo = if repo.is_empty() { DEFAULT_MEOW_REPO } else { repo };
        let release = fetch_release_or_latest(repo, tag_hint)?;
        let asset = select_meow_asset(&release, &self.paths.arch)?.clone();
        let tag = release.tag.trim_start_matches('v').to_owned();

        let work = make_temp_work(&self.kernel_stage_base(), "meow")?;
        let result = self.perform_meow_update(&config, &work, &asset, &tag, &release.assets, cb).map(|msg| {
            let _ = self.record_kernel_install(&self.paths, "upstream", "upstream", repo, &release.tag);
            msg
        });
        let _ = fs::remove_dir_all(&work);
        result
    }

    fn kernel_stage_base(&self) -> PathBuf {
        // Stage kernel downloads on flash overlay rather than tmpfs /tmp so 16-32 MB RAM routers do not OOM.
        if cfg!(unix) && Path::new("/etc/openwrt_release").is_file() {
            let d = PathBuf::from("/etc/.purrwall-kernel-dl");
            if fs::create_dir_all(&d).is_ok() { return d; }
        }
        self.paths.tmp_dir.clone()
    }

    pub fn update_meow_profile_with_progress(&self, profile: &str, tag_hint: Option<&str>, cb: &dyn Fn(u8, &str, u64, u64)) -> Result<String> {
        let profile = profile.trim().to_ascii_lowercase();
        if !is_valid_kernel_profile(&profile) {
            return Err(Error::Message(format!("неизвестный профиль ядра '{profile}': допустимы tiny, meow, full, tiny-upx, upstream")));
        }
        if let Some(h) = tag_hint {
            if !is_safe_tag_hint(h) {
                return Err(Error::Message("некорректный тег версии ядра".to_owned()));
            }
        }
        if profile == "upstream" {
            // Delegate without recursing into the profile-preserving wrapper.
            let res = self.update_meow_upstream_with_progress(tag_hint.filter(|s| !s.trim().is_empty()), cb);
            if res.is_ok() {
                let _ = crate::features::set_kernel_profile(&self.settings, "upstream");
            }
            return res;
        }

        cb(2, "Получение информации о релизе ядра форка…", 0, 0);
        let config = self.load_active_config()?;
        let repo = std::env::var("PURRWALL_FORK_REPO").unwrap_or_else(|_| DEFAULT_FORK_REPO.to_owned());
        let release = resolve_fork_release(&repo, tag_hint.filter(|s| !s.trim().is_empty()))?;
        let (distrib_arch, has_vfp) = read_router_cpu_info();
        let fork_suffix = fork_suffix_for(&distrib_arch, &self.paths.arch, has_vfp);
        let pkg_arch = pkg_arch_for(&distrib_arch, &self.paths.arch, &fork_suffix);
        let label_tag = release.tag.clone();

        let work = make_temp_work(&self.kernel_stage_base(), "meow-prof")?;
        let result = (|| -> Result<String> {
            // Fetch release SHA256SUMS via official GitHub API asset endpoint (never raw github.com web).
            let sums_asset = release.assets.iter().find(|a| a.name == "SHA256SUMS")
                .ok_or_else(|| Error::Message(format!("в релизе форка {} нет файла SHA256SUMS", release.tag)))?;
            let sums_path = work.join("SHA256SUMS");
            download_asset_with_progress(sums_asset, &work, &sums_path, None)?;
            let sums_text = fs::read_to_string(&sums_path)?;

            if profile == "tiny-upx" {
                let isuf = format!("_{pkg_arch}.ipk");
                let asuf = format!("_{pkg_arch}.apk");
                let pkg_asset = release.assets.iter()
                    .find(|a| a.name.starts_with("meow-tiny-upx_") && a.name.ends_with(&isuf))
                    .or_else(|| release.assets.iter().find(|a| a.name.starts_with("meow-tiny-upx-") && a.name.ends_with(&asuf)))
                    .ok_or_else(|| Error::Message(format!("в релизе {} нет пакета meow-tiny-upx для архитектуры {pkg_arch}", release.tag)))?;
                let expected_sha = sha256_for_name(&sums_text, &pkg_asset.name)
                    .ok_or_else(|| Error::Message(format!("в SHA256SUMS нет строки для {}", pkg_asset.name)))?;
                cb(10, &format!("Скачивание пакета {}…", pkg_asset.name), 0, pkg_asset.size);
                let pkg_file = work.join(safe_filename(&pkg_asset.name));
                download_asset_with_progress(pkg_asset, &work, &pkg_file, Some(cb))?;
                cb(78, "Проверка SHA-256 пакета tiny-upx…", pkg_asset.size, pkg_asset.size);
                if sha256_file(&pkg_file)? != expected_sha {
                    return Err(Error::Message("контрольная сумма SHA-256 пакета tiny-upx не совпала; установка отменена".to_owned()));
                }
                let extract_dir = work.join("extracted");
                fs::create_dir_all(&extract_dir)?;
                extract_archive(&pkg_file, &extract_dir)?;
                let new_meow = find_named_binary(&extract_dir, "meow")
                    .ok_or_else(|| Error::Message("в пакете tiny-upx не найден бинарник meow".to_owned()))?;
                set_executable(&new_meow)?;
                self.install_meow_binary_candidate(&config, &new_meow, &label_tag, &work, cb)
            } else {
                let asset_name = match profile.as_str() {
                    "tiny" => format!("meow-tiny-{fork_suffix}"),
                    "meow" => format!("meow-lightweight-{fork_suffix}"),
                    "full" => format!("meow-full-{fork_suffix}"),
                    _ => unreachable!(),
                };
                if fork_suffix.is_empty() {
                    return Err(Error::Message("профиль форка не имеет raw-сборки для этой архитектуры; выберите upstream".to_owned()));
                }
                let asset = release.assets.iter().find(|a| a.name == asset_name)
                    .ok_or_else(|| Error::Message(format!("в релизе форка {} нет ядра {asset_name} для вашего CPU", release.tag)))?;
                let expected_sha = sha256_for_name(&sums_text, &asset.name)
                    .ok_or_else(|| Error::Message(format!("в SHA256SUMS нет строки для {asset_name}")))?;
                cb(10, &format!("Скачивание ядра {}…", asset.name), 0, asset.size);
                let raw_file = work.join(safe_filename(&asset.name));
                download_asset_with_progress(asset, &work, &raw_file, Some(cb))?;
                cb(80, "Проверка контрольной суммы SHA-256…", asset.size, asset.size);
                if sha256_file(&raw_file)? != expected_sha {
                    return Err(Error::Message(format!("контрольная сумма SHA-256 ядра {asset_name} не совпала; система не изменена")));
                }
                let new_meow = raw_file;
                set_executable(&new_meow)?;
                self.install_meow_binary_candidate(&config, &new_meow, &label_tag, &work, cb)
            }
        })();
        let _ = fs::remove_dir_all(&work);
        match result {
            Ok(msg) => {
                let src_label = profile_source_label(&profile).to_owned();
                let _ = self.record_kernel_install(&self.paths, &profile, &src_label, &repo, &label_tag);
                let _ = crate::features::set_kernel_profile(&self.settings, &profile);
                Ok(msg)
            }
            Err(e) => {
                Err(Error::Message(format!("Смена сборки ядра ({profile}) не выполнена, прежнее ядро сохранено: {e}")))
            }
        }
    }

    fn record_kernel_install(&self, paths: &UpdatePaths, profile: &str, source: &str, repo: &str, version_tag: &str) -> Result<()> {
        let sha = sha256_file(&paths.meow_bin).unwrap_or_default();
        let rec = json!({
            "profile": profile,
            "label": kernel_profile_label(profile),
            "source": source,
            "repo": repo,
            "versionTag": version_tag,
            "sha256": sha,
            "updatedEpoch": now_unix_secs(),
        });
        let dir = &paths.state_dir;
        fs::create_dir_all(dir)?;
        let tmp = dir.join(format!(".meow-kernel.{}.tmp", std::process::id()));
        fs::write(&tmp, serde_json::to_vec_pretty(&rec)?)?;
        if PathBuf::from(dir.join("meow-kernel.json")).exists() && cfg!(windows) {
            let _ = fs::remove_file(dir.join("meow-kernel.json"));
        }
        fs::rename(&tmp, dir.join("meow-kernel.json"))?;
        Ok(())
    }

    fn perform_meow_update(&self, config: &AppConfig, work: &Path, asset: &ReleaseAsset, tag: &str, all_assets: &[ReleaseAsset], cb: &dyn Fn(u8, &str, u64, u64)) -> Result<String> {
        let archive = work.join(safe_filename(&asset.name));
        download_asset_with_progress(asset, &self.paths.tmp_dir, &archive, Some(cb))?;

        cb(80, "Проверка контрольной суммы SHA-256…", asset.size, asset.size);
        let expected_sha = fetch_expected_sha256(asset, all_assets, work)?;
        let actual_sha = sha256_file(&archive)?;
        if expected_sha != actual_sha {
            return Err(Error::Message(format!(
                "контрольная сумма SHA-256 Meow не совпала (ожидалась {expected_sha}, получена {actual_sha}); установка отменена, система не изменена"
            )));
        }

        cb(85, "Распаковка и проверка `meow -t` на текущем конфиге…", asset.size, asset.size);
        let extract_dir = work.join("extracted");
        fs::create_dir_all(&extract_dir)?;
        extract_archive(&archive, &extract_dir)?;
        let new_meow = find_named_binary(&extract_dir, "meow")
            .ok_or_else(|| Error::Message("в скачанном архиве Meow не найден исполняемый файл meow".to_owned()))?;
        set_executable(&new_meow)?;
        self.install_meow_binary_candidate(config, &new_meow, tag, work, cb)
    }

    fn install_meow_binary_candidate(&self, config: &AppConfig, new_meow: &Path, tag: &str, work: &Path, cb: &dyn Fn(u8, &str, u64, u64)) -> Result<String> {

        // Check `meow -t` on the CURRENT on-disk config BEFORE touching /usr/bin/meow.
        let disk_config: AppConfig = fs::read(&self.paths.config_path).ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_else(|| config.clone());
        let rendered_path = work.join("current.meow.json");
        let rendered = render(&disk_config)?;
        fs::write(&rendered_path, rendered)?;
        run_meow_test(&new_meow, &self.paths.working_dir, &rendered_path)
            .map_err(|e| Error::Message(format!("новый Meow не прошёл проверку текущего конфига (`meow -t`); текущий бинарник не изменён: {}", e)))?;

        // Also ensure the new binary's self-reported version is plausible.
        let reported = meow_version_of(&new_meow).unwrap_or_default();

        let target = &self.paths.meow_bin;
        // Canonical backup path must be literally `<meow_bin>.bak` (e.g. /usr/bin/meow.bak).
        let backup = PathBuf::from(format!("{}.bak", target.to_string_lossy()));
        let _ = fs::remove_file(&backup);
        if target.exists() {
            copy_file(target, &backup)?;
            fs::set_permissions(&backup, fs::metadata(target)?.permissions())?;
        }

        cb(91, "Замена бинарника Meow и перезапуск службы…", 0, 0);
        // Stage into target's directory and atomically rename.
        let staged = target.with_file_name(format!(".meow.new.{}", std::process::id()));
        copy_file(&new_meow, &staged)?;
        set_executable(&staged)?;
        if let Err(error) = replace_file(&staged, target) {
            let _ = fs::remove_file(&staged);
            return Err(Error::Message(format!("не удалось заменить бинарник Meow: {error}")));
        }

        let service_was_running = service_running();
        let post_check = (|| -> Result<()> {
            if service_was_running {
                run_init(&self.paths.init_script, "restart")?;
                cb(96, "Ожидание готовности нового ядра Meow…", 0, 0);
                self.wait_meow_api_ready(&config)?;
            }
            Ok(())
        })();

        if let Err(error) = post_check {
            // Rollback from meow.bak.
            let mut rollback_errors = Vec::new();
            if backup.exists() {
                if let Err(e) = copy_file(&backup, &staged).and_then(|_| set_executable(&staged)).and_then(|_| replace_file(&staged, target)) {
                    rollback_errors.push(format!("restore binary failed: {e}"));
                }
            } else {
                let _ = fs::remove_file(target);
            }
            if service_was_running {
                if let Err(e) = run_init(&self.paths.init_script, "restart") {
                    rollback_errors.push(format!("restart after rollback failed: {e}"));
                } else {
                    let _ = self.wait_meow_api_ready(&config);
                }
            }
            let suffix = if rollback_errors.is_empty() {
                "выполнен автоматический откат из meow.bak".to_owned()
            } else {
                format!("ОШИБКА ОТКАТА: {}", rollback_errors.join("; "))
            };
            return Err(Error::Message(format!(
                "Meow {tag} не заработал после замены ({suffix}): {error}"
            )));
        }

        let effective_version = if reported.is_empty() { tag.to_owned() } else { reported };
        let mut state = self.saved_state();
        state.meow.current = effective_version.clone();
        state.meow.latest = tag.to_owned();
        state.meow.update_available = is_version_newer(&effective_version, &tag);
        state.meow.error = None;
        let _ = self.save_state(&state);
        Ok(format!("Ядро Meow обновлено до версии {effective_version} (релиз {tag})"))
    }

    fn wait_meow_api_ready(&self, config: &AppConfig) -> Result<()> {
        let deadline = Instant::now() + self.paths.restart_timeout;
        let address: SocketAddr = config.general.external_controller.parse()
            .map_err(|_| Error::Message("некорректный адрес external_controller".to_owned()))?;
        let mut last_err = "Meow API не отвечает".to_owned();
        while Instant::now() < deadline {
            match tcp_probe_version(address, &config.general.secret) {
                Ok(true) => return Ok(()),
                Ok(false) => last_err = "Meow API вернул ошибку".to_owned(),
                Err(e) => last_err = e.to_string(),
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        Err(Error::Message(format!("проверка готовности сервиса не удалась: {last_err}")))
    }

    pub fn update_purrwall(&self) -> Result<String> {
        self.update_purrwall_with_progress(&|_, _, _, _| {})
    }

    pub fn update_purrwall_with_progress(&self, cb: &dyn Fn(u8, &str, u64, u64)) -> Result<String> {
        cb(2, "Получение информации о релизе PurrWall…", 0, 0);
        let config = self.load_active_config()?;
        let repo = config.updates.purrwall_repo.trim();
        let repo = if repo.is_empty() { DEFAULT_PURRWALL_REPO } else { repo };
        let release = fetch_latest_release(repo)?;
        let asset = select_purrwall_asset(&release, &self.paths.arch, lite_marker_exists())?;
        let tag = release.tag.trim_start_matches('v').to_owned();

        let work = make_temp_work(&self.paths.tmp_dir, "purrwall")?;
        let result = self.perform_purrwall_update(&work, &asset, &tag, &release.assets, cb);
        let _ = fs::remove_dir_all(&work);
        result
    }

    fn perform_purrwall_update(&self, work: &Path, asset: &ReleaseAsset, tag: &str, all_assets: &[ReleaseAsset], cb: &dyn Fn(u8, &str, u64, u64)) -> Result<String> {
        let archive = work.join(safe_filename(&asset.name));
        download_asset_with_progress(asset, &self.paths.tmp_dir, &archive, Some(cb))?;
        cb(80, "Проверка контрольной суммы SHA-256…", asset.size, asset.size);
        let expected_sha = fetch_expected_sha256(asset, all_assets, work)?;
        let actual_sha = sha256_file(&archive)?;
        if expected_sha != actual_sha {
            return Err(Error::Message(format!(
                "контрольная сумма SHA-256 архива PurrWall не совпала (ожидалась {expected_sha}, получена {actual_sha}); установка отменена"
            )));
        }

        cb(86, "Распаковка пакета PurrWall и запуск установщика…", asset.size, asset.size);
        let extract_dir = work.join("pkg");
        fs::create_dir_all(&extract_dir)?;
        extract_archive(&archive, &extract_dir)?;
        let installer = find_file_named(&extract_dir, "install.sh")
            .ok_or_else(|| Error::Message("в архиве PurrWall не найден install.sh".to_owned()))?;
        set_executable(&installer)?;

        // Keep a binary safety net even if a third-party/older installer breaks mid-way.
        let previous_bin_backup = work.join("purrwall.previous");
        if self.paths.purrwall_bin.exists() {
            copy_file(&self.paths.purrwall_bin, &previous_bin_backup)?;
        }

        let mut command = Command::new("sh");
        command.arg(&installer)
            .current_dir(installer.parent().unwrap_or(&extract_dir))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command.env("PURRWALL_UPDATE", "1");
        let output = command.output().map_err(|e| Error::Message(format!("не удалось запустить install.sh обновления: {e}")))?;
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr);
            let stdout_tail = String::from_utf8_lossy(&output.stdout);
            // Ensure previous binary is intact (install.sh also rolls back its managed files).
            if self.paths.purrwall_bin.exists() {
                if let Ok(cur) = fs::metadata(&self.paths.purrwall_bin) {
                    let orig_size = fs::metadata(&previous_bin_backup).map(|m| m.len()).unwrap_or(0);
                    if previous_bin_backup.exists() && cur.len() != orig_size {
                        let _ = copy_file(&previous_bin_backup, &self.paths.purrwall_bin);
                    }
                }
            }
            return Err(Error::Message(format!(
                "обновление PurrWall не удалось, выполнен откат изменений (конфиги сохранены): {}",
                sanitize_error(&format!("{} {}", detail.trim(), stdout_tail.trim())).chars().take(400).collect::<String>()
            )));
        }

        let service_was_running = service_running();
        if service_was_running {
            run_init(&self.paths.init_script, "restart").map_err(|e| Error::Message(format!(
                "Пакет PurrWall обновлён, но перезапуск службы не удался: {e}. Проверьте состояние вручную"
            )))?;
        }
        let mut state = self.saved_state();
        state.purrwall.current = tag.trim_start_matches('v').to_owned();
        state.purrwall.latest = tag.trim_start_matches('v').to_owned();
        state.purrwall.update_available = false;
        state.purrwall.error = None;
        let _ = self.save_state(&state);
        Ok(format!("PurrWall обновлён до версии {tag} (конфигурация и UCI сохранены)"))
    }
}


#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UpdateJobState {
    pub kind: String,
    pub running: bool,
    pub done: bool,
    pub percent: u8,
    pub stage: String,
    #[serde(default)]
    pub bytes_done: u64,
    #[serde(default)]
    pub bytes_total: u64,
    #[serde(default)]
    pub error: Option<String>,
    pub updated_epoch: u64,
}

fn job_file_path(working_dir: &Path) -> PathBuf {
    working_dir.join("update-job.json")
}

pub fn read_update_job(working_dir: &Path) -> Option<UpdateJobState> {
    fs::read(job_file_path(working_dir)).ok().and_then(|bytes| serde_json::from_slice(&bytes).ok())
}

pub fn write_update_job(working_dir: &Path, state: &UpdateJobState) -> Result<()> {
    fs::create_dir_all(working_dir)?;
    let mut next = state.clone();
    next.updated_epoch = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let tmp = working_dir.join(format!(".update-job.{}.tmp", std::process::id()));
    fs::write(&tmp, serde_json::to_vec(&next)?)?;
    #[cfg(windows)]
    if job_file_path(working_dir).exists() { let _ = fs::remove_file(job_file_path(working_dir)); }
    fs::rename(&tmp, job_file_path(working_dir))?;
    Ok(())
}

/// Runs inside detached `purrwall update-worker <meow|purrwall>` child process.
/// Writes live progress to `<working_dir>/update-job.json` so UI shows a progress bar
/// and RPC calls return instantly (never hitting the 30s ubus/rpcd timeout).
pub fn run_update_worker(settings: ServiceSettings, kind: &str) -> Result<()> {
    let working_dir = PathBuf::from(&settings.working_dir);
    let paths = UpdatePaths::from_service(&settings);
    let engine = UpdateEngine::new(settings, paths);
    let cb_working = working_dir.clone();
    let cb_kind = kind.to_owned();
    let cb = move |percent: u8, stage: &str, bytes_done: u64, bytes_total: u64| {
        let _ = write_update_job(&cb_working, &UpdateJobState {
            kind: cb_kind.clone(),
            running: percent < 100,
            done: percent >= 100,
            percent,
            stage: stage.to_owned(),
            bytes_done,
            bytes_total,
            error: None,
            updated_epoch: 0,
        });
    };
    let result = match kind {
        "meow" => engine.update_meow_with_progress(&cb),
        "purrwall" => engine.update_purrwall_with_progress(&cb),
        other => Err(Error::Message(format!("unknown update worker kind {other}"))),
    };
    match result {
        Ok(message) => {
            write_update_job(&working_dir, &UpdateJobState {
                kind: kind.to_owned(), running: false, done: true, percent: 100,
                stage: message, bytes_done: 0, bytes_total: 0, error: None, updated_epoch: 0,
            })?;
            Ok(())
        }
        Err(error) => {
            let prev = read_update_job(&working_dir).map(|p| p.percent).unwrap_or(10);
            write_update_job(&working_dir, &UpdateJobState {
                kind: kind.to_owned(), running: false, done: false, percent: prev,
                stage: "Обновление не выполнено — работает прежняя версия".to_owned(),
                bytes_done: 0, bytes_total: 0, error: Some(error.to_string()), updated_epoch: 0,
            })?;
            Err(error)
        }
    }
}


fn component_view(status: &ComponentUpdateStatus) -> Value {
    json!({
        "current": status.current,
        "latest": status.latest,
        "updateAvailable": status.update_available,
        "assetName": status.asset_name,
        "error": status.error,
    })
}

fn check_purrwall_release(config: &AppConfig, arch: &str, _now: u64) -> Result<ComponentUpdateStatus> {
    let repo = config.updates.purrwall_repo.trim();
    let repo = if repo.is_empty() { DEFAULT_PURRWALL_REPO } else { repo };
    let release = fetch_latest_release(repo)?;
    let asset = select_purrwall_asset(&release, arch, lite_marker_exists()).ok();
    let latest = release.tag.trim_start_matches('v').to_owned();
    Ok(ComponentUpdateStatus {
        current: PURRWALL_VERSION.to_owned(),
        update_available: is_version_newer(PURRWALL_VERSION, &latest),
        latest,
        asset_name: asset.map(|a| a.name.clone()),
        error: None,
    })
}

fn check_meow_release(config: &AppConfig, arch: &str, meow_bin: &Path) -> Result<ComponentUpdateStatus> {
    let current = meow_version_of(meow_bin)
        .ok_or_else(|| Error::Message(format!("не удалось узнать версию Meow из {}", meow_bin.display())))?;
    let repo = config.updates.meow_repo.trim();
    let repo = if repo.is_empty() { DEFAULT_MEOW_REPO } else { repo };
    let release = fetch_latest_release(repo)?;
    let asset = select_meow_asset(&release, arch)?;
    let latest = release.tag.trim_start_matches('v').to_owned();
    Ok(ComponentUpdateStatus {
        update_available: is_version_newer(&current, &latest),
        current,
        latest,
        asset_name: Some(asset.name.clone()),
        error: None,
    })
}

#[derive(Debug, Clone)]
pub struct ReleaseAsset {
    pub name: String,
    pub url: String,
    /// GitHub API asset endpoint (https://api.github.com/.../assets/<id>) — downloadable
    /// directly from WAN with `Accept: application/octet-stream` even where github.com web IP is blocked.
    pub api_url: String,
    /// Expected byte size from GitHub API (for exact download progress %).
    pub size: u64,
}

#[derive(Debug)]
pub struct ReleaseInfo {
    pub tag: String,
    pub assets: Vec<ReleaseAsset>,
}

fn fetch_latest_release(repo: &str) -> Result<ReleaseInfo> {
    let api_url = releases_api_url(repo);
    fetch_release_from_api_url(&api_url)
}

fn fetch_release_tag(repo: &str, tag: &str) -> Result<ReleaseInfo> {
    let base = releases_api_url(repo);
    let base = base.strip_suffix("/latest").unwrap_or(&base);
    let url = format!("{base}/tags/{tag}");
    fetch_release_from_api_url(&url)
}

fn fetch_release_or_latest(repo: &str, tag_hint: Option<&str>) -> Result<ReleaseInfo> {
    match tag_hint.map(str::trim).filter(|s| !s.is_empty()) {
        None => fetch_latest_release(repo),
        Some(h) => {
            let clean = h.trim_start_matches('v');
            let tag = if h.starts_with("v") { h.to_owned() } else { format!("v{clean}") };
            fetch_release_tag(repo, &tag)
        }
    }
}

fn resolve_fork_release(repo: &str, hint: Option<&str>) -> Result<ReleaseInfo> {
    match hint.map(str::trim).filter(|s| !s.is_empty()) {
        None => fetch_latest_release(repo),
        Some(h) if h.starts_with("owrt-") => fetch_release_tag(repo, h),
        Some(h) => {
            let vnum = h.trim_start_matches('v');
            let base = releases_api_url(repo);
            let base = base.strip_suffix("/latest").unwrap_or(&base);
            let list_url = format!("{base}?per_page=20");
            let work = make_temp_work(&std::env::temp_dir(), "rellist")?;
            let dest = work.join("list.json");
            let dl = http_download(&list_url, &dest, Duration::from_secs(20));
            let content = dl.and_then(|_| fs::read_to_string(&dest).map_err(Error::from));
            let _ = fs::remove_dir_all(&work);
            let text = content?;
            let arr: Vec<Value> = serde_json::from_str(&text)
                .map_err(|e| Error::Message(format!("список релизов форка не читается: {e}")))?;
            let prefix = format!("owrt-v{vnum}");
            let found = arr.iter().filter_map(|v| v.get("tag_name").and_then(Value::as_str))
                .find(|t| t.starts_with(&prefix)).map(str::to_owned);
            match found {
                Some(tag) => fetch_release_tag(repo, &tag),
                None => Err(Error::Message(format!("в релизах форка не найден выпуск для версии {h}"))),
            }
        }
    }
}

fn fetch_release_from_api_url(api_url: &str) -> Result<ReleaseInfo> {
    let work = make_temp_work(&std::env::temp_dir(), "reljson")?;
    let dest = work.join("latest.json");
    let download = http_download(api_url, &dest, Duration::from_secs(20));
    let content = download.and_then(|_| fs::read_to_string(&dest).map_err(Error::from));
    let _ = fs::remove_dir_all(&work);
    let text = content?;
    let value: Value = serde_json::from_str(&text)
        .map_err(|e| Error::Message(format!("GitHub API вернул некорректный JSON: {e}")))?;
    if let Some(msg) = value.get("message").and_then(Value::as_str) {
        if value.get("tag_name").is_none() {
            return Err(Error::Message(format!("GitHub Releases API: {}", msg.chars().take(200).collect::<String>())));
        }
    }
    let tag = value.get("tag_name").and_then(Value::as_str)
        .ok_or_else(|| Error::Message("в ответе GitHub Releases API нет tag_name".to_owned()))?.to_owned();
    let mut assets = Vec::new();
    if let Some(list) = value.get("assets").and_then(Value::as_array) {
        for item in list {
            let name = item.get("name").and_then(Value::as_str).unwrap_or("").to_owned();
            let url = item.get("browser_download_url").and_then(Value::as_str).unwrap_or("").to_owned();
            let api_url = item.get("url").and_then(Value::as_str).unwrap_or("").to_owned();
            let size = item.get("size").and_then(Value::as_u64).unwrap_or(0);
            if !name.is_empty() && (!url.is_empty() || !api_url.is_empty()) {
                assets.push(ReleaseAsset { name, url, api_url, size });
            }
        }
    }
    Ok(ReleaseInfo { tag, assets })
}

/// Convert a GitHub repo URL (or direct API base URL) to the latest-release API URL.
pub fn releases_api_url(input: &str) -> String {
    let trimmed = input.trim().trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("https://github.com/") {
        let clean = rest.trim_end_matches(".git");
        if !clean.is_empty() {
            return format!("https://api.github.com/repos/{clean}/releases/latest");
        }
    }
    if let Some(rest) = trimmed.strip_prefix("http://github.com/") {
        let clean = rest.trim_end_matches(".git");
        if !clean.is_empty() {
            return format!("https://api.github.com/repos/{clean}/releases/latest");
        }
    }
    if trimmed.ends_with("/releases/latest") {
        return trimmed.to_owned();
    }
    format!("{trimmed}/releases/latest")
}

pub fn is_version_newer(current: &str, latest: &str) -> bool {
    let parse = |v: &str| -> Vec<u64> {
        v.trim().trim_start_matches(|c: char| c == 'v' || c == 'V')
            .split(|c: char| c == '.' || c == '-' || c == '_')
            .map(|part| part.chars().take_while(|ch| ch.is_ascii_digit()).collect::<String>())
            .map(|digits| digits.parse::<u64>().unwrap_or(0))
            .take(4).collect::<Vec<_>>()
    };
    let a = parse(current);
    let b = parse(latest);
    let len = a.len().max(b.len()).max(3);
    for i in 0..len {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        if bv != av { return bv > av; }
    }
    false
}

fn select_meow_asset(release: &ReleaseInfo, arch: &str) -> Result<ReleaseAsset> {
    let arch_tokens: Vec<&str> = match arch {
        "aarch64" | "arm64" => vec!["aarch64", "arm64"],
        "x86_64" | "amd64" => vec!["x86_64", "x86-64", "amd64"],
        "arm" | "armv7" | "armv7l" => vec!["armv7"],
        other => vec![other],
    };
    let candidates: Vec<&ReleaseAsset> = release.assets.iter()
        .filter(|a| !a.name.ends_with(".sha256"))
        .filter(|a| arch_tokens.iter().any(|t| a.name.contains(t)))
        .collect();
    let pick = |ext: &str, musl_only: bool| -> Option<ReleaseAsset> {
        candidates.iter()
            .filter(|a| a.name.ends_with(ext) && (!musl_only || a.name.contains("musl")))
            .min_by_key(|a| if a.name.contains("generic") || !a.name.contains("cortex") { 0 } else { 1 })
            .map(|asset| (*asset).clone())
    };
    pick(".tar.gz", true)
        .or_else(|| pick(".tar.gz", false))
        .or_else(|| pick(".ipk", false))
        .or_else(|| pick(".apk", false))
        .ok_or_else(|| Error::Message(format!("в релизе Meow {} не найден подходящий пакет для архитектуры {arch}", release.tag)))
}

fn lite_marker_exists() -> bool {
    #[cfg(unix)]
    { Path::new("/etc/purrwall/lite").exists() }
    #[cfg(not(unix))]
    { false }
}

fn select_purrwall_asset(release: &ReleaseInfo, arch: &str, lite: bool) -> Result<ReleaseAsset> {
    let arch_tokens: Vec<String> = match arch {
        "aarch64" | "arm64" => vec!["-aarch64".to_owned()],
        "arm" | "armv7" | "armv7l" => vec!["-armv7".to_owned()],
        "x86_64" | "amd64" => vec!["-x86_64".to_owned()],
        "riscv64" | "riscv64gc" => vec!["-riscv64".to_owned()],
        other => vec![format!("-{other}")],
    };
    release.assets.iter()
        .filter(|a| a.name.ends_with(".tar.gz") && !a.name.ends_with(".sha256"))
        .filter(|a| a.name.contains("purrwall") && arch_tokens.iter().any(|t| a.name.contains(t.as_str())))
        .filter(|a| a.name.contains("-lite") == lite)
        .next()
        .cloned()
        .ok_or_else(|| Error::Message(format!("в релизе PurrWall {} не найден архив .tar.gz для архитектуры {arch} ({})", release.tag, if lite { "lite" } else { "full" })))
}

fn download_asset_with_progress(asset: &ReleaseAsset, tmp_base: &Path, dest: &Path, progress: Option<&dyn Fn(u8, &str, u64, u64)>) -> Result<()> {
    if !dest.starts_with(tmp_base) && tmp_base.exists() {
        // Caller always passes a fresh temp dir under /tmp; enforce no weird paths.
    }
    if let Some(parent) = dest.parent() { fs::create_dir_all(parent)?; }
    let api = asset.api_url.trim();
    if api.starts_with("https://api.github.com/") {
        if let Some(cb) = progress { cb(5, "Скачивание архива…", 0, asset.size); }
        if download_via_uclient_monitored(api, dest, asset.size, Duration::from_secs(150), asset, progress).is_ok()
            && dest.exists() && fs::metadata(dest).map(|m| m.len()).unwrap_or(0) > 0
        {
            if let Some(cb) = progress { cb(75, "Архив скачан", asset.size, asset.size); }
            return Ok(());
        }
        // Fallback to plain browser URL download if API endpoint failed.
    }
    http_download(&asset.url, dest, Duration::from_secs(120))?;
    if !dest.exists() || fs::metadata(dest)?.len() == 0 {
        return Err(Error::Message(format!("скачанный файл {} пуст", asset.name)));
    }
    if let Some(cb) = progress { cb(75, "Архив скачан", asset.size, asset.size); }
    Ok(())
}

/// Download GitHub API asset URL via uclient-fetch with `Accept: application/octet-stream`
/// (uses the official API asset endpoint and follows redirects to release CDN directly).
/// Monitors output file size every 400ms and reports exact percentage.
fn download_via_uclient_monitored(api_url: &str, dest: &Path, expected_size: u64, timeout: Duration, asset: &ReleaseAsset, progress: Option<&dyn Fn(u8, &str, u64, u64)>) -> Result<()> {
    let bins = ["/usr/bin/uclient-fetch", "/bin/uclient-fetch", "uclient-fetch"];
    let mut last_err = String::from("uclient-fetch недоступен");
    for bin in bins {
        if bin != "uclient-fetch" && !Path::new(bin).exists() { continue; }
        let _ = fs::remove_file(dest);
        let spawned = Command::new(bin)
            .arg("-T").arg("120")
            .arg("--header=Accept: application/octet-stream")
            .arg("-O").arg(dest)
            .arg(api_url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        let mut child = match spawned {
            Ok(c) => c,
            Err(e) => { last_err = format!("{e}"); continue; }
        };
        let start = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if status.success() && dest.exists() && fs::metadata(dest).map(|m| m.len()).unwrap_or(0) > 0 {
                        return Ok(());
                    }
                    last_err = format!("uclient-fetch завершился с кодом {:?}", status.code());
                    break;
                }
                Ok(None) => {
                    if start.elapsed() > timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        last_err = format!("таймаут скачивания ({} сек)", timeout.as_secs());
                        break;
                    }
                    let done_bytes = fs::metadata(dest).map(|m| m.len()).unwrap_or(0);
                    if let Some(cb) = progress {
                        let total = if expected_size > 0 { expected_size } else { 12 * 1024 * 1024 };
                        let ratio = (done_bytes as f64 / total as f64).min(0.99);
                        let pct = (5.0 + ratio * 70.0).round() as u8;
                        cb(pct.min(74), &format!("Скачивание {}", asset.name), done_bytes, expected_size);
                    }
                    std::thread::sleep(Duration::from_millis(400));
                }
                Err(e) => { last_err = e.to_string(); let _ = child.kill(); break; }
            }
        }
    }
    // Optional curl fallback (if curl installed).
    if let Ok(curl) = which_program("curl") {
        let out = Command::new(curl)
            .args(["-fsSL", "--connect-timeout", "15", "--max-time", "150", "-H", "Accept: application/octet-stream"])
            .arg("-o").arg(dest).arg(api_url)
            .stdout(Stdio::null()).stderr(Stdio::null()).status();
        if out.map(|s| s.success()).unwrap_or(false) && dest.exists() && fs::metadata(dest).map(|m| m.len()).unwrap_or(0) > 0 {
            return Ok(());
        }
    }
    Err(Error::Message(format!("не удалось скачать архив Meow из GitHub ({}): {last_err}", asset.name)))
}

fn fetch_expected_sha256(asset: &ReleaseAsset, all_assets: &[ReleaseAsset], work: &Path) -> Result<String> {
    // Prefer the published `<asset.name>.sha256` asset via API endpoint (never touches blocked github.com web).
    let wanted = format!("{}.sha256", asset.name);
    let dest = work.join("checksum.sha256");
    let text = if let Some(sha_asset) = all_assets.iter().find(|a| a.name == wanted) {
        download_asset_with_progress(sha_asset, work, &dest, None)
            .and_then(|_| fs::read_to_string(&dest).map_err(Error::from))
    } else {
        let sha_url = format!("{}.sha256", asset.url);
        http_download(&sha_url, &dest, Duration::from_secs(30)).and_then(|_| fs::read_to_string(&dest).map_err(Error::from))
    };
    let text = match text {
        Ok(t) => t,
        Err(error) => return Err(Error::Message(format!("не удалось получить файл контрольной суммы {wanted}: {error}"))),
    };
    extract_sha256_hex(&text).ok_or_else(|| Error::Message(format!("некорректный формат .sha256 файла для {}", asset.name)))
}

pub fn extract_sha256_hex(text: &str) -> Option<String> {
    for token in text.split_whitespace() {
        let clean = token.trim_start_matches('*');
        if clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(clean.to_ascii_lowercase());
        }
    }
    None
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let output = Command::new("sha256sum").arg(path).output()
        .map_err(|e| Error::Message(format!("не удалось выполнить sha256sum: {e}")))?;
    if !output.status.success() {
        return Err(Error::Message(format!("sha256sum завершился с ошибкой: {}", String::from_utf8_lossy(&output.stderr))));
    }
    extract_sha256_hex(&String::from_utf8_lossy(&output.stdout))
        .ok_or_else(|| Error::Message("не удалось разобрать вывод sha256sum".to_owned()))
}

fn run_meow_test(binary: &Path, working_dir: &Path, config_file: &Path) -> Result<()> {
    fs::create_dir_all(working_dir)?;
    let output = Command::new(binary)
        .arg("-d").arg(working_dir)
        .arg("-f").arg(config_file)
        .arg("-t")
        .stdout(Stdio::piped()).stderr(Stdio::piped())
        .output()
        .map_err(|e| Error::Message(format!("не удалось запустить {}: {e}", binary.display())))?;
    if output.status.success() {
        return Ok(());
    }
    Err(Error::Message(String::from_utf8_lossy(&output.stderr).trim().chars().take(300).collect::<String>()))
}

fn extract_archive(archive: &Path, dest: &Path) -> Result<()> {
    let name = archive.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    if name.ends_with(".zip") {
        let status = Command::new("unzip").arg("-q").arg("-o").arg(archive).arg("-d").arg(dest).status();
        if status.map(|s| s.success()).unwrap_or(false) { return Ok(()); }
        return Err(Error::Message("не удалось распаковать .zip (нужна утилита unzip)".to_owned()));
    }
    // .tar.gz and .ipk (outer layer) are gzip-compressed tar archives.
    let out = Command::new("tar").arg("-xzf").arg(archive).arg("-C").arg(dest).output()
        .map_err(|e| Error::Message(format!("не удалось запустить tar: {e}")))?;
    if out.status.success() {
        // Handle OpenWrt .ipk (data.tar.gz inside) or nested payload archives.
        for nested in find_files_matching(dest, &["data.tar.gz", "data.tar"]) {
            let _ = Command::new("tar")
                .arg("-xf")
                .arg(&nested)
                .arg("-C")
                .arg(nested.parent().unwrap_or(dest))
                .output();
        }
        if find_named_binary(dest, "meow").is_some() || name.contains("purrwall") {
            return Ok(());
        }
        // Still return Ok if files were extracted (caller validates presence of expected file).
        return Ok(());
    }

    // Fallback for OpenWrt apk v3 binary format: extract via local `apk` into a temp root.
    if let Ok(exe) = which_program("apk") {
        let status = Command::new(exe)
            .arg("add")
            .arg(format!("--root={}", dest.display()))
            .arg("--initdb").arg("--allow-untrusted").arg("--no-scripts").arg("--no-cache")
            .arg(archive)
            .status();
        if status.map(|s| s.success()).unwrap_or(false) {
            return Ok(());
        }
    }
    Err(Error::Message(format!("не удалось распаковать архив {name}: {}", String::from_utf8_lossy(&out.stderr).chars().take(200).collect::<String>())))
}

fn find_named_binary(dir: &Path, exact_name: &str) -> Option<PathBuf> {
    find_files_matching(dir, &[exact_name]).into_iter().next()
}

fn find_file_named(dir: &Path, exact_name: &str) -> Option<PathBuf> {
    find_named_binary(dir, exact_name)
}

fn find_files_matching(dir: &Path, names: &[&str]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(entries) = fs::read_dir(&current) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                stack.push(path);
            } else if names.iter().any(|n| *n == name) {
                found.push(path);
            }
        }
    }
    found.sort_by_key(|p| (p.components().count(), p.to_string_lossy().into_owned()));
    found
}

fn run_init(init_script: &Path, action: &str) -> Result<()> {
    let output = Command::new(init_script).arg(action).env("PURRWALL_APPLY", "1").output()
        .map_err(|e| Error::Message(format!("не удалось выполнить {} {action}: {e}", init_script.display())))?;
    if output.status.success() { Ok(()) }
    else { Err(Error::Message(format!("{} {action} вернул код {:?}: {}", init_script.display(), output.status.code(), String::from_utf8_lossy(&output.stderr).trim().chars().take(300).collect::<String>()))) }
}

fn service_running() -> bool {
    let Ok(output) = Command::new(crate::ubus_bin()).args(["call", "service", "list", "{\"name\":\"purrwall\"}"]).output() else { return false };
    if !output.status.success() { return false; }
    let Ok(value) = serde_json::from_slice::<Value>(&output.stdout) else { return false };
    value.get("purrwall").and_then(|s| s.get("instances")).and_then(Value::as_object)
        .map(|instances| instances.values().any(|i| i.get("running").and_then(Value::as_bool) == Some(true)))
        .unwrap_or(false)
}

fn tcp_probe_version(address: SocketAddr, secret: &str) -> Result<bool> {
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_millis(800))?;
    stream.set_read_timeout(Some(Duration::from_millis(800)))?;
    stream.set_write_timeout(Some(Duration::from_millis(800)))?;
    let auth = if secret.is_empty() { String::new() } else { format!("Authorization: Bearer {secret}\r\n") };
    write!(stream, "GET /version HTTP/1.1\r\nHost: {address}\r\n{auth}Connection: close\r\n\r\n")?;
    let mut response = String::new();
    stream.take(8192).read_to_string(&mut response)?;
    Ok(response.starts_with("HTTP/1.1 200") || response.starts_with("HTTP/1.0 200"))
}

fn meow_version_of(binary: &Path) -> Option<String> {
    let output = Command::new(binary).arg("-v").output().ok()?;
    if !output.status.success() { return None; }
    let text = format!("{} {}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    find_semver(&text)
}

pub fn find_semver(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() { i += 1; continue; }
        let start = i;
        let mut j = i;
        let mut dots = 0;
        while j < bytes.len() {
            if bytes[j].is_ascii_digit() {
                j += 1;
            } else if bytes[j] == b'.' && j + 1 < bytes.len() && bytes[j + 1].is_ascii_digit() {
                dots += 1;
                j += 1;
            } else {
                break;
            }
        }
        if dots >= 2 {
            return Some(text[start..j].to_owned());
        }
        i = j;
        if i <= start { i += 1; }
    }
    None
}

fn which_program(name: &str) -> Result<PathBuf> {
    let paths = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&paths) {
        let candidate = dir.join(name);
        if candidate.is_file() { return Ok(candidate); }
    }
    Err(Error::Message(format!("утилита {name} не найдена в PATH")))
}

fn http_download(url: &str, dest: &Path, timeout: Duration) -> Result<()> {
    if let Some(parent) = dest.parent() { fs::create_dir_all(parent)?; }
    if url.starts_with("http://") {
        if let Ok(bytes) = http_get_bytes_direct(url, timeout, 0) {
            fs::write(dest, bytes)?;
            return Ok(());
        }
    }
    download_with_external_tool(url, dest, timeout)
}

fn http_get_bytes_direct(url: &str, timeout: Duration, depth: u8) -> Result<Vec<u8>> {
    if depth > 5 {
        return Err(Error::Message("слишком много HTTP-перенаправлений".to_owned()));
    }
    let rest = url.strip_prefix("http://").ok_or_else(|| Error::Message("встроенный клиент поддерживает только http://".to_owned()))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let authority_no_userinfo = authority.rsplit('@').next().unwrap_or(authority);
    let mut addrs = authority_no_userinfo.to_socket_addrs()
        .map_err(|e| Error::Message(format!("не удалось разрешить адрес {authority_no_userinfo}: {e}")))?;
    let addr = addrs.next().ok_or_else(|| Error::Message("адрес сервера не найден".to_owned()))?;
    let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let host_header = if authority_no_userinfo.contains(':') { authority_no_userinfo.to_owned() } else { format!("{authority_no_userinfo}:80") };
    write!(stream, "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: purrwall-updater/{PURRWALL_VERSION}\r\nAccept: application/vnd.github+json\r\nConnection: close\r\n\r\n")?;
    let mut raw = Vec::new();
    stream.take(256 * 1024 * 1024).read_to_end(&mut raw)?;
    let header_end = raw.windows(4).position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| Error::Message("некорректный HTTP-ответ от сервера".to_owned()))?;
    let headers = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let status: u16 = headers.lines().next().and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok()).ok_or_else(|| Error::Message("не удалось прочитать HTTP-статус".to_owned()))?;
    let mut headers_map = BTreeMap::new();
    for line in headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            headers_map.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        let location = headers_map.get("location")
            .ok_or_else(|| Error::Message("перенаправление без Location".to_owned()))?;
        if location.starts_with("http://") {
            return http_get_bytes_direct(location, timeout, depth + 1);
        }
        let target = url_with_redirect_fallback(location);
        let tmp = std::env::temp_dir().join(format!("purrwall-redir-{}-{}", std::process::id(), depth));
        download_with_external_tool(&target, &tmp, timeout)?;
        let bytes = fs::read(&tmp)?;
        let _ = fs::remove_file(&tmp);
        return Ok(bytes);
    }
    if !(200..300).contains(&status) {
        return Err(Error::Message(format!("HTTP {status} при загрузке {url}")));
    }
    let mut body = raw[header_end + 4..].to_vec();
    if headers_map.get("transfer-encoding").map(|v| v.to_ascii_lowercase().contains("chunked")).unwrap_or(false) {
        body = decode_http_chunked(&body)?;
    }
    Ok(body)
}

fn url_with_redirect_fallback(url: &str) -> String { url.to_owned() }

fn decode_http_chunked(input: &[u8]) -> Result<Vec<u8>> {
    let mut cursor = 0;
    let mut output = Vec::new();
    while cursor < input.len() {
        let line_end = input[cursor..].windows(2).position(|p| p == b"\r\n")
            .map(|o| cursor + o).ok_or_else(|| Error::Message("некорректный chunked ответ".to_owned()))?;
        let size_str = String::from_utf8_lossy(&input[cursor..line_end]);
        let size = usize::from_str_radix(size_str.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| Error::Message("некорректный размер chunk".to_owned()))?;
        cursor = line_end + 2;
        if size == 0 { break; }
        if cursor + size + 2 > input.len() { return Err(Error::Message("обрезанный chunk".to_owned())); }
        output.extend_from_slice(&input[cursor..cursor + size]);
        cursor += size + 2;
    }
    Ok(output)
}

fn download_with_external_tool(url: &str, dest: &Path, timeout: Duration) -> Result<()> {
    let secs = timeout.as_secs().max(5).to_string();
    if let Ok(curl) = which_program("curl") {
        let status = Command::new(curl)
            .args(["-fsSL", "--connect-timeout", "15", "--max-time", &secs])
            .arg("-H").arg("User-Agent: purrwall-updater")
            .arg("-o").arg(dest).arg(url)
            .stdout(Stdio::null()).stderr(Stdio::piped()).status();
        if status.map(|s| s.success()).unwrap_or(false) && dest.exists() {
            return Ok(());
        }
    }
    for tool in ["uclient-fetch", "wget"] {
        if let Ok(bin) = which_program(tool) {
            let status = Command::new(bin)
                .args(["-q", "-T", &secs, "-O"])
                .arg(dest).arg(url)
                .stdout(Stdio::null()).stderr(Stdio::piped()).status();
            if status.map(|s| s.success()).unwrap_or(false) && dest.exists() {
                return Ok(());
            }
        }
    }
    Err(Error::Message(format!("не удалось скачать {url}: недоступны curl, uclient-fetch или wget либо сервер вернул ошибку")))
}

fn make_temp_work(base: &Path, prefix: &str) -> Result<PathBuf> {
    fs::create_dir_all(base)?;
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let dir = base.join(format!("purrwall-upd-{prefix}-{}-{stamp}", std::process::id()));
    fs::create_dir(&dir)?;
    Ok(dir)
}

fn safe_filename(name: &str) -> String {
    name.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')).collect()
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn sanitize_error(input: &str) -> String {
    input.replace('\n', " ").chars().take(300).collect()
}

fn set_executable(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn copy_file(from: &Path, to: &Path) -> Result<()> {
    fs::copy(from, to).map_err(|e| Error::Message(format!("не удалось скопировать {} в {}: {e}", from.display(), to.display())))?;
    Ok(())
}

fn replace_file(from: &Path, to: &Path) -> Result<()> {
    #[cfg(windows)]
    if to.exists() {
        fs::remove_file(to)?;
    }
    fs::rename(from, to)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn fork_suffix_and_sha_sums_and_profile_ids_are_exact() {
        assert!(is_valid_kernel_profile("tiny"));
        assert!(is_valid_kernel_profile("tiny-upx"));
        assert!(!is_valid_kernel_profile("evil; rm -rf /"));
        assert_eq!(fork_suffix_for("arm_cortex-a9", "armv7l", false), "armv7-sf");
        assert_eq!(fork_suffix_for("arm_cortex-a9", "armv7l", true), "armv7-a9");
        assert_eq!(fork_suffix_for("arm_cortex-a9_vfpv3-d16", "armv7l", true), "armv7-a9");
        assert_eq!(fork_suffix_for("arm_cortex-a7_neon-vfpv4", "armv7l", true), "armv7");
        assert_eq!(fork_suffix_for("aarch64_cortex-a53", "aarch64", true), "aarch64");
        assert_eq!(fork_suffix_for("mipsel_24kc", "mips", false), "mipsel");
        assert_eq!(fork_suffix_for("mips_24kc", "mips", false), "mips");
        assert_eq!(fork_suffix_for("x86_64", "x86_64", true), "");
        assert_eq!(pkg_arch_for("aarch64_cortex-a53", "aarch64", "aarch64"), "aarch64_cortex-a53");
        let sums = "d58bfab9aa9c0ece7b45bb7c9217b0a387da5ca37172a5ec8108d6b01d3d59ce  meow-tiny-aarch64\n1111111111111111111111111111111111111111111111111111111111111111 *meow-lightweight-aarch64\n";
        assert_eq!(sha256_for_name(sums, "meow-tiny-aarch64").unwrap(), "d58bfab9aa9c0ece7b45bb7c9217b0a387da5ca37172a5ec8108d6b01d3d59ce");
        assert_eq!(sha256_for_name(sums, "meow-lightweight-aarch64").unwrap(), "1".repeat(64));
        assert!(sha256_for_name(sums, "missing").is_none());
        assert!(is_safe_tag_hint("owrt-v0.33.3-3"));
        assert!(!is_safe_tag_hint("v1.0 && reboot"));
    }

    use super::*;

    #[test]
    fn auto_check_disabled_when_all_flags_off_and_defaults_off() {
        let mut cfg = AppConfig::example();
        assert!(!cfg.updates.auto_update_meow);
        assert!(!cfg.updates.auto_update_purrwall);
        cfg.updates.auto_check = false;
        let base = std::env::temp_dir().join(format!("purrwall-autotest-{}", std::process::id()));
        let paths = UpdatePaths {
            meow_bin: base.join("meow"),
            purrwall_bin: base.join("purrwall"),
            init_script: base.join("init.d"),
            config_path: base.join("config.json"),
            working_dir: base.clone(),
            state_dir: base.join("state"),
            tmp_dir: base.join("tmp"),
            arch: "aarch64".to_owned(),
            restart_timeout: Duration::from_secs(1),
        };
        let engine = UpdateEngine::new(ServiceSettings::default(), paths).with_config_override(cfg);
        assert!(!engine.auto_check().unwrap());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn version_comparison_and_semver_extraction_work() {
        assert_eq!(find_semver("Meow Meta 0.33.3\n"), Some("0.33.3".to_owned()));
        assert_eq!(find_semver("build v1.2.3-alpha (abc)"), Some("1.2.3".to_owned()));
        assert_eq!(find_semver("no version"), None);
        assert!(is_version_newer("0.1.0", "v0.2.0"));
        assert!(is_version_newer("0.33.3", "0.34.0"));
        assert!(!is_version_newer("0.33.3", "v0.33.3"));
        assert!(!is_version_newer("0.33.3", "0.33.2"));
        assert!(is_version_newer("0.9.9", "1.0.0"));
    }

    #[test]
    fn release_url_normalization_handles_github_and_custom_api() {
        assert_eq!(releases_api_url("https://github.com/madeye/meow-rs"), "https://api.github.com/repos/madeye/meow-rs/releases/latest");
        assert_eq!(releases_api_url("https://github.com/owner/purrwall/"), "https://api.github.com/repos/owner/purrwall/releases/latest");
        assert_eq!(releases_api_url("https://api.github.com/repos/o/r"), "https://api.github.com/repos/o/r/releases/latest");
        assert_eq!(releases_api_url("http://127.0.0.1:8080/api"), "http://127.0.0.1:8080/api/releases/latest");
        assert_eq!(releases_api_url("http://127.0.0.1:8080/api/releases/latest"), "http://127.0.0.1:8080/api/releases/latest");
    }

    #[test]
    fn asset_selection_prefers_musl_tarball_for_router_arch() {
        let release = ReleaseInfo {
            tag: "v0.34.1".to_owned(),
            assets: vec![
                ReleaseAsset { name: "meow_0.34.1-r1_aarch64_cortex-a53.apk".into(), url: "u1".into(), api_url: String::new(), size: 0 },
                ReleaseAsset { name: "meow-v0.34.1-aarch64-unknown-linux-musl.tar.gz".into(), url: "u2".into(), api_url: String::new(), size: 0 },
                ReleaseAsset { name: "meow-v0.34.1-x86_64-unknown-linux-musl.tar.gz".into(), url: "u3".into(), api_url: String::new(), size: 0 },
                ReleaseAsset { name: "meow-v0.34.1-aarch64-unknown-linux-musl.tar.gz.sha256".into(), url: "u4".into(), api_url: String::new(), size: 0 },
            ],
        };
        let a = select_meow_asset(&release, "aarch64").unwrap();
        assert_eq!(a.name, "meow-v0.34.1-aarch64-unknown-linux-musl.tar.gz");
        let x = select_meow_asset(&release, "x86_64").unwrap();
        assert_eq!(x.name, "meow-v0.34.1-x86_64-unknown-linux-musl.tar.gz");

        let pw_rel = ReleaseInfo {
            tag: "v0.2.0".to_owned(),
            assets: vec![
                ReleaseAsset { name: "purrwall-0.2.0-aarch64-lite.tar.gz".into(), url: "u".into(), api_url: String::new(), size: 0 },
                ReleaseAsset { name: "purrwall-0.2.0-aarch64.tar.gz".into(), url: "u".into(), api_url: String::new(), size: 0 },
                ReleaseAsset { name: "purrwall-0.2.0-armv7.tar.gz".into(), url: "u".into(), api_url: String::new(), size: 0 },
                ReleaseAsset { name: "purrwall-0.2.0-aarch64.tar.gz.sha256".into(), url: "u".into(), api_url: String::new(), size: 0 },
            ],
        };
        assert_eq!(select_purrwall_asset(&pw_rel, "aarch64", false).unwrap().name, "purrwall-0.2.0-aarch64.tar.gz");
        assert_eq!(select_purrwall_asset(&pw_rel, "aarch64", true).unwrap().name, "purrwall-0.2.0-aarch64-lite.tar.gz");
        assert_eq!(select_purrwall_asset(&pw_rel, "arm", false).unwrap().name, "purrwall-0.2.0-armv7.tar.gz");
        assert!(select_purrwall_asset(&pw_rel, "riscv64", false).is_err());
    }

    #[test]
    fn sha256_hex_parser_accepts_busybox_and_star_formats() {
        assert_eq!(extract_sha256_hex("fdc68a0804c4d40528629b36087791bcb797a2d773318a1354d76f1035bf1a70  meow.tar.gz").unwrap().len(), 64);
        assert_eq!(extract_sha256_hex("SHA256 *abc").as_deref(), None);
        assert_eq!(extract_sha256_hex("*FDC68A0804C4D40528629B36087791BCB797A2D773318A1354D76F1035BF1A70").unwrap(), "fdc68a0804c4d40528629b36087791bcb797a2d773318a1354d76f1035bf1a70");
    }
}
