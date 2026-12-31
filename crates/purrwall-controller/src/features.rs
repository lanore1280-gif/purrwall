//! Lite / Full component selection persisted in `/etc/purrwall/features.json`.
//!
//! VPN routing, tunnels and the Rust controller are ALWAYS core. Optional extras
//! (ad-block statistics daemon, DoH server/profiles, background DNS-priority daemon,
//! watchdog/auto-checks) and ad-block list loading can be disabled by `install.sh`
//! (or by the user later) without touching `config.json` schema keys unknown to
//! `AppConfig` (`#[serde(deny_unknown_fields)]`). Missing file = full defaults, so
//! upgrading an existing Full installation never disables its running extras.

use std::fs;
use std::path::{Path, PathBuf};

use purrwall_core::{AppConfig, materialize_user_lists, validate};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::Store;
use crate::uci::ServiceSettings;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct PurrwallFeatures {
    pub lite: bool,
    pub adblock_stats: bool,
    pub doh_server: bool,
    pub dns_priority_daemon: bool,
    pub watchdog: bool,
    pub kernel_profile: String,
}

impl Default for PurrwallFeatures {
    fn default() -> Self {
        Self {
            lite: false,
            adblock_stats: true,
            doh_server: true,
            dns_priority_daemon: true,
            watchdog: true,
            kernel_profile: String::new(),
        }
    }
}

impl PurrwallFeatures {
    pub fn lite_defaults() -> Self {
        Self { lite: true, adblock_stats: false, doh_server: false, dns_priority_daemon: false, watchdog: false, kernel_profile: "tiny".to_owned() }
    }
}

fn etc_dir(settings: &ServiceSettings) -> PathBuf {
    Path::new(&settings.config_path).parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("/etc/purrwall"))
}

pub fn features_path(settings: &ServiceSettings) -> PathBuf {
    etc_dir(settings).join("features.json")
}

pub fn lite_marker_path(settings: &ServiceSettings) -> PathBuf {
    etc_dir(settings).join("lite")
}

pub fn read_features(settings: &ServiceSettings) -> PurrwallFeatures {
    if let Ok(raw) = fs::read_to_string(features_path(settings)) {
        if let Ok(f) = serde_json::from_str::<PurrwallFeatures>(&raw) { return f; }
    }
    if lite_marker_path(settings).exists() { return PurrwallFeatures::lite_defaults(); }
    PurrwallFeatures::default()
}

fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("создание каталога {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, bytes).map_err(|e| format!("запись {}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = mode;
    fs::rename(&tmp, path).map_err(|e| format!("атомарная замена {}: {e}", path.display()))?;
    Ok(())
}

/// Applies explicit feature choices to `features.json`, the `/etc/purrwall/lite`
/// marker and the persisted adblock / DoH toggles inside AppConfig (also syncing
/// the active Store generation so `recover` cannot revert them).
pub fn update_features(
    settings: &ServiceSettings,
    preset_lite: Option<bool>,
    adblock: Option<bool>,
    adblock_stats: Option<bool>,
    doh_server: Option<bool>,
    dns_priority: Option<bool>,
    watchdog: Option<bool>,
    kernel: Option<String>,
) -> Result<PurrwallFeatures, String> {
    let mut f = match preset_lite {
        Some(true) => PurrwallFeatures::lite_defaults(),
        Some(false) => PurrwallFeatures::default(),
        None => read_features(settings),
    };
    if let Some(v) = adblock_stats { f.adblock_stats = v; }
    if let Some(v) = doh_server { f.doh_server = v; }
    if let Some(v) = dns_priority { f.dns_priority_daemon = v; }
    if let Some(v) = watchdog { f.watchdog = v; }
    if let Some(k) = kernel {
        let k_clean: String = k.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').take(24).collect();
        f.kernel_profile = k_clean;
    }

    let ab_enabled = match adblock {
        Some(v) => v,
        None => {
            if preset_lite == Some(true) { false } else { load_config(settings).map(|c| c.adblock.enabled).unwrap_or(false) }
        }
    };

    let mut cfg = load_config(settings).ok_or_else(|| "не найден или не читается config.json для применения флагов допов".to_owned())?;
    cfg.adblock.enabled = ab_enabled;
    if !ab_enabled { cfg.adblock.auto_update = false; }
    if !f.doh_server {
        cfg.doh.enabled = false;
    } else if let Some(v) = doh_server {
        // Explicit --doh on/off also switches runtime DoH state; a Full preset alone keeps DoH runtime state untouched.
        cfg.doh.enabled = v;
    }
    purrwall_core::materialize_user_lists(&mut cfg).map_err(|e| format!("user lists: {e}"))?;
    validate(&cfg).map_err(|e| format!("конфигурация с выбранными допами не прошла проверку: {e}"))?;

    // Sync Store (live config.json + active generation + current.meow.json) if store state exists;
    // on a brand-new install before first state commit, just write config.json atomically.
    let store = Store::new(&settings.state_dir, &settings.config_path, Path::new(&settings.working_dir).join("candidates"))
        .map_err(|e| format!("открытие Store: {e}"))?;
    let has_state = Path::new(&settings.state_dir).join("state.json").exists();
    if has_state {
        store.sync_active_config(&cfg).map_err(|e| format!("сохранение конфигурации в Store: {e}"))?;
    } else {
        write_atomic(Path::new(&settings.config_path), serde_json::to_string_pretty(&cfg).unwrap_or_default().as_bytes(), 0o600)?;
    }
    let _ = store.discard_draft();
    // Clear any queued UI draft in rpc-meta.json so it cannot re-enable disabled extras later.
    let meta_path = Path::new(&settings.working_dir).join("rpc-meta.json");
    if let Ok(raw) = fs::read_to_string(&meta_path) {
        if let Ok(mut v) = serde_json::from_str::<Value>(&raw) {
            if let Some(obj) = v.as_object_mut() {
                obj.insert("draft".to_owned(), Value::Null);
                obj.insert("staged".to_owned(), Value::Null);
            }
            if let Ok(bytes) = serde_json::to_vec(&v) { let _ = write_atomic(&meta_path, &bytes, 0o600); }
        }
    }

    let marker = lite_marker_path(settings);
    if f.lite {
        write_atomic(&marker, b"lite=1\n", 0o644)?;
    } else {
        let _ = fs::remove_file(&marker);
    }
    let json = serde_json::to_vec_pretty(&f).map_err(|e| e.to_string())?;
    write_atomic(&features_path(settings), &json, 0o600)?;

    #[cfg(target_os = "linux")]
    {
        let _ = crate::doh::sync_doh_service(settings, &cfg.doh);
    }
    Ok(f)
}

fn load_config(settings: &ServiceSettings) -> Option<AppConfig> {
    let raw = fs::read_to_string(&settings.config_path).ok();
    if let Some(text) = raw {
        if let Ok(mut c) = serde_json::from_str::<AppConfig>(&text) {
            let _ = materialize_user_lists(&mut c);
            return Some(c);
        }
    }
    None
}


/// Updates only `kernelProfile` in `features.json` (preserving all extra flags and
/// leaving `config.json` untouched). Used after a live kernel profile switch.
pub fn set_kernel_profile(settings: &ServiceSettings, profile: &str) -> Result<(), String> {
    let mut f = read_features(settings);
    f.kernel_profile = profile.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').take(24).collect();
    let json = serde_json::to_vec_pretty(&f).map_err(|e| e.to_string())?;
    write_atomic(&features_path(settings), &json, 0o600)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_settings() -> (PathBuf, ServiceSettings) {
        let d = std::env::temp_dir().join(format!("pw-features-test-{}", SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir_all(&d).unwrap();
        let settings = ServiceSettings {
            config_path: d.join("config.json").to_string_lossy().to_string(),
            state_dir: d.join("state").to_string_lossy().to_string(),
            working_dir: d.join("work").to_string_lossy().to_string(),
            ..ServiceSettings::default()
        };
        (d, settings)
    }

    #[test]
    fn missing_features_file_defaults_to_full_and_lite_marker_defaults_to_lite_off_extras() {
        let (d, s) = temp_settings();
        let full = read_features(&s);
        assert!(!full.lite && full.adblock_stats && full.doh_server && full.dns_priority_daemon && full.watchdog);

        fs::write(lite_marker_path(&s), b"lite=1\n").unwrap();
        let lite = read_features(&s);
        assert!(lite.lite && !lite.adblock_stats && !lite.doh_server && !lite.dns_priority_daemon && !lite.watchdog);
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn update_features_persists_marker_config_toggles_and_syncs_active_store_generation() {
        let (d, s) = temp_settings();
        fs::create_dir_all(&s.state_dir).unwrap();
        let cfg = AppConfig::example();
        fs::write(&s.config_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

        let _store = Store::new(&s.state_dir, &s.config_path, Path::new(&s.working_dir).join("candidates")).unwrap();
        // Seed an active generation directory matching store layout with revision 1
        let gen_dir = Path::new(&s.state_dir).join("generations").join("00000001");
        fs::create_dir_all(&gen_dir).unwrap();
        fs::write(gen_dir.join("config.json"), serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
        fs::write(gen_dir.join("meow.json"), "{}").unwrap();
        fs::write(Path::new(&s.state_dir).join("state.json"), serde_json::json!({"revision":1,"active_generation":"00000001"}).to_string()).unwrap();

        let out = update_features(&s, Some(true), None, None, None, None, None, Some("tiny".to_owned())).unwrap();
        assert!(out.lite && !out.adblock_stats && !out.doh_server && !out.dns_priority_daemon && !out.watchdog);
        assert_eq!(out.kernel_profile, "tiny");
        assert!(lite_marker_path(&s).exists());

        let saved: AppConfig = serde_json::from_str(&fs::read_to_string(&s.config_path).unwrap()).unwrap();
        assert!(!saved.adblock.enabled && !saved.adblock.auto_update);
        assert!(!saved.doh.enabled);
        // Active generation config also updated so recover keeps it
        let gen_cfg: AppConfig = serde_json::from_str(&fs::read_to_string(gen_dir.join("config.json")).unwrap()).unwrap();
        assert!(!gen_cfg.adblock.enabled && !gen_cfg.doh.enabled);

        // Switching back to full restores full defaults and removes lite marker
        let back = update_features(&s, Some(false), None, None, None, None, None, None).unwrap();
        assert!(!back.lite && back.adblock_stats && back.doh_server && back.dns_priority_daemon && back.watchdog);
        assert!(!lite_marker_path(&s).exists());
        let saved2: AppConfig = serde_json::from_str(&fs::read_to_string(&s.config_path).unwrap()).unwrap();
        assert!(!saved2.doh.enabled, "Full preset availability must not force DoH runtime ON");
        let explicit_doh = update_features(&s, None, None, None, Some(true), None, None, None).unwrap();
        assert!(explicit_doh.doh_server);
        let after_on: AppConfig = serde_json::from_str(&fs::read_to_string(&s.config_path).unwrap()).unwrap();
        assert!(after_on.doh.enabled, "explicit --doh on enables runtime DoH");
        let explicit_off = update_features(&s, None, Some(false), None, None, None, None, None).unwrap();
        assert!(explicit_off.adblock_stats, "explicit feature flag is preserved as requested");
        let _ = fs::remove_dir_all(d);
    }
}
