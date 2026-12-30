//! Amnezia Premium subscription management over the official in-app API gateway.
//!
//! Uses `crate::amnezia_gateway` (RSA+AES envelope transport of the official
//! AmneziaVPN client) rather than the web cabinet. The user's `vpn://` key is stored
//! in `/etc/purrwall/amnezia-premium.key` with mode `0600` ONLY when entered by the user.
//! Decoded `auth_data.api_key` never touches disk separately, never enters `snapshot`,
//! and is redacted from every error string.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};


use crate::amnezia_gateway::{
    DEFAULT_GATEWAY, VpnKeyInfo, extract_native_conf_text, generate_awg_keypair, parse_vpn_key_info,
    post_gateway, profile_from_native_conf, validate_gateway_url, with_common_fields,
};
use crate::uci::ServiceSettings;

pub const DEFAULT_MIRROR: &str = DEFAULT_GATEWAY;
const MAX_GATEWAY_TIMEOUT_SECS: u64 = 18;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PremiumCountry {
    pub code: String,
    pub name: String,
    pub protocols: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PremiumIssuedConfig {
    pub country_code: String,
    pub last_downloaded: String,
    pub portal_updated_at: String,
    pub source_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PremiumCatalog {
    pub plan_name: String,
    pub subscription_end_date: String,
    pub active_device_count: i64,
    pub max_device_count: i64,
    pub countries: Vec<PremiumCountry>,
    pub issued_configs: Option<Vec<PremiumIssuedConfig>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PremiumMetaCache {
    pub has_catalog: bool,
    pub plan_name: String,
    pub subscription_end_date: String,
    pub active_device_count: i64,
    pub max_device_count: i64,
    pub countries: Vec<PremiumCountry>,
    pub issued_configs: Option<Vec<PremiumIssuedConfig>>,
    pub mirror_url: String,
    pub updated_epoch: i64,
}

impl Default for PremiumMetaCache {
    fn default() -> Self {
        Self {
            has_catalog: false, plan_name: String::new(), subscription_end_date: String::new(),
            active_device_count: 0, max_device_count: 0, countries: Vec::new(), issued_configs: None,
            mirror_url: DEFAULT_GATEWAY.to_owned(), updated_epoch: 0,
        }
    }
}

fn now_epoch() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(1_800_000_000)
}

pub fn mask_vpn_tokens(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(256));
    let mut rest = s;
    while let Some(pos) = rest.find("vpn://") {
        out.push_str(&rest[..pos]);
        out.push_str("[ключ скрыт]");
        let after = &rest[pos + 6..];
        let end = after.find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ')').unwrap_or(after.len());
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

pub fn validate_country_code(raw: &str) -> Result<String, String> {
    let code = raw.trim().to_ascii_lowercase();
    if code.is_empty() || code.len() > 16 || !code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err("Код страны должен состоять из латинских букв/цифр и дефиса (например nl, de, in, us-east)".to_owned());
    }
    Ok(code)
}

/// Validates optional gateway base URL override (`https://` or `http://` base URL).
pub fn validate_mirror_url(raw: &str) -> Result<String, String> {
    if raw.trim().is_empty() { return Ok(DEFAULT_GATEWAY.to_owned()); }
    validate_gateway_url(raw)
}

fn safe_gateway_error(err: String, info: &VpnKeyInfo) -> String {
    let masked = mask_vpn_tokens(&err).replace(&info.api_key, "[api_key скрыт]");
    masked.chars().take(400).collect()
}

fn parse_account_info_catalog(doc: &Value) -> Result<PremiumCatalog, String> {
    let countries = doc.get("available_countries").and_then(Value::as_array).map(|arr| {
        arr.iter().filter_map(|c| {
            let code = c.get("server_country_code").and_then(Value::as_str)?.trim().to_owned();
            if code.is_empty() { return None; }
            let name = c.get("server_country_name").and_then(Value::as_str)
                .or_else(|| c.get("server_country_code_l10n").and_then(Value::as_str))
                .unwrap_or(&code).to_owned();
            let protocols = c.get("available_protocols").and_then(Value::as_array)
                .map(|ps| ps.iter().filter_map(Value::as_str).map(str::to_owned).collect());
            Some(PremiumCountry { code, name, protocols })
        }).collect::<Vec<_>>()
    }).unwrap_or_default();
    let issued = doc.get("issued_configs").and_then(Value::as_array).map(|arr| {
        arr.iter().filter_map(|i| {
            let code = i.get("server_country_code").and_then(Value::as_str)?.trim().to_owned();
            let source = i.get("source_type").and_then(Value::as_str).unwrap_or("").to_owned();
            Some(PremiumIssuedConfig {
                country_code: code,
                last_downloaded: i.get("last_downloaded").and_then(Value::as_str).unwrap_or("").to_owned(),
                portal_updated_at: i.get("worker_last_updated").and_then(Value::as_str).unwrap_or("").to_owned(),
                source_type: source,
            })
        }).collect::<Vec<_>>()
    });
    Ok(PremiumCatalog {
        plan_name: doc.get("display_name").and_then(Value::as_str).unwrap_or("Amnezia Premium").to_owned(),
        subscription_end_date: doc.get("subscription_end_date").and_then(Value::as_str).unwrap_or("").to_owned(),
        active_device_count: doc.get("active_device_count").and_then(Value::as_i64).unwrap_or(0),
        max_device_count: doc.get("max_device_count").and_then(Value::as_i64).unwrap_or(0),
        countries,
        issued_configs: issued,
    })
}

fn meow_proxy_url(settings: &ServiceSettings) -> Option<String> {
    let text = fs::read_to_string(&settings.config_path).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    let port = v.get("general").and_then(|g| g.get("mixed_port")).and_then(Value::as_u64).unwrap_or(7890);
    if port == 0 || port > 65535 { return None; }
    Some(format!("http://127.0.0.1:{port}"))
}

fn fetch_account_info_via_gateway(settings: &ServiceSettings, info: &VpnKeyInfo, gateway_base: &str) -> Result<PremiumCatalog, String> {
    let payload = with_common_fields(json!({
        "user_country_code": info.user_country_code,
        "service_type": info.service_type,
        "auth_data": { "api_key": info.api_key },
        "cli_version": "5.1.1.10",
    }));
    let doc = post_gateway(gateway_base, "v1/account_info", &payload, MAX_GATEWAY_TIMEOUT_SECS, meow_proxy_url(settings).as_deref())
        .map_err(|e| safe_gateway_error(e, info))?;
    parse_account_info_catalog(&doc)
}

fn etc_dir(settings: &ServiceSettings) -> PathBuf {
    Path::new(&settings.config_path).parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("/etc/purrwall"))
}

pub fn key_file(settings: &ServiceSettings) -> PathBuf {
    etc_dir(settings).join("amnezia-premium.key")
}

fn cache_file(settings: &ServiceSettings) -> PathBuf {
    Path::new(&settings.state_dir).join("amnezia-premium.json")
}

pub fn read_stored_key(settings: &ServiceSettings) -> Option<String> {
    fs::read_to_string(key_file(settings)).ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

pub fn save_stored_key(settings: &ServiceSettings, key: &str) -> Result<(), String> {
    let path = key_file(settings);
    if let Some(parent) = path.parent() { fs::create_dir_all(parent).map_err(|e| format!("создание каталога для ключа подписки: {e}"))?; }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, format!("{}\n", key.trim())).map_err(|e| format!("сохранение ключа подписки: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path).map_err(|e| format!("сохранение ключа подписки (rename): {e}"))?;
    Ok(())
}

pub fn read_cache(settings: &ServiceSettings) -> PremiumMetaCache {
    fs::read_to_string(cache_file(settings)).ok().and_then(|raw| serde_json::from_str(&raw).ok()).unwrap_or_default()
}

pub fn save_catalog_cache(settings: &ServiceSettings, catalog: &PremiumCatalog, gateway_url: &str) -> Result<(), String> {
    let c = PremiumMetaCache {
        has_catalog: true,
        plan_name: catalog.plan_name.clone(),
        subscription_end_date: catalog.subscription_end_date.clone(),
        active_device_count: catalog.active_device_count,
        max_device_count: catalog.max_device_count,
        countries: catalog.countries.clone(),
        issued_configs: catalog.issued_configs.clone(),
        mirror_url: gateway_url.to_owned(),
        updated_epoch: now_epoch(),
    };
    let path = cache_file(settings);
    if let Some(parent) = path.parent() { fs::create_dir_all(parent).map_err(|e| format!("создание каталога state: {e}"))?; }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let raw = serde_json::to_vec_pretty(&c).map_err(|e| e.to_string())?;
    fs::write(&tmp, raw).map_err(|e| format!("запись кэша подписки: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path).map_err(|e| format!("сохранение кэша подписки: {e}"))?;
    Ok(())
}

pub fn snapshot_view(settings: &ServiceSettings) -> Value {
    let cache = read_cache(settings);
    let mut v = serde_json::to_value(cache).unwrap_or_else(|_| json!({}));
    if let Some(obj) = v.as_object_mut() {
        obj.insert("storedKey".to_owned(), json!(read_stored_key(settings).is_some()));
        obj.insert("managed".to_owned(), serde_json::to_value(read_managed(settings)).unwrap_or(Value::Null));
    }
    v
}

pub fn cached_label_for_country(settings: &ServiceSettings, code: &str) -> Option<String> {
    let cache = read_cache(settings);
    cache.countries.iter().find(|c| c.code.eq_ignore_ascii_case(code)).map(|c| c.name.clone())
}

pub fn login_and_store(settings: &ServiceSettings, key: &str, gateway_override: &str) -> Result<PremiumCatalog, String> {
    let gateway = validate_mirror_url(gateway_override)?;
    let info = parse_vpn_key_info(key)?;
    let catalog = fetch_account_info_via_gateway(settings, &info, &gateway)?;
    save_stored_key(settings, key.trim())?;
    save_catalog_cache(settings, &catalog, &gateway)?;
    Ok(catalog)
}

pub fn refresh_stored_catalog(settings: &ServiceSettings, gateway_override: Option<&str>) -> Result<PremiumCatalog, String> {
    let key = read_stored_key(settings).ok_or_else(|| "Ключ подписки ещё не сохранён — вставьте ключ vpn:// и нажмите «Загрузить как подписку Premium»".to_owned())?;
    let gateway = match gateway_override.map(str::trim).filter(|s| !s.is_empty()) {
        Some(g) => validate_mirror_url(g)?,
        None => validate_mirror_url(&read_cache(settings).mirror_url)?,
    };
    let info = parse_vpn_key_info(&key)?;
    let catalog = fetch_account_info_via_gateway(settings, &info, &gateway)?;
    save_catalog_cache(settings, &catalog, &gateway)?;
    Ok(catalog)
}

struct LockGuard(PathBuf);
impl Drop for LockGuard {
    fn drop(&mut self) { let _ = fs::remove_file(&self.0); }
}

fn acquire_issue_lock() -> Result<LockGuard, String> {
    let p = std::env::temp_dir().join("purrwall-amnezia-issue.lock");
    match fs::OpenOptions::new().write(true).create_new(true).open(&p) {
        Ok(_) => Ok(LockGuard(p)),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let stale = fs::metadata(&p).and_then(|m| m.modified()).ok()
                .and_then(|t| SystemTime::now().duration_since(t).ok())
                .map(|d| d.as_secs() > 180).unwrap_or(false);
            if stale {
                let _ = fs::remove_file(&p);
                fs::OpenOptions::new().write(true).create_new(true).open(&p).map_err(|e2| format!("блокировка выдачи: {e2}"))?;
                return Ok(LockGuard(p));
            }
            Err("По другой стране уже выполняется получение конфигурации — дождитесь ответа, чтобы не списать лишний слот устройства".to_owned())
        }
        Err(e) => Err(format!("не удалось создать блокировку выдачи: {e}")),
    }
}

/// Downloads the native AmneziaWG `.conf` for a country from the gateway and parses it.
/// Does not store or modify any router profiles by itself.
pub fn build_profile_for_country(
    settings: &ServiceSettings,
    key_override: Option<&str>,
    country_code: &str,
) -> Result<purrwall_core::amneziawg::AmneziaWgProfile, String> {
    let code = validate_country_code(country_code)?;
    let key = match key_override.map(str::trim).filter(|s| !s.is_empty()) {
        Some(k) => k.to_owned(),
        None => read_stored_key(settings).ok_or_else(|| "Ключ подписки не задан".to_owned())?,
    };
    let _guard = acquire_issue_lock()?;
    let gateway = validate_mirror_url(&read_cache(settings).mirror_url)?;
    let info = parse_vpn_key_info(&key)?;
    let (priv_b64, pub_b64) = generate_awg_keypair()?;
    let payload = with_common_fields(json!({
        "user_country_code": info.user_country_code,
        "server_country_code": code,
        "service_type": info.service_type,
        "service_protocol": "awg",
        "public_key": pub_b64,
        "auth_data": { "api_key": info.api_key },
    }));
    let doc = post_gateway(&gateway, "v1/native_config", &payload, MAX_GATEWAY_TIMEOUT_SECS, meow_proxy_url(settings).as_deref())
        .map_err(|e| safe_gateway_error(e, &info))?;
    let conf_text = extract_native_conf_text(&doc, &priv_b64).map_err(|e| safe_gateway_error(e, &info))?;
    if !conf_text.contains("[Interface]") {
        return Err(format!("Шлюз вернул неожиданный формат конфигурации для страны {code} (нет [Interface])"));
    }
    let short_code: String = code.chars().filter(|c| c.is_ascii_alphabetic()).take(2).collect::<String>().to_uppercase();
    let label_name = format!("AWG-{short_code}");
    profile_from_native_conf(&conf_text, &short_code, &label_name)
}

pub fn revoke_country_config(settings: &ServiceSettings, key_link: &str, country_code: &str, gateway_override: &str) -> Result<(), String> {
    let code = validate_country_code(country_code)?;
    let _guard = acquire_issue_lock()?;
    let gateway = validate_mirror_url(gateway_override)?;
    let info = parse_vpn_key_info(key_link)?;
    let payload = with_common_fields(json!({
        "user_country_code": info.user_country_code,
        "server_country_code": code,
        "service_type": info.service_type,
        "service_protocol": "awg",
        "auth_data": { "api_key": info.api_key },
    }));
    post_gateway(&gateway, "v1/revoke_native_config", &payload, MAX_GATEWAY_TIMEOUT_SECS, meow_proxy_url(settings).as_deref())
        .map_err(|e| safe_gateway_error(e, &info))?;
    Ok(())
}

pub fn refresh_cache_after_change(settings: &ServiceSettings) {
    let _ = refresh_stored_catalog(settings, None);
}

// ---- Managed subscription slot (owned exclusively by the subscription switcher) ----

/// Tracks ONLY the single profile the subscription switcher itself manages.
/// User-added `.conf` / `vpn://` profiles are never recorded here and therefore
/// are never replaced or auto-revoked by the subscription switcher.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct ManagedState {
    pub country_code: String,
    pub profile_name: String,
    pub interface_name: String,
    pub last_downloaded: String,
    pub portal_owned_slot: bool,
}

pub fn managed_file(settings: &ServiceSettings) -> PathBuf {
    Path::new(&settings.state_dir).join("amnezia-premium-managed.json")
}

pub fn read_managed(settings: &ServiceSettings) -> Option<ManagedState> {
    fs::read_to_string(managed_file(settings)).ok().and_then(|raw| serde_json::from_str(&raw).ok())
}

pub fn save_managed(settings: &ServiceSettings, state: &ManagedState) -> Result<(), String> {
    let path = managed_file(settings);
    if let Some(parent) = path.parent() { fs::create_dir_all(parent).map_err(|e| format!("создание каталога state: {e}"))?; }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let raw = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
    fs::write(&tmp, raw).map_err(|e| format!("запись привязки подписки: {e}"))?;
    fs::rename(&tmp, &path).map_err(|e| format!("сохранение привязки подписки: {e}"))?;
    Ok(())
}

/// Removes the stored subscription key, cached catalog and manager binding from the router.
/// Does NOT contact the gateway (slots are not revoked) and does NOT touch any AmneziaWG profiles.
pub fn clear_subscription(settings: &ServiceSettings) -> Result<(), String> {
    for path in [key_file(settings), cache_file(settings), managed_file(settings)] {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("не удалось удалить {}: {e}", path.display())),
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchMode {
    AlreadyActive,
    IssueThenRevoke,
    RevokeThenIssue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchPlan {
    pub mode: SwitchMode,
    pub target_already_issued: bool,
    pub revoke_old_code: Option<String>,
}

pub fn plan_switch(
    country_code: &str,
    catalog: &PremiumCatalog,
    managed: Option<&ManagedState>,
    profile_exists_in_config: bool,
) -> Result<SwitchPlan, String> {
    let code = validate_country_code(country_code)?;
    let empty: Vec<PremiumIssuedConfig> = Vec::new();
    let issued = catalog.issued_configs.as_ref().unwrap_or(&empty);
    let target_already_issued = issued.iter().any(|i| i.source_type == "country_config" && i.country_code.eq_ignore_ascii_case(&code));

    if let Some(m) = managed {
        if m.country_code.eq_ignore_ascii_case(&code) && profile_exists_in_config {
            return Ok(SwitchPlan { mode: SwitchMode::AlreadyActive, target_already_issued, revoke_old_code: None });
        }
    }

    let free_slots = (catalog.max_device_count - catalog.active_device_count).max(0);
    let mut revoke_old_code: Option<String> = None;
    if let Some(m) = managed {
        if m.portal_owned_slot && !m.country_code.eq_ignore_ascii_case(&code) {
            if let Some(old_entry) = issued.iter().find(|i| i.source_type == "country_config" && i.country_code.eq_ignore_ascii_case(&m.country_code)) {
                let unchanged_since_issue = m.last_downloaded.is_empty()
                    || old_entry.last_downloaded.is_empty()
                    || m.last_downloaded == old_entry.last_downloaded;
                if unchanged_since_issue {
                    revoke_old_code = Some(m.country_code.clone());
                }
            }
        }
    }

    if target_already_issued || free_slots > 0 {
        Ok(SwitchPlan { mode: SwitchMode::IssueThenRevoke, target_already_issued, revoke_old_code })
    } else if let Some(old) = revoke_old_code.clone() {
        Ok(SwitchPlan { mode: SwitchMode::RevokeThenIssue, target_already_issued, revoke_old_code: Some(old) })
    } else {
        Err("Все слоты подписки заняты, а слот менеджера не создан подпиской или уже изменён. Менеджер не трогает ваши ручные .conf — освободите 1 слот вручную в списке ниже или в личном кабинете Amnezia и повторите.".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_conf() -> String {
        "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.10.0.2/32\n\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.5:51820\n".to_owned()
    }

    #[test]
    fn account_info_maps_gateway_fields_and_hides_secrets() {
        let doc = serde_json::json!({
            "vpn_key": "vpn://SUPERSECRET",
            "display_name": "Amnezia Premium",
            "subscription_end_date": "2027-05-23T06:00:22Z",
            "active_device_count": 6,
            "max_device_count": 7,
            "available_countries": [{"server_country_code": "nl", "server_country_name": "Нидерланды", "available_protocols": ["awg", "vless"]}],
            "issued_configs": [{"server_country_code": "nl", "last_downloaded": "2026-11-23", "worker_last_updated": "2026-04-08", "source_type": "country_config"}]
        });
        let cat = parse_account_info_catalog(&doc).unwrap();
        assert_eq!(cat.active_device_count, 6);
        assert_eq!(cat.countries[0].name, "Нидерланды");
        let out = serde_json::to_string(&cat).unwrap();
        assert!(!out.contains("vpn_key") && !out.contains("SUPERSECRET"));
        assert_eq!(mask_vpn_tokens("Plan vpn://ABC123 more"), "Plan [ключ скрыт] more");
    }

    #[test]
    fn country_validation_and_gateway_override_validation() {
        assert_eq!(validate_country_code("US-East").unwrap(), "us-east");
        assert!(validate_country_code("nl; rm -rf /").is_err());
        assert!(validate_mirror_url("").unwrap() == DEFAULT_GATEWAY);
        assert!(validate_mirror_url("http://example.com:8080").is_ok());
        assert!(validate_mirror_url("ftp://example.com").is_err());
    }

    #[test]
    fn native_conf_placeholder_replaced_and_profile_parses() {
        let raw_conf = sample_conf();
        let doc = serde_json::json!({ "config": raw_conf.replace("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "$WIREGUARD_CLIENT_PRIVATE_KEY"), "http_status": 201 });
        let text = extract_native_conf_text(&doc, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
        assert!(!text.contains("$WIREGUARD_CLIENT_PRIVATE_KEY"));
        let prof = profile_from_native_conf(&text, "NL", "AWG-NL").unwrap();
        assert_eq!(prof.server.len() > 0, true);
    }

    #[test]
    fn plan_switch_rotates_only_owned_slots_and_preserves_manual() {
        let mk_cat = |active: i64, issued: Vec<(&str, &str, &str)>| PremiumCatalog {
            plan_name: "Amnezia Premium".into(),
            subscription_end_date: "2027-05-23".into(),
            active_device_count: active,
            max_device_count: 7,
            countries: Vec::new(),
            issued_configs: Some(issued.into_iter().map(|(c, ld, src)| PremiumIssuedConfig {
                country_code: c.into(), last_downloaded: ld.into(), portal_updated_at: String::new(), source_type: src.into(),
            }).collect()),
        };
        let m = ManagedState { country_code: "nl".into(), profile_name: "Premium-NL".into(), interface_name: "NL".into(), last_downloaded: "2026-12-30".into(), portal_owned_slot: true };
        let cat1 = mk_cat(6, vec![("nl", "2026-12-30", "country_config"), ("us", "2026-12-20", "gateway_account")]);
        let p1 = plan_switch("in", &cat1, Some(&m), true).unwrap();
        assert_eq!(p1.mode, SwitchMode::IssueThenRevoke);
        assert_eq!(p1.revoke_old_code.as_deref(), Some("nl"));
        assert!(!p1.target_already_issued);

        let cat2 = mk_cat(7, vec![("nl", "2026-12-30", "country_config"), ("de", "2026-12-20", "country_config")]);
        let p2 = plan_switch("in", &cat2, Some(&m), true).unwrap();
        assert_eq!(p2.mode, SwitchMode::RevokeThenIssue);
        assert_eq!(p2.revoke_old_code.as_deref(), Some("nl"));

        let manual_m = ManagedState { portal_owned_slot: false, ..m.clone() };
        assert!(plan_switch("in", &cat2, Some(&manual_m), true).is_err());

        let cat4 = mk_cat(6, vec![("nl", "2026-12-29", "country_config")]);
        let p4 = plan_switch("in", &cat4, Some(&m), true).unwrap();
        assert_eq!(p4.mode, SwitchMode::IssueThenRevoke);
        assert_eq!(p4.revoke_old_code, None, "stale or changed slot must not be auto-revoked");
    }

    #[test]
    fn plan_switch_target_already_issued_and_already_active() {
        let cat = PremiumCatalog {
            plan_name: "P".into(), subscription_end_date: String::new(), active_device_count: 7, max_device_count: 7,
            countries: Vec::new(),
            issued_configs: Some(vec![PremiumIssuedConfig { country_code: "in".into(), last_downloaded: "2026-12-28".into(), portal_updated_at: String::new(), source_type: "country_config".into() }]),
        };
        let p = plan_switch("IN", &cat, None, false).unwrap();
        assert_eq!(p.mode, SwitchMode::IssueThenRevoke);
        assert!(p.target_already_issued);
        assert_eq!(p.revoke_old_code, None);

        let m = ManagedState { country_code: "in".into(), profile_name: "Premium-IN".into(), interface_name: "IN".into(), last_downloaded: "2026-12-28".into(), portal_owned_slot: false };
        let p2 = plan_switch("in", &cat, Some(&m), true).unwrap();
        assert_eq!(p2.mode, SwitchMode::AlreadyActive);
        assert_eq!(plan_switch("in", &cat, Some(&m), false).unwrap().mode, SwitchMode::IssueThenRevoke);
    }

    #[test]
    fn clear_subscription_removes_only_subscription_files() {
        let base = std::env::temp_dir().join(format!("pw-prem-clear-{}", std::process::id()));
        let etc = base.join("etc");
        let state = base.join("state");
        fs::create_dir_all(&etc).unwrap();
        fs::create_dir_all(&state).unwrap();
        let settings = ServiceSettings {
            config_path: etc.join("config.json").to_string_lossy().into_owned(),
            state_dir: state.to_string_lossy().into_owned(),
            working_dir: base.join("work").to_string_lossy().into_owned(),
            ..Default::default()
        };
        save_stored_key(&settings, "vpn://TESTKEY").unwrap();
        fs::write(cache_file(&settings), b"{\"hasCatalog\":true}").unwrap();
        save_managed(&settings, &ManagedState { country_code: "nl".into(), profile_name: "Premium-NL".into(), interface_name: "NL".into(), last_downloaded: String::new(), portal_owned_slot: true }).unwrap();
        let manual_conf = etc.join("user-manual.conf");
        fs::write(&manual_conf, b"[Interface]\n").unwrap();
        assert!(read_stored_key(&settings).is_some() && read_managed(&settings).is_some());

        clear_subscription(&settings).unwrap();
        assert!(read_stored_key(&settings).is_none());
        assert!(!cache_file(&settings).exists());
        assert!(read_managed(&settings).is_none());
        assert!(manual_conf.exists(), "user manual files are untouched");
        assert_eq!(snapshot_view(&settings)["storedKey"], json!(false));
        clear_subscription(&settings).unwrap();
        let _ = fs::remove_dir_all(&base);
    }
}
