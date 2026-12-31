use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::fs::File;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio, id};
#[cfg(test)]
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use purrwall_core::links::parse_share_link;
use purrwall_core::config::{
    AppConfig, DnsConfig, DnsMode, GroupType, Proxy, ProxyGroup, Rule, RuleKind, Subscription,
};
use purrwall_core::userlists::{UserList, community_catalog};
use purrwall_core::{Error, Result, materialize_user_lists, render, validate};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::runtime::{ProcdMeowRuntime, redact};
use crate::store::{ApplyRuntime, Store};
use crate::uci::ServiceSettings;
use crate::updates::{UpdateEngine, UpdatePaths};

const MAX_HTTP_RESPONSE: u64 = 16 * 1024 * 1024;
const MAX_RPC_INPUT: usize = 4 * 1024 * 1024;

#[derive(Debug)]
pub struct RpcError {
    pub code: String,
    pub message: String,
}

impl RpcError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self { code: code.into(), message: message.into() }
    }
}

impl From<Error> for RpcError {
    fn from(error: Error) -> Self { Self::new("INVALID_REQUEST", error.to_string()) }
}

pub fn handle_rpc(method: &str, input: &[u8]) -> Value {
    if input.len() > MAX_RPC_INPUT {
        return error_value(RpcError::new("INPUT_TOO_LARGE", "RPC input exceeds the 4 MiB limit"));
    }
    let params: Value = if input.iter().all(u8::is_ascii_whitespace) {
        json!({})
    } else {
        match serde_json::from_slice(input) {
            Ok(value @ Value::Object(_)) => value,
            Ok(_) => return error_value(RpcError::new("INVALID_PARAMS", "RPC params must be a JSON object")),
            Err(_) => return error_value(RpcError::new("INVALID_PARAMS", "RPC params are not valid JSON")),
        }
    };
    let settings = match fs::read_to_string("/etc/config/purrwall") {
        Ok(text) => match ServiceSettings::parse(&text) {
            Ok(settings) => settings,
            Err(error) => return error_value(RpcError::new("UCI_ERROR", redact_safe(&error.to_string(), &[]))),
        },
        Err(error) => return error_value(RpcError::new("UCI_ERROR", format!("cannot read PurrWall UCI settings: {error}"))),
    };
    let mut server = match RpcServer::new(settings, "/etc/config/purrwall".into()) {
        Ok(server) => server,
        Err(error) => return error_value(RpcError::new("INIT_ERROR", redact_safe(&error.to_string(), &[]))),
    };
    if method == "apply" {
        return handle_async_apply(&mut server);
    }
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| server.dispatch(method, &params))) {
        Ok(Ok(value)) => value,
        Ok(Err(error)) => error_value(error),
        Err(_) => error_value(RpcError::new("INTERNAL_ERROR", "внутренняя ошибка при выполнении операции — состояние защищено, повторите действие")),
    }
}

type ApplyJob = crate::adblock::AdblockJobState;

fn apply_job_path(working_dir: &Path) -> PathBuf { working_dir.join("apply-job.json") }

fn read_apply_job(working_dir: &Path) -> Option<ApplyJob> {
    fs::read(apply_job_path(working_dir)).ok().and_then(|b| serde_json::from_slice(&b).ok())
}

fn write_apply_job(working_dir: &Path, job: &ApplyJob) {
    if let Ok(bytes) = serde_json::to_vec(job) {
        let _ = write_json_atomic(&apply_job_path(working_dir), &bytes);
    }
}

fn spawn_background_apply(wd: &Path) -> std::result::Result<(), RpcError> {
    write_apply_job(wd, &ApplyJob {
        running: true, done: false, percent: 3,
        stage: "Фоновое применение конфигурации запущено…".to_owned(),
        error: None, updated_epoch: now_unix(),
    });
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/bin/purrwall"));
    if let Err(e) = Command::new(exe).arg("apply-worker")
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .spawn()
    {
        write_apply_job(wd, &ApplyJob {
            running: false, done: false, percent: 0,
            stage: "Не удалось запустить фоновое применение".to_owned(),
            error: Some(e.to_string()), updated_epoch: now_unix(),
        });
        return Err(RpcError::new("APPLY_SPAWN_FAILED", format!("не удалось запустить фоновый процесс: {e}")));
    }
    Ok(())
}

fn handle_async_apply(server: &mut RpcServer) -> Value {
    let wd = PathBuf::from(&server.settings.working_dir);
    let now = now_unix();
    if let Some(existing) = read_apply_job(&wd) {
        if existing.running && now.saturating_sub(existing.updated_epoch) < 300 {
            return json!({
                "message": "Изменения уже применяются в фоне — дождитесь завершения",
                "snapshot": server.dispatch("snapshot", &json!({})).unwrap_or(Value::Null),
            });
        }
    }
    if let Err(e) = spawn_background_apply(&wd) {
        return error_value(e);
    }
    json!({
        "message": "Применение запущено в фоне (обычно 20–40 сек) — статус обновится автоматически",
        "snapshot": server.dispatch("snapshot", &json!({})).unwrap_or(Value::Null),
    })
}

/// Runs `/etc/init.d/purrwall restart` with PURRWALL_APPLY removed so the full startup
/// path (`recover`, `gateway apply`, `awg sync`, `meow -t`, procd respawn) executes cleanly.
/// Bounded at 120s; returns true on exit status success.
fn run_forced_service_restart(wd: &Path) -> bool {
    let mut child = match Command::new("/etc/init.d/purrwall")
        .arg("restart")
        .env_remove("PURRWALL_APPLY")
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return false,
    };
    for _ in 0..120u32 {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                write_apply_job(wd, &ApplyJob {
                    running: true, done: false, percent: 88,
                    stage: "Служба PurrWall перезапускается — поднимаем интерфейс и Meow…".to_owned(),
                    error: None, updated_epoch: now_unix(),
                });
                std::thread::sleep(std::time::Duration::from_millis(1000));
            }
            Err(_) => return false,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    false
}

pub fn run_apply_worker(settings: ServiceSettings) -> std::result::Result<(), String> {
    let wd = PathBuf::from(&settings.working_dir);
    write_apply_job(&wd, &ApplyJob {
        running: true, done: false, percent: 20,
        stage: "Проверка кандидата Meow и перезапуск службы…".to_owned(),
        error: None, updated_epoch: now_unix(),
    });
    let mut server = RpcServer::new(settings.clone(), PathBuf::from("/etc/config/purrwall")).map_err(|e| e.to_string())?;
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> std::result::Result<Value, RpcError> {
        // A user RPC may still hold rpc-operation.lock for a few seconds; wait for it
        // instead of failing this background apply immediately with BUSY.
        let mut last_busy: Option<RpcError> = None;
        for attempt in 0..60u32 {
            match server.dispatch("apply", &json!({})) {
                Ok(v) => return Ok(v),
                Err(e) if e.code == "BUSY" => {
                    last_busy = Some(e);
                    write_apply_job(&wd, &ApplyJob {
                        running: true, done: false, percent: (10 + (attempt.min(40) / 4)) as u8,
                        stage: "Ожидание завершения текущей операции на роутере…".to_owned(),
                        error: None, updated_epoch: now_unix(),
                    });
                    std::thread::sleep(std::time::Duration::from_millis(1000));
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_busy.unwrap_or_else(|| RpcError::new("BUSY", "apply queue timeout")))
    }));
    match outcome {
        Ok(Ok(val)) => {
            let mut msg = val.get("message").and_then(Value::as_str).unwrap_or("Изменения применены").to_owned();
            let pending_path = wd.join("pending-select.json");
            // For a region switch, a plain Meow reload is not enough for a newly created
            // netifd AmneziaWG interface to pass traffic: run a full PurrWall service restart
            // (gateway apply + awg sync + clean procd Meow start) BEFORE selecting the proxy.
            let needs_restart = fs::read_to_string(&pending_path).ok()
                .and_then(|r| serde_json::from_str::<Value>(&r).ok())
                .and_then(|v| v.get("restartService").and_then(Value::as_bool))
                .unwrap_or(false);
            if needs_restart {
                write_apply_job(&wd, &ApplyJob {
                    running: true, done: false, percent: 85,
                    stage: "Принудительная перезагрузка службы PurrWall для запуска нового туннеля…".to_owned(),
                    error: None, updated_epoch: now_unix(),
                });
                let restarted = run_forced_service_restart(&wd);
                if restarted {
                    msg.push_str(", служба PurrWall перезапущена");
                } else {
                    msg.push_str(", перезапуск службы занял слишком много времени — проверьте туннель");
                }
            }
            if let Ok(raw) = fs::read_to_string(&pending_path) {
                if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                    let created = v.get("createdEpoch").and_then(Value::as_i64).unwrap_or(0);
                    if now_unix().saturating_sub(created.max(0) as u64) < 600 {
                        for _ in 0..25u32 {
                            match server.dispatch("select_proxy", &v) {
                                Ok(_) => { msg.push_str(" — выбранный регион активирован"); break; }
                                Err(_) => std::thread::sleep(std::time::Duration::from_millis(1000)),
                            }
                        }
                    }
                    let _ = fs::remove_file(&pending_path);
                }
            }
            write_apply_job(&wd, &ApplyJob { running: false, done: true, percent: 100, stage: msg, error: None, updated_epoch: now_unix() });
        }
        Ok(Err(err)) => {
            if let Ok(mut meta) = server.meta() {
                if meta.applying { meta.applying = false; let _ = server.save_meta(&meta); }
            }
            write_apply_job(&wd, &ApplyJob {
                running: false, done: false, percent: 0,
                stage: "Применение не завершено — выполнено восстановление прежней конфигурации".to_owned(),
                error: Some(err.message), updated_epoch: now_unix(),
            });
        }
        Err(_) => {
            write_apply_job(&wd, &ApplyJob {
                running: false, done: false, percent: 0,
                stage: "Внутренняя ошибка фонового применения".to_owned(),
                error: Some("internal panic in apply worker".to_owned()), updated_epoch: now_unix(),
            });
        }
    }
    let _ = server.touch_sequence();
    Ok(())
}

fn error_value(error: RpcError) -> Value {
    json!({ "error": { "code": error.code, "message": error.message } })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PurrwallSettingsDto {
    pub enabled: bool,
    pub allow_lan: bool,
    pub ipv6: bool,
    pub transparent_proxy: bool,
    pub tcp_mode: String,
    pub udp: bool,
    pub dns_hijack: bool,
    pub kill_switch: bool,
    pub log_level: String,
    pub mixed_port: u16,
    pub api_port: u16,
    pub routing_mark: u32,
    #[serde(default)]
    pub fix_mtu: bool,
    #[serde(default = "default_dto_mtu")]
    pub mtu: u16,
    #[serde(default)]
    pub dns_tunnel_isolation: bool,
    #[serde(default)]
    pub block_lan_doh: bool,
    #[serde(default)]
    pub utls_fingerprint: bool,
    #[serde(default = "default_dto_utls_profile")]
    pub utls_profile: String,
    #[serde(default)]
    pub tls_fragment: bool,
    #[serde(default)]
    pub block_quic: bool,
    #[serde(default)]
    pub block_ipv6_leak: bool,
    #[serde(default = "default_true_bool")]
    pub auto_check_updates: bool,
    #[serde(default)]
    pub auto_update_meow: Option<bool>,
    #[serde(default)]
    pub auto_update_purrwall: Option<bool>,
    #[serde(default)]
    pub purrwall_repo: String,
    #[serde(default = "default_meow_repo_str")]
    pub meow_repo: String,
    /// Present in settings_view snapshots; applied via `set_service_flags` RPC.
    #[serde(default)]
    pub vpn_enabled: Option<bool>,
    #[serde(default)]
    pub auto_reconnect: Option<bool>,
}

const fn default_dto_mtu() -> u16 { 1280 }
const fn default_true_bool() -> bool { true }
fn default_dto_utls_profile() -> String { "chrome".to_owned() }
fn default_meow_repo_str() -> String { crate::updates::DEFAULT_MEOW_REPO.to_owned() }

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DnsSettingsDto {
    pub enabled: bool,
    pub mode: String,
    pub listen: String,
    pub fake_ip_range: String,
    pub nameservers: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AdblockInputDto {
    pub enabled: bool,
    #[serde(default = "default_adblock_preset")] pub list: String,
    #[serde(default, alias = "extra_lists")] pub extra_lists: Vec<String>,
    #[serde(default = "default_true_bool", alias = "auto_update")] pub auto_update: bool,
    #[serde(default, alias = "allow_domains")] pub allow_domains: Value,
    #[serde(default, alias = "block_domains")] pub block_domains: Value,
}

fn default_adblock_preset() -> String { "pro".to_owned() }

/// Runs inside detached `purrwall adblock-worker <0|1>` child process.
/// Has no ubus/rpcd 30s timeout, so list downloads and `meow -t` can finish safely.
pub fn run_adblock_worker(settings: ServiceSettings, force: bool) -> std::result::Result<(), String> {
    let working_dir = PathBuf::from(&settings.working_dir);
    let write_job = |running: bool, done: bool, percent: u8, stage: &str, error: Option<String>| {
        crate::adblock::write_adblock_job(&working_dir, &crate::adblock::AdblockJobState {
            running, done, percent, stage: stage.to_owned(), error, updated_epoch: now_unix(),
        });
    };
    let mut server = RpcServer::new(settings.clone(), PathBuf::from("/etc/config/purrwall"))
        .map_err(|e| e.to_string())?;

    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> std::result::Result<(), String> {
        let meta = server.meta().map_err(|e| e.to_string())?;
        let candidate = server.candidate_config(&meta).map_err(|e| e.to_string())?;
        let target = candidate.adblock.clone();
        let cb = |percent: u8, stage: &str| write_job(true, false, percent, stage, None);
        let st = crate::adblock::build_lists_now(&settings, &target, force, true, Some(&cb))?;

        let has_draft = server.meta().map_err(|e| e.to_string())?.draft.is_some();
        if !has_draft && target.enabled && crate::adblock::running_config_has_adblock(&settings) {
            write_job(true, false, 88, "Обновление списков в памяти Meow без перезапуска службы…", None);
            if let Ok(client) = MeowClient::new(&candidate) {
                if crate::adblock::hot_refresh_meow(&client).is_ok() {
                    write_job(false, true, 100, &format!("Списки обновлены в Meow без перезапуска · {} доменов в блокировке", st.count), None);
                    let _ = server.touch_sequence();
                    return Ok(());
                }
            }
        }

        write_job(true, false, 86, "Проверка конфигурации Meow (-t) и применение на роутере…", None);
        let applied = server.dispatch("apply", &json!({})).map_err(|e| e.message)?;
        let count = applied["snapshot"]["adblock"]["count"].as_u64().unwrap_or(st.count as u64);
        let enabled = applied["snapshot"]["adblock"]["enabled"].as_bool().unwrap_or(target.enabled);
        if enabled {
            write_job(false, true, 100, &format!("Готово — блокировка рекламы активна · {} доменов", count), None);
        } else {
            write_job(false, true, 100, "Блокировка рекламы выключена и конфигурация применена", None);
        }
        Ok(())
    }));

    // Defense in depth: never leave a stale applying flag behind after a worker.
    if let Ok(mut meta) = server.meta() {
        if meta.applying {
            meta.applying = false;
            let _ = server.save_meta(&meta);
        }
    }
    let _ = server.touch_sequence();

    match run {
        Ok(Ok(())) => Ok(()),
        Ok(Err(message)) => {
            write_job(false, false, 0, "Операция с блокировщиком рекламы не завершена — прежняя конфигурация сохранена", Some(message.clone()));
            Err(message)
        }
        Err(_) => {
            let msg = "внутренняя ошибка фонового процесса — прежняя конфигурация сохранена".to_owned();
            write_job(false, false, 0, "Внутренняя ошибка фонового процесса", Some(msg.clone()));
            Err(msg)
        }
    }
}

fn adblock_domains_field(value: &Value) -> std::result::Result<Vec<String>, RpcError> {
    match value {
        Value::Null => Ok(Vec::new()),
        Value::String(text) => Ok(text.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned).collect()),
        Value::Array(items) => items.iter().map(|item| item.as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned)
            .ok_or_else(|| RpcError::new("INVALID_PARAMS", "domains must be strings"))).collect(),
        _ => Err(RpcError::new("INVALID_PARAMS", "domains must be an array of strings or newline text")),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SubscriptionInput {
    name: String,
    #[serde(default)] url: String,
    #[serde(default)] interval: Option<u64>,
    #[serde(default)] proxy: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RuleDto {
    #[serde(default)] id: String,
    #[serde(rename = "type")] kind: String,
    #[serde(default)] value: String,
    target: String,
    no_resolve: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct UserListDto {
    #[serde(default)] id: String,
    name: String,
    #[serde(default = "default_true_bool")] enabled: bool,
    target: String,
    #[serde(default)] community_lists: Vec<String>,
    #[serde(default = "default_list_type_dto")] domain_list_type: String,
    #[serde(default)] domains: Vec<String>,
    #[serde(default)] domains_text: String,
    #[serde(default = "default_list_type_dto")] subnet_list_type: String,
    #[serde(default)] subnets: Vec<String>,
    #[serde(default)] subnets_text: String,
    #[serde(default = "default_true_bool")] no_resolve: bool,
}

fn default_list_type_dto() -> String { "text".to_owned() }

#[derive(Debug, Clone)]
pub struct MeowClient {
    address: SocketAddr,
    secret: String,
    timeout: Duration,
}

impl MeowClient {
    pub fn new(config: &AppConfig) -> Result<Self> {
        Ok(Self {
            address: config.general.external_controller.parse()
                .map_err(|_| Error::Message("external controller must be a numeric socket address".to_owned()))?,
            secret: config.general.secret.clone(),
            timeout: Duration::from_secs(5),
        })
    }

    pub(crate) fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(200));
        self
    }

    pub(crate) fn from_parts(address: &str, secret: String, timeout: Duration) -> Result<Self> {
        Ok(Self {
            address: address.parse().map_err(|_| Error::Message("Meow controller address must be a numeric socket address".to_owned()))?,
            secret,
            timeout: timeout.max(Duration::from_millis(200)),
        })
    }

    pub fn get(&self, path: &str) -> Result<(u16, Value)> { self.request("GET", path, None) }

    pub fn patch(&self, path: &str, body: &Value) -> Result<(u16, Value)> {
        self.request("PATCH", path, Some(&serde_json::to_vec(body)?))
    }

    pub fn put(&self, path: &str, body: &Value) -> Result<(u16, Value)> {
        self.request("PUT", path, Some(&serde_json::to_vec(body)?))
    }

    fn request(&self, method: &str, path: &str, body: Option<&[u8]>) -> Result<(u16, Value)> {
        if !path.starts_with('/') || path.contains("\r\n") {
            return Err(Error::Message("invalid Meow API path".to_owned()));
        }
        let mut stream = TcpStream::connect_timeout(&self.address, self.timeout)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        let body = body.unwrap_or_default();
        let auth = if self.secret.is_empty() { String::new() } else { format!("Authorization: Bearer {}\r\n", self.secret) };
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.address, body.len()
        );
        stream.write_all(request.as_bytes())?;
        stream.write_all(body)?;
        let mut response = Vec::new();
        stream.take(MAX_HTTP_RESPONSE + 65536).read_to_end(&mut response)?;
        let header_end = response.windows(4).position(|part| part == b"\r\n\r\n")
            .ok_or_else(|| Error::Message("incomplete HTTP response from Meow".to_owned()))?;
        let headers = String::from_utf8_lossy(&response[..header_end]);
        let status = headers.lines().next().and_then(|line| line.split_whitespace().nth(1))
            .and_then(|value| value.parse::<u16>().ok())
            .ok_or_else(|| Error::Message("invalid HTTP status from Meow".to_owned()))?;
        let mut raw_body = response[header_end + 4..].to_vec();
        if headers.to_ascii_lowercase().contains("transfer-encoding: chunked") {
            raw_body = decode_chunked(&raw_body)?;
        }
        if raw_body.is_empty() { return Ok((status, json!({}))); }
        Ok((status, serde_json::from_slice(&raw_body)?))
    }

    fn get_success(&self, path: &str) -> Result<Value> {
        let (status, body) = self.get(path)?;
        if !(200..300).contains(&status) {
            return Err(Error::Message(format!("Meow API {path} returned HTTP {status}: {}", api_message(&body))));
        }
        Ok(body)
    }

    fn put_success(&self, path: &str, body: &Value) -> Result<()> {
        let (status, response) = self.put(path, body)?;
        if !(200..300).contains(&status) {
            return Err(Error::Message(format!("Meow API selection returned HTTP {status}: {}", api_message(&response))));
        }
        Ok(())
    }

    fn version(&self) -> Result<String> {
        let value = self.get_success("/version")?;
        value.get("version").and_then(Value::as_str).map(str::to_owned)
            .ok_or_else(|| Error::Message("Meow /version response has no version".to_owned()))
    }

    fn delay(&self, group: bool, name: &str, test_url: &str) -> Result<u64> {
        let prefix = if group { "/group/" } else { "/proxies/" };
        let path = format!("{prefix}{}/delay?url={}&timeout=5000", encode_segment(name), encode_segment(test_url));
        let value = self.get_success(&path)?;
        value.get("delay").and_then(Value::as_u64)
            .ok_or_else(|| Error::Message(format!("Meow delay test failed: {}", api_message(&value))))
    }
}

fn decode_chunked(input: &[u8]) -> Result<Vec<u8>> {
    let mut cursor = 0;
    let mut output = Vec::new();
    loop {
        let line_end = input[cursor..].windows(2).position(|part| part == b"\r\n")
            .map(|offset| cursor + offset).ok_or_else(|| Error::Message("invalid chunked HTTP response".to_owned()))?;
        let size_text = std::str::from_utf8(&input[cursor..line_end]).map_err(|_| Error::Message("invalid chunk size".to_owned()))?;
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| Error::Message("invalid chunk size".to_owned()))?;
        cursor = line_end + 2;
        if size == 0 { return Ok(output); }
        if cursor + size + 2 > input.len() { return Err(Error::Message("truncated HTTP chunk".to_owned())); }
        output.extend_from_slice(&input[cursor..cursor + size]);
        cursor += size + 2;
    }
}

fn api_message(value: &Value) -> String {
    value.get("message").and_then(Value::as_str).unwrap_or("request failed").chars().take(200).collect()
}

pub fn encode_segment(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(*byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RpcMeta {
    sequence: u64,
    draft: Option<AppConfig>,
    staged: Option<AppConfig>,
    applying: bool,
    apply_started: u64,
    diagnostics: Vec<Value>,
    events: Vec<Value>,
}

#[derive(Debug, Serialize, Deserialize)]
struct TrafficSample {
    unix_millis: u64,
    download: u64,
    upload: u64,
    #[serde(default)]
    source_iface: String,
    history: Vec<Value>,
    #[serde(default)]
    rate_download: u64,
    #[serde(default)]
    rate_upload: u64,
    #[serde(default)]
    connections: u64,
}

pub struct RpcServer {
    settings: ServiceSettings,
    uci_path: PathBuf,
    store: Store,
}

impl RpcServer {
    pub fn new(settings: ServiceSettings, uci_path: PathBuf) -> Result<Self> {
        let store = Store::new(
            &settings.state_dir,
            &settings.config_path,
            Path::new(&settings.working_dir).join("candidates"),
        )?;
        Ok(Self { settings, uci_path, store })
    }

    pub fn dispatch(&mut self, method: &str, params: &Value) -> std::result::Result<Value, RpcError> {
        if method == "snapshot" {
            return self.snapshot_value().map_err(Into::into);
        }
        if method == "traffic" {
            let dns = self.base_config().map_err(RpcError::from)?.dns;
            let server = dns_ping_server_ip(&dns);
            let ping = measure_dns_ping_ms(&server, &self.settings.working_dir);
            return Ok(json!({ "traffic": self.traffic(None), "router": { "dnsServer": server, "dnsPingMs": ping } }));
        }
        let _lock = OperationLock::acquire(&Path::new(&self.settings.working_dir).join("rpc-operation.lock"))?;
        // Holding non-blocking flock proves no other RPC process is alive: a leftover
        // `applying: true` flag came from an interrupted process and must self-heal.
        if self.meta().map_err(RpcError::from)?.applying {
            let mut meta = self.meta().map_err(RpcError::from)?;
            meta.applying = false;
            self.save_meta(&meta).map_err(RpcError::from)?;
        }
        self.dispatch_locked(method, params)
    }

    fn dispatch_locked(&mut self, method: &str, params: &Value) -> std::result::Result<Value, RpcError> {
        match method {
            "service" => self.service(params),
            "set_service_flags" => self.set_service_flags(params),
            "select_proxy" => self.select_proxy(params),
            "test_proxy" => self.test_proxy(params),
            "test_group" => self.test_group(params),
            "update_settings" => self.update_settings(params),
            "update_dns" => self.update_dns(params),
            "save_rule" => self.save_rule(params),
            "delete_rule" => self.delete_rule(params),
            "move_rule" => self.move_rule(params),
            "save_user_list" => self.save_user_list(params),
            "delete_user_list" => self.delete_user_list(params),
            "move_user_list" => self.move_user_list(params),
            "save" => self.save(),
            "apply" => self.apply(),
            "revert" => self.revert(),
            "validate" => self.validate_candidate(),
            "diagnostics" => self.diagnostics(),
            "import_proxy" => self.import_proxy(params),
            "delete_proxy" => self.delete_proxy(params),
            "import_amneziawg" => self.import_amneziawg(params),
            "delete_amneziawg" => self.delete_amneziawg(params),
            "save_subscription" => self.save_subscription(params),
            "delete_subscription" => self.delete_subscription(params),
            "check_updates" => self.check_updates(params),
            "update_meow" => self.update_meow_rpc(params),
            "update_purrwall" => self.update_purrwall_rpc(),
            "update_adblock" => self.update_adblock(params),
            "set_doh" => self.set_doh(params),
            "amnezia_premium_login" => self.amnezia_premium_login(params),
            "amnezia_premium_catalog" => self.amnezia_premium_catalog(params),
            "amnezia_premium_import" => self.amnezia_premium_import(params),
            "amnezia_premium_revoke" => self.amnezia_premium_revoke(params),
            "amnezia_premium_switch" => self.amnezia_premium_switch(params),
            "amnezia_premium_clear" => self.amnezia_premium_clear(params),
            "dns_probe" => self.dns_probe(params),
            "adblock_refresh" => self.adblock_refresh(params),
            "adblock_check" => self.adblock_check(params),
            _ => Err(RpcError::new("METHOD_NOT_FOUND", format!("unknown PurrWall RPC method '{method}'"))),
        }
    }

    fn result(&mut self, message: impl Into<String>, severity: &str) -> std::result::Result<Value, RpcError> {
        let message = message.into();
        self.event(&message, severity)?;
        self.touch_sequence()?;
        let snapshot = self.snapshot_value()?;
        Ok(json!({ "message": message, "snapshot": snapshot }))
    }

    fn update_engine(&self) -> std::result::Result<UpdateEngine, RpcError> {
        let paths = UpdatePaths::from_service(&self.settings);
        let override_config = self.meta().ok().and_then(|meta| self.candidate_config(&meta).ok());
        let mut engine = UpdateEngine::new(self.settings.clone(), paths);
        if let Some(config) = override_config {
            engine = engine.with_config_override(config);
        }
        Ok(engine)
    }

    fn check_updates(&mut self, _params: &Value) -> std::result::Result<Value, RpcError> {
        let view = self.update_engine()?.check_updates();
        Ok(json!({ "message": "Проверка обновлений завершена (установка выполняется только вручную)", "updates": view, "snapshot": self.snapshot_value().map_err(RpcError::from)? }))
    }

    fn spawn_update_worker(&mut self, kind: &str, profile: Option<String>, tag: Option<String>) -> std::result::Result<Value, RpcError> {
        let working_dir = PathBuf::from(&self.settings.working_dir);
        if let Some(existing) = crate::updates::read_update_job(&working_dir) {
            if existing.running {
                if now_unix() < existing.updated_epoch.saturating_add(600) {
                    return self.result("Обновление уже выполняется — следите за шкалой прогресса", "info");
                }
            }
        }
        crate::updates::write_update_job(&working_dir, &crate::updates::UpdateJobState {
            kind: kind.to_owned(), running: true, done: false, percent: 1,
            stage: "Запуск фонового обновления…".to_owned(),
            bytes_done: 0, bytes_total: 0, error: None, updated_epoch: now_unix(),
        }).map_err(RpcError::from)?;

        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/bin/purrwall"));
        let mut cmd = Command::new(exe);
        cmd.arg("update-worker").arg(kind);
        if let Some(p) = profile.as_deref().filter(|s| !s.trim().is_empty()) {
            cmd.env("PURRWALL_KERNEL_PROFILE", p.trim());
        }
        if let Some(t) = tag.as_deref().filter(|s| !s.trim().is_empty()) {
            cmd.env("PURRWALL_KERNEL_TAG", t.trim());
        }
        cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        cmd.spawn()
            .map_err(|e| RpcError::new("UPDATE_SPAWN_FAILED", format!("не удалось запустить фоновый процесс обновления: {e}")))?;

        let msg = match (kind, profile.as_deref()) {
            ("meow", Some(p)) => format!("Смена сборки ядра Meow ({p}) запущена — следите за шкалой прогресса"),
            _ => format!("Обновление {} запущено — ход установки отображается на шкале прогресса", if kind == "meow" { "Meow" } else { "PurrWall" }),
        };
        self.result(msg, "info")
    }

    fn update_meow_rpc(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let profile = params.get("profile").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned);
        if let Some(p) = profile.as_deref() {
            if !crate::updates::is_valid_kernel_profile(p) {
                return Err(RpcError::new("INVALID_PARAMS", format!("неизвестный профиль ядра: {p}")));
            }
        }
        let tag = params.get("tag").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned);
        if let Some(t) = tag.as_deref() {
            if t.len() > 64 || !t.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) {
                return Err(RpcError::new("INVALID_PARAMS", "некорректный тег версии ядра"));
            }
        }
        self.spawn_update_worker("meow", profile, tag)
    }

    fn update_purrwall_rpc(&mut self) -> std::result::Result<Value, RpcError> {
        self.spawn_update_worker("purrwall", None, None)
    }

    fn base_config(&self) -> Result<AppConfig> {
        let mut config = if let Some(config) = self.store.active_config()? {
            config
        } else {
            let bytes = fs::read(&self.settings.config_path)?;
            serde_json::from_slice(&bytes)?
        };
        materialize_user_lists(&mut config)?;
        Ok(config)
    }

    fn candidate_config(&self, meta: &RpcMeta) -> Result<AppConfig> {
        let mut config = if let Some(draft) = &meta.draft {
            draft.clone()
        } else if let Some(staged) = &meta.staged {
            staged.clone()
        } else {
            return self.base_config();
        };
        materialize_user_lists(&mut config)?;
        Ok(config)
    }

    fn meta_path(&self) -> PathBuf { Path::new(&self.settings.working_dir).join("rpc-meta.json") }

    fn meta(&self) -> Result<RpcMeta> {
        match fs::read(self.meta_path()) {
            Ok(bytes) => {
                let mut meta: RpcMeta = serde_json::from_slice(&bytes)?;
                if meta.applying && now_unix().saturating_sub(meta.apply_started) > 300 { meta.applying = false; }
                Ok(meta)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(RpcMeta { sequence: self.store.revision()?, ..RpcMeta::default() })
            }
            Err(error) => Err(error.into()),
        }
    }

    fn save_meta(&self, meta: &RpcMeta) -> Result<()> {
        write_json_atomic(&self.meta_path(), meta)
    }

    fn touch_sequence(&self) -> Result<RpcMeta> {
        let mut meta = self.meta()?;
        let floor = self.store.revision()?;
        meta.sequence = meta.sequence.max(floor).saturating_add(1);
        self.save_meta(&meta)?;
        Ok(meta)
    }

    fn event(&self, message: &str, severity: &str) -> Result<()> {
        let mut meta = self.meta()?;
        meta.events.insert(0, json!({
            "id": format!("ev-{}-{}", now_unix(), meta.events.len()),
            "time": iso_now(),
            "severity": severity,
            "message": message,
        }));
        meta.events.truncate(50);
        self.save_meta(&meta)
    }

    fn safe_error(&self, config: &AppConfig, error: &Error) -> RpcError {
        RpcError::new("OPERATION_FAILED", redact_safe(&error.to_string(), &sensitive_values(config)))
    }
}

impl RpcServer {
    fn service(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let action = string_param(params, "action")?;
        if !matches!(action, "start" | "stop" | "restart" | "enable_autostart" | "disable_autostart") {
            return Err(RpcError::new("INVALID_PARAMS", "service action must be start, stop, restart, enable_autostart or disable_autostart"));
        }
        if action == "enable_autostart" || action == "disable_autostart" {
            let enabled = action == "enable_autostart";
            self.set_uci_enabled(enabled)?;
            self.settings.enabled = enabled;
            return self.result(if enabled { "Автозапуск при загрузке включён" } else { "Автозапуск при загрузке выключен" }, "info");
        }

        let config = self.base_config()?;
        if action == "stop" {
            let mut runtime = ProcdMeowRuntime::for_service(&self.settings).map_err(RpcError::from)?;
            self.store.stop(&mut runtime).map_err(|error| self.safe_error(&config, &error))?;
            let mut gw = crate::SystemGateway::new(&self.settings);
            let _ = gw.disable();
            return self.result("VPN остановлен — остальной интернет работает напрямую", "warning");
        }

        let mut runtime = ProcdMeowRuntime::new(&self.settings, &config)
            .map_err(|error| self.safe_error(&config, &error))?;
        self.store.start(&mut runtime).map_err(|error| self.safe_error(&config, &error))?;
        self.sync_vpn_gate(&config);
        self.result(if action == "start" { "Служба запущена и готова" } else { "Служба перезапущена и готова" }, "success")
    }

    /// Gate position for list rules routed to VPN, tied to Kill Switch:
    /// Kill Switch ON (default): when VPN off -> REJECT listed sites only, rest internet stays direct.
    /// Kill Switch OFF: when VPN off -> DIRECT (fail-open: traffic flows directly on VPN failure).
    fn vpn_gate_target(&self, config: &AppConfig) -> &'static str {
        if self.settings.vpn_enabled {
            "VPN"
        } else if config.transparent_proxy.kill_switch {
            "REJECT"
        } else {
            "DIRECT"
        }
    }

    fn sync_vpn_gate(&self, config: &AppConfig) {
        let Ok(client) = MeowClient::new(config) else { return };
        let gate = self.vpn_gate_target(config);
        let _ = client.put_success("/proxies/VPN-ROUTE", &json!({ "name": gate }));
        let full_mode = config.rules.iter().find(|r| r.kind == RuleKind::Match).map(|r| r.target.as_str()) == Some("VPN");
        if full_mode {
            if !self.settings.vpn_enabled {
                let _ = client.put_success("/proxies/VPN", &json!({ "name": "DIRECT" }));
            } else if let Some(vpn_group) = config.proxy_groups.iter().find(|g| g.name == "VPN") {
                if let Ok(val) = client.get_success("/proxies/VPN") {
                    if val.get("now").and_then(Value::as_str) == Some("DIRECT") {
                        if let Some(first) = vpn_group.proxies.iter().find(|m| m.as_str() != "DIRECT") {
                            let _ = client.put_success("/proxies/VPN", &json!({ "name": first }));
                        }
                    }
                }
            }
        }
    }

    fn set_service_flags(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        if let Some(v) = params.get("vpnEnabled").and_then(Value::as_bool) { self.settings.vpn_enabled = v; }
        if let Some(v) = params.get("autoReconnect").and_then(Value::as_bool) { self.settings.auto_reconnect = v; }
        write_atomic(&self.uci_path, self.settings.render()?.as_bytes()).map_err(RpcError::from)?;
        if params.get("autoReconnect").and_then(Value::as_bool).is_some() && Path::new("/etc/init.d/purrwall-watchdog").exists() {
            let _ = Command::new("/etc/init.d/purrwall-watchdog").arg("enable").output();
            let _ = Command::new("/etc/init.d/purrwall-watchdog").arg("restart").output();
        }
        let config = self.base_config().map_err(RpcError::from)?;
        if params.get("vpnEnabled").is_some() {
            self.sync_vpn_gate(&config);
        }
        let msg = if let Some(v) = params.get("vpnEnabled").and_then(Value::as_bool) {
            if v { "VPN включён" } else if config.transparent_proxy.kill_switch { "VPN выключен — сайты из списков заблокированы, остальной интернет работает" } else { "VPN выключен — трафик идёт напрямую" }
        } else {
            "Автопереподключение интернета обновлено"
        };
        self.result(msg, "success")
    }

    fn set_uci_enabled(&mut self, enabled: bool) -> Result<()> {
        let mut next = self.settings.clone();
        next.enabled = enabled;
        write_atomic(&self.uci_path, next.render()?.as_bytes())?;
        let output = Command::new("/etc/init.d/purrwall")
            .arg(if enabled { "enable" } else { "disable" })
            .output()?;
        if !output.status.success() {
            return Err(Error::Message(format!("failed to {} service autostart", if enabled { "enable" } else { "disable" })));
        }
        Ok(())
    }

    fn select_proxy(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let group = string_param(params, "group")?;
        let proxy = string_param(params, "proxy")?;
        let config = self.base_config()?;
        let configured = config.proxy_groups.iter().find(|candidate| candidate.name == group);
        let client = MeowClient::new(&config).map_err(RpcError::from)?;
        let api = client.get_success("/proxies").map_err(|error| self.safe_error(&config, &error))?;
        let group_api = api.get("proxies").and_then(|value| value.get(group));
        let is_select = configured.map(|group| group.kind == GroupType::Select).unwrap_or(false)
            || group_api.and_then(|value| value.get("type")).and_then(Value::as_str) == Some("Selector");
        if !is_select {
            return Err(RpcError::new("UNSUPPORTED_GROUP", "manual selection is allowed only for select groups"));
        }
        let allowed = configured.is_some_and(|group| group.proxies.iter().any(|name| name == proxy))
            || group_api.and_then(|value| value.get("all")).and_then(Value::as_array)
                .is_some_and(|names| names.iter().any(|name| name.as_str() == Some(proxy)));
        if !allowed {
            return Err(RpcError::new("PROXY_NOT_FOUND", "the selected proxy is not a member of this group"));
        }
        client.put_success(&format!("/proxies/{}", encode_segment(group)), &json!({ "name": proxy }))
            .map_err(|error| self.safe_error(&config, &error))?;
        self.result(format!("Для {group} выбран {proxy}"), "success")
    }

    fn test_proxy(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let proxy = string_param(params, "proxy")?;
        let config = self.base_config()?;
        // AmneziaWG tunnels live in system interfaces outside Meow's core. Measure
        // them with the same ICMP ping through the interface that the row uses,
        // so the toast and the row latency always show one and the same number.
        if let Some(profile) = config.amneziawg.iter().find(|p| p.name == proxy) {
            let samples = vec![(profile.name.clone(), profile.interface_name())];
            let measured = refresh_awg_ping_cache(&self.settings.working_dir, samples, "1.1.1.1");
            return match measured.get(proxy).and_then(|s| s.0) {
                Some(ms) => self.result(format!("{proxy}: {ms} мс (ICMP через туннель)"), "success"),
                None => {
                    let message = format!("{proxy}: нет ответа на ping через интерфейс туннеля");
                    self.event(&message, "warning")?;
                    self.touch_sequence()?;
                    let snapshot = self.snapshot_value()?;
                    Ok(json!({ "message": message, "snapshot": snapshot }))
                }
            };
        }
        if proxy == "DIRECT" || proxy == "REJECT" {
            return self.result(format!("{proxy}: служебный маршрут, туннель не используется"), "info");
        }
        let client = MeowClient::new(&config).map_err(RpcError::from)?;
        let test_url = config.proxy_groups.iter().find(|group| group.proxies.iter().any(|name| name == proxy))
            .and_then(|group| group.url.as_deref()).unwrap_or("http://www.gstatic.com/generate_204");
        let delay = client.delay(false, proxy, test_url)
            .map_err(|error| self.safe_error(&config, &error))?;
        record_meow_delays(&self.settings.working_dir, &BTreeMap::from([(proxy.to_owned(), delay)]));
        self.result(format!("{proxy}: {delay} мс"), "success")
    }

    fn test_group(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let group = string_param(params, "group")?;
        // Hard budget well below the rpcd 30s ceiling. Worker polling gets at
        // most 7s, snapshot serialization another <=4.5s -> strictly <12s.
        self.test_group_with_budget(&group, Duration::from_secs(11))
    }

    fn test_group_with_budget(&mut self, group: &str, budget: Duration) -> std::result::Result<Value, RpcError> {
        use std::collections::VecDeque;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let config = self.base_config()?;
        let test_url = config.proxy_groups.iter().find(|candidate| candidate.name == group)
            .and_then(|group| group.url.as_deref()).unwrap_or("http://www.gstatic.com/generate_204").to_owned();
        let mut members: Vec<String> = config.proxy_groups.iter().find(|g| g.name == group)
            .map(|g| g.proxies.clone()).unwrap_or_default();
        if group == "VPN" {
            for profile in &config.amneziawg {
                if !members.contains(&profile.name) { members.push(profile.name.clone()); }
            }
        }
        let start = Instant::now();
        let worker_budget = budget.mul_f32(0.62).min(Duration::from_secs(7));
        let worker_deadline = start + worker_budget;
        let checked = Arc::new(AtomicUsize::new(0));
        let alive = Arc::new(AtomicUsize::new(0));
        let worker_client = MeowClient::new(&config).map_err(RpcError::from)?;

        // AmneziaWG tunnels live in system interfaces outside Meow's core, so their
        // real latency is measured by pinging through the tunnel interface directly.
        let awg_ifaces: BTreeMap<String, String> = config.amneziawg.iter()
            .filter(|p| members.iter().any(|m| m == &p.name))
            .map(|p| (p.name.clone(), p.interface_name()))
            .collect();
        let meow_members: Vec<String> = members.iter()
            .filter(|m| !awg_ifaces.contains_key(*m) && m.as_str() != "DIRECT" && m.as_str() != "REJECT")
            .cloned().collect();
        let total = meow_members.len() + awg_ifaces.len();
        let measured_meow: Arc<std::sync::Mutex<BTreeMap<String, u64>>> = Arc::new(std::sync::Mutex::new(BTreeMap::new()));

        if !meow_members.is_empty() {
            let queue = Arc::new(std::sync::Mutex::new(VecDeque::from(meow_members.clone())));
            let workers_done = Arc::new(AtomicUsize::new(0));
            let thread_count = 16.min(meow_members.len()).max(1);
            for _ in 0..thread_count {
                let queue = Arc::clone(&queue);
                let checked = Arc::clone(&checked);
                let alive = Arc::clone(&alive);
                let workers_done = Arc::clone(&workers_done);
                let base_client = worker_client.clone();
                let test_url = test_url.clone();
                let measured_meow = Arc::clone(&measured_meow);
                // Detached threads own their socket timeouts; main thread never
                // blocks past worker_deadline waiting to join them.
                std::thread::spawn(move || {
                    loop {
                        if Instant::now() >= worker_deadline { break; }
                        let name = match queue.lock() {
                            Ok(mut q) => q.pop_front(),
                            Err(_) => break,
                        };
                        let Some(name) = name else { break };
                        let remaining = worker_deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() { break; }
                        let client = base_client.clone().with_timeout(remaining.min(Duration::from_secs(3)));
                        let path = format!("/proxies/{}/delay?url={}&timeout=3000", encode_segment(&name), encode_segment(&test_url));
                        let delay = client.get_success(&path).ok()
                            .and_then(|v| v.get("delay").and_then(Value::as_u64)).filter(|d| *d > 0);
                        if let Some(ms) = delay {
                            alive.fetch_add(1, Ordering::Relaxed);
                            if let Ok(mut map) = measured_meow.lock() { map.insert(name.clone(), ms); }
                        }
                        checked.fetch_add(1, Ordering::Relaxed);
                    }
                    workers_done.fetch_add(1, Ordering::Relaxed);
                });
            }
            while workers_done.load(Ordering::Relaxed) < thread_count && Instant::now() < worker_deadline {
                std::thread::sleep(Duration::from_millis(40));
            }
        } else if total == 0 && members.is_empty() {
            // Fallback when membership comes from remote providers unknown locally.
            let (tx, rx) = std::sync::mpsc::channel();
            let path = format!("/group/{}/delay?url={}&timeout=3000", encode_segment(group), encode_segment(&test_url));
            std::thread::spawn(move || {
                let res = worker_client.with_timeout(worker_budget.min(Duration::from_secs(3))).get_success(&path);
                let _ = tx.send(res);
            });
            let remaining = worker_deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(200));
            if let Ok(Ok(values)) = rx.recv_timeout(remaining) {
                let mut collected = BTreeMap::new();
                if let Some(obj) = values.as_object() {
                    for (k, v) in obj {
                        if let Some(ms) = v.as_u64().or_else(|| v.get("delay").and_then(Value::as_u64)).filter(|d| *d > 0) {
                            collected.insert(k.clone(), ms);
                        }
                    }
                }
                let count = values.as_object().map(|map| map.len()).unwrap_or(0);
                record_meow_delays(&self.settings.working_dir, &collected);
                checked.store(count, Ordering::Relaxed);
                alive.store(collected.len(), Ordering::Relaxed);
            }
        }
        if let Ok(map) = measured_meow.lock() {
            record_meow_delays(&self.settings.working_dir, &map);
        }

        if !awg_ifaces.is_empty() {
            let dns_ip = "1.1.1.1".to_owned();
            let samples: Vec<(String, String)> = awg_ifaces.into_iter().collect();
            let measured = refresh_awg_ping_cache(&self.settings.working_dir, samples, &dns_ip);
            for (_, (_, ok)) in measured {
                checked.fetch_add(1, Ordering::Relaxed);
                if ok { alive.fetch_add(1, Ordering::Relaxed); }
            }
        }

        let done_count = checked.load(Ordering::Relaxed);
        let alive_count = alive.load(Ordering::Relaxed);
        let message = if total > 0 && done_count < total {
            format!("Проверка группы {group}: отвечают {alive_count} из {done_count} (ранний возврат по таймауту, всего узлов {total})")
        } else {
            format!("Проверка группы {group}: отвечают {alive_count} из {done_count} узлов")
        };
        self.event(&message, "success").map_err(RpcError::from)?;
        self.touch_sequence().map_err(RpcError::from)?;
        // Keep snapshot API probes short so total RPC time stays strictly <12s.
        let snapshot = self.snapshot_value_with_timeout(Duration::from_millis(1400))?;
        Ok(json!({ "message": message, "snapshot": snapshot }))
    }

    fn update_settings(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let input: PurrwallSettingsDto = serde_json::from_value(params.get("settings").cloned().ok_or_else(|| RpcError::new("INVALID_PARAMS", "settings is required"))?)
            .map_err(|error| RpcError::new("INVALID_PARAMS", format!("invalid settings DTO: {error}")))?;
        if !matches!(input.tcp_mode.as_str(), "redirect" | "tproxy") {
            return Err(RpcError::new("INVALID_PARAMS", "tcpMode must be redirect or tproxy"));
        }
        if !matches!(input.log_level.as_str(), "error" | "warn" | "info" | "debug" | "trace") {
            return Err(RpcError::new("INVALID_PARAMS", "unsupported logLevel"));
        }
        self.mutate_config("Настройки сохранены в черновике", |mut config| {
            config.general.allow_lan = input.allow_lan;
            config.general.bind_address = if input.allow_lan { "0.0.0.0" } else { "127.0.0.1" }.to_owned();
            config.general.ipv6 = input.ipv6;
            config.general.mixed_port = Some(input.mixed_port);
            let controller = config.general.external_controller.parse::<SocketAddr>()
                .map_err(|_| Error::Message("invalid external controller".to_owned()))?;
            config.general.external_controller = SocketAddr::new(controller.ip(), input.api_port).to_string();
            config.general.routing_mark = input.routing_mark;
            config.general.log_level = serde_json::from_value(Value::String(input.log_level.clone()))?;
            config.transparent_proxy.enabled = input.transparent_proxy;
            config.transparent_proxy.transparent = input.tcp_mode == "tproxy";
            config.transparent_proxy.udp = input.udp;
            config.transparent_proxy.dns_hijack = input.dns_hijack;
            config.transparent_proxy.kill_switch = input.kill_switch;
            config.general.fix_mtu = input.fix_mtu;
            config.general.mtu = input.mtu;
            config.network_compat.dns_tunnel_isolation = input.dns_tunnel_isolation;
            if input.dns_tunnel_isolation {
                config.dns.enabled = true;
            }
            config.network_compat.block_lan_doh = input.block_lan_doh;
            config.network_compat.utls_fingerprint = input.utls_fingerprint;
            config.network_compat.utls_profile = input.utls_profile;
            config.network_compat.tls_fragment = input.tls_fragment;
            config.network_compat.block_quic = input.block_quic;
            config.general.block_ipv6_leak = input.block_ipv6_leak;
            config.updates.auto_check = input.auto_check_updates;
            if let Some(v) = input.auto_update_meow {
                config.updates.auto_update_meow = v;
            }
            if let Some(v) = input.auto_update_purrwall {
                config.updates.auto_update_purrwall = v;
            }
            config.updates.purrwall_repo = if input.purrwall_repo.trim().is_empty() { crate::updates::DEFAULT_PURRWALL_REPO.to_owned() } else { input.purrwall_repo.trim().to_owned() };
            config.updates.meow_repo = if input.meow_repo.trim().is_empty() {
                crate::updates::DEFAULT_MEOW_REPO.to_owned()
            } else {
                input.meow_repo.trim().to_owned()
            };
            // Keep DNS family consistent with the explicit IPv6 toggle and listener form.
            if input.ipv6 && input.dns_hijack && config.dns.listen.parse::<SocketAddr>().ok().is_some_and(|address| address.is_ipv4()) {
                let port = config.dns.listen.parse::<SocketAddr>().map_err(|_| Error::Message("invalid DNS listen address".to_owned()))?.port();
                config.dns.listen = format!("[::]:{port}");
            } else if !input.ipv6 && config.dns.listen.parse::<SocketAddr>().ok().is_some_and(|address| address.is_ipv6()) {
                let port = config.dns.listen.parse::<SocketAddr>().map_err(|_| Error::Message("invalid DNS listen address".to_owned()))?.port();
                config.dns.listen = format!("0.0.0.0:{port}");
            }
            Ok(config)
        })
    }

    fn dns_probe(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let servers: Vec<String> = match params.get("servers").and_then(Value::as_array) {
            Some(arr) => {
                if arr.len() > crate::dns_priority::MAX_DNS_SERVERS {
                    return Err(RpcError::new("INVALID_PARAMS", "Можно проверить не более 16 DNS-серверов за один раз"));
                }
                arr.iter().filter_map(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect()
            }
            None => self.candidate_config(&self.meta().map_err(RpcError::from)?).map_err(RpcError::from)?.dns.nameserver,
        };
        for s in &servers {
            crate::dns_priority::validate_server_entry(s).map_err(|e| RpcError::new("INVALID_PARAMS", e))?;
        }
        if servers.is_empty() {
            return Err(RpcError::new("INVALID_PARAMS", "Добавьте хотя бы один DNS-сервер для проверки пинга"));
        }
        let results = crate::dns_priority::probe_many_parallel(&servers, 2_800);
        let ok_count = results.iter().filter(|r| r.get("ok").and_then(Value::as_bool).unwrap_or(false)).count();
        Ok(json!({ "message": format!("Проверка DNS: отвечают {ok_count} из {}", servers.len()), "dnsProbe": results }))
    }

    fn update_dns(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let input: DnsSettingsDto = serde_json::from_value(params.get("dns").cloned().ok_or_else(|| RpcError::new("INVALID_PARAMS", "dns is required"))?)
            .map_err(|error| RpcError::new("INVALID_PARAMS", format!("invalid dns DTO: {error}")))?;
        if !matches!(input.mode.as_str(), "fake-ip" | "redir-host") {
            return Err(RpcError::new("INVALID_PARAMS", "dns mode must be fake-ip or redir-host"));
        }
        let current = self.meta()?;
        let mut config = self.candidate_config(&current)?;
        config.dns = DnsConfig {
            enabled: input.enabled,
            listen: input.listen,
            enhanced_mode: if input.mode == "fake-ip" { DnsMode::FakeIp } else { DnsMode::RedirHost },
            fake_ip_range: input.fake_ip_range,
            nameserver: crate::dns_priority::normalize_servers(&input.nameservers)
                .map_err(|e| RpcError::new("INVALID_DNS", e))?,
        };
        if input.enabled && config.dns.nameserver.is_empty() {
            return Err(RpcError::new("INVALID_DNS", "Добавьте хотя бы один DNS-сервер через кнопку «+ Добавить»"));
        }
        if config.dns.nameserver.is_empty() {
            config.dns.nameserver = vec!["1.1.1.1".to_owned(), "8.8.8.8".to_owned()];
        }
        validate(&config).map_err(|error| self.safe_error(&config, &error))?;
        let count = config.dns.nameserver.len();
        self.save_draft_and_result(&config, format!("Список DNS сохранён ({count} сервера, приоритет сверху вниз)"))
    }

    fn set_doh(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields, rename_all = "camelCase")]
        struct DohInput {
            #[serde(default)] enabled: Option<bool>,
            #[serde(default)] http_port: Option<u16>,
            #[serde(default)] https_port: Option<u16>,
            #[serde(default, alias = "server_url")] server_url: Option<String>,
            #[serde(default, alias = "client_ip")] client_ip: Option<String>,
        }
        // ubus (LuCI /ubus) injects `ubus_rpc_session` into params — strip it everywhere.
        let mut clean = params.clone();
        if let Some(map) = clean.as_object_mut() {
            map.remove("ubus_rpc_session");
            if let Some(doh_map) = map.get_mut("doh").and_then(Value::as_object_mut) {
                doh_map.remove("ubus_rpc_session");
            }
        }
        let raw = clean.get("doh").cloned().unwrap_or(clean);
        let input: DohInput = serde_json::from_value(raw).map_err(|e| RpcError::new("INVALID_PARAMS", format!("invalid doh input: {e}")))?;
        let mut base = self.base_config().map_err(RpcError::from)?;
        let prev = base.doh.clone();
        let cfg = purrwall_core::doh::DohConfig {
            enabled: input.enabled.unwrap_or(prev.enabled),
            http_port: input.http_port.unwrap_or(prev.http_port),
            https_port: input.https_port.unwrap_or(prev.https_port),
            server_url: input.server_url.unwrap_or(prev.server_url),
            client_ip: input.client_ip.unwrap_or(prev.client_ip).trim().to_owned(),
        };
        base.doh = cfg.clone();
        validate(&base).map_err(|e| self.safe_error(&base, &e))?;
        // Record in ConfigStore's active generation without restarting Meow (DoH is a separate server).
        self.store.confirm_running(&base).map_err(RpcError::from)?;
        crate::doh::sync_doh_service(&self.settings, &cfg).map_err(|e| RpcError::new("DOH_SERVICE_FAILED", e))?;
        let mut meta = self.meta().map_err(RpcError::from)?;
        if let Some(draft) = meta.draft.as_mut() {
            draft.doh = cfg.clone();
            self.save_meta(&meta).map_err(RpcError::from)?;
        }
        let msg = if cfg.enabled { format!("DNS over HTTPS включён: {}", cfg.effective_server_url(&crate::doh::lan_ip())) } else { "DNS over HTTPS выключен".to_owned() };
        self.result(msg, "success")
    }

    fn update_adblock(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let raw = params.get("adblock").cloned().unwrap_or_else(|| params.clone());
        let dto: AdblockInputDto = serde_json::from_value(raw)
            .map_err(|e| RpcError::new("INVALID_PARAMS", format!("invalid adblock DTO: {e}")))?;
        let allow = adblock_domains_field(&dto.allow_domains)?;
        let block = adblock_domains_field(&dto.block_domains)?;
        let norm = purrwall_core::adblock::AdblockConfig {
            enabled: dto.enabled, list: dto.list, extra_lists: dto.extra_lists,
            auto_update: dto.auto_update, allow_domains: allow, block_domains: block,
        }.normalized().map_err(|e| RpcError::new("INVALID_PARAMS", e))?;
        let meta = self.meta()?;
        let mut config = self.candidate_config(&meta)?;
        config.adblock = norm;
        validate(&config).map_err(|e| self.safe_error(&config, &e))?;
        self.save_draft_and_result(&config, if config.adblock.enabled {
            "Блокировка рекламы сохранена в черновике — нажмите «Сохранить и применить»"
        } else {
            "Настройки блокировки рекламы сохранены в черновике"
        })
    }

    fn adblock_refresh(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        // Never download or apply lists inside a synchronous ubus/rpcd call: the
        // external 30s timeout kills the plugin process. Run a detached worker.
        let force = params.get("force").and_then(Value::as_bool).unwrap_or(false);
        if params.get("adblock").is_some() {
            self.update_adblock(params)?;
        }
        let working_dir = PathBuf::from(&self.settings.working_dir);
        if let Some(existing) = crate::adblock::read_adblock_job(&working_dir) {
            if existing.running && now_unix() < existing.updated_epoch.saturating_add(900) {
                return self.result("Обновление списков блокировки уже выполняется — следите за шкалой прогресса", "info");
            }
        }
        crate::adblock::write_adblock_job(&working_dir, &crate::adblock::AdblockJobState {
            running: true, done: false, percent: 3,
            stage: "Запуск фоновой загрузки списков…".to_owned(),
            error: None, updated_epoch: now_unix(),
        });
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/bin/purrwall"));
        let spawn_res = Command::new(exe)
            .arg("adblock-worker").arg(if force { "1" } else { "0" })
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
            .spawn();
        if let Err(error) = spawn_res {
            crate::adblock::write_adblock_job(&working_dir, &crate::adblock::AdblockJobState {
                running: false, done: false, percent: 0,
                stage: "Не удалось запустить фоновый процесс".to_owned(),
                error: Some(error.to_string()), updated_epoch: now_unix(),
            });
            return Err(RpcError::new("ADBLOCK_SPAWN_FAILED", format!("не удалось запустить фоновый процесс: {error}")));
        }
        self.result("Фоновая загрузка и применение списков запущены — ход отображается на шкале прогресса", "info")
    }

    fn adblock_check(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let input = params.get("domain").and_then(Value::as_str).unwrap_or("");
        let meta = self.meta()?;
        let candidate = self.candidate_config(&meta)?;
        Ok(crate::adblock::check_domain(&self.settings, &candidate.adblock, input))
    }

    fn mutate_config(&mut self, message: &str, change: impl FnOnce(AppConfig) -> Result<AppConfig>) -> std::result::Result<Value, RpcError> {
        let meta = self.meta().map_err(RpcError::from)?;
        let config = self.candidate_config(&meta).map_err(RpcError::from)?;
        let safe_config = config.clone();
        let config = change(config).map_err(|error| self.safe_error(&safe_config, &error))?;
        validate(&config).map_err(|error| self.safe_error(&config, &error))?;
        self.save_draft_and_result(&config, message)
    }

    fn save_draft_and_result(&mut self, config: &AppConfig, message: impl Into<String>) -> std::result::Result<Value, RpcError> {
        let mut config = config.clone();
        materialize_user_lists(&mut config).map_err(|error| self.safe_error(&config, &error))?;
        validate(&config).map_err(|error| self.safe_error(&config, &error))?;
        let mut meta = self.meta().map_err(RpcError::from)?;
        meta.draft = Some(config);
        self.save_meta(&meta).map_err(RpcError::from)?;
        self.result(message, "info")
    }

    fn save_rule(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let dto: RuleDto = serde_json::from_value(params.get("rule").cloned().ok_or_else(|| RpcError::new("INVALID_PARAMS", "rule is required"))?)
            .map_err(|error| RpcError::new("INVALID_PARAMS", format!("invalid rule DTO: {error}")))?;
        let kind = match dto.kind.as_str() {
            "DOMAIN" => RuleKind::Domain,
            "DOMAIN-SUFFIX" => RuleKind::DomainSuffix,
            "DOMAIN-KEYWORD" => RuleKind::DomainKeyword,
            "IP-CIDR" => RuleKind::IpCidr,
            "DST-PORT" => RuleKind::DstPort,
            "RULE-SET" => RuleKind::RuleSet,
            "MATCH" => RuleKind::Match,
            _ => return Err(RpcError::new("INVALID_PARAMS", "unsupported rule type")),
        };
        let rule = Rule {
            kind,
            value: if kind == RuleKind::Match { None } else { Some(dto.value.trim().to_owned()) },
            target: dto.target,
            no_resolve: dto.no_resolve && kind == RuleKind::IpCidr,
            list_id: None,
        };
        let mut config = self.candidate_config(&self.meta().map_err(RpcError::from)?).map_err(RpcError::from)?;
        if let Some(index) = rule_index(&config.rules, &dto.id)? {
            if config.rules[index].list_id.is_some() {
                return Err(RpcError::new("USER_LIST_OWNED_RULE", "эта строка принадлежит списку; измените карточку списка в разделе «Списки маршрутизации»"));
            }
            if config.rules[index].kind == RuleKind::Match {
                // Final MATCH may change ONLY its target; position, kind and value stay fixed.
                config.rules[index].target = rule.target;
            } else {
                config.rules[index] = rule;
            }
        } else if !dto.id.is_empty() {
            return Err(RpcError::new("RULE_NOT_FOUND", "rule no longer exists"));
        } else {
            let final_rule = config.rules.pop().unwrap_or_else(|| Rule::catch_all("DIRECT"));
            config.rules.push(rule);
            config.rules.push(final_rule);
        }
        validate(&config).map_err(|error| self.safe_error(&config, &error))?;
        self.save_draft_and_result(&config, "Правило сохранено в черновике")
    }

    fn delete_rule(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let id = string_param(params, "id")?;
        let mut config = self.candidate_config(&self.meta().map_err(RpcError::from)?).map_err(RpcError::from)?;
        let index = rule_index(&config.rules, id)?.ok_or_else(|| RpcError::new("RULE_NOT_FOUND", "rule no longer exists"))?;
        if config.rules[index].list_id.is_some() {
            return Err(RpcError::new("USER_LIST_OWNED_RULE", "эта строка принадлежит списку; удалите или измените список целиком"));
        }
        if config.rules[index].kind == RuleKind::Match {
            return Err(RpcError::new("FINAL_RULE_REQUIRED", "финальное правило MATCH удалить нельзя"));
        }
        config.rules.remove(index);
        validate(&config).map_err(|error| self.safe_error(&config, &error))?;
        self.save_draft_and_result(&config, "Правило удалено из черновика")
    }

    fn move_rule(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let id = string_param(params, "id")?;
        let direction = string_param(params, "direction")?;
        let delta: isize = match direction { "up" => -1, "down" => 1, _ => return Err(RpcError::new("INVALID_PARAMS", "direction must be up or down")) };
        let mut config = self.candidate_config(&self.meta().map_err(RpcError::from)?).map_err(RpcError::from)?;
        let index = rule_index(&config.rules, id)?.ok_or_else(|| RpcError::new("RULE_NOT_FOUND", "rule no longer exists"))?;
        let target = index as isize + delta;
        if target < 0 || target as usize >= config.rules.len() {
            return Err(RpcError::new("RULE_MOVE_INVALID", "rule cannot move outside the list"));
        }
        let target = target as usize;
        if config.rules[index].kind == RuleKind::Match || config.rules[target].kind == RuleKind::Match {
            return Err(RpcError::new("FINAL_RULE_REQUIRED", "финальное правило MATCH нельзя сдвигать"));
        }
        if config.rules[index].list_id.is_some() || config.rules[target].list_id.is_some() {
            return Err(RpcError::new("USER_LIST_OWNED_RULE", "порядок строк внутри списка фиксирован; порядок списков меняется стрелками в карточках списков"));
        }
        config.rules.swap(index, target);
        validate(&config).map_err(|error| self.safe_error(&config, &error))?;
        self.save_draft_and_result(&config, "Порядок правил изменён")
    }

    fn save_user_list(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let dto: UserListDto = serde_json::from_value(params.get("list").cloned().ok_or_else(|| RpcError::new("INVALID_PARAMS", "list is required"))?)
            .map_err(|error| RpcError::new("INVALID_PARAMS", format!("invalid user list DTO: {error}")))?;
        let meta = self.meta().map_err(RpcError::from)?;
        let mut config = self.candidate_config(&meta).map_err(RpcError::from)?;
        let id = if dto.id.trim().is_empty() {
            next_user_list_id(&config.user_lists)
        } else {
            dto.id.trim().to_owned()
        };
        let entry = UserList {
            id: id.clone(),
            name: dto.name.trim().to_owned(),
            enabled: dto.enabled,
            target: dto.target.trim().to_owned(),
            community_lists: dedup_trimmed(dto.community_lists),
            domain_list_type: if dto.domain_list_type.trim().is_empty() { default_list_type_dto() } else { dto.domain_list_type.trim().to_owned() },
            domains: dto.domains.into_iter().map(|row| row.trim().to_owned()).filter(|row| !row.is_empty()).collect(),
            domains_text: dto.domains_text,
            subnet_list_type: if dto.subnet_list_type.trim().is_empty() { default_list_type_dto() } else { dto.subnet_list_type.trim().to_owned() },
            subnets: dto.subnets.into_iter().map(|row| row.trim().to_owned()).filter(|row| !row.is_empty()).collect(),
            subnets_text: dto.subnets_text,
            no_resolve: dto.no_resolve,
        };
        if let Some(existing) = config.user_lists.iter_mut().find(|item| item.id == id) {
            *existing = entry;
        } else {
            config.user_lists.push(entry);
        }
        materialize_user_lists(&mut config).map_err(|error| self.safe_error(&config, &error))?;
        validate(&config).map_err(|error| self.safe_error(&config, &error))?;
        self.save_draft_and_result(&config, "Список маршрутизации сохранён в черновике")
    }

    fn delete_user_list(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let id = string_param(params, "id")?;
        let meta = self.meta().map_err(RpcError::from)?;
        let mut config = self.candidate_config(&meta).map_err(RpcError::from)?;
        let before = config.user_lists.len();
        config.user_lists.retain(|item| item.id != id);
        if config.user_lists.len() == before {
            return Err(RpcError::new("USER_LIST_NOT_FOUND", "список маршрутизации уже не существует"));
        }
        materialize_user_lists(&mut config).map_err(|error| self.safe_error(&config, &error))?;
        validate(&config).map_err(|error| self.safe_error(&config, &error))?;
        self.save_draft_and_result(&config, "Список удалён из черновика")
    }

    fn move_user_list(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let id = string_param(params, "id")?;
        let direction = string_param(params, "direction")?;
        let delta: isize = match direction {
            "up" => -1,
            "down" => 1,
            _ => return Err(RpcError::new("INVALID_PARAMS", "direction must be up or down")),
        };
        let meta = self.meta().map_err(RpcError::from)?;
        let mut config = self.candidate_config(&meta).map_err(RpcError::from)?;
        let index = config.user_lists.iter().position(|item| item.id == id)
            .ok_or_else(|| RpcError::new("USER_LIST_NOT_FOUND", "список маршрутизации не найден"))?;
        let target = index as isize + delta;
        if target < 0 || target as usize >= config.user_lists.len() {
            return Err(RpcError::new("USER_LIST_MOVE_INVALID", "список нельзя переместить за пределы очереди"));
        }
        config.user_lists.swap(index, target as usize);
        materialize_user_lists(&mut config).map_err(|error| self.safe_error(&config, &error))?;
        validate(&config).map_err(|error| self.safe_error(&config, &error))?;
        self.save_draft_and_result(&config, "Порядок списков изменён")
    }

    fn save(&mut self) -> std::result::Result<Value, RpcError> {
        let mut meta = self.meta().map_err(RpcError::from)?;
        if let Some(draft) = meta.draft.take() { meta.staged = Some(draft); }
        self.save_meta(&meta).map_err(RpcError::from)?;
        self.result("Конфигурация сохранена без перезапуска", "success")
    }

    fn revert(&mut self) -> std::result::Result<Value, RpcError> {
        let mut meta = self.meta().map_err(RpcError::from)?;
        let changed = meta.draft.take().is_some();
        self.save_meta(&meta).map_err(RpcError::from)?;
        self.result(if changed { "Несохранённый черновик отклонён" } else { "Изменений для отклонения нет" }, "info")
    }

    fn import_proxy(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let link = string_param(params, "link")?;
        if link.len() > 16 * 1024 { return Err(RpcError::new("INVALID_PARAMS", "share link is too long")); }
        let fallback = params.get("name").and_then(Value::as_str).filter(|value| !value.trim().is_empty());
        let mut proxy = parse_share_link(link, fallback).map_err(|error| self.safe_error(&self.base_config().unwrap_or_else(|_| AppConfig::example()), &error))?;
        let meta = self.meta().map_err(RpcError::from)?;
        let mut config = self.candidate_config(&meta).map_err(RpcError::from)?;
        let base_name = proxy.name().to_owned();
        let mut unique = base_name.clone();
        let mut suffix = 2;
        while config.proxies.iter().any(|existing| existing.name() == unique) {
            unique = format!("{base_name}-{suffix}");
            suffix += 1;
        }
        set_proxy_name(&mut proxy, &unique);
        let added_name = proxy.name().to_owned();
        config.proxies.push(proxy);
        if let Some(group) = config.proxy_groups.iter_mut().find(|group| group.kind == GroupType::Select) {
            if !group.proxies.iter().any(|name| name == &added_name) { group.proxies.push(added_name); }
        } else {
            config.proxy_groups.push(ProxyGroup { name: "Proxy".to_owned(), kind: GroupType::Select, proxies: vec![added_name, "DIRECT".to_owned()], use_providers: Vec::new(), url: None, interval: None, tolerance: None });
        }
        validate(&config).map_err(|error| self.safe_error(&config, &error))?;
        self.save_draft_and_result(&config, format!("Узел {unique} добавлен в черновик"))
    }

    fn import_amneziawg(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let content = params.get("content").and_then(Value::as_str)
            .ok_or_else(|| RpcError::new("INVALID_PARAMS", "content (AmneziaWG .conf text or vpn:// link) must be a string"))?;
        if content.trim().is_empty() || content.len() > 128 * 1024 || content.contains('\0') {
            return Err(RpcError::new("INVALID_PARAMS", "content is empty, too large or has NUL characters"));
        }
        let format = params.get("format").and_then(Value::as_str).unwrap_or("auto");
        if !matches!(format, "auto" | "conf" | "vpn") {
            return Err(RpcError::new("INVALID_PARAMS", "format must be 'conf', 'vpn' or 'auto'"));
        }
        let fallback_name = params.get("name").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
        if let Some(name) = fallback_name {
            if name.len() > 64 || name.chars().any(char::is_control) {
                return Err(RpcError::new("INVALID_PARAMS", "name must be at most 64 characters without control characters"));
            }
        }
        let trimmed = content.trim_start();
        if trimmed.starts_with("vpn://") {
            if let Ok((value, _)) = purrwall_core::amneziawg::decode_vpn_json(trimmed) {
                if purrwall_core::amneziawg::is_premium_subscription_value(&value) {
                    if params.get("countryCode").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).is_some() {
                        let mut p = params.clone();
                        if let Some(obj) = p.as_object_mut() { obj.insert("key".to_owned(), json!(trimmed)); }
                        return self.amnezia_premium_import(&p);
                    }
                    // Bare subscription key pasted into generic import: fetch non-consuming catalog
                    // so the UI shows countries and slot quota without spending a slot blindly.
                    let mirror = params.get("mirrorUrl").and_then(Value::as_str).unwrap_or("");
                    crate::amnezia_premium::login_and_store(&self.settings, trimmed, mirror)
                        .map_err(|e| RpcError::new("AMNEZIA_PREMIUM_LOGIN_FAILED", redact_safe(&e, &[trimmed.to_owned()])))?;
                    self.touch_sequence().map_err(RpcError::from)?;
                    let mut res = self.result("Ключ подписки Amnezia Premium распознан — выберите страну ниже и нажмите «Добавить»", "success")?;
                    if let Some(obj) = res.as_object_mut() { obj.insert("premiumCatalogLoaded".to_owned(), json!(true)); }
                    return Ok(res);
                }
            }
        }
        let is_vpn = match format {
            "vpn" => true,
            "conf" => false,
            _ => trimmed.contains("://") || !trimmed.contains("[Interface]"),
        };
        let profile = if is_vpn {
            purrwall_core::amneziawg::parse_vpn_uri(trimmed, fallback_name)
        } else {
            purrwall_core::amneziawg::parse_amneziawg_conf(trimmed, fallback_name)
        };
        let base_for_redact = self.base_config().unwrap_or_else(|_| AppConfig::example());
        let mut profile = profile.map_err(|error| self.safe_error(&base_for_redact, &error))?;
        if profile.country_code.is_none() {
            if let Some(cc) = params.get("countryCode").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                profile.country_code = Some(cc.chars().take(2).collect::<String>().to_uppercase());
            }
        }
        self.push_amneziawg_profile(profile, params)
    }

    fn push_amneziawg_profile(&mut self, mut profile: purrwall_core::amneziawg::AmneziaWgProfile, params: &Value) -> std::result::Result<Value, RpcError> {
        let meta = self.meta().map_err(RpcError::from)?;
        let mut config = self.candidate_config(&meta).map_err(RpcError::from)?;

        let base_name = profile.name.clone();
        let mut unique_name = base_name.clone();
        let mut suffix = 2;
        while config.proxies.iter().any(|p| p.name() == unique_name)
            || config.amneziawg.iter().any(|p| p.name == unique_name)
            || config.proxy_groups.iter().any(|g| g.name == unique_name)
        {
            unique_name = format!("{base_name}-{suffix}");
            suffix += 1;
        }
        profile.name = unique_name.clone();
        if profile.country_code.is_none() {
            profile.country_code = purrwall_core::amneziawg::detect_country_code(&profile.name)
                .or_else(|| purrwall_core::amneziawg::detect_country_code(&profile.server));
        }
        let explicit_if = params.get("interfaceName").and_then(Value::as_str)
            .or_else(|| params.get("interface_name").and_then(Value::as_str))
            .map(str::trim).filter(|s| !s.is_empty());
        let ifname = if let Some(raw) = explicit_if {
            if raw.is_empty() || raw.len() > 15 || !raw.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return Err(RpcError::new("INVALID_PARAMS", "Имя интерфейса: только латинские буквы, цифры и _, от 1 до 15 символов"));
            }
            let lower = raw.to_ascii_lowercase();
            if matches!(lower.as_str(), "wan" | "wan6" | "lan" | "loopback" | "eth0" | "eth1" | "br-lan" | "lo") {
                return Err(RpcError::new("INVALID_PARAMS", format!("Имя «{raw}» зарезервировано системой — выберите другое, например NL или EE")));
            }
            purrwall_core::amneziawg::sanitize_interface_name(raw)
                .ok_or_else(|| RpcError::new("INVALID_PARAMS", "Некорректное имя интерфейса"))?
        } else {
            profile.country_code.clone().filter(|c| c.len() == 2)
                .and_then(|c| purrwall_core::amneziawg::sanitize_interface_name(&c))
                .unwrap_or_else(|| profile.interface_name())
        };
        let used_ifnames: BTreeSet<String> = config.amneziawg.iter().map(|p| p.interface_name()).collect();
        let mut final_if = ifname.clone();
        let mut idx = 2usize;
        while used_ifnames.contains(&final_if) {
            let suffix = idx.to_string();
            final_if = format!("{}{}", ifname.chars().take(15 - suffix.len()).collect::<String>(), suffix);
            idx += 1;
        }
        profile.interface = Some(final_if);
        config.amneziawg.push(profile);
        validate(&config).map_err(|error| self.safe_error(&config, &error))?;
        self.save_draft_and_result(&config, format!("AmneziaWG регион {unique_name} добавлен в черновик. Нажмите «Сохранить и применить», затем регион переключается мгновенно."))
    }

    fn premium_param_mirror(params: &Value) -> String {
        params.get("mirrorUrl").and_then(Value::as_str).unwrap_or("").to_owned()
    }

    fn amnezia_premium_login(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let key = params.get("key").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| crate::amnezia_premium::read_stored_key(&self.settings))
            .ok_or_else(|| RpcError::new("INVALID_PARAMS", "Вставьте ключ подписки Amnezia Premium, начинающийся с vpn://"))?;
        let mirror = Self::premium_param_mirror(params);
        let key_for_redact = key.clone();
        let prev_key = crate::amnezia_premium::read_stored_key(&self.settings);
        if prev_key.as_deref() != Some(key.as_str()) {
            let _ = fs::remove_file(crate::amnezia_premium::managed_file(&self.settings));
        }
        let catalog = crate::amnezia_premium::login_and_store(&self.settings, &key, &mirror)
            .map_err(|e| RpcError::new("AMNEZIA_PREMIUM_LOGIN_FAILED", redact_safe(&e, &[key_for_redact])))?;
        self.touch_sequence().map_err(RpcError::from)?;
        self.result(format!("Подписка {} активна: устройств {}/{} — выберите страну для добавления", catalog.plan_name, catalog.active_device_count, catalog.max_device_count), "success")
    }

    fn amnezia_premium_catalog(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let mirror = params.get("mirrorUrl").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
        let catalog = crate::amnezia_premium::refresh_stored_catalog(&self.settings, mirror)
            .map_err(|e| RpcError::new("AMNEZIA_PREMIUM_UNAVAILABLE", redact_safe(&e, &[])))?;
        self.touch_sequence().map_err(RpcError::from)?;
        self.result(format!("Данные подписки обновлены: устройств {}/{}", catalog.active_device_count, catalog.max_device_count), "success")
    }

    fn amnezia_premium_import(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let code_raw = params.get("countryCode").and_then(Value::as_str).unwrap_or("");
        crate::amnezia_premium::validate_country_code(code_raw).map_err(|e| RpcError::new("INVALID_PARAMS", e))?;
        let key = params.get("key").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
        if let Some(k) = key {
            // If a new key was passed explicitly and differs from stored, verify/store only after successful download below.
            let _ = k;
        }
        let key_for_redact = key.unwrap_or("").to_owned();
        let mut profile = crate::amnezia_premium::build_profile_for_country(&self.settings, key, code_raw)
            .map_err(|e| RpcError::new("AMNEZIA_PREMIUM_CONFIG_FAILED", redact_safe(&e, &[key_for_redact])))?;

        let code_up = code_raw.trim().chars().filter(|c| c.is_ascii_alphabetic()).take(2).collect::<String>().to_uppercase();
        profile.country_code = Some(code_up);
        // If explicit key was supplied and no stored key yet, persist it so subsequent refresh/revoke works.
        if key.is_some() && crate::amnezia_premium::read_stored_key(&self.settings).is_none() {
            let _ = crate::amnezia_premium::save_stored_key(&self.settings, key.unwrap());
        }
        let res = self.push_amneziawg_profile(profile, params)?;
        // Refresh device counter after issue (best-effort, non-fatal if refresh times out).
        crate::amnezia_premium::refresh_cache_after_change(&self.settings);
        Ok(res)
    }

    fn amnezia_premium_revoke(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let code_raw = params.get("countryCode").and_then(Value::as_str).unwrap_or("");
        let code = crate::amnezia_premium::validate_country_code(code_raw).map_err(|e| RpcError::new("INVALID_PARAMS", e))?;
        let key = crate::amnezia_premium::read_stored_key(&self.settings)
            .ok_or_else(|| RpcError::new("INVALID_PARAMS", "Ключ подписки не сохранён — сначала загрузите подписку по ключу vpn://"))?;
        let mirror = crate::amnezia_premium::read_cache(&self.settings).mirror_url;
        crate::amnezia_premium::revoke_country_config(&self.settings, &key, &code, &mirror)
            .map_err(|e| RpcError::new("AMNEZIA_PREMIUM_REVOKE_FAILED", redact_safe(&e, &[key])))?;
        crate::amnezia_premium::refresh_cache_after_change(&self.settings);
        self.result(format!("Конфигурация страны {code} отозвана у портала — слот подписки освобождён"), "success")
    }


    fn amnezia_premium_clear(&mut self, _params: &Value) -> std::result::Result<Value, RpcError> {
        crate::amnezia_premium::clear_subscription(&self.settings).map_err(|e| RpcError::new("AMNEZIA_PREMIUM_CLEAR_FAILED", e))?;
        let _ = fs::remove_file(Path::new(&self.settings.working_dir).join("pending-select.json"));
        self.touch_sequence().map_err(RpcError::from)?;
        self.result("Подписка удалена с роутера. Слоты на портале не отзывались, ваши .conf и добавленные туннели сохранены — удалить их можно вручную кнопкой корзины.", "success")
    }

    fn amnezia_premium_switch(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        use crate::amnezia_premium as amp;
        let code = amp::validate_country_code(params.get("countryCode").and_then(Value::as_str).unwrap_or(""))
            .map_err(|e| RpcError::new("INVALID_PARAMS", e))?;
        let key = amp::read_stored_key(&self.settings)
            .ok_or_else(|| RpcError::new("INVALID_PARAMS", "Сначала введите ключ подписки и нажмите «Загрузить подписку»"))?;
        let redact_key = |e: &str| redact_safe(&amp::mask_vpn_tokens(e), std::slice::from_ref(&key));

        let catalog = amp::refresh_stored_catalog(&self.settings, None)
            .map_err(|e| RpcError::new("AMNEZIA_PREMIUM_UNAVAILABLE", redact_key(&e)))?;
        let mirror = amp::read_cache(&self.settings).mirror_url;

        let managed = amp::read_managed(&self.settings);
        let meta = self.meta().map_err(RpcError::from)?;
        let config = self.candidate_config(&meta).map_err(RpcError::from)?;
        let base_config = self.base_config().unwrap_or_else(|_| config.clone());
        let candidate_pos = managed.as_ref().and_then(|m| config.amneziawg.iter().position(|p| p.name == m.profile_name));
        let profile_ready_in_meow = candidate_pos.is_some() && managed.as_ref().is_some_and(|m| base_config.amneziawg.iter().any(|p| p.name == m.profile_name));

        let plan = amp::plan_switch(&code, &catalog, managed.as_ref(), profile_ready_in_meow)
            .map_err(|e| RpcError::new("AMNEZIA_SWITCH_NOT_POSSIBLE", e))?;

        if plan.mode == amp::SwitchMode::AlreadyActive {
            let m = managed.as_ref().unwrap();
            let mut res = self.select_proxy(&json!({ "group": "VPN", "proxy": m.profile_name }))?;
            if let Some(obj) = res.as_object_mut() {
                obj.insert("premiumSwitchedInstant".to_owned(), json!(true));
                obj.insert("profileName".to_owned(), json!(m.profile_name));
                obj.insert("message".to_owned(), json!(format!("Мгновенно выбран регион {}", amp::cached_label_for_country(&self.settings, &code).unwrap_or_else(|| code.to_uppercase()))));
            }
            return Ok(res);
        }

        let mirror_for_ops = mirror.clone();
        let download_new = || amp::build_profile_for_country(&self.settings, Some(&key), &code);
        let mut revoked_old: Option<String> = None;
        let profile = match plan.mode {
            amp::SwitchMode::RevokeThenIssue => {
                let old = plan.revoke_old_code.clone().unwrap_or_default();
                amp::revoke_country_config(&self.settings, &key, &old, &mirror_for_ops)
                    .map_err(|e| RpcError::new("AMNEZIA_PREMIUM_REVOKE_FAILED", format!("Не удалось освободить прежний слот подписки ({old}): {}", redact_key(&e))))?;
                revoked_old = Some(old.clone());
                match download_new() {
                    Ok(p) => p,
                    Err(e) => {
                        if let Some(mut m) = managed.clone() {
                            m.portal_owned_slot = false;
                            let _ = amp::save_managed(&self.settings, &m);
                        }
                        amp::refresh_cache_after_change(&self.settings);
                        return Err(RpcError::new("AMNEZIA_PREMIUM_SWITCH_PARTIAL",
                            format!("Слот прежнего региона {old} уже освобождён на портале, но выдача новой страны не удалась: {}. Повторите переключение чуть позже — заново этот слот отзываться не будет.", redact_key(&e))));
                    }
                }
            }
            _ => download_new().map_err(|e| RpcError::new("AMNEZIA_PREMIUM_CONFIG_FAILED", redact_key(&e)))?,
        };

        // Replace ONLY our own managed profile. Its name and LuCI interface follow the NEW
        // country so the user never sees a stale "Premium-PL" tunnel after switching away from PL.
        // Manual user profiles are never removed, renamed or modified here.
        let mut profile = profile;
        let short2_raw: String = code.chars().filter(|c| c.is_ascii_alphabetic()).take(2).collect::<String>().to_uppercase();
        let short2 = if short2_raw.len() == 2 { short2_raw } else { "PR".to_owned() };
        profile.country_code = Some(short2.clone());
        let mut next_config = config;
        if let Some(m) = &managed {
            next_config.amneziawg.retain(|p| p.name != m.profile_name);
            for group in &mut next_config.proxy_groups {
                group.proxies.retain(|x| x != &m.profile_name);
            }
            for rule in &mut next_config.rules {
                if rule.target == m.profile_name { rule.target = "DIRECT".to_owned(); }
            }
        }
        let base_name = format!("Premium-{short2}");
        let mut final_name = base_name.clone();
        let mut n = 2usize;
        while next_config.proxies.iter().any(|p| p.name() == final_name)
            || next_config.amneziawg.iter().any(|p| p.name == final_name)
            || next_config.proxy_groups.iter().any(|g| g.name == final_name)
        {
            final_name = format!("{base_name}-{n}");
            n += 1;
        }
        profile.name = final_name.clone();
        let reserved = |s: &str| matches!(s.to_ascii_lowercase().as_str(), "wan" | "wan6" | "lan" | "loopback" | "eth0" | "eth1" | "br-lan" | "lo");
        let used_if: BTreeSet<String> = next_config.amneziawg.iter().map(|p| p.interface_name()).collect();
        let mut final_if = short2.clone();
        let mut k = 2usize;
        while reserved(&final_if) || used_if.contains(&final_if) {
            final_if = format!("{short2}{k}");
            k += 1;
        }
        profile.interface = Some(final_if.clone());
        next_config.amneziawg.push(profile);
        purrwall_core::amneziawg::ensure_vpn_group(&mut next_config);

        // Revoke previous manager-owned slot AFTER new config is safely built (IssueThenRevoke).
        let mut revoke_warning: Option<String> = None;
        if plan.mode == amp::SwitchMode::IssueThenRevoke {
            if let Some(old) = &plan.revoke_old_code {
                if let Err(e) = amp::revoke_country_config(&self.settings, &key, old, &mirror_for_ops) {
                    revoke_warning = Some(format!("; прежний слот {old} отозвать автоматически не удалось ({}), при желании освободите его вручную в списке ниже", redact_key(&e)));
                } else {
                    revoked_old = Some(old.clone());
                }
            }
        }

        amp::refresh_cache_after_change(&self.settings);
        let refreshed = amp::read_cache(&self.settings);
        let last_downloaded = refreshed.issued_configs.as_ref()
            .and_then(|list| list.iter().find(|i| i.source_type == "country_config" && i.country_code.eq_ignore_ascii_case(&code)))
            .map(|i| i.last_downloaded.clone()).unwrap_or_default();

        let managed_state = amp::ManagedState {
            country_code: code.clone(),
            profile_name: final_name.clone(),
            interface_name: final_if,
            last_downloaded,
            portal_owned_slot: !plan.target_already_issued,
        };
        amp::save_managed(&self.settings, &managed_state).map_err(|e| RpcError::new("AMNEZIA_PREMIUM_STATE_FAILED", e))?;

        // After background apply restarts Meow, run_apply_worker selects this profile in group VPN.
        write_json_atomic(
            &Path::new(&self.settings.working_dir).join("pending-select.json"),
            &json!({ "group": "VPN", "proxy": final_name, "restartService": true, "createdEpoch": now_unix() }),
        ).map_err(RpcError::from)?;

        let label = amp::cached_label_for_country(&self.settings, &code).unwrap_or_else(|| code.to_uppercase());
        let mut message = if let Some(old) = &revoked_old {
            format!("Страна {} выбрана: прежний слот ({}) освобождён, новый регион активируется{}", label, old.to_uppercase(), revoke_warning.unwrap_or_default())
        } else {
            format!("Регион {} добавлен и выбран{}", label, revoke_warning.map(|w| format!(" ({w})")).unwrap_or_default())
        };
        if message.is_empty() { message = "Регион подписки переключён".to_owned(); }
        // Persist draft without relying on a second browser RPC to start apply:
        // a browser 25s abort or BUSY race previously left switches half-applied.
        let _ = self.save_draft_and_result(&next_config, message.clone())?;
        let wd = PathBuf::from(&self.settings.working_dir);
        spawn_background_apply(&wd).map_err(|e| RpcError::new(e.code, e.message))?;
        let snap = self.snapshot_value().map_err(RpcError::from)?;
        Ok(json!({
            "message": format!("{message} — применение запущено"),
            "snapshot": snap,
            "premiumSwitched": true,
            "profileName": final_name,
        }))
    }

    fn delete_amneziawg(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let name = string_param(params, "name")?;
        let meta = self.meta().map_err(RpcError::from)?;
        let mut config = self.candidate_config(&meta).map_err(RpcError::from)?;
        let before = config.amneziawg.len();
        config.amneziawg.retain(|profile| profile.name != name);
        if config.amneziawg.len() == before {
            return Err(RpcError::new("NOT_FOUND", "AmneziaWG профиль не найден в текущем конфиге/черновике"));
        }
        for group in &mut config.proxy_groups {
            group.proxies.retain(|m| m != &name);
        }
        for rule in &mut config.rules {
            if rule.target == name { rule.target = "DIRECT".to_owned(); }
        }
        for list in &mut config.user_lists {
            if list.target == name { list.target = "DIRECT".to_owned(); }
        }
        self.save_draft_and_result(&config, format!("AmneziaWG регион {name} удалён из черновика"))
    }

    fn delete_proxy(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let name = string_param(params, "name")?;
        if name == "DIRECT" || name == "REJECT" {
            return Err(RpcError::new("INVALID_PARAMS", "системные выходы DIRECT и REJECT удалить нельзя"));
        }
        if self.base_config().map(|c| c.amneziawg.iter().any(|p| p.name == name)).unwrap_or(false) {
            return self.delete_amneziawg(&json!({ "name": name }));
        }
        let meta = self.meta().map_err(RpcError::from)?;
        let mut config = self.candidate_config(&meta).map_err(RpcError::from)?;
        let before = config.proxies.len();
        config.proxies.retain(|proxy| proxy.name() != name);
        if config.proxies.len() == before {
            return Err(RpcError::new("PROXY_NOT_FOUND", "VPN-узел не найден в текущем конфиге/черновике"));
        }
        for group in &mut config.proxy_groups {
            group.proxies.retain(|member| member != &name);
        }
        for rule in &mut config.rules {
            if rule.target == name { rule.target = "DIRECT".to_owned(); }
        }
        for list in &mut config.user_lists {
            if list.target == name { list.target = "DIRECT".to_owned(); }
        }
        self.save_draft_and_result(&config, format!("Узел {name} удалён из конфигурации"))
    }

    fn save_subscription(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let input: SubscriptionInput = serde_json::from_value(json!({
            "name": params.get("name").cloned().unwrap_or(Value::Null),
            "url": params.get("url").cloned().unwrap_or(Value::String(String::new())),
            "interval": params.get("interval").cloned().unwrap_or(Value::Null),
            "proxy": params.get("proxy").cloned().unwrap_or(Value::Null),
        })).map_err(|error| RpcError::new("INVALID_PARAMS", format!("invalid subscription fields: {error}")))?;
        let meta = self.meta().map_err(RpcError::from)?;
        let mut config = self.candidate_config(&meta).map_err(RpcError::from)?;
        let existing_index = config.subscriptions.iter().position(|subscription| subscription.name == input.name);
        let url = if input.url.trim().is_empty() {
            existing_index.map(|index| config.subscriptions[index].url.clone()).ok_or_else(|| RpcError::new("INVALID_PARAMS", "a subscription URL is required for a new subscription"))?
        } else {
            if input.url.len() > 4096 { return Err(RpcError::new("INVALID_PARAMS", "subscription URL is too long")); }
            input.url.trim().to_owned()
        };
        let subscription = Subscription {
            name: input.name.clone(), url, interval: input.interval,
            proxy: input.proxy.filter(|value| !value.trim().is_empty()),
            prepend_rules: existing_index.map(|index| config.subscriptions[index].prepend_rules).unwrap_or(true),
        };
        if let Some(index) = existing_index { config.subscriptions[index] = subscription; } else { config.subscriptions.push(subscription); }
        validate(&config).map_err(|error| self.safe_error(&config, &error))?;
        self.save_draft_and_result(&config, format!("Подписка {} сохранена в черновике", input.name))
    }

    fn delete_subscription(&mut self, params: &Value) -> std::result::Result<Value, RpcError> {
        let name = string_param(params, "name")?;
        let meta = self.meta().map_err(RpcError::from)?;
        let mut config = self.candidate_config(&meta).map_err(RpcError::from)?;
        let before = config.subscriptions.len();
        config.subscriptions.retain(|subscription| subscription.name != name);
        if config.subscriptions.len() == before { return Err(RpcError::new("SUBSCRIPTION_NOT_FOUND", "subscription not found")); }
        validate(&config).map_err(|error| self.safe_error(&config, &error))?;
        self.save_draft_and_result(&config, format!("Подписка {name} удалена из черновика"))
    }

    fn apply(&mut self) -> std::result::Result<Value, RpcError> {
        let mut meta = self.meta().map_err(RpcError::from)?;
        if meta.applying { return Err(RpcError::new("BUSY", "another apply is already running")); }
        let config = self.candidate_config(&meta).map_err(RpcError::from)?;
        meta.applying = true;
        meta.apply_started = now_unix();
        self.save_meta(&meta).map_err(RpcError::from)?;
        let operation = (|| {
            crate::adblock::ensure_files(&self.settings, &config.adblock, false).map_err(Error::Message)?;
            // During store.apply's service restart `init.d` runs `adblock ensure` before
            // the new config.json is committed; pin the target adblock config so it
            // does not rebuild lists from the stale on-disk config.json.
            let _pending_guard = crate::adblock::PendingEnsureGuard::install(&config.adblock);
            let mut runtime = ProcdMeowRuntime::new(&self.settings, &config)?;
            self.store.apply(&config, &mut runtime)
        })();
        let mut finished = self.meta().map_err(RpcError::from)?;
        finished.applying = false;
        match operation {
            Ok(report) => {
                finished.draft = None;
                finished.staged = None;
                finished.sequence = finished.sequence.max(report.revision).saturating_add(1);
                finished.events.insert(0, json!({ "id": format!("apply-{}", now_unix()), "time": iso_now(), "severity": "success", "message": format!("Конфигурация применена, generation {}", report.generation) }));
                finished.events.truncate(50);
                self.save_meta(&finished).map_err(RpcError::from)?;
                if let Err(e) = crate::doh::sync_doh_service(&self.settings, &config.doh) {
                    self.event(&format!("DoH синхронизация: {e}"), "warning").ok();
                }
                self.sync_vpn_gate(&config);
                let snapshot = self.snapshot_value().map_err(RpcError::from)?;
                Ok(json!({ "message": "Изменения проверены и применены", "snapshot": snapshot }))
            }
            Err(error) => {
                finished.events.insert(0, json!({ "id": format!("apply-error-{}", now_unix()), "time": iso_now(), "severity": "error", "message": "Apply не завершён; выполнено восстановление предыдущего состояния" }));
                finished.events.truncate(50);
                self.save_meta(&finished).ok();
                Err(self.safe_error(&config, &error))
            }
        }
    }

    fn check_with_meow(&self, config: &AppConfig) -> Result<()> {
        validate(config)?;
        crate::adblock::ensure_files(&self.settings, &config.adblock, true).map_err(Error::Message)?;
        let rendered = render(config)?;
        let directory = Path::new(&self.settings.working_dir).join("candidates");
        fs::create_dir_all(&directory)?;
        let path = directory.join(format!("validate-{}.meow.json", id()));
        fs::write(&path, rendered.as_bytes())?;
        let mut runtime = ProcdMeowRuntime::new(&self.settings, config)?;
        let result = runtime.validate_candidate(&path);
        let _ = fs::remove_file(&path);
        result
    }

    fn validate_candidate(&mut self) -> std::result::Result<Value, RpcError> {
        let config = self.candidate_config(&self.meta().map_err(RpcError::from)?).map_err(RpcError::from)?;
        self.check_with_meow(&config).map_err(|error| self.safe_error(&config, &error))?;
        let mut meta = self.meta().map_err(RpcError::from)?;
        upsert_diagnostic(&mut meta.diagnostics, "config", "Конфигурация", true, "Схема 1, ссылки и финальный MATCH корректны");
        upsert_diagnostic(&mut meta.diagnostics, "meow", "Meow -t", true, "Meow принял кандидата");
        self.save_meta(&meta).map_err(RpcError::from)?;
        self.result("Конфигурация прошла внутреннюю проверку и Meow -t", "success")
    }

    fn diagnostics(&mut self) -> std::result::Result<Value, RpcError> {
        let base = self.base_config().map_err(RpcError::from)?;
        let candidate = self.candidate_config(&self.meta().map_err(RpcError::from)?).map_err(RpcError::from)?;
        let mut meta = self.meta().map_err(RpcError::from)?;
        match self.check_with_meow(&candidate) {
            Ok(()) => {
                upsert_diagnostic(&mut meta.diagnostics, "config", "Конфигурация", true, "Схема 1, ссылки и финальный MATCH корректны");
                upsert_diagnostic(&mut meta.diagnostics, "meow", "Meow -t", true, "Meow принял текущего кандидата");
            }
            Err(error) => {
                let message = redact_safe(&error.to_string(), &sensitive_values(&candidate));
                upsert_diagnostic(&mut meta.diagnostics, "config", "Конфигурация", false, "Кандидат отклонён проверкой");
                upsert_diagnostic_detail(&mut meta.diagnostics, "meow", "Meow -t", false, &message);
            }
        }
        let client = MeowClient::new(&base).map_err(RpcError::from)?;
        let started = Instant::now();
        match client.version() {
            Ok(version) => {
                let millis = started.elapsed().as_millis();
                upsert_diagnostic_detail(&mut meta.diagnostics, "api", "Control API", true, &format!("Meow {version}, ответ за {millis} мс"));
            }
            Err(error) => upsert_diagnostic_detail(&mut meta.diagnostics, "api", "Control API", false, &redact_safe(&error.to_string(), &sensitive_values(&base))),
        }
        match dns_probe(&candidate.dns) {
            Ok(detail) => upsert_diagnostic_detail(&mut meta.diagnostics, "dns", "DNS", true, &detail),
            Err(error) => upsert_diagnostic_detail(&mut meta.diagnostics, "dns", "DNS", false, &error),
        }
        if candidate.transparent_proxy.enabled {
            let output = Command::new("/usr/sbin/nft").args(["list", "table", "inet", "purrwall"]).output();
            match output {
                Ok(output) if output.status.success() => upsert_diagnostic(&mut meta.diagnostics, "gateway", "Firewall/TPROXY", true, "Таблица purrwall загружена в nftables"),
                Ok(_) => upsert_diagnostic(&mut meta.diagnostics, "gateway", "Firewall/TPROXY", false, "Таблица purrwall отсутствует"),
                Err(error) => upsert_diagnostic_detail(&mut meta.diagnostics, "gateway", "Firewall/TPROXY", false, &format!("nft недоступен: {error}")),
            }
        } else {
            upsert_diagnostic(&mut meta.diagnostics, "gateway", "Firewall/TPROXY", true, "LAN gateway выключен по конфигурации; перехват отсутствует");
        }
        self.save_meta(&meta).map_err(RpcError::from)?;
        self.result("Диагностика завершена", "info")
    }
}

impl RpcServer {
    fn snapshot_value(&self) -> Result<Value> {
        self.snapshot_value_with_timeout(Duration::from_secs(5))
    }

    fn snapshot_value_with_timeout(&self, api_timeout: Duration) -> Result<Value> {
        let meta = self.meta()?;
        let base = self.base_config()?;
        let candidate = self.candidate_config(&meta)?;
        let (procd_running, pid) = procd_state();
        let client = MeowClient::new(&base)?.with_timeout(api_timeout);
        let version = client.version().ok();
        let api_ready = version.is_some();
        let proxies_api = if api_ready { client.get_success("/proxies").ok() } else { None };
        let connections_api = if api_ready { client.get_success("/connections").ok() } else { None };
        let service_state = match (procd_running, api_ready) {
            (true, true) => "running",
            (false, false) => "stopped",
            _ => "degraded",
        };
        let uptime = if procd_running { process_uptime_seconds(pid).unwrap_or(0) } else { 0 };
        let traffic = self.traffic(connections_api.as_ref());
        let diagnostics = if meta.diagnostics.is_empty() { default_diagnostics() } else { meta.diagnostics.clone() };
        let settings = settings_view(&candidate, &self.settings);
        let dns = dns_view(&candidate.dns);
        let rules = candidate.rules.iter().enumerate().map(|(index, rule)| rule_view(index, rule)).collect::<Vec<_>>();
        let awg_stats = cached_awg_tunnel_stats(&self.settings.working_dir, &candidate, "1.1.1.1");
        let fresh_delays = fresh_meow_delays(&self.settings.working_dir);
        let proxies = proxies_view(&candidate, proxies_api.as_ref(), &awg_stats, &fresh_delays);
        let groups = groups_view(&candidate, proxies_api.as_ref());
        let clients = clients_view(connections_api.as_ref());
        Ok(json!({
            "revision": meta.sequence.max(self.store.revision()?),
            "updatedAt": iso_now(),
            "dirty": meta.draft.is_some(),
            "applying": meta.applying,
            "service": {
                "state": service_state,
                "backend": "Meow",
                "version": version.unwrap_or_default(),
                "uptimeSeconds": uptime,
            },
            "traffic": traffic,
            "router": router_stats_view(&self.settings.working_dir, &candidate.dns),
            "proxies": proxies,
            "groups": groups,
            "rules": rules,
            "userLists": candidate.user_lists.iter().map(|list| json!({
                "id": list.id, "name": list.name, "enabled": list.enabled, "target": list.target,
                "communityLists": list.community_lists,
                "domainListType": list.domain_list_type, "domains": list.domains, "domainsText": list.domains_text,
                "subnetListType": list.subnet_list_type, "subnets": list.subnets, "subnetsText": list.subnets_text,
                "noResolve": list.no_resolve,
            })).collect::<Vec<_>>(),
            "communityCatalog": community_catalog().into_iter().map(|(id, label)| json!({ "id": id, "label": label })).collect::<Vec<_>>(),
            "clients": clients,
            "diagnostics": diagnostics,
            "events": meta.events,
            "settings": settings,
            "dns": dns,
            "adblock": crate::adblock::snapshot_view(&self.settings, &candidate.adblock),
            "applyJob": read_apply_job(Path::new(&self.settings.working_dir)),
            "features": crate::features::read_features(&self.settings),
            "kernel": crate::updates::kernel_info_view(&self.settings),
            "doh": crate::doh::snapshot_doh(&self.settings, &candidate.doh),
            "amneziaPremium": crate::amnezia_premium::snapshot_view(&self.settings),
            "dnsPriority": crate::dns_priority::status_view(&self.settings),
            "updates": UpdateEngine::new(self.settings.clone(), UpdatePaths::from_service(&self.settings)).view_saved(),
            "updateJob": crate::updates::read_update_job(Path::new(&self.settings.working_dir)),
            "subscriptions": candidate.subscriptions.iter().map(|subscription| json!({
                "name": subscription.name, "interval": subscription.interval, "proxy": subscription.proxy,
            })).collect::<Vec<_>>(),
            "amneziawg": candidate.amneziawg.iter().map(|profile| json!({
                "id": profile.name, "name": profile.name, "interfaceName": profile.interface_name(),
                "server": profile.server, "port": profile.port, "countryCode": profile.country_code,
                "mtu": profile.mtu, "hasObfuscation": profile.obfuscation.is_some(),
            })).collect::<Vec<_>>(),
        }))
    }

    fn traffic(&self, connections: Option<&Value>) -> Value {
        let path = Path::new(&self.settings.working_dir).join("traffic-sample.json");
        let previous = fs::read(&path).ok().and_then(|bytes| serde_json::from_slice::<TrafficSample>(&bytes).ok());
        let mut history = previous.as_ref().map(|sample| sample.history.clone()).unwrap_or_default();
        let now_ms = now_millis();

        // Measure real router WAN interface throughput from /proc/net/dev byte counters
        // (counts ALL traffic through the router uplink, not just Meow proxy sockets).
        let wan_iface = fs::read_to_string("/proc/net/route").ok()
            .and_then(|s| parse_default_route_iface(&s))
            .unwrap_or_else(|| "wan".to_owned());
        let wan_totals = fs::read_to_string("/proc/net/dev").ok()
            .and_then(|s| parse_netdev_bytes(&s, &wan_iface));

        let count = connections
            .and_then(|v| v.get("connections").and_then(Value::as_array))
            .map(|items| items.len() as u64)
            .or_else(|| previous.as_ref().map(|s| s.connections))
            .unwrap_or(0);

        let (source_key, current_rx, current_tx) = match wan_totals {
            Some((rx, tx)) => (wan_iface.clone(), rx, tx),
            None => {
                let prev = previous.as_ref();
                let (dl, ul) = match connections {
                    Some(value) => (
                        value.get("downloadTotal").and_then(Value::as_u64).unwrap_or(0),
                        value.get("uploadTotal").and_then(Value::as_u64).unwrap_or(0),
                    ),
                    None => (prev.map(|s| s.download).unwrap_or(0), prev.map(|s| s.upload).unwrap_or(0)),
                };
                ("meow".to_owned(), dl, ul)
            }
        };

        if let Some(prev) = &previous {
            if prev.source_iface == source_key && now_ms.saturating_sub(prev.unix_millis) < 1500 {
                return json!({ "download": prev.rate_download, "upload": prev.rate_upload, "connections": count, "history": history, "wanInterface": prev.source_iface });
            }
        }

        let mut rate_download = 0;
        let mut rate_upload = 0;
        if let Some(previous) = &previous {
            let elapsed_ms = now_ms.saturating_sub(previous.unix_millis);
            if elapsed_ms >= 250 && previous.source_iface == source_key {
                rate_download = current_rx.saturating_sub(previous.download).saturating_mul(1000) / elapsed_ms;
                rate_upload = current_tx.saturating_sub(previous.upload).saturating_mul(1000) / elapsed_ms;
            }
        }
        let should_record = wan_totals.is_some() || connections.is_some();
        if should_record {
            history.push(json!({ "time": iso_now(), "download": rate_download, "upload": rate_upload }));
            if history.len() > 30 { let remove = history.len() - 30; history.drain(..remove); }
            let _ = write_json_atomic(&path, &TrafficSample {
                unix_millis: now_ms, download: current_rx, upload: current_tx,
                source_iface: source_key.clone(), history: history.clone(),
                rate_download, rate_upload, connections: count,
            });
        }
        json!({ "download": rate_download, "upload": rate_upload, "connections": count, "history": history, "wanInterface": source_key })
    }
}

/// Pick the WAN device of the IPv4 default route from `/proc/net/route` (preferring a `wan*` device).
fn parse_default_route_iface(text: &str) -> Option<String> {
    let mut candidates = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 && cols[1] == "00000000" && cols[0] != "lo" {
            candidates.push(cols[0]);
        }
    }
    candidates.iter().copied().find(|name| name.starts_with("wan"))
        .or_else(|| candidates.first().copied()).map(str::to_owned)
}

/// Extract `(rx_bytes, tx_bytes)` for interface `iface` from `/proc/net/dev` content.
fn parse_netdev_bytes(text: &str, iface: &str) -> Option<(u64, u64)> {
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(':') else { continue };
        if name.trim() != iface { continue; }
        let fields: Vec<&str> = rest.split_whitespace().collect();
        let rx = fields.first()?.parse::<u64>().ok()?;
        let tx = fields.get(8)?.parse::<u64>().ok()?;
        return Some((rx, tx));
    }
    None
}

#[cfg(test)]
mod wan_speed_tests {
    use super::*;

    #[test]
    fn parses_default_wan_iface_and_interface_byte_counters() {
        let routes = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\nwan\t00000000\t018C470A\t0003\t0\t0\t0\t00000000\t0\t0\t0\nbr-lan\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n";
        assert_eq!(parse_default_route_iface(routes).as_deref(), Some("wan"));
        let dev = "Inter-|   Receive\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n  br-lan: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n    wan: 123456789 999 0 0 0 0 0 0 9876543 888 0 0 0 0 0 0\n";
        assert_eq!(parse_netdev_bytes(dev, "wan"), Some((123456789, 9876543)));
        assert_eq!(parse_netdev_bytes(dev, "missing"), None);
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct CpuStatSample {
    total: u64,
    idle: u64,
    unix_millis: u64,
}

/// Parse an aggregate `cpu ...` line from /proc/stat into (total, idle+iowait) jiffies.
pub(crate) fn parse_cpu_stat_totals(line: &str) -> Option<(u64, u64)> {
    let mut parts = line.split_whitespace();
    if parts.next()? != "cpu" { return None; }
    let values: Vec<u64> = parts.take(10).map(|p| p.parse::<u64>().ok()).collect::<Option<Vec<_>>>()?;
    if values.len() < 4 { return None; }
    let total: u64 = values.iter().sum();
    let idle = values[3] + values.get(4).copied().unwrap_or(0);
    Some((total, idle))
}

pub(crate) fn cpu_usage_percent(prev: (u64, u64), cur: (u64, u64)) -> Option<f64> {
    if cur.0 <= prev.0 || cur.1 < prev.1 { return None; }
    let total_delta = cur.0 - prev.0;
    if total_delta == 0 { return None; }
    let idle_delta = (cur.1 - prev.1).min(total_delta);
    let busy_delta = total_delta - idle_delta;
    let pct = (busy_delta as f64 / total_delta as f64) * 100.0;
    Some((pct * 10.0).round() / 10.0)
}

pub(crate) fn parse_meminfo_kb(text: &str) -> (u64, u64) {
    let mut total = 0_u64;
    let mut available = 0_u64;
    let mut free = 0_u64;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else { continue };
        let kb = value.trim().split_whitespace().next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        match key {
            "MemTotal" => total = kb,
            "MemAvailable" => available = kb,
            "MemFree" => free = kb,
            _ => {}
        }
    }
    (total, if available > 0 { available } else { free })
}

pub(crate) fn parse_cpu_info(text: &str) -> (String, usize) {
    let mut model_name = None;
    let mut hardware = None;
    let mut processor = None;
    let mut system_type = None;
    let mut cores = 0_usize;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else { continue };
        let value = value.trim();
        match key.trim() {
            "processor" => cores += 1,
            "model name" if model_name.is_none() && !value.is_empty() => model_name = Some(value.to_owned()),
            "Hardware" if hardware.is_none() && !value.is_empty() => hardware = Some(value.to_owned()),
            "Processor" if processor.is_none() && !value.is_empty() => processor = Some(value.to_owned()),
            "system type" if system_type.is_none() && !value.is_empty() => system_type = Some(value.to_owned()),
            _ => {}
        }
    }
    let name = model_name.or(hardware).or(system_type).or(processor).unwrap_or_default();
    (name, cores)
}

fn read_temperature_celsius() -> Option<f64> {
    let entries = fs::read_dir("/sys/class/thermal").ok()?;
    let mut cpu_temps = Vec::new();
    let mut all_temps = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("thermal_zone") { continue; }
        let dir = entry.path();
        let Ok(raw) = fs::read_to_string(dir.join("temp")) else { continue };
        let Ok(milli) = raw.trim().parse::<f64>() else { continue };
        let celsius = milli / 1000.0;
        if !(0.0..150.0).contains(&celsius) { continue; }
        all_temps.push(celsius);
        let zone_type = fs::read_to_string(dir.join("type")).unwrap_or_default().to_ascii_lowercase();
        if zone_type.contains("cpu") || zone_type.contains("soc") {
            cpu_temps.push(celsius);
        }
    }
    let source = if !cpu_temps.is_empty() { cpu_temps } else { all_temps };
    source.into_iter().reduce(f64::max).map(|t| (t * 10.0).round() / 10.0)
}

#[cfg(unix)]
fn read_flash_usage() -> (u64, u64) {
    for mount in ["/overlay", "/"] {
        if mount == "/overlay" && !Path::new("/overlay").exists() { continue; }
        if let Ok(c_path) = std::ffi::CString::new(mount) {
            let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
            if unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } == 0 {
                let block = stat.f_frsize as u64;
                let total_mb = (stat.f_blocks as u64).saturating_mul(block) / (1024 * 1024);
                let free_mb = (stat.f_bfree as u64).saturating_mul(block) / (1024 * 1024);
                if total_mb > 0 {
                    return (total_mb, total_mb.saturating_sub(free_mb));
                }
            }
        }
    }
    (0, 0)
}

#[cfg(not(unix))]
fn read_flash_usage() -> (u64, u64) { (0, 0) }

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DnsPingSample {
    ip: String,
    ms: Option<f64>,
    unix_millis: u64,
}

fn dns_ping_server_ip(dns: &DnsConfig) -> String {
    for entry in &dns.nameserver {
        let raw = entry.trim().strip_prefix("https://").or_else(|| entry.trim().strip_prefix("http://")).unwrap_or(entry.trim());
        let host_port = raw.split('/').next().unwrap_or(raw);
        let host = host_port.trim_start_matches('[').split([':', ']']).next().unwrap_or(host_port).trim();
        if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
            return ip.to_string();
        }
    }
    "8.8.8.8".to_owned()
}

fn parse_ping_avg_ms(text: &str) -> Option<f64> {
    for line in text.lines() {
        if let Some((_, tail)) = line.split_once("time=") {
            if let Ok(v) = tail.split_whitespace().next().unwrap_or("").parse::<f64>() {
                return Some((v * 10.0).round() / 10.0);
            }
        }
        if let Some((_, tail)) = line.split_once("min/avg/max = ") {
            let vals: Vec<f64> = tail.split_whitespace().next().unwrap_or("").split('/').filter_map(|p| p.parse::<f64>().ok()).collect();
            if let Some(avg) = vals.get(1).copied() {
                return Some((avg * 10.0).round() / 10.0);
            }
        }
    }
    None
}

fn measure_dns_ping_ms(ip: &str, working_dir: &str) -> Option<f64> {
    let cache_path = Path::new(working_dir).join("dns-ping.json");
    let now_ms = now_millis();
    if let Ok(bytes) = fs::read(&cache_path) {
        if let Ok(prev) = serde_json::from_slice::<DnsPingSample>(&bytes) {
            if prev.ip == ip && now_ms.saturating_sub(prev.unix_millis) < 900 {
                return prev.ms;
            }
        }
    }
    let output = Command::new("/bin/ping").args(["-c", "1", "-W", "1", ip]).output();
    let ms = output.ok().and_then(|out| {
        if !out.status.success() { return None; }
        parse_ping_avg_ms(&String::from_utf8_lossy(&out.stdout))
    });
    let _ = write_json_atomic(&cache_path, &DnsPingSample { ip: ip.to_owned(), ms, unix_millis: now_ms });
    ms
}

fn router_stats_view(working_dir: &str, dns: &DnsConfig) -> Value {
    let model = fs::read_to_string("/tmp/sysinfo/model").ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| fs::read_to_string("/proc/device-tree/model").ok().map(|s| s.trim_matches('\0').trim().to_owned()).filter(|s| !s.is_empty()))
        .unwrap_or_default();
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let (mut cpu_model, mut cpu_cores) = parse_cpu_info(&cpuinfo);
    if cpu_model.is_empty() {
        cpu_model = std::env::consts::ARCH.to_owned();
    }
    if cpu_cores == 0 {
        cpu_cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    }

    let mut cpu_usage = None;
    if let Some(stat) = fs::read_to_string("/proc/stat").ok() {
        if let Some(line) = stat.lines().find(|l| l.starts_with("cpu ")) {
            if let Some((total, idle)) = parse_cpu_stat_totals(line) {
                let now_ms = now_millis();
                let sample_path = Path::new(working_dir).join("cpu-sample.json");
                let previous: Option<CpuStatSample> = fs::read(&sample_path).ok()
                    .and_then(|bytes| serde_json::from_slice(&bytes).ok());
                if let Some(prev) = &previous {
                    // Require a meaningful interval (>100ms) to avoid division noise.
                    if now_ms.saturating_sub(prev.unix_millis) >= 100 {
                        cpu_usage = cpu_usage_percent((prev.total, prev.idle), (total, idle));
                    }
                }
                let _ = write_json_atomic(&sample_path, &CpuStatSample { total, idle, unix_millis: now_ms });
            }
        }
    }

    let load_average: Vec<f64> = fs::read_to_string("/proc/loadavg").ok()
        .map(|s| s.split_whitespace().take(3).filter_map(|v| v.parse::<f64>().ok()).collect())
        .unwrap_or_default();

    let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let (mem_total_kb, mem_avail_kb) = parse_meminfo_kb(&meminfo);
    let ram_total_mb = mem_total_kb / 1024;
    let ram_used_mb = mem_total_kb.saturating_sub(mem_avail_kb) / 1024;
    let ram_percent = if ram_total_mb > 0 { (ram_used_mb as f64 * 1000.0 / ram_total_mb as f64).round() / 10.0 } else { 0.0 };

    let (flash_total_mb, flash_used_mb) = read_flash_usage();
    let flash_percent = if flash_total_mb > 0 { (flash_used_mb as f64 * 1000.0 / flash_total_mb as f64).round() / 10.0 } else { 0.0 };

    json!({
        "model": model,
        "cpuModel": cpu_model,
        "cpuCores": cpu_cores,
        "cpuUsagePercent": cpu_usage,
        "loadAverage": load_average,
        "temperatureC": read_temperature_celsius(),
        "ramTotalMb": ram_total_mb,
        "ramUsedMb": ram_used_mb,
        "ramPercent": ram_percent,
        "flashTotalMb": flash_total_mb,
        "flashUsedMb": flash_used_mb,
        "flashPercent": flash_percent,
        "dnsServer": dns_ping_server_ip(dns),
        "dnsPingMs": measure_dns_ping_ms(&dns_ping_server_ip(dns), working_dir),
    })
}

fn settings_view(config: &AppConfig, service: &ServiceSettings) -> Value {
    json!({
        "enabled": service.enabled,
        "vpnEnabled": service.vpn_enabled,
        "autoReconnect": service.auto_reconnect,
        "allowLan": config.general.allow_lan,
        "ipv6": config.general.ipv6,
        "transparentProxy": config.transparent_proxy.enabled,
        "tcpMode": if config.transparent_proxy.transparent { "tproxy" } else { "redirect" },
        "udp": config.transparent_proxy.udp,
        "dnsHijack": config.transparent_proxy.dns_hijack,
        "killSwitch": config.transparent_proxy.kill_switch,
        "logLevel": config.general.log_level.as_str(),
        "mixedPort": config.general.mixed_port.unwrap_or(7890),
        "apiPort": config.general.external_controller.parse::<SocketAddr>().map(|address| address.port()).unwrap_or(9090),
        "routingMark": config.general.routing_mark,
        "fixMtu": config.general.fix_mtu,
        "mtu": config.general.mtu,
        "dnsTunnelIsolation": config.network_compat.dns_tunnel_isolation,
        "blockLanDoh": config.network_compat.block_lan_doh,
        "utlsFingerprint": config.network_compat.utls_fingerprint,
        "utlsProfile": config.network_compat.utls_profile,
        "tlsFragment": config.network_compat.tls_fragment,
        "blockQuic": config.network_compat.block_quic,
        "blockIpv6Leak": config.general.block_ipv6_leak,
        "autoCheckUpdates": config.updates.auto_check,
        "autoUpdateMeow": config.updates.auto_update_meow,
        "autoUpdatePurrwall": config.updates.auto_update_purrwall,
        "purrwallRepo": if config.updates.purrwall_repo.trim().is_empty() { crate::updates::DEFAULT_PURRWALL_REPO.to_owned() } else { config.updates.purrwall_repo.clone() },
        "meowRepo": config.updates.meow_repo,
    })
}

fn dns_view(dns: &DnsConfig) -> Value {
    json!({
        "enabled": dns.enabled,
        "mode": dns.enhanced_mode.as_str(),
        "listen": dns.listen,
        "fakeIpRange": dns.fake_ip_range,
        "nameservers": dns.nameserver,
    })
}

fn rule_view(index: usize, rule: &Rule) -> Value {
    json!({
        "id": format!("rule-{}", index + 1),
        "type": rule.kind.as_str(),
        "value": rule.value.as_deref().unwrap_or(""),
        "target": rule.target,
        "noResolve": rule.no_resolve,
        "listId": rule.list_id,
    })
}

fn dedup_trimmed(values: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for value in values {
        let trimmed = value.trim().to_owned();
        if !trimmed.is_empty() && seen.insert(trimmed.clone()) {
            out.push(trimmed);
        }
    }
    out
}

fn next_user_list_id(lists: &[UserList]) -> String {
    let used: BTreeSet<&str> = lists.iter().map(|list| list.id.as_str()).collect();
    let mut number = 1_usize;
    loop {
        let candidate = format!("u{number}");
        if !used.contains(candidate.as_str()) {
            return candidate;
        }
        number += 1;
    }
}

fn rule_index(rules: &[Rule], id: &str) -> std::result::Result<Option<usize>, RpcError> {
    if id.is_empty() { return Ok(None); }
    let number = id.strip_prefix("rule-").and_then(|value| value.parse::<usize>().ok())
        .filter(|number| *number > 0).ok_or_else(|| RpcError::new("RULE_NOT_FOUND", "unknown rule identifier"))?;
    let index = number - 1;
    Ok((index < rules.len()).then_some(index))
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct AwgPingSample {
    ifname: String,
    ms: Option<f64>,
    unix_millis: u64,
}

fn run_awg_ping(ifname: &str, target_ip: &str) -> Option<f64> {
    if !cfg!(target_os = "linux") || !Path::new("/bin/ping").exists() { return None; }
    let output = Command::new("/bin/ping").args(["-I", ifname, "-c", "1", "-W", "2", target_ip]).output();
    let out = output.ok()?;
    if !out.status.success() { return None; }
    parse_ping_avg_ms(&String::from_utf8_lossy(&out.stdout))
}

fn refresh_awg_ping_cache(working_dir: &str, samples: Vec<(String, String)>, target_ip: &str) -> BTreeMap<String, (Option<u64>, bool)> {
    let cache_path = Path::new(working_dir).join("awg-ping.json");
    let mut map: BTreeMap<String, AwgPingSample> = fs::read(&cache_path).ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok()).unwrap_or_default();
    for (name, ifname) in &samples {
        let ms = run_awg_ping(ifname, target_ip).or_else(|| run_awg_ping(ifname, "9.9.9.9"));
        map.insert(name.clone(), AwgPingSample { ifname: ifname.clone(), ms, unix_millis: now_millis() });
    }
    if !samples.is_empty() {
        let _ = write_json_atomic(&cache_path, &map);
    }
    samples.iter().map(|(name, _)| {
        let ms = map.get(name).and_then(|s| s.ms).map(|v| v.round().max(0.0) as u64);
        (name.clone(), (ms, ms.is_some()))
    }).collect()
}

fn cached_awg_tunnel_stats(working_dir: &str, config: &AppConfig, target_ip: &str) -> BTreeMap<String, (Option<u64>, bool)> {
    let now_ms = now_millis();
    let cache_path = Path::new(working_dir).join("awg-ping.json");
    let map: BTreeMap<String, AwgPingSample> = fs::read(&cache_path).ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok()).unwrap_or_default();
    let mut stale = Vec::new();
    let mut result = BTreeMap::new();
    for profile in &config.amneziawg {
        let ifname = profile.interface_name();
        match map.get(&profile.name) {
            Some(entry) if entry.ifname == ifname && now_ms.saturating_sub(entry.unix_millis) < 2_500 => {
                let ms = entry.ms.map(|v| v.round().max(0.0) as u64);
                result.insert(profile.name.clone(), (ms, ms.is_some()));
            }
            _ => stale.push((profile.name.clone(), ifname)),
        }
    }
    if !stale.is_empty() {
        result.extend(refresh_awg_ping_cache(working_dir, stale, target_ip));
    }
    result
}

fn proxies_view(config: &AppConfig, api: Option<&Value>, awg_stats: &BTreeMap<String, (Option<u64>, bool)>, fresh_delays: &BTreeMap<String, u64>) -> Vec<Value> {
    let api_map = api.and_then(|value| value.get("proxies")).and_then(Value::as_object);
    let mut output = Vec::new();
    let mut seen = BTreeSet::new();
    for proxy in &config.proxies {
        let name = proxy.name();
        let protocol = config_proxy_protocol(proxy);
        seen.insert(name.to_owned());
        let live = api_map.and_then(|map| map.get(name));
        output.push(json!({
            "id": name,
            "name": name,
            "protocol": protocol,
            "server": proxy_server(proxy),
            "latency": if protocol == "direct" { None } else { fresh_delays.get(name).copied().or_else(|| live.and_then(proxy_delay)) },
            "healthy": live.and_then(|value| value.get("alive")).and_then(Value::as_bool),
            "udp": config_proxy_udp(proxy),
        }));
    }
    for profile in &config.amneziawg {
        let stats = awg_stats.get(&profile.name);
        output.push(json!({
            "id": profile.name,
            "name": profile.name,
            "protocol": "wireguard",
            "server": format!("{}:{}", profile.server, profile.port),
            "latency": stats.and_then(|s| s.0),
            "healthy": stats.map(|s| s.1).unwrap_or(false),
            "udp": true,
        }));
        seen.insert(profile.name.clone());
    }
    if let Some(map) = api_map {
        for (name, live) in map {
            if seen.contains(name) { continue; }
            let kind = live.get("type").and_then(Value::as_str).unwrap_or("");
            if let Some(protocol) = api_proxy_protocol(kind) {
                if name == "DIRECT" || name == "REJECT" { continue; }
                output.push(json!({
                    "id": name, "name": name, "protocol": protocol, "server": "Proxy provider",
                    "latency": fresh_delays.get(name).copied().or_else(|| proxy_delay(live)), "healthy": live.get("alive").and_then(Value::as_bool),
                    "udp": live.get("udp").and_then(Value::as_bool).unwrap_or(false),
                }));
                seen.insert(name.clone());
            }
        }
    }
    let direct = api_map.and_then(|map| map.get("DIRECT"));
    output.push(json!({ "id": "DIRECT", "name": "DIRECT", "protocol": "direct", "server": "Локальный маршрут", "latency": null, "healthy": true, "udp": false }));
    let _ = direct;
    output.push(json!({ "id": "REJECT", "name": "REJECT", "protocol": "reject", "server": "Блокировка", "latency": null, "healthy": true, "udp": true }));
    output
}

fn groups_view(config: &AppConfig, api: Option<&Value>) -> Vec<Value> {
    let api_map = api.and_then(|value| value.get("proxies")).and_then(Value::as_object);
    let mut output = Vec::new();
    let mut seen = BTreeSet::new();
    for group in &config.proxy_groups {
        seen.insert(group.name.clone());
        output.push(group_value(&group.name, group.kind, &group.proxies, api_map));
    }
    if !config.proxy_groups.iter().any(|g| g.name == "VPN") {
        let mut members: Vec<String> = config.amneziawg.iter().map(|p| p.name.clone()).collect();
        for proxy in &config.proxies {
            if let Proxy::Direct(d) = proxy {
                if d.interface_name.is_some() && !members.contains(&d.name) { members.push(d.name.clone()); }
            }
        }
        if !members.is_empty() {
            members.push("DIRECT".to_owned());
            seen.insert("VPN".to_owned());
            output.push(group_value("VPN", GroupType::Select, &members, api_map));
        }
    }
    if let Some(map) = api_map {
        for (name, live) in map {
            if seen.contains(name) || name == "GLOBAL" { continue; }
            // Hide internal 1-member selector wrappers synthesized for interface leafs.
            if live.get("hidden").and_then(Value::as_bool) == Some(true) { continue; }
            let kind = match live.get("type").and_then(Value::as_str) {
                Some("Selector") => Some(GroupType::Select),
                Some("URLTest") => Some(GroupType::UrlTest),
                Some("Fallback") => Some(GroupType::Fallback),
                _ => None,
            };
            if let Some(kind) = kind {
                let empty = Vec::new();
                let members = live.get("all").and_then(Value::as_array).map(|items| items.iter().filter_map(Value::as_str).map(str::to_owned).collect::<Vec<_>>()).unwrap_or(empty);
                output.push(group_value(name, kind, &members, api_map));
            }
        }
    }
    output
}

fn group_value(name: &str, kind: GroupType, configured_members: &[String], api_map: Option<&Map<String, Value>>) -> Value {
    let live = api_map.and_then(|map| map.get(name));
    let mut members = configured_members.to_vec();
    if let Some(live_members) = live.and_then(|value| value.get("all")).and_then(Value::as_array) {
        for member in live_members.iter().filter_map(Value::as_str) {
            if !members.iter().any(|existing| existing == member) { members.push(member.to_owned()); }
        }
    }
    if let Some(active) = live.and_then(|value| value.get("now")).and_then(Value::as_str) {
        if !members.iter().any(|member| member == active) { members.push(active.to_owned()); }
    }
    let active = live.and_then(|value| value.get("now")).and_then(Value::as_str).map(str::to_owned)
        .or_else(|| members.first().cloned()).unwrap_or_default();
    json!({ "id": name, "name": name, "kind": kind.as_str(), "active": active, "proxies": members })
}

fn proxy_delay(value: &Value) -> Option<u64> {
    value.get("history").and_then(Value::as_array).and_then(|history| history.last())
        .and_then(|entry| entry.get("delay")).and_then(Value::as_u64).filter(|d| *d > 0)
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct MeowDelaySample {
    ms: u64,
    unix_millis: u64,
}

fn record_meow_delays(working_dir: &str, entries: &BTreeMap<String, u64>) {
    if entries.is_empty() { return; }
    let cache_path = Path::new(working_dir).join("proxy-delay.json");
    let now_ms = now_millis();
    let mut map: BTreeMap<String, MeowDelaySample> = fs::read(&cache_path).ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok()).unwrap_or_default();
    map.retain(|_, v| now_ms.saturating_sub(v.unix_millis) < 86_400_000);
    for (name, ms) in entries {
        if *ms > 0 {
            map.insert(name.clone(), MeowDelaySample { ms: *ms, unix_millis: now_ms });
        }
    }
    let _ = write_json_atomic(&cache_path, &map);
}

fn fresh_meow_delays(working_dir: &str) -> BTreeMap<String, u64> {
    let now_ms = now_millis();
    fs::read(Path::new(working_dir).join("proxy-delay.json")).ok()
        .and_then(|bytes| serde_json::from_slice::<BTreeMap<String, MeowDelaySample>>(&bytes).ok())
        .map(|map| map.into_iter()
            .filter(|(_, v)| v.ms > 0 && now_ms.saturating_sub(v.unix_millis) < 30 * 60_000)
            .map(|(k, v)| (k, v.ms)).collect())
        .unwrap_or_default()
}

fn config_proxy_protocol(proxy: &Proxy) -> &'static str {
    match proxy {
        Proxy::Vless(_) => "vless",
        Proxy::Shadowsocks(_) => "shadowsocks",
        Proxy::Trojan(_) => "trojan",
        Proxy::Vmess(_) => "vmess",
        Proxy::Hysteria2(_) => "hysteria2",
        Proxy::Direct(_) => "direct",
    }
}

fn config_proxy_udp(proxy: &Proxy) -> bool {
    match proxy {
        Proxy::Vless(proxy) => proxy.udp,
        Proxy::Shadowsocks(proxy) => proxy.udp,
        Proxy::Trojan(proxy) => proxy.udp,
        Proxy::Vmess(proxy) => proxy.udp,
        Proxy::Hysteria2(proxy) => proxy.udp,
        Proxy::Direct(proxy) => proxy.udp,
    }
}

fn proxy_server(proxy: &Proxy) -> &str {
    match proxy {
        Proxy::Vless(proxy) => &proxy.server,
        Proxy::Shadowsocks(proxy) => &proxy.server,
        Proxy::Trojan(proxy) => &proxy.server,
        Proxy::Vmess(proxy) => &proxy.server,
        Proxy::Hysteria2(proxy) => &proxy.server,
        Proxy::Direct(proxy) => proxy.interface_name.as_deref().unwrap_or("Локальный маршрут"),
    }
}

fn api_proxy_protocol(kind: &str) -> Option<&'static str> {
    match kind.to_ascii_lowercase().as_str() {
        "vless" => Some("vless"), "ss" | "shadowsocks" => Some("shadowsocks"), "trojan" => Some("trojan"),
        "vmess" => Some("vmess"), "hysteria2" | "hy2" => Some("hysteria2"), "wireguard" => Some("wireguard"), _ => None,
    }
}

fn clients_view(connections: Option<&Value>) -> Vec<Value> {
    struct ClientAggregate { connections: u64, download: u64, upload: u64, target: String, last_seen: String }
    let mut clients: BTreeMap<String, ClientAggregate> = BTreeMap::new();
    if let Some(items) = connections.and_then(|value| value.get("connections")).and_then(Value::as_array) {
        for item in items.iter().take(5000) {
            let metadata = item.get("metadata").unwrap_or(&Value::Null);
            let Some(address) = metadata.get("sourceIP").and_then(Value::as_str).filter(|value| !value.is_empty()) else { continue };
            let entry = clients.entry(address.to_owned()).or_insert_with(|| ClientAggregate {
                connections: 0, download: 0, upload: 0, target: "DIRECT".to_owned(), last_seen: iso_now(),
            });
            entry.connections += 1;
            entry.download = entry.download.saturating_add(item.get("download").and_then(Value::as_u64).unwrap_or(0));
            entry.upload = entry.upload.saturating_add(item.get("upload").and_then(Value::as_u64).unwrap_or(0));
            if let Some(chain) = item.get("chains").and_then(Value::as_array).and_then(|chains| chains.first()).and_then(Value::as_str) {
                entry.target = chain.to_owned();
            }
            if let Some(start) = item.get("start").and_then(Value::as_str) { entry.last_seen = start.to_owned(); }
            if clients.len() >= 200 { break; }
        }
    }
    let names = dhcp_names();
    clients.into_iter().map(|(address, client)| {
        let name = names.get(&address).cloned().unwrap_or_else(|| address.clone());
        json!({ "id": address, "address": address, "name": name, "connections": client.connections, "download": client.download, "upload": client.upload, "target": client.target, "lastSeen": client.last_seen })
    }).collect()
}

fn dhcp_names() -> BTreeMap<String, String> {
    let mut names = BTreeMap::new();
    if let Ok(text) = fs::read_to_string("/tmp/dhcp.leases") {
        for line in text.lines().take(5000) {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() >= 4 && fields[3] != "*" && fields[2].parse::<IpAddr>().is_ok() {
                let hostname: String = fields[3].chars().filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.' | '_')).take(64).collect();
                if !hostname.is_empty() { names.insert(fields[2].to_owned(), hostname); }
            }
        }
    }
    names
}

fn default_diagnostics() -> Vec<Value> {
    ["config", "meow", "api", "dns", "gateway"].into_iter().map(|id| {
        let label = match id { "config" => "Конфигурация", "meow" => "Meow -t", "api" => "Control API", "dns" => "DNS", _ => "Firewall/TPROXY" };
        json!({ "id": id, "label": label, "status": "not-run", "detail": "Проверка ещё не запускалась", "checkedAt": Value::Null })
    }).collect()
}

fn upsert_diagnostic(list: &mut Vec<Value>, id: &str, label: &str, passed: bool, detail: &str) {
    upsert_diagnostic_detail(list, id, label, passed, detail)
}

fn upsert_diagnostic_detail(list: &mut Vec<Value>, id: &str, label: &str, passed: bool, detail: &str) {
    let detail: String = detail.chars().take(500).collect();
    let item = json!({ "id": id, "label": label, "status": if passed { "passed" } else { "failed" }, "detail": detail, "checkedAt": iso_now() });
    if let Some(existing) = list.iter_mut().find(|value| value.get("id").and_then(Value::as_str) == Some(id)) {
        *existing = item;
    } else {
        list.push(item);
    }
}

fn set_proxy_name(proxy: &mut Proxy, name: &str) {
    match proxy {
        Proxy::Vless(proxy) => proxy.name = name.to_owned(),
        Proxy::Shadowsocks(proxy) => proxy.name = name.to_owned(),
        Proxy::Trojan(proxy) => proxy.name = name.to_owned(),
        Proxy::Vmess(proxy) => proxy.name = name.to_owned(),
        Proxy::Hysteria2(proxy) => proxy.name = name.to_owned(),
        Proxy::Direct(proxy) => proxy.name = name.to_owned(),
    }
}

fn string_param<'a>(params: &'a Value, name: &str) -> std::result::Result<&'a str, RpcError> {
    let value = params.get(name).and_then(Value::as_str).ok_or_else(|| RpcError::new("INVALID_PARAMS", format!("{name} must be a string")))?;
    if value.is_empty() || value.len() > 512 || value.contains(['\r', '\n', '\0']) {
        return Err(RpcError::new("INVALID_PARAMS", format!("{name} has an invalid length or control characters")));
    }
    Ok(value)
}

struct OperationLock {
    #[cfg(unix)] file: File,
    #[cfg(not(unix))] path: PathBuf,
}

impl OperationLock {
    fn acquire(path: &Path) -> std::result::Result<Self, RpcError> {
        if let Some(parent) = path.parent() { fs::create_dir_all(parent).map_err(|error| RpcError::new("BUSY", error.to_string()))?; }
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let file = OpenOptions::new().create(true).write(true).open(path).map_err(|error| RpcError::new("BUSY", error.to_string()))?;
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err(RpcError::new("BUSY", "another PurrWall RPC mutation is in progress"));
            }
            Ok(Self { file })
        }
        #[cfg(not(unix))]
        {
            OpenOptions::new().create_new(true).write(true).open(path).map_err(|_| RpcError::new("BUSY", "another PurrWall RPC mutation is in progress"))?;
            Ok(Self { path: path.to_owned() })
        }
    }
}

impl Drop for OperationLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN); }
        }
        #[cfg(not(unix))]
        { let _ = fs::remove_file(&self.path); }
    }
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    write_atomic(path, &serde_json::to_vec(value)?)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() { fs::create_dir_all(parent)?; }
    let name = path.file_name().ok_or_else(|| Error::Message("atomic path must name a file".to_owned()))?;
    let nonce = now_unix_nanos();
    let temporary = path.with_file_name(format!(".{}.{}.{}.tmp", name.to_string_lossy(), id(), nonce));
    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))?;
        }
        replace_file(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() { let _ = fs::remove_file(&temporary); }
    result
}

#[cfg(unix)]
fn replace_file(source: &Path, destination: &Path) -> Result<()> {
    fs::rename(source, destination)?;
    Ok(())
}

#[cfg(not(unix))]
fn replace_file(source: &Path, destination: &Path) -> Result<()> {
    if destination.exists() { fs::remove_file(destination)?; }
    fs::rename(source, destination)?;
    Ok(())
}

fn procd_state() -> (bool, Option<u32>) {
    let output = Command::new(crate::ubus_bin()).args(["call", "service", "list", "{\"name\":\"purrwall\"}"]).output();
    let Ok(output) = output else { return (false, None) };
    if !output.status.success() { return (false, None); }
    let Ok(value) = serde_json::from_slice::<Value>(&output.stdout) else { return (false, None) };
    let Some(instances) = value.get("purrwall").and_then(|value| value.get("instances")).and_then(Value::as_object) else { return (false, None) };
    for instance in instances.values() {
        if instance.get("running").and_then(Value::as_bool) == Some(true) {
            return (true, instance.get("pid").and_then(Value::as_u64).map(|pid| pid as u32));
        }
    }
    (false, None)
}

#[cfg(unix)]
fn process_uptime_seconds(pid: Option<u32>) -> Option<u64> {
    let pid = pid?;
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_name = &stat[stat.rfind(')')? + 1..];
    let fields = after_name.split_whitespace().collect::<Vec<_>>();
    let start_ticks = fields.get(19)?.parse::<u64>().ok()?;
    let uptime = fs::read_to_string("/proc/uptime").ok()?;
    let uptime_seconds = uptime.split_whitespace().next()?.parse::<f64>().ok()?;
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if hz <= 0 { return None; }
    Some((uptime_seconds - start_ticks as f64 / hz as f64).max(0.0) as u64)
}

#[cfg(not(unix))]
fn process_uptime_seconds(_pid: Option<u32>) -> Option<u64> { Some(0) }

fn dns_probe(dns: &DnsConfig) -> std::result::Result<String, String> {
    if !dns.enabled { return Ok("Встроенный DNS выключен по конфигурации".to_owned()); }
    let listen = dns.listen.parse::<SocketAddr>().map_err(|_| "Некорректный адрес DNS listener".to_owned())?;
    let target_ip = if listen.ip().is_unspecified() {
        if listen.is_ipv4() { IpAddr::V4(Ipv4Addr::LOCALHOST) } else { "::1".parse().expect("literal IPv6") }
    } else { listen.ip() };
    let target = SocketAddr::new(target_ip, listen.port());
    let bind: SocketAddr = if target.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
    let socket = UdpSocket::bind(bind).map_err(|error| format!("DNS socket bind failed: {error}"))?;
    socket.set_read_timeout(Some(Duration::from_secs(2))).ok();
    socket.set_write_timeout(Some(Duration::from_secs(2))).ok();
    socket.connect(target).map_err(|error| format!("DNS connect failed: {error}"))?;
    let id = (now_unix() as u16) ^ (id() as u16);
    let mut packet = Vec::with_capacity(64);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100_u16.to_be_bytes());
    packet.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    for label in ["www", "example", "com"] { packet.push(label.len() as u8); packet.extend_from_slice(label.as_bytes()); }
    packet.extend_from_slice(&[0, 0, 1, 0, 1]);
    socket.send(&packet).map_err(|error| format!("DNS query send failed: {error}"))?;
    let mut response = [0_u8; 2048];
    let size = socket.recv(&mut response).map_err(|error| format!("DNS query timed out: {error}"))?;
    if size < 12 || response[0..2] != id.to_be_bytes() { return Err("DNS response has wrong transaction ID or is truncated".to_owned()); }
    if response[2] & 0x80 == 0 { return Err("DNS response is not a response packet".to_owned()); }
    let rcode = response[3] & 0x0f;
    if rcode > 3 { return Err(format!("DNS upstream returned SERVFAIL/refused rcode {rcode}")); }
    Ok(format!("UDP DNS ответ за listener {} (rcode {rcode})", dns.listen))
}

fn sensitive_values(config: &AppConfig) -> Vec<String> {
    let mut values = vec![config.general.secret.clone()];
    for proxy in &config.proxies {
        match proxy {
            Proxy::Vless(proxy) => {
                values.push(proxy.uuid.clone());
                if let Some(reality) = &proxy.reality { values.push(reality.public_key.clone()); }
            }
            Proxy::Shadowsocks(proxy) => values.push(proxy.password.clone()),
            Proxy::Trojan(proxy) => values.push(proxy.password.clone()),
            Proxy::Vmess(proxy) => values.push(proxy.uuid.clone()),
            Proxy::Hysteria2(proxy) => {
                values.push(proxy.password.clone());
                if let Some(password) = &proxy.obfs_password { values.push(password.clone()); }
            }
            Proxy::Direct(_) => {}
        }
    }
    for profile in &config.amneziawg {
        values.push(profile.private_key.clone());
        if let Some(psk) = &profile.preshared_key { values.push(psk.clone()); }
    }
    values.extend(config.rule_providers.values().map(|provider| provider.url.clone()));
    values.extend(config.proxy_providers.iter().map(|provider| provider.url.clone()));
    values.extend(config.subscriptions.iter().map(|subscription| subscription.url.clone()));
    values.sort_by_key(|value| std::cmp::Reverse(value.len()));
    values.retain(|value| !value.is_empty());
    values.dedup();
    values
}

fn redact_safe(input: &str, secrets: &[String]) -> String { redact(input, secrets) }

fn now_unix() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() }
fn now_millis() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64 }
fn now_unix_nanos() -> u128 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos() }

pub(crate) fn iso_now() -> String {
    let seconds = now_unix() as i64;
    let days = seconds.div_euclid(86_400);
    let seconds_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = seconds_of_day / 3600;
    let minute = (seconds_of_day % 3600) / 60;
    let second = seconds_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn adblock_rpc_draft_snapshot_and_domain_check_work() {
        let (_root, mut server) = test_server("adblock-rpc");
        let initial = server.dispatch("snapshot", &json!({})).unwrap();
        assert_eq!(initial["adblock"]["enabled"], false);
        assert_eq!(initial["adblock"]["list"], "pro");
        assert!(initial["adblock"]["presets"].as_array().unwrap().len() == 5);

        let updated = server.dispatch("update_adblock", &json!({
            "adblock": {
                "enabled": true, "list": "multi", "extraLists": ["doh", "smarttv_ads", "doh"],
                "autoUpdate": true, "allowDomains": "sub.example.org\n", "blockDomains": ["badads.test"]
            }
        })).unwrap();
        assert_eq!(updated["snapshot"]["dirty"], true);
        assert_eq!(updated["snapshot"]["adblock"]["list"], "multi");
        assert_eq!(updated["snapshot"]["adblock"]["extraLists"], json!(["doh", "smarttv_ads"]));
        assert_eq!(updated["snapshot"]["adblock"]["allowDomainsText"], "sub.example.org");

        let bad = server.dispatch("update_adblock", &json!({ "adblock": { "enabled": true, "list": "bogus" } }));
        assert!(bad.is_err(), "unknown preset must be rejected");
        let bad_dom = server.dispatch("update_adblock", &json!({ "adblock": { "enabled": true, "allowDomains": ["not a domain"] } }));
        assert!(bad_dom.is_err(), "invalid domain must be rejected");

        // Seed compiled lists locally and verify domain checker through RPC dispatch.
        let cfg = server.candidate_config(&server.meta().unwrap()).unwrap().adblock;
        let big: String = (0..61_000).map(|i| format!("adhost{i}.net\n")).collect();
        let src = PathBuf::from(&server.settings.working_dir).join("adblock/src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("multi.txt"), big).unwrap();
        crate::adblock::build_lists_now(&server.settings, &cfg, false, false, None).unwrap();
        let checked = server.dispatch("adblock_check", &json!({ "domain": "foo.adhost7.net" })).unwrap();
        assert_eq!(checked["state"], "blocked");
        let invalid = server.dispatch("adblock_check", &json!({ "domain": "??" })).unwrap();
        assert_eq!(invalid["state"], "invalid");
    }

    #[test]
    fn stale_applying_flag_self_heals_when_operation_lock_free() {
        let (_root, mut server) = test_server("stale-applying");
        let mut meta = server.meta().unwrap();
        meta.applying = true;
        meta.apply_started = now_unix().saturating_sub(60);
        server.save_meta(&meta).unwrap();

        // Any mutating RPC acquires non-blocking flock first and clears stale flag.
        let res = server.dispatch("update_adblock", &json!({
            "adblock": { "enabled": false, "list": "light" }
        }));
        assert!(res.is_ok(), "stale applying must not block RPC: {:?}", res.err().map(|e| e.message));
        assert_eq!(res.unwrap()["snapshot"]["applying"], false);
    }

    fn test_server(name: &str) -> (PathBuf, RpcServer) {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/test-data").join(format!("rpc-{name}-{}", id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let unavailable_address = listener.local_addr().unwrap();
        drop(listener);
        let mut config = AppConfig::example();
        config.general.external_controller = unavailable_address.to_string();
        config.general.secret = "test-only-api-secret".to_owned();
        let config_path = root.join("etc/config.json");
        fs::create_dir_all(config_path.parent().unwrap()).unwrap();
        fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
        let settings = ServiceSettings {
            enabled: false,
            config_path: config_path.to_string_lossy().into_owned(),
            state_dir: root.join("state").to_string_lossy().into_owned(),
            working_dir: root.join("tmp").to_string_lossy().into_owned(),
            meow_path: "/usr/bin/meow".to_owned(),
            apply_timeout_secs: 1,
            auto_reconnect: true,
            vpn_enabled: true,
        };
        let uci_path = root.join("etc/config/purrwall");
        fs::create_dir_all(uci_path.parent().unwrap()).unwrap();
        // Settings contains platform paths for Store; the synthetic UCI file is
        // only a fixed production-shaped input and is not rendered back.
        fs::write(&uci_path, ServiceSettings { enabled: false, ..ServiceSettings::default() }.render().unwrap()).unwrap();
        let server = RpcServer::new(settings, uci_path).unwrap();
        (root, server)
    }

    #[test]
    fn draft_save_revert_and_secret_free_snapshot_work_together() {
        let (_root, mut server) = test_server("drafts");
        let initial = server.dispatch("snapshot", &json!({})).unwrap();
        assert_eq!(initial["dirty"], false);
        assert_eq!(initial["service"]["state"], "stopped");
        let serialized = serde_json::to_string(&initial).unwrap();
        assert!(!serialized.contains("test-only-api-secret"));
        assert!(!serialized.contains("11111111-1111-4111-8111-111111111111"));
        assert!(!serialized.contains("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));

        let mut settings = initial["settings"].clone();
        settings["logLevel"] = json!("debug");
        let draft = server.dispatch("update_settings", &json!({ "settings": settings })).unwrap();
        assert_eq!(draft["snapshot"]["dirty"], true);
        assert_eq!(draft["snapshot"]["settings"]["logLevel"], "debug");
        let saved = server.dispatch("save", &json!({})).unwrap();
        assert_eq!(saved["snapshot"]["dirty"], false);
        assert_eq!(saved["snapshot"]["settings"]["logLevel"], "debug");

        let mut changed = saved["snapshot"]["settings"].clone();
        changed["logLevel"] = json!("warn");
        server.dispatch("update_settings", &json!({ "settings": changed })).unwrap();
        let reverted = server.dispatch("revert", &json!({})).unwrap();
        assert_eq!(reverted["snapshot"]["settings"]["logLevel"], "debug");
        assert_eq!(reverted["snapshot"]["dirty"], false);
        assert!(server.store.load_draft().unwrap().is_none());
    }

    #[test]
    fn router_metrics_parsers_handle_openwrt_cpu_stat_and_meminfo() {
        let s1 = parse_cpu_stat_totals("cpu  100 0 50 800 50 0 0 0 0 0").unwrap();
        let s2 = parse_cpu_stat_totals("cpu  120 0 60 830 60 0 0 0 0 0").unwrap();
        assert_eq!(s1, (1000, 850));
        let pct = cpu_usage_percent(s1, s2).unwrap();
        assert_eq!(pct, 42.9); // delta total = 70, delta idle = 40, busy = 30 -> 42.9%
        assert_eq!(parse_meminfo_kb("MemTotal: 512000 kB\nMemFree: 100000 kB\nMemAvailable: 380000 kB\n"), (512000, 380000));
        let arm = parse_cpu_info("processor\t: 0\nmodel name\t: ARMv7 Processor rev 4\nHardware\t: MediaTek MT7621\nprocessor\t: 1\n");
        assert_eq!(arm.1, 2);
        assert_eq!(arm.0, "ARMv7 Processor rev 4");
        let mtk = parse_cpu_info("processor\t: 0\nsystem type\t: MediaTek MT7981\nHardware\t: MT7981\nprocessor\t: 1\nprocessor\t: 2\nprocessor\t: 3\n");
        assert_eq!(mtk.0, "MT7981");
        assert_eq!(mtk.1, 4);
    }

    #[test]
    fn empty_purrwall_repo_falls_back_to_default_in_settings_view() {
        let mut cfg = AppConfig::example();
        cfg.updates.purrwall_repo = "   ".to_owned();
        let v = settings_view(&cfg, &ServiceSettings::default());
        assert_eq!(v.get("purrwallRepo").and_then(|x| x.as_str()), Some(crate::updates::DEFAULT_PURRWALL_REPO));
    }

    #[test]
    fn settings_dto_validates_mtu_and_unsupported_tls_fragment() {
        let (_root, mut server) = test_server("mtu-toggles");
        let mut settings = server.dispatch("snapshot", &json!({})).unwrap()["settings"].clone();
        assert_eq!(settings["fixMtu"], false);
        assert_eq!(settings["mtu"], 1280);
        assert_eq!(settings["dnsTunnelIsolation"], false);
        assert_eq!(settings["blockLanDoh"], false);
        assert_eq!(settings["utlsFingerprint"], false);
        assert_eq!(settings["tlsFragment"], false);

        settings["fixMtu"] = json!(true);
        settings["mtu"] = json!(1360);
        settings["dnsTunnelIsolation"] = json!(true);
        settings["blockLanDoh"] = json!(true);
        settings["utlsFingerprint"] = json!(true);
        settings["utlsProfile"] = json!("chrome");
        let updated = server.dispatch("update_settings", &json!({ "settings": settings.clone() })).unwrap();
        assert_eq!(updated["snapshot"]["settings"]["mtu"], 1360);
        assert_eq!(updated["snapshot"]["settings"]["fixMtu"], true);
        assert_eq!(updated["snapshot"]["dns"]["enabled"], true);

        let mut bad_mtu = settings.clone();
        bad_mtu["mtu"] = json!(1600);
        assert!(server.dispatch("update_settings", &json!({ "settings": bad_mtu })).is_err());

        let mut fragment_on = settings.clone();
        fragment_on["tlsFragment"] = json!(true);
        assert!(server.dispatch("update_settings", &json!({ "settings": fragment_on })).is_err());
    }

    #[test]
    fn proxy_delay_and_fresh_cache_unify_ping_and_hide_zero() {
        assert_eq!(proxy_delay(&json!({ "history": [{ "delay": 0 }] })), None);
        assert_eq!(proxy_delay(&json!({ "history": [{ "delay": 97 }] })), Some(97));
        assert_eq!(proxy_delay(&json!({ "history": [] })), None);

        let root = std::env::temp_dir().join(format!("purrwall-delay-test-{}-{}", std::process::id(), id()));
        let _ = fs::create_dir_all(&root);
        let dir = root.to_string_lossy().to_string();
        record_meow_delays(&dir, &BTreeMap::from([("nodeA".to_owned(), 112_u64), ("nodeB".to_owned(), 0_u64)]));
        let fresh = fresh_meow_delays(&dir);
        assert_eq!(fresh.get("nodeA").copied(), Some(112));
        assert!(!fresh.contains_key("nodeB"), "zero delay must never be cached as a valid ping");

        let mut config = AppConfig::example();
        config.proxies = Vec::new();
        let view = proxies_view(&config, None, &BTreeMap::new(), &fresh);
        let direct = view.iter().find(|p| p.get("name").and_then(Value::as_str) == Some("DIRECT")).unwrap();
        assert!(direct.get("latency").unwrap().is_null(), "DIRECT latency must be null, not 0");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_group_returns_partial_results_well_before_rpcd_timeout() {
        use std::io::BufRead;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_flag = std::sync::Arc::clone(&stop);
        std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let started = Instant::now();
            while !stop_flag.load(std::sync::atomic::Ordering::Relaxed) && started.elapsed() < Duration::from_secs(15) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        std::thread::spawn(move || {
                            use std::io::Write;
                            let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
                            let mut first_line = String::new();
                            let _ = reader.read_line(&mut first_line);
                            if first_line.contains("/delay") {
                                std::thread::sleep(Duration::from_secs(6));
                                return; // simulate hung upstream delay probe
                            }
                            let body = if first_line.contains("/version") { "{\"version\":\"0.33.3\"}" }
                                else if first_line.contains("/proxies") { "{\"proxies\":{}}" } else { "{\"connections\":[]}" };
                            let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                        });
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(20)),
                }
            }
        });

        let (root, mut server) = test_server("test-group-budget");
        let config_file = root.join("etc/config.json");
        let mut config: AppConfig = serde_json::from_slice(&fs::read(&config_file).unwrap()).unwrap();
        config.general.external_controller = addr.to_string();
        config.proxy_groups[0].proxies = (0..24).map(|i| format!("slow-node-{i}")).collect();
        fs::write(&config_file, serde_json::to_vec_pretty(&config).unwrap()).unwrap();

        let started = Instant::now();
        let result = server.test_group_with_budget("Proxy", Duration::from_millis(1600)).unwrap();
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(6), "test_group took too long: {elapsed:?}");
        let msg = result["message"].as_str().unwrap();
        assert!(msg.contains("Проверка группы Proxy"), "{msg}");
        assert!(result["snapshot"]["proxies"].is_array());
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn amneziawg_import_and_delete_never_expose_keys() {
        let (_root, mut server) = test_server("awg");
        let conf = "[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.8.0.2/32
Jc = 3
Jmin = 40
Jmax = 70
S1 = 100
S2 = 120
H1 = 1111
H2 = 2222
H3 = 3333
H4 = 4444
[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
AllowedIPs = 0.0.0.0/0
Endpoint = awg-one.example:51820
";
        let r1 = server.dispatch("import_amneziawg", &json!({ "content": conf, "format": "conf", "name": "NL Region" })).unwrap();
        assert_eq!(r1["snapshot"]["amneziawg"].as_array().unwrap().len(), 1);
        assert_eq!(r1["snapshot"]["dirty"], true);
        assert!(r1["snapshot"]["groups"].as_array().unwrap().iter().any(|g| g["name"] == "VPN"));

        let payload = base64_encode_test(conf.as_bytes());
        let vpn_uri = format!("vpn://{payload}");
        let r2 = server.dispatch("import_amneziawg", &json!({ "content": vpn_uri, "format": "vpn" })).unwrap();
        assert_eq!(r2["snapshot"]["amneziawg"].as_array().unwrap().len(), 2);
        let serialized = serde_json::to_string(&r2).unwrap();
        assert!(!serialized.contains("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
        assert!(!serialized.contains("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="));
        assert!(!serialized.contains(&payload));

        let name0 = r2["snapshot"]["amneziawg"][0]["name"].as_str().unwrap().to_owned();
        let d1 = server.dispatch("delete_amneziawg", &json!({ "name": name0 })).unwrap();
        assert_eq!(d1["snapshot"]["amneziawg"].as_array().unwrap().len(), 1);
        assert!(server.dispatch("delete_amneziawg", &json!({ "name": name0 })).is_err());
    }

    #[test]
    fn user_lists_crud_and_materialization_via_rpc() {
        let (_root, mut server) = test_server("userlists");
        let initial = server.dispatch("snapshot", &json!({})).unwrap();
        assert_eq!(initial["userLists"], json!([]));
        assert!(initial["communityCatalog"].as_array().unwrap().len() >= 20);

        let r1 = server.dispatch("save_user_list", &json!({ "list": {
            "name": "Мой YouTube и сайты", "target": "Proxy",
            "communityLists": ["youtube", "telegram"],
            "domainsText": "example.com, full:exact.org // точный\n*.cdn.example.net",
            "subnetsText": "8.8.8.8, 10.20.0.0/16", "noResolve": true
        } })).unwrap();
        assert_eq!(r1["snapshot"]["userLists"].as_array().unwrap().len(), 1);
        assert_eq!(r1["snapshot"]["userLists"][0]["id"], "u1");
        assert_eq!(r1["snapshot"]["dirty"], true);
        let rules = r1["snapshot"]["rules"].as_array().unwrap();
        assert_eq!(rules.last().unwrap()["type"], "MATCH");
        assert!(rules.iter().any(|r| r["type"] == "DOMAIN-SUFFIX" && r["value"] == "example.com" && r["target"] == "Proxy" && r["listId"] == "u1"));
        assert!(rules.iter().any(|r| r["type"] == "DOMAIN" && r["value"] == "exact.org"));
        assert!(rules.iter().any(|r| r["type"] == "IP-CIDR" && r["value"] == "8.8.8.8/32" && r["noResolve"] == true));
        assert!(rules.iter().any(|r| r["type"] == "RULE-SET" && r["value"] == "ul-u1-d-youtube"));

        // Manual rules still work; list-owned rules are protected.
        let r2 = server.dispatch("save_rule", &json!({ "rule": {
            "id": "", "type": "DOMAIN-SUFFIX", "value": "manual.example", "target": "DIRECT", "noResolve": false
        } })).unwrap();
        let owned_id = r2["snapshot"]["rules"].as_array().unwrap().iter()
            .find(|r| r["listId"] == "u1").unwrap()["id"].as_str().unwrap().to_owned();
        assert!(server.dispatch("delete_rule", &json!({ "id": owned_id })).is_err());
        assert!(server.dispatch("move_rule", &json!({ "id": owned_id, "direction": "up" })).is_err());

        // MATCH rule target IS editable (and stays the single final MATCH).
        let match_id = r2["snapshot"]["rules"].as_array().unwrap().iter()
            .find(|r| r["type"] == "MATCH").unwrap()["id"].as_str().unwrap().to_owned();
        let m_upd = server.dispatch("save_rule", &json!({ "rule": {
            "id": match_id, "type": "MATCH", "value": "", "target": "DIRECT", "noResolve": false
        } })).unwrap();
        let m_rules = m_upd["snapshot"]["rules"].as_array().unwrap();
        assert_eq!(m_rules.last().unwrap()["target"], "DIRECT");
        assert_eq!(m_rules.iter().filter(|r| r["type"] == "MATCH").count(), 1);

        // Invalid domain and unknown menu item are rejected cleanly.
        assert!(server.dispatch("save_user_list", &json!({ "list": {
            "name": "Bad", "target": "DIRECT", "domainsText": "https://bad.example/path"
        } })).is_err());
        assert!(server.dispatch("save_user_list", &json!({ "list": {
            "name": "Bad2", "target": "DIRECT", "communityLists": ["no_such_menu_item"]
        } })).is_err());

        // NetShift modes: dynamic rows vs disabled inputs.
        let dyn_res = server.dispatch("save_user_list", &json!({ "list": {
            "id": "u1", "name": "Мой YouTube и сайты", "target": "Proxy",
            "domainListType": "dynamic", "domains": ["dyn1.example, full:dyn2.example"],
            "domainsText": "ignored.example",
            "subnetListType": "disabled", "subnets": ["5.6.7.8"], "subnetsText": "9.9.9.9"
        } })).unwrap();
        let saved_ul = &dyn_res["snapshot"]["userLists"][0];
        assert_eq!(saved_ul["domainListType"], "dynamic");
        assert_eq!(saved_ul["subnetListType"], "disabled");
        let dyn_rules = dyn_res["snapshot"]["rules"].as_array().unwrap();
        assert!(dyn_rules.iter().any(|r| r["value"] == "dyn1.example"));
        assert!(dyn_rules.iter().any(|r| r["value"] == "dyn2.example"));
        assert!(dyn_rules.iter().all(|r| r["value"] != "ignored.example" && r["value"] != "5.6.7.8/32" && r["value"] != "9.9.9.9/32"));

        // Second list and ordering via move_user_list.
        let r3 = server.dispatch("save_user_list", &json!({ "list": {
            "name": "Прямой список", "target": "DIRECT", "subnetsText": "1.2.3.0/24"
        } })).unwrap();
        assert_eq!(r3["snapshot"]["userLists"].as_array().unwrap().len(), 2);
        assert_eq!(r3["snapshot"]["userLists"][1]["id"], "u2");
        let moved = server.dispatch("move_user_list", &json!({ "id": "u2", "direction": "up" })).unwrap();
        assert_eq!(moved["snapshot"]["userLists"][0]["id"], "u2");
        assert!(server.dispatch("move_user_list", &json!({ "id": "u2", "direction": "up" })).is_err());

        let deleted = server.dispatch("delete_user_list", &json!({ "id": "u1" })).unwrap();
        assert_eq!(deleted["snapshot"]["userLists"].as_array().unwrap().len(), 1);
        let rules_after = deleted["snapshot"]["rules"].as_array().unwrap();
        assert!(rules_after.iter().all(|r| r["listId"].is_null() || r["listId"] == "u2"));
        assert!(rules_after.iter().any(|r| r["value"] == "manual.example"));
        assert!(rules_after.iter().all(|r| r["value"] != "ul-u1-d-youtube"));
    }

    fn base64_encode_test(bytes: &[u8]) -> String {
        const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let v = (u32::from(chunk[0]) << 16) | (u32::from(chunk.get(1).copied().unwrap_or(0)) << 8) | u32::from(chunk.get(2).copied().unwrap_or(0));
            out.push(TABLE[((v >> 18) & 63) as usize] as char);
            out.push(TABLE[((v >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 { TABLE[((v >> 6) & 63) as usize] as char } else { '=' });
            out.push(if chunk.len() > 2 { TABLE[(v & 63) as usize] as char } else { '=' });
        }
        out
    }

    #[test]
    fn final_match_cannot_be_deleted_or_moved_and_new_rule_preserves_it() {
        let (_root, mut server) = test_server("rules");
        let initial = server.dispatch("snapshot", &json!({})).unwrap();
        let rules = initial["rules"].as_array().unwrap();
        let last_id = rules.last().unwrap()["id"].as_str().unwrap();
        assert!(server.dispatch("delete_rule", &json!({ "id": last_id })).is_err());
        assert!(server.dispatch("move_rule", &json!({ "id": last_id, "direction": "up" })).is_err());
        let added = server.dispatch("save_rule", &json!({ "rule": {
            "id": "", "type": "DOMAIN-SUFFIX", "value": "test.example", "target": "DIRECT", "noResolve": false
        } })).unwrap();
        let rules = added["snapshot"]["rules"].as_array().unwrap();
        assert_eq!(rules[rules.len() - 2]["value"], "test.example");
        assert_eq!(rules.last().unwrap()["target"], initial["rules"].as_array().unwrap().last().unwrap()["target"]);
        assert_eq!(rules.last().unwrap()["type"], "MATCH");
    }

    #[test]
    fn http_client_supports_chunked_and_bearer_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut bytes = Vec::new();
            let mut buffer = [0_u8; 1024];
            loop {
                let size = socket.read(&mut buffer).unwrap();
                if size == 0 { break; }
                bytes.extend_from_slice(&buffer[..size]);
                if bytes.windows(4).any(|part| part == b"\r\n\r\n") { break; }
            }
            let request = String::from_utf8_lossy(&bytes);
            assert!(request.contains("Authorization: Bearer chunk-secret"));
            let body = br#"{"version":"v-test"}"#;
            let response = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:X}\r\n", body.len());
            socket.write_all(response.as_bytes()).unwrap();
            socket.write_all(body).unwrap();
            socket.write_all(b"\r\n0\r\n\r\n").unwrap();
        });
        let config = AppConfig { general: purrwall_core::config::GeneralConfig { external_controller: address.to_string(), secret: "chunk-secret".to_owned(), ..Default::default() }, ..AppConfig::example() };
        let client = MeowClient::new(&config).unwrap();
        assert_eq!(client.version().unwrap(), "v-test");
        handle.join().unwrap();
        assert_eq!(encode_segment("Group 1/東京"), "Group%201%2F%E6%9D%B1%E4%BA%AC");
    }

    #[test]
    fn import_and_subscription_methods_never_expose_subscription_url() {
        let (_root, mut server) = test_server("subscriptions");
        let imported = server.dispatch("import_proxy", &json!({ "link": "ss://YWVzLTI1Ni1nY206c2VjcmV0@127.0.0.1:8388#New%20Node" })).unwrap();
        assert!(imported["snapshot"]["proxies"].as_array().unwrap().iter().any(|proxy| proxy["name"] == "New-Node"));
        let url = "https://private.example/subscription/top-secret-token";
        let saved = server.dispatch("save_subscription", &json!({ "name": "main", "url": url, "interval": 3600, "proxy": "DIRECT" })).unwrap();
        assert_eq!(saved["snapshot"]["subscriptions"][0]["name"], "main");
        assert!(!serde_json::to_string(&saved).unwrap().contains("top-secret-token"));
        let updated = server.dispatch("save_subscription", &json!({ "name": "main", "interval": 7200 })).unwrap();
        assert_eq!(updated["snapshot"]["subscriptions"][0]["interval"], 7200);
        let meta = server.meta().unwrap();
        assert_eq!(meta.draft.unwrap().subscriptions[0].url, url);
        let deleted = server.dispatch("delete_subscription", &json!({ "name": "main" })).unwrap();
        assert_eq!(deleted["snapshot"]["subscriptions"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn timestamps_are_rfc3339() {
        assert_eq!(iso_now().len(), 20);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
    }

    #[test]
    fn set_doh_persists_and_snapshots_default_off_then_on_off() {
        let (_dir, mut server) = test_server("set-doh");
        let s0 = server.dispatch("snapshot", &json!({})).unwrap();
        assert_eq!(s0["doh"]["enabled"], false);
        let s1 = server.dispatch("set_doh", &json!({ "enabled": true, "httpPort": 18053, "httpsPort": 18443, "clientIp": "203.0.113.7", "serverUrl": "https://203.0.113.7:9443/cgi-bin/dns-query" })).unwrap();
        assert_eq!(s1["snapshot"]["doh"]["enabled"], true);
        assert_eq!(s1["snapshot"]["doh"]["httpsPort"], 18443);
        assert_eq!(s1["snapshot"]["dirty"], false);
        // Toggling with only `enabled` must preserve clientIp, ports and serverUrl.
        let s1b = server.dispatch("set_doh", &json!({ "enabled": false })).unwrap();
        assert_eq!(s1b["snapshot"]["doh"]["clientIp"], "203.0.113.7");
        assert_eq!(s1b["snapshot"]["doh"]["httpsPort"], 18443);
        assert_eq!(s1b["snapshot"]["doh"]["serverUrl"], "https://203.0.113.7:9443/cgi-bin/dns-query");
        let s1c = server.dispatch("set_doh", &json!({ "enabled": true })).unwrap();
        assert_eq!(s1c["snapshot"]["doh"]["clientIp"], "203.0.113.7");
        assert_eq!(s1c["snapshot"]["doh"]["enabled"], true);
        let bad = server.dispatch("set_doh", &json!({ "enabled": true, "httpPort": 1053, "httpsPort": 18443 }));
        assert!(bad.is_err(), "conflicting DoH port must be rejected");
        let s2 = server.dispatch("set_doh", &json!({ "enabled": false })).unwrap();
        assert_eq!(s2["snapshot"]["doh"]["enabled"], false);
    }

    #[test]
    fn amnezia_premium_rpc_surface_and_validation() {
        let (_dir, mut server) = test_server("amnezia-premium-rpc");
        let s0 = server.dispatch("snapshot", &json!({})).unwrap();
        assert_eq!(s0["amneziaPremium"]["storedKey"], false);
        assert_eq!(s0["amneziaPremium"]["hasCatalog"], false);
        assert!(server.dispatch("amnezia_premium_import", &json!({ "countryCode": "nl; bad" })).is_err());
        assert!(server.dispatch("amnezia_premium_revoke", &json!({ "countryCode": "nl" })).is_err());
        assert!(server.dispatch("amnezia_premium_login", &json!({})).is_err());
        assert!(server.dispatch("amnezia_premium_switch", &json!({ "countryCode": "in" })).is_err(), "switch without stored key must fail");
        assert!(server.dispatch("amnezia_premium_switch", &json!({ "countryCode": "in; rm" })).is_err());
        let clear = server.dispatch("amnezia_premium_clear", &json!({})).unwrap();
        assert_eq!(clear["snapshot"]["amneziaPremium"]["storedKey"], json!(false));
        assert!(server.dispatch("dns_probe", &json!({ "servers": ["not-a-dns"] })).is_err());
    }
}
