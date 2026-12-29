use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use purrwall_core::{AppConfig, Error, Result};

use crate::awg::AwgManager;
use crate::gateway::SystemGateway;
use crate::store::ApplyRuntime;
use crate::uci::ServiceSettings;

pub struct ProcdMeowRuntime {
    meow_path: PathBuf,
    working_dir: PathBuf,
    init_script: PathBuf,
    controller: SocketAddr,
    timeout: Duration,
    api_secret: String,
    secrets: Vec<String>,
    config: AppConfig,
    gateway: SystemGateway,
    state_dir: PathBuf,
}

impl ProcdMeowRuntime {
    /// Service-only operations such as stop do not require a readable config.
    pub fn for_service(settings: &ServiceSettings) -> Result<Self> {
        Self::new(settings, &AppConfig::example())
    }

    pub fn new(settings: &ServiceSettings, config: &AppConfig) -> Result<Self> {
        let controller = config.general.external_controller.parse()
            .map_err(|_| Error::Message("external controller must be a numeric socket address".to_owned()))?;
        Ok(Self {
            meow_path: settings.meow_path.clone().into(),
            working_dir: settings.working_dir.clone().into(),
            init_script: "/etc/init.d/purrwall".into(),
            controller,
            timeout: Duration::from_secs(settings.apply_timeout_secs),
            api_secret: config.general.secret.clone(),
            secrets: sensitive_values(config),
            config: config.clone(),
            gateway: SystemGateway::new(settings),
            state_dir: settings.state_dir.clone().into(),
        })
    }

    #[cfg(test)]
    fn for_readiness_test(controller: SocketAddr, timeout: Duration) -> Self {
        let settings = ServiceSettings::default();
        let mut runtime = Self::new(&settings, &AppConfig::example()).expect("default controller address is valid");
        runtime.controller = controller;
        runtime.timeout = timeout;
        runtime.api_secret.clear();
        runtime
    }

    fn service_command(&self, action: &str, applying: bool) -> Result<()> {
        let output = Command::new(&self.init_script)
            .arg(action)
            .env("PURRWALL_APPLY", if applying { "1" } else { "0" })
            .output()
            .map_err(|error| Error::Message(format!("cannot execute procd init script: {error}")))?;
        if output.status.success() {
            Ok(())
        } else {
            let detail = redact(&String::from_utf8_lossy(&output.stderr), &self.secrets);
            Err(Error::Message(format!("procd {action} failed: {}", detail.trim())))
        }
    }

    fn restart_clean_meow(&self) -> Result<()> {
        let _ = self.service_command("stop", true);
        kill_stale_meow_for_working_dir(&self.working_dir.to_string_lossy());
        self.service_command("start", true)
    }

    pub fn wait_ready(&mut self) -> Result<()> {
        <Self as ApplyRuntime>::readiness(self)
    }

    fn probe_once(&self) -> Result<()> {
        let stream = TcpStream::connect_timeout(&self.controller, Duration::from_millis(800))
            .map_err(|_| Error::Message("Meow API is not accepting connections".to_owned()))?;
        stream.set_read_timeout(Some(Duration::from_millis(800)))?;
        stream.set_write_timeout(Some(Duration::from_millis(800)))?;
        let authorization = if self.api_secret.is_empty() { String::new() } else { format!("Authorization: Bearer {}\r\n", self.api_secret) };
        let request = format!("GET /version HTTP/1.1\r\nHost: {}\r\n{authorization}Connection: close\r\n\r\n", self.controller);
        let mut stream = stream;
        stream.write_all(request.as_bytes())?;
        let mut response = Vec::new();
        stream.take(8192).read_to_end(&mut response)?;
        let response = String::from_utf8_lossy(&response);
        let (head, body) = response.split_once("\r\n\r\n")
            .ok_or_else(|| Error::Message("Meow API returned an incomplete HTTP response".to_owned()))?;
        if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
            return Err(Error::Message("Meow API readiness returned a non-200 status".to_owned()));
        }
        let value: serde_json::Value = serde_json::from_str(body.trim())
            .map_err(|_| Error::Message("Meow API /version returned invalid JSON".to_owned()))?;
        if value.get("version").and_then(|value| value.as_str()).is_none() {
            return Err(Error::Message("Meow API /version has no version field".to_owned()));
        }
        Ok(())
    }
}

impl ApplyRuntime for ProcdMeowRuntime {
    fn activation_required(&mut self) -> Result<bool> {
        let output = Command::new(crate::ubus_bin())
            .args(["call", "service", "list", "{\"name\":\"purrwall\"}"])
            .output()
            .map_err(|error| Error::Message(format!("cannot query procd service state: {error}")))?;
        if !output.status.success() {
            return Err(Error::Message(format!("cannot query procd service state: {}", String::from_utf8_lossy(&output.stderr).trim())));
        }
        let value: serde_json::Value = serde_json::from_slice(&output.stdout)
            .map_err(|_| Error::Message("procd returned invalid service state JSON".to_owned()))?;
        service_is_running(&value)
    }

    fn validate_candidate(&mut self, candidate: &Path) -> Result<()> {
        let candidate = fs::canonicalize(candidate)?;
        let output = Command::new(&self.meow_path)
            .arg("-d").arg(&self.working_dir)
            .arg("-f").arg(&candidate)
            .arg("-t")
            .output()
            .map_err(|error| Error::Message(format!("cannot execute Meow: {error}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let detail = redact(&format!("{stderr}\n{stdout}"), &self.secrets);
            return Err(Error::Message(format!("Meow rejected candidate: {}", detail.trim())));
        }
        // Preflight AmneziaWG kernel support BEFORE store replaces current files,
        // touches gateway rules or restarts Meow (activation_started stays false).
        if !self.config.amneziawg.is_empty() {
            ensure_awg_kernel_ready()?;
        }
        Ok(())
    }

    fn apply(&mut self, current: &Path) -> Result<()> {
        if !current.is_file() {
            return Err(Error::Message("current Meow candidate is missing".to_owned()));
        }
        // Bring up kernel AmneziaWG interfaces before firewall and Meow restart.
        AwgManager::new(&self.state_dir).sync(&self.config.amneziawg, self.config.general.mtu_ceiling())?;
        // Install firewall state with the kill-switch guard before restarting Meow.
        self.gateway.apply(&self.config)?;
        self.restart_clean_meow()
    }

    fn readiness(&mut self) -> Result<()> {
        let deadline = Instant::now() + self.timeout;
        let mut last_error = Error::Message("Meow readiness timed out".to_owned());
        while Instant::now() < deadline {
            match self.probe_once() {
                Ok(()) => return self.gateway.ready(),
                Err(error) => last_error = error,
            }
            thread::sleep(Duration::from_millis(200));
        }
        Err(last_error)
    }

    fn rollback(&mut self, previous: Option<&AppConfig>) -> Result<()> {
        if let Some(previous) = previous {
            AwgManager::new(&self.state_dir).sync(&previous.amneziawg, previous.general.mtu_ceiling())?;
            self.gateway.apply(previous)?;
            self.restart_clean_meow()?;
            return self.readiness();
        }
        let service = self.service_command("stop", false);
        kill_stale_meow_for_working_dir(&self.working_dir.to_string_lossy());
        // Explicit stop must leave direct internet working, never a kill-switch blackhole.
        let gateway = self.gateway.disable();
        match (service, gateway) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
            (Err(first), Err(second)) => Err(Error::Message(format!("{first}; {second}"))),
        }
    }
}

/// Kill untracked orphan Meow processes started with our working directory (`-d <dir>`),
/// so an orphan left by a previous procd generation can never hold DNS port 1053 or
/// proxy ports and prevent the new instance from binding. Other users' Meow instances
/// with different working dirs are never touched.
pub(crate) fn kill_stale_meow_for_working_dir(working_dir: &str) {
    if !cfg!(target_os = "linux") { return; }
    let normalized = working_dir.trim_end_matches('/');
    let out = match Command::new("pidof").arg("meow").output() {
        Ok(o) if o.status.success() => o.stdout,
        _ => return,
    };
    let me = std::process::id();
    for token in String::from_utf8_lossy(&out).split_whitespace() {
        let Ok(pid) = token.parse::<u32>() else { continue };
        if pid == me { continue; }
        let Ok(bytes) = fs::read(format!("/proc/{pid}/cmdline")) else { continue };
        let args: Vec<String> = bytes.split(|b| *b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        let ours = args.windows(2).any(|w| w[0] == "-d" && w[1].trim_end_matches('/') == normalized);
        if ours {
            let killed = Command::new("kill").args(["-9", &pid.to_string()]).status().map(|s| s.success()).unwrap_or(false);
            if !killed {
                let _ = Command::new("/bin/kill").args(["-9", &pid.to_string()]).status();
            }
        }
    }
    thread::sleep(Duration::from_millis(150));
}

fn service_is_running(value: &serde_json::Value) -> Result<bool> {
    let service = value.get("purrwall").and_then(|value| value.as_object());
    let Some(service) = service else { return Ok(false) };
    let instances = service.get("instances").and_then(|value| value.as_object())
        .ok_or_else(|| Error::Message("procd service state has no instances object".to_owned()))?;
    Ok(instances.values().any(|instance| instance.get("running").and_then(|value| value.as_bool()) == Some(true)))
}

#[cfg(target_os = "linux")]
fn ensure_awg_kernel_ready() -> Result<()> {
    if Path::new("/sys/module/amneziawg").exists() {
        return Ok(());
    }
    // Try loading the module from /lib/modules/<kernel>/extra or updates.
    let loaded = Command::new("/sbin/modprobe")
        .arg("amneziawg")
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
        || Command::new("modprobe")
            .arg("amneziawg")
            .output()
            .map(|out| out.status.success())
            .unwrap_or(false);
    if loaded || Path::new("/sys/module/amneziawg").exists() {
        return Ok(());
    }
    Err(Error::Message(
        "AmneziaWG: модуль ядра kmod-amneziawg не установлен. Применение отменено — текущее соединение НЕ перезапускалось. Переустановите PurrWall (install.sh сам подберёт модуль под вашу OpenWrt) и повторите Apply."
            .to_owned(),
    ))
}

#[cfg(not(target_os = "linux"))]
fn ensure_awg_kernel_ready() -> Result<()> {
    Ok(())
}

fn sensitive_values(config: &AppConfig) -> Vec<String> {
    let mut values = vec![config.general.secret.clone()];
    for proxy in &config.proxies {
        match proxy {
            purrwall_core::config::Proxy::Vless(proxy) => {
                values.push(proxy.uuid.clone());
                if let Some(reality) = &proxy.reality { values.push(reality.public_key.clone()); }
            }
            purrwall_core::config::Proxy::Shadowsocks(proxy) => values.push(proxy.password.clone()),
            purrwall_core::config::Proxy::Trojan(proxy) => values.push(proxy.password.clone()),
            purrwall_core::config::Proxy::Vmess(proxy) => values.push(proxy.uuid.clone()),
            purrwall_core::config::Proxy::Hysteria2(proxy) => {
                values.push(proxy.password.clone());
                if let Some(password) = &proxy.obfs_password { values.push(password.clone()); }
            }
            purrwall_core::config::Proxy::Direct(_) => {}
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

pub fn redact(input: &str, secrets: &[String]) -> String {
    let mut output = input.to_owned();
    for secret in secrets.iter().filter(|secret| !secret.is_empty()) {
        output = output.replace(secret, "[REDACTED]");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn procd_state_requires_an_actual_running_instance() {
        let stopped: serde_json::Value = serde_json::json!({"purrwall": {"instances": {"instance1": {"running": false}}}});
        let running: serde_json::Value = serde_json::json!({"purrwall": {"instances": {"instance1": {"running": true}}}});
        assert!(!service_is_running(&stopped).unwrap());
        assert!(service_is_running(&running).unwrap());
        assert!(!service_is_running(&serde_json::json!({})).unwrap());
        assert!(service_is_running(&serde_json::json!({"purrwall": {}})).is_err());
    }

    #[test]
    fn secrets_and_subscription_urls_are_redacted() {
        let secrets = vec!["secret-password".to_owned(), "https://private.example/token".to_owned()];
        assert_eq!(redact("bad secret-password from https://private.example/token", &secrets), "bad [REDACTED] from [REDACTED]");
    }

    #[test]
    fn readiness_requires_real_version_response() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = [0_u8; 1024];
            let _ = socket.read(&mut request).unwrap();
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\n{\"version\":\"v0.33.3\",\"meta\":true}").unwrap();
        });
        let mut runtime = ProcdMeowRuntime::for_readiness_test(address, Duration::from_secs(1));
        runtime.readiness().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn readiness_rejects_non_json_success() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = [0_u8; 1024];
            let _ = socket.read(&mut request).unwrap();
            socket.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nnot-json").unwrap();
        });
        let mut runtime = ProcdMeowRuntime::for_readiness_test(address, Duration::from_millis(300));
        assert!(runtime.readiness().is_err());
        server.join().unwrap();
    }
}
