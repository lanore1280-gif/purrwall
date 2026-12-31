use std::env;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{ExitCode, id};

use purrwall_controller::{AwgManager, ProcdMeowRuntime, ServiceSettings, Store, SystemGateway, handle_rpc};
use purrwall_core::{AppConfig, Error, Result, render, validate};

const UCI_CONFIG: &str = "/etc/config/purrwall";
const HELP: &str = "PurrWall — native OpenWrt controller\n\
\n\
USAGE:\n\
    purrwall check <config.json>\n\
    purrwall render <config.json> [--output <meow-config.json>]\n\
    purrwall apply [config.json]\n\
    purrwall recover\n\
    purrwall service <start|stop|restart>\n\
    purrwall gateway <apply|stop|disable|boot-guard|hotplug> [config.json]
    purrwall update auto-check
    purrwall features [--lite|--full] [--adblock on|off] [--adblock-stats on|off] [--doh on|off] [--dns-priority on|off] [--watchdog on|off] [--kernel <id>] [--print]
    purrwall adblock ensure
    purrwall awg <sync|down> [config.json]
    purrwall migrate-netshift <uci> <netshift-state-dir> [--output config.json]\n\
    purrwall example\n\
    purrwall --version\n\
\n\
COMMANDS:\n\
    check      Parse and validate without changing any files\n\
    render     Validate and render a Meow JSON/YAML 1.2 candidate\n\
    apply      Validate, optionally restart a running service, and commit\n\
    recover    Restore the active normalized and rendered generation\n\
    service    Start, stop or restart through procd with readiness checks\n\
    example    Print a placeholder configuration; no real credentials included\n\
\n\
Apply and service commands read service settings from /etc/config/purrwall.\n";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("purrwall: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let mut arguments = env::args_os().skip(1);
    let Some(command) = arguments.next() else {
        print!("{HELP}");
        return Ok(());
    };

    match command.to_string_lossy().as_ref() {
        "check" => {
            let path = required_path(arguments.next(), "check requires <config.json>")?;
            ensure_no_arguments(arguments)?;
            let config = read_config(&path)?;
            validate(&config)?;
            println!(
                "OK: schema {}, backend {:?}, {} proxy(s), {} group(s), {} rule(s)",
                config.schema_version,
                config.backend,
                config.proxies.len(),
                config.proxy_groups.len(),
                config.rules.len()
            );
        }
        "render" => {
            let path = required_path(arguments.next(), "render requires <config.json>")?;
            let mut output = None;
            while let Some(argument) = arguments.next() {
                if argument == "--output" || argument == "-o" {
                    if output.is_some() {
                        return Err(Error::Message(
                            "--output may be specified only once".to_owned(),
                        ));
                    }
                    output = Some(required_path(
                        arguments.next(),
                        "--output requires a file path",
                    )?);
                } else {
                    return Err(Error::Message(format!(
                        "unknown render argument: {}",
                        argument.to_string_lossy()
                    )));
                }
            }

            let config = read_config(&path)?;
            let yaml = render(&config)?;
            if let Some(path) = output {
                write_atomic(&path, yaml.as_bytes())?;
                eprintln!("validated Meow candidate written to {}", path.display());
            } else {
                print!("{yaml}");
            }
        }
        "apply" => {
            let settings = read_settings()?;
            let path = arguments.next().map(PathBuf::from).unwrap_or_else(|| settings.config_path.clone().into());
            ensure_no_arguments(arguments)?;
            let config = read_config(&path)?;
            purrwall_controller::adblock::ensure_files(&settings, &config.adblock, true).map_err(Error::Message)?;
            let store = open_store(&settings)?;
            let mut runtime = ProcdMeowRuntime::new(&settings, &config)?;
            let report = store.apply(&config, &mut runtime)?;
            println!("OK: revision {}, generation {}", report.revision, report.generation);
        }
        "recover" => {
            ensure_no_arguments(arguments)?;
            let settings = read_settings()?;
            let store = open_store(&settings)?;
            if store.recover_files()? {
                println!("OK: active generation restored");
            } else {
                println!("OK: no active generation; boot configuration left unchanged");
            }
        }
        "service" => {
            let action = required_path(arguments.next(), "service requires start, stop or restart")?;
            ensure_no_arguments(arguments)?;
            let action = action.to_str().ok_or_else(|| Error::Message("service action must be valid UTF-8".to_owned()))?;
            if !matches!(action, "start" | "stop" | "restart" | "ready" | "confirm" | "boot-ready") {
                return Err(Error::Message("unsupported service action".to_owned()));
            }
            let settings = read_settings()?;
            let store = open_store(&settings)?;
            match action {
                "stop" => {
                    let mut runtime = ProcdMeowRuntime::for_service(&settings)?;
                    store.stop(&mut runtime)?;
                    println!("OK: service stopped");
                }
                "ready" => {
                    let config = read_config(Path::new(&settings.config_path))?;
                    let mut runtime = ProcdMeowRuntime::new(&settings, &config)?;
                    runtime.wait_ready()?;
                    println!("OK: Meow and gateway are ready");
                }
                "confirm" => {
                    let config = read_config(Path::new(&settings.config_path))?;
                    let report = store.confirm_running(&config)?;
                    println!("OK: revision {} generation {} confirmed", report.revision, report.generation);
                }
                "boot-ready" => {
                    let config = read_config(Path::new(&settings.config_path))?;
                    let mut runtime = ProcdMeowRuntime::new(&settings, &config)?;
                    let readiness = runtime.wait_ready().and_then(|()| store.confirm_running(&config).map(|_| ()));
                    if let Err(error) = readiness {
                        let stop_error = store.stop(&mut runtime).err();
                        return Err(match stop_error {
                            Some(stop_error) => Error::Message(format!("boot readiness failed: {error}; stop failed: {stop_error}")),
                            None => Error::Message(format!("boot readiness failed; service stopped: {error}")),
                        });
                    }
                    println!("OK: boot configuration is ready and confirmed");
                }
                _ => {
                    let config = read_config(Path::new(&settings.config_path))?;
                    let mut runtime = ProcdMeowRuntime::new(&settings, &config)?;
                    let report = store.start(&mut runtime)?;
                    println!("OK: service {action} ready at revision {}", report.revision);
                }
            }
        }
        "uci-check" | "uci-normalize" => {
            let path = required_path(arguments.next(), "UCI path is required")?;
            let output = if command.to_string_lossy() == "uci-normalize" { arguments.next().map(PathBuf::from) } else { None };
            ensure_no_arguments(arguments)?;
            let settings = ServiceSettings::parse(&fs::read_to_string(&path)?)?;
            if let Some(output) = output { write_atomic(&output, settings.render()?.as_bytes())?; }
            println!("OK: UCI service settings are valid");
        }
        "gateway" => {
            let action = required_path(arguments.next(), "gateway requires apply, stop, disable or boot-guard")?;
            let action = action.to_str().ok_or_else(|| Error::Message("gateway action must be valid UTF-8".to_owned()))?;
            let settings = read_settings()?;
            let mut gateway = SystemGateway::new(&settings);
            match action {
                "apply" => {
                    let path = arguments.next().map(PathBuf::from).unwrap_or_else(|| PathBuf::from(&settings.config_path));
                    ensure_no_arguments(arguments)?;
                    gateway.apply(&read_config(&path)?)?;
                    println!("OK: gateway policy installed with guard until readiness");
                }
                "stop" => {
                    ensure_no_arguments(arguments)?;
                    gateway.stop()?;
                    println!("OK: gateway stopped");
                }
                "disable" => {
                    ensure_no_arguments(arguments)?;
                    gateway.disable()?;
                    println!("OK: gateway rules, routes and state removed");
                }
                "boot-guard" => {
                    ensure_no_arguments(arguments)?;
                    gateway.arm_boot_guard()?;
                    println!("OK: boot gateway guard checked");
                }
                "hotplug" => {
                    ensure_no_arguments(arguments)?;
                    gateway.hotplug_repair(&read_config(&PathBuf::from(&settings.config_path))?)?;
                    println!("OK: policy routes and upstream/AWG endpoint sets restored");
                }
                _ => return Err(Error::Message("gateway action must be apply, stop, disable, boot-guard or hotplug".to_owned())),
            }
        }
        "update" => {
            let action = required_path(arguments.next(), "update requires auto-check")?;
            ensure_no_arguments(arguments)?;
            if action.to_str() != Some("auto-check") {
                return Err(Error::Message("unknown update action (expected auto-check)".to_owned()));
            }
            let settings = read_settings()?;
            let engine = purrwall_controller::UpdateEngine::new(settings.clone(), purrwall_controller::updates::UpdatePaths::from_service(&settings));
            let checked = engine.auto_check()?;
            println!("OK: auto-check {}", if checked { "performed" } else { "skipped (disabled or already done within 24h)" });
            match purrwall_controller::adblock::auto_tick(&settings) {
                Ok(true) => println!("OK: adblock lists refreshed"),
                Ok(false) => {}
                Err(error) => eprintln!("WARNING: adblock auto-tick failed: {error}"),
            }
        }
        "features" => {
            let settings = read_settings()?;
            let mut preset_lite: Option<bool> = None;
            let mut adblock: Option<bool> = None;
            let mut adblock_stats: Option<bool> = None;
            let mut doh: Option<bool> = None;
            let mut dns_priority: Option<bool> = None;
            let mut watchdog: Option<bool> = None;
            let mut kernel: Option<String> = None;
            let mut print_only = false;

            fn parse_bool_token(raw: &str) -> Option<bool> {
                match raw.trim().to_ascii_lowercase().as_str() {
                    "on" | "true" | "yes" | "y" | "1" => Some(true),
                    "off" | "false" | "no" | "n" | "0" => Some(false),
                    _ => None,
                }
            }
            fn take_bool_flag<T: Iterator<Item = std::ffi::OsString>>(flag: &str, inline_val: Option<&str>, arguments: &mut T) -> std::result::Result<bool, Error> {
                if let Some(v) = inline_val {
                    return parse_bool_token(v).ok_or_else(|| Error::Message(format!("некорректное значение для {flag}: {v} (ожидалось on/off)")));
                }
                if let Some(next) = arguments.next() {
                    let s = next.to_string_lossy().to_string();
                    if let Some(b) = parse_bool_token(&s) { return Ok(b); }
                    return Err(Error::Message(format!("некорректное значение для {flag}: {s}")));
                }
                Err(Error::Message(format!("{flag} ожидает значение on/off")))
            }

            while let Some(arg) = arguments.next() {
                let s = arg.to_string_lossy().to_string();
                let (name, inline_val) = match s.split_once('=') {
                    Some((n, v)) => (n.to_owned(), Some(v)),
                    None => (s.clone(), None),
                };
                match name.as_str() {
                    "--lite" => preset_lite = Some(true),
                    "--full" => preset_lite = Some(false),
                    "--print" => print_only = true,
                    "--adblock" => adblock = Some(take_bool_flag("--adblock", inline_val, &mut arguments)?),
                    "--no-adblock" => adblock = Some(false),
                    "--adblock-stats" => adblock_stats = Some(take_bool_flag("--adblock-stats", inline_val, &mut arguments)?),
                    "--no-adblock-stats" => adblock_stats = Some(false),
                    "--doh" => doh = Some(take_bool_flag("--doh", inline_val, &mut arguments)?),
                    "--no-doh" => doh = Some(false),
                    "--dns-priority" => dns_priority = Some(take_bool_flag("--dns-priority", inline_val, &mut arguments)?),
                    "--no-dns-priority" => dns_priority = Some(false),
                    "--watchdog" => watchdog = Some(take_bool_flag("--watchdog", inline_val, &mut arguments)?),
                    "--no-watchdog" => watchdog = Some(false),
                    "--kernel" => {
                        let v = inline_val.map(str::to_owned).or_else(|| arguments.next().map(|x| x.to_string_lossy().to_string()))
                            .ok_or_else(|| Error::Message("--kernel ожидает идентификатор профиля".to_owned()))?;
                        kernel = Some(v);
                    }
                    other => return Err(Error::Message(format!("неизвестный параметр команды features: {other}"))),
                }
            }
            if print_only {
                let f = purrwall_controller::features::read_features(&settings);
                println!("{}", serde_json::to_string_pretty(&f)?);
            } else {
                let f = purrwall_controller::features::update_features(
                    &settings, preset_lite, adblock, adblock_stats, doh, dns_priority, watchdog, kernel,
                ).map_err(Error::Message)?;
                println!("{}", serde_json::to_string(&f)?);
            }
        }
        "apply-worker" => {
            ensure_no_arguments(arguments)?;
            let settings = read_settings()?;
            purrwall_controller::rpc::run_apply_worker(settings).map_err(Error::Message)?;
        }
        "doh-serve" => {
            ensure_no_arguments(arguments)?;
            let settings = read_settings()?;
            purrwall_controller::doh::doh_serve(&settings).map_err(Error::Message)?;
        }
        "doh-profile-cgi" => {
            ensure_no_arguments(arguments)?;
            let settings = read_settings()?;
            purrwall_controller::doh::doh_profile_cgi_main(&settings);
        }
        "doh-cgi" => {
            ensure_no_arguments(arguments)?;
            let settings = read_settings()?;
            purrwall_controller::doh::doh_cgi_main(&settings);
        }
        "doh-sync" => {
            ensure_no_arguments(arguments)?;
            let settings = read_settings()?;
            let config = read_config(Path::new(&settings.config_path))?;
            purrwall_controller::doh::sync_doh_service(&settings, &config.doh).map_err(Error::Message)?;
        }
        "doh-refresh" => {
            ensure_no_arguments(arguments)?;
            let settings = read_settings()?;
            purrwall_controller::doh::refresh_doh_on_wan_change(&settings).map_err(Error::Message)?;
        }
        "smartdns-serve" => {
            ensure_no_arguments(arguments)?;
            let settings = read_settings()?;
            purrwall_controller::smartdns::serve(&settings).map_err(Error::Message)?;
        }
        "smartdns-ensure" => {
            ensure_no_arguments(arguments)?;
            let settings = read_settings()?;
            let count = purrwall_controller::smartdns::refresh(&settings).map_err(Error::Message)?;
            purrwall_controller::smartdns::ensure_running(&settings).map_err(Error::Message)?;
            println!("OK: SmartDNS relay running, {count} community domain patterns");
        }
        "dns-priority-daemon" => {
            ensure_no_arguments(arguments)?;
            let settings = read_settings()?;
            purrwall_controller::dns_priority::run_dns_priority_daemon(&settings).map_err(Error::Message)?;
        }
        "adblock-stats-daemon" => {
            let iface = arguments.next().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "br-lan".to_owned());
            ensure_no_arguments(arguments)?;
            let settings = read_settings()?;
            purrwall_controller::adblock_stats::run_stats_daemon(&settings, &iface).map_err(Error::Message)?;
        }
        "adblock" => {
            let action = required_path(arguments.next(), "adblock requires ensure")?;
            ensure_no_arguments(arguments)?;
            if action.to_str() != Some("ensure") {
                return Err(Error::Message("unknown adblock action (expected ensure)".to_owned()));
            }
            let settings = read_settings()?;
            purrwall_controller::adblock::ensure_for_service(&settings).map_err(Error::Message)?;
            println!("OK: adblock files ready");
        }
        "rpc" => {
            let method = required_path(arguments.next(), "rpc requires a fixed method name")?;
            ensure_no_arguments(arguments)?;
            let method = method.to_str().ok_or_else(|| Error::Message("RPC method must be UTF-8".to_owned()))?;
            if !matches!(method, "snapshot" | "service" | "set_service_flags" | "traffic" | "delete_proxy" | "select_proxy" | "test_proxy" | "test_group" | "update_settings" | "update_dns" | "save_rule" | "delete_rule" | "move_rule" | "save_user_list" | "delete_user_list" | "move_user_list" | "save" | "apply" | "revert" | "validate" | "diagnostics" | "import_proxy" | "save_subscription" | "delete_subscription" | "import_amneziawg" | "delete_amneziawg" | "check_updates" | "update_meow" | "update_purrwall" | "update_adblock" | "adblock_refresh" | "adblock_check" | "set_doh" | "amnezia_premium_login" | "amnezia_premium_catalog" | "amnezia_premium_import" | "amnezia_premium_revoke" | "amnezia_premium_switch" | "amnezia_premium_clear" | "dns_probe") {
                return Err(Error::Message("unknown RPC method".to_owned()));
            }
            let mut input = Vec::new();
            std::io::stdin().take(4 * 1024 * 1024 + 1).read_to_end(&mut input)?;
            println!("{}", handle_rpc(method, &input));
        }
        "update-worker" => {
            let kind = required_path(arguments.next(), "update-worker requires meow or purrwall")?;
            let kind_str = kind.to_str().ok_or_else(|| Error::Message("kind must be UTF-8".to_owned()))?;
            ensure_no_arguments(arguments)?;
            let settings = read_settings()?;
            purrwall_controller::run_update_worker(settings, kind_str)?;
        }
        "adblock-worker" => {
            let flag = required_path(arguments.next(), "adblock-worker requires 0 or 1")?;
            let force = flag.to_str() == Some("1");
            ensure_no_arguments(arguments)?;
            let settings = read_settings()?;
            purrwall_controller::run_adblock_worker(settings, force).map_err(Error::Message)?;
        }
        "awg" => {
            let action = required_path(arguments.next(), "awg requires sync or down")?;
            let action_str = action.to_str().ok_or_else(|| Error::Message("awg action must be UTF-8".to_owned()))?;
            let settings = read_settings()?;
            let mut manager = AwgManager::new(&settings.state_dir);
            match action_str {
                "sync" => {
                    let path = arguments.next().map(PathBuf::from).unwrap_or_else(|| settings.config_path.clone().into());
                    ensure_no_arguments(arguments)?;
                    let config = read_config(&path)?;
                    manager.sync(&config.amneziawg, config.general.mtu_ceiling())?;
                    println!("OK: {} AmneziaWG interfaces synchronized", config.amneziawg.len());
                }
                "down" => {
                    ensure_no_arguments(arguments)?;
                    manager.teardown_all()?;
                    println!("OK: managed AmneziaWG interfaces removed");
                }
                _ => return Err(Error::Message("awg action must be sync or down".to_owned())),
            }
        }
        "migrate-netshift" => {
            let uci_path = required_path(arguments.next(), "migrate-netshift requires <uci-file> <netshift-state-dir> [--output file]")?;
            let state_dir = required_path(arguments.next(), "migrate-netshift requires <netshift-state-dir>")?;
            let mut output: Option<PathBuf> = None;
            while let Some(arg) = arguments.next() {
                if arg == "--output" || arg == "-o" {
                    output = Some(required_path(arguments.next(), "--output requires a path")?);
                } else {
                    return Err(Error::Message(format!("unexpected migrate-netshift argument: {}", arg.to_string_lossy())));
                }
            }
            let uci_text = fs::read_to_string(&uci_path)?;
            let mut feeds = Vec::new();
            let subs_dir = state_dir.join("subscriptions");
            if let Ok(entries) = fs::read_dir(&subs_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.extension().and_then(|s| s.to_str()) != Some("url") { continue; }
                    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("").to_owned();
                    let section = stem.split('.').next().unwrap_or("main").to_owned();
                    let json_path = subs_dir.join(format!("{stem}.json"));
                    if !json_path.is_file() { continue; }
                    let url = fs::read_to_string(&path)?.trim().to_owned();
                    let body = fs::read_to_string(&json_path)?;
                    feeds.push(purrwall_core::migrate::SubscriptionCacheInput { section, url, body, interval_seconds: None });
                }
            }
            feeds.sort_by(|a, b| a.section.cmp(&b.section));
            let (config, report) = purrwall_core::migrate::migrate_netshift(&uci_text, &feeds)?;
            if let Some(out) = output {
                write_atomic(&out, serde_json::to_string_pretty(&config)?.as_bytes())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&out, fs::Permissions::from_mode(0o600));
                }
                eprintln!("migrated config written to {}", out.display());
            } else {
                println!("{}", serde_json::to_string_pretty(&config)?);
            }
            eprintln!("imported nodes: {}, skipped outbounds: {}, VPN interfaces: {:?}, rule providers: {}, domain rules: {}, CIDR rules: {}",
                report.imported_nodes, report.skipped_outbounds, report.vpn_interfaces, report.rule_providers, report.domain_rules, report.cidr_rules);
            for (reason, count) in &report.skipped_reasons {
                eprintln!("skipped reason: {reason} ({count})");
            }
        }
        "example" => {
            ensure_no_arguments(arguments)?;
            println!("{}", serde_json::to_string_pretty(&AppConfig::example())?);
        }
        "--version" | "-V" | "version" => {
            ensure_no_arguments(arguments)?;
            println!("purrwall {}", env!("CARGO_PKG_VERSION"));
        }
        "--help" | "-h" | "help" => {
            ensure_no_arguments(arguments)?;
            print!("{HELP}");
        }
        unknown => {
            return Err(Error::Message(format!(
                "unknown command '{unknown}'\n\n{HELP}"
            )));
        }
    }

    Ok(())
}

fn required_path(value: Option<OsString>, message: &str) -> Result<PathBuf> {
    value.map(PathBuf::from).ok_or_else(|| {
        Error::Message(format!("{message}\n\n{HELP}"))
    })
}

fn ensure_no_arguments(mut arguments: impl Iterator<Item = OsString>) -> Result<()> {
    if let Some(argument) = arguments.next() {
        Err(Error::Message(format!(
            "unexpected argument: {}",
            argument.to_string_lossy()
        )))
    } else {
        Ok(())
    }
}

fn read_config(path: &Path) -> Result<AppConfig> {
    let input = fs::read_to_string(path)?;
    let mut config: AppConfig = serde_json::from_str(&input)?;
    purrwall_core::materialize_user_lists(&mut config)?;
    Ok(config)
}

fn read_settings() -> Result<ServiceSettings> {
    ServiceSettings::parse(&fs::read_to_string(UCI_CONFIG)?)
}

fn open_store(settings: &ServiceSettings) -> Result<Store> {
    Store::new(
        &settings.state_dir,
        &settings.config_path,
        Path::new(&settings.working_dir).join("candidates"),
    )
}

/// Replace a candidate atomically on Unix/OpenWrt. On platforms where rename
/// cannot replace an existing file, the old file is retained and an error is
/// returned. A stale temporary file is never overwritten.
fn write_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| Error::Message("output path must name a file".to_owned()))?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let temporary = parent.join(format!(
        ".{}.{}.tmp",
        name.to_string_lossy(),
        id()
    ));

    let write_result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    write_result
}
