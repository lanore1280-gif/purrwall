//! Native netifd AmneziaWG interface manager.
//!
//! Each PurrWall AWG profile is materialized as a standard OpenWrt UCI interface
//! (`network.<ifname>` with `proto 'amneziawg'`) plus its `amneziawg_<ifname>` peer
//! section. Because it is a real netifd interface:
//! - it appears in LuCI «Сеть → Интерфейсы» under its clean name (`NL`, `EE`, ...);
//! - netifd manages it across reboots and WAN reconnects;
//! - we only `ifdown`/`ifup` interfaces whose desired config hash actually changed,
//!   so unrelated Meow applies never drop the active tunnel.
//! Meow reaches tunnels through `direct` leafs with `interface-name`, and a
//! high-metric `default dev <ifname> metric 10000` route gives `SO_BINDTODEVICE`
//! sockets a matching exit route without touching WAN routes for other traffic.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Output;
use std::time::{Duration, Instant};

use purrwall_core::amneziawg::{AmneziaWgProfile, normalize_cidr, validate_amneziawg};
use purrwall_core::{Error, Result};

use crate::gateway::{CommandExecutor, SystemExecutor};

pub struct AwgManager<E = SystemExecutor> {
    state_dir: PathBuf,
    executor: E,
}

impl AwgManager<SystemExecutor> {
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self { state_dir: state_dir.into(), executor: SystemExecutor }
    }
}

impl<E: CommandExecutor> AwgManager<E> {
    pub fn with_executor(state_dir: impl Into<PathBuf>, executor: E) -> Self {
        Self { state_dir: state_dir.into(), executor }
    }

    fn state_file(&self) -> PathBuf {
        self.state_dir.join("amneziawg-interfaces.json")
    }

    fn hash_file(&self) -> PathBuf {
        self.state_dir.join("amneziawg-hashes.json")
    }

    fn previous_interfaces(&self) -> Vec<String> {
        fs::read(self.state_file())
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Vec<String>>(&bytes).ok())
            .unwrap_or_default()
            .into_iter()
            .filter(|name| is_managed_ifname(name))
            .collect()
    }

    fn previous_hashes(&self) -> BTreeMap<String, String> {
        fs::read(self.hash_file())
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    fn save_state(&self, interfaces: &BTreeSet<String>, hashes: &BTreeMap<String, String>) -> Result<()> {
        fs::create_dir_all(&self.state_dir)?;
        write_json_pretty(&self.state_file(), &interfaces.iter().collect::<Vec<_>>())?;
        write_json_pretty(&self.hash_file(), hashes)?;
        Ok(())
    }

    fn run_program(&mut self, program: &str, fallback: &str, args: &[&str], stdin: Option<&str>) -> Result<Output> {
        let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        match self.executor.run(program, &owned, stdin) {
            Ok(out) => Ok(out),
            Err(_) => self.executor.run(fallback, &owned, stdin),
        }
    }

    fn run_ip(&mut self, args: &[&str]) -> Result<Output> {
        self.run_program("/sbin/ip", "ip", args, None)
    }

    fn uci_batch(&mut self, script: &str) -> Result<()> {
        if script.trim().is_empty() { return Ok(()); }
        let out = self.run_program("/sbin/uci", "uci", &["-q", "batch"], Some(script))?;
        if !out.status.success() {
            return Err(Error::Message(format!("uci batch failed: {}", String::from_utf8_lossy(&out.stderr).trim())));
        }
        let commit = self.run_program("/sbin/uci", "uci", &["-q", "commit", "network"], None)?;
        if !commit.status.success() {
            return Err(Error::Message(format!("uci commit network failed: {}", String::from_utf8_lossy(&commit.stderr).trim())));
        }
        Ok(())
    }

    fn network_reload(&mut self) {
        let ubus = crate::ubus_bin();
        let _ = self.run_program(ubus, "ubus", &["call", "network", "reload"], None);
    }

    fn link_exists(&mut self, ifname: &str) -> bool {
        self.run_ip(&["link", "show", "dev", ifname]).map(|o| o.status.success()).unwrap_or(false)
    }

    fn interface_ready(&mut self, ifname: &str) -> bool {
        if !self.link_exists(ifname) { return false; }
        let has_addr = self.run_ip(&["-o", "addr", "show", "dev", ifname])
            .ok()
            .filter(|o| o.status.success())
            .map(|o| {
                let text = String::from_utf8_lossy(&o.stdout);
                text.lines().any(|l| l.contains(" inet ") || l.contains(" inet6 "))
            })
            .unwrap_or(false);
        if has_addr { return true; }
        // Fallback when an interface has no IP configured: require IFF_UP flag.
        self.run_ip(&["link", "show", "dev", ifname]).ok().map(|o| {
            let first = String::from_utf8_lossy(&o.stdout).lines().next().unwrap_or("").to_owned();
            first.contains(",UP,") || first.contains("<UP,")
        }).unwrap_or(false)
    }

    /// Bring up configured netifd AWG interfaces and remove only previously
    /// PurrWall-managed UCI interfaces that are no longer configured.
    pub fn sync(&mut self, profiles: &[AmneziaWgProfile], mtu_ceiling: Option<u16>) -> Result<()> {
        let mut desired: BTreeMap<String, &AmneziaWgProfile> = BTreeMap::new();
        for (index, profile) in profiles.iter().enumerate() {
            let mut errors = Vec::new();
            validate_amneziawg(profile, &mut errors);
            if !errors.is_empty() {
                return Err(Error::Message(format!("amneziawg[{index}] invalid: {}", errors.join("; "))));
            }
            let ifname = profile.interface_name();
            if desired.insert(ifname.clone(), profile).is_some() {
                return Err(Error::Message(format!("duplicate AmneziaWG interface name '{ifname}' — give each profile a unique interface name")));
            }
        }

        let prev_names = self.previous_interfaces();
        let prev_hashes = self.previous_hashes();
        let desired_set: BTreeSet<String> = desired.keys().cloned().collect();

        let mut batch = String::new();
        let mut ifup_needed: Vec<String> = Vec::new();
        let mut ifdown_first: Vec<String> = Vec::new();
        let mut next_hashes: BTreeMap<String, String> = BTreeMap::new();

        for (ifname, profile) in &desired {
            let script = desired_uci_script(profile, ifname, mtu_ceiling);
            let hash = fnv1a_hex(&script);
            next_hashes.insert(ifname.clone(), hash.clone());
            let unchanged = prev_hashes.get(ifname) == Some(&hash);
            if unchanged && self.interface_ready(ifname) {
                continue;
            }
            if self.link_exists(ifname) {
                ifdown_first.push(ifname.clone());
            }
            batch.push_str(&script);
            ifup_needed.push(ifname.clone());
        }

        // Removed interfaces: clean UCI sections and legacy manual interfaces.
        for old in &prev_names {
            if desired_set.contains(old) { continue; }
            if is_legacy_pwawg_ifname(old) {
                let _ = self.run_ip(&["link", "delete", old]);
            }
            let ubus = crate::ubus_bin();
            let _ = self.run_program(ubus, "ubus", &["call", &format!("network.interface.{old}"), "down"], None);
            batch.push_str(&format!("delete network.{old}_peer\ndelete network.{old}\n"));
        }

        let ubus = crate::ubus_bin();
        for ifname in &ifdown_first {
            let _ = self.run_program(ubus, "ubus", &["call", &format!("network.interface.{ifname}"), "down"], None);
        }
        if !batch.trim().is_empty() {
            self.uci_batch(&batch)?;
            // Single targeted netifd config reload only when UCI actually changed.
            // Never shell out to /sbin/ifup (it triggers an extra global network reload).
            self.network_reload();
            std::thread::sleep(Duration::from_millis(400));
        }

        for ifname in &ifup_needed {
            self.bring_up_ifname(ifname)?;
        }

        for ifname in desired.keys() {
            self.ensure_local_tunnel_route(ifname)?;
        }

        self.save_state(&desired_set, &next_hashes)
    }

    fn bring_up_ifname(&mut self, ifname: &str) -> Result<()> {
        let ubus = crate::ubus_bin();
        let out = self.run_program(ubus, "ubus", &["call", &format!("network.interface.{ifname}"), "up"], None)?;
        let combined = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        if !out.status.success() || combined.to_lowercase().contains("not found") {
            self.network_reload();
            std::thread::sleep(Duration::from_millis(400));
            let retry = self.run_program(ubus, "ubus", &["call", &format!("network.interface.{ifname}"), "up"], None)?;
            if !retry.status.success() {
                return Err(Error::Message(format!("interface {ifname} up failed: {}", String::from_utf8_lossy(&retry.stderr).trim())));
            }
        }
        // Netifd runs proto_amneziawg_setup asynchronously: wait briefly for address/device.
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if self.interface_ready(ifname) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        Err(Error::Message(format!("AmneziaWG interface {ifname} did not become ready after ifup — check kmod-amneziawg and amneziawg-tools")))
    }

    fn ensure_local_tunnel_route(&mut self, ifname: &str) -> Result<()> {
        // High-metric fallback default route via this tunnel interface: never used by
        // normal sockets (WAN default has metric 0), but gives `SO_BINDTODEVICE` sockets
        // (Meow `interface-name` leafs and ping -I <if>) a matching route out of ifname.
        let route = self.run_ip(&["route", "replace", "default", "dev", ifname, "metric", "10000"])?;
        if !route.status.success() {
            return Err(Error::Message(format!("cannot install fallback route for {ifname}: {}", String::from_utf8_lossy(&route.stderr).trim())));
        }
        let _ = self.run_program("sysctl", "/sbin/sysctl", &["-w", &format!("net.ipv4.conf.{ifname}.rp_filter=2")], None);
        Ok(())
    }

    /// Remove every netifd UCI interface currently listed in PurrWall's state file.
    pub fn teardown_all(&mut self) -> Result<()> {
        let managed = self.previous_interfaces();
        for ifname in &managed {
            if is_legacy_pwawg_ifname(ifname) {
                let _ = self.run_ip(&["link", "delete", ifname]);
            }
            let ubus = crate::ubus_bin();
            let _ = self.run_program(ubus, "ubus", &["call", &format!("network.interface.{ifname}"), "down"], None);
        }
        let mut batch = String::new();
        for ifname in &managed {
            batch.push_str(&format!("delete network.{ifname}_peer\ndelete network.{ifname}\n"));
        }
        if !batch.is_empty() {
            self.uci_batch(&batch)?;
            self.network_reload();
        }
        self.save_state(&BTreeSet::new(), &BTreeMap::new())
    }
}

fn desired_uci_script(profile: &AmneziaWgProfile, ifname: &str, mtu_ceiling: Option<u16>) -> String {
    let mut lines = Vec::new();
    let set = |opt: &str, value: &str| format!("set network.{ifname}.{opt}={}", uci_quote(value));

    lines.push(format!("delete network.{ifname}_peer"));
    lines.push(format!("delete network.{ifname}"));
    lines.push(format!("set network.{ifname}=interface"));
    lines.push(set("proto", "amneziawg"));
    lines.push(set("purrwall", "1"));
    lines.push(set("auto", "1"));
    lines.push(set("private_key", profile.private_key.trim()));
    let mtu = mtu_ceiling.map_or(profile.mtu, |limit| profile.mtu.min(limit));
    lines.push(set("mtu", &mtu.to_string()));
    let addresses: Vec<String> = profile.addresses.iter()
        .map(|a| normalize_cidr(a).unwrap_or_else(|| a.clone()))
        .collect();
    if !addresses.is_empty() {
        lines.push(set("addresses", &addresses.join(" ")));
    }

    // Obfuscation & AmneziaWG 3.x interface parameters come verbatim from to_setconf()
    // so no S3/S4/I1..I5/HeaderProtectionKey/timing keys can ever be dropped.
    let setconf = profile.to_setconf();
    let mut in_iface = false;
    for raw in setconf.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_iface = line == "[Interface]";
            continue;
        }
        if !in_iface || line.is_empty() { continue; }
        if let Some((key, value)) = line.split_once('=') {
            let key = key.trim();
            let value = value.trim();
            if key == "PrivateKey" { continue; }
            if let Some(opt) = iface_uci_option(key) {
                lines.push(set(opt, value));
            }
        }
    }

    let peer_type = format!("amneziawg_{ifname}");
    lines.push(format!("set network.{ifname}_peer={peer_type}"));
    let pset = |opt: &str, value: &str| format!("set network.{ifname}_peer.{opt}={}", uci_quote(value));
    lines.push(pset("public_key", profile.public_key.trim()));
    if let Some(psk) = profile.preshared_key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        lines.push(pset("preshared_key", psk));
    }
    if !profile.allowed_ips.is_empty() {
        let allowed: Vec<String> = profile.allowed_ips.iter()
            .map(|a| normalize_cidr(a).unwrap_or_else(|| a.clone()))
            .collect();
        lines.push(pset("allowed_ips", &allowed.join(" ")));
    }
    lines.push(pset("endpoint_host", &profile.server));
    lines.push(pset("endpoint_port", &profile.port.to_string()));
    // Never install AllowedIPs routes into main routing table: Meow routes via leafs.
    lines.push(pset("route_allowed_ips", "0"));
    if let Some(range) = profile.keepalive_range.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        lines.push(pset("persistent_keepalive", range));
    } else if let Some(keep) = profile.persistent_keepalive.filter(|k| *k > 0) {
        lines.push(pset("persistent_keepalive", &keep.to_string()));
    }
    format!("{}\n", lines.join("\n"))
}

fn iface_uci_option(key: &str) -> Option<&'static str> {
    Some(match key.to_ascii_lowercase().as_str() {
        "jc" => "awg_jc",
        "jmin" => "awg_jmin",
        "jmax" => "awg_jmax",
        "s1" => "awg_s1",
        "s2" => "awg_s2",
        "s3" => "awg_s3",
        "s4" => "awg_s4",
        "h1" => "awg_h1",
        "h2" => "awg_h2",
        "h3" => "awg_h3",
        "h4" => "awg_h4",
        "i1" => "awg_i1",
        "i2" => "awg_i2",
        "i3" => "awg_i3",
        "i4" => "awg_i4",
        "i5" => "awg_i5",
        "headerprotectionkey" => "awg_header_protection_key",
        "contentpaddingaddition" => "awg_content_padding_addition",
        "rekeyaftertime" => "awg_rekey_after_time",
        "rekeytimeout" => "awg_rekey_timeout",
        "rejectaftertime" => "awg_reject_after_time",
        "keepalivetimeout" => "awg_keepalive_timeout",
        "maxhandshakeattempts" => "awg_max_handshake_attempts",
        "randomtrailers" => "awg_random_trailers",
        "disablecookies" => "awg_disable_cookies",
        _ => return None,
    })
}

fn uci_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn fnv1a_hex(input: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in input.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn is_legacy_pwawg_ifname(name: &str) -> bool {
    name.len() == 11 && name.starts_with("pwawg") && name[5..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_managed_ifname(name: &str) -> bool {
    is_legacy_pwawg_ifname(name)
        || (!name.is_empty() && name.len() <= 15 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

fn write_json_pretty<T: serde::Serialize>(path: &PathBuf, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() { fs::create_dir_all(parent)?; }
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    fs::write(&tmp, serde_json::to_vec_pretty(value)?)?;
    #[cfg(windows)]
    if path.exists() { fs::remove_file(path)?; }
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashSet;
    use std::rc::Rc;

    const CONF: &str = r#"
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.8.0.2/32
Jc = 4
Jmin = 40
Jmax = 70
S1 = 100
S2 = 120
S3 = 1224
S4 = 12
H1 = 11111
H2 = 22222
H3 = 33333
H4 = 44444
HeaderProtectionKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
AllowedIPs = 0.0.0.0/0
Endpoint = 198.51.100.77:51820
PersistentKeepalive = 25-35
"#;

    #[derive(Clone, Default)]
    struct MockExec {
        calls: Rc<RefCell<Vec<(String, Vec<String>, Option<String>)>>>,
        existing: Rc<RefCell<HashSet<String>>>,
    }

    impl CommandExecutor for MockExec {
        fn run(&mut self, program: &str, args: &[String], stdin: Option<&str>) -> Result<Output> {
            self.calls.borrow_mut().push((program.to_owned(), args.to_vec(), stdin.map(str::to_owned)));
            if program.ends_with("ip") {
                if args.starts_with(&["link".into(), "show".into(), "dev".into()]) {
                    return Ok(fake_output(self.existing.borrow().contains(&args[3])));
                }
                if args.starts_with(&["-o".into(), "addr".into(), "show".into()]) {
                    let present = self.existing.borrow().contains(&args[4]);
                    let out = fake_output(present);
                    let mut out = out;
                    if present { out.stdout = format!("3: {} inet 10.8.0.2/32 scope global {}\n", args[4], args[4]).into_bytes(); }
                    return Ok(out);
                }
                if args.starts_with(&["link".into(), "delete".into()]) {
                    self.existing.borrow_mut().remove(&args[2]);
                }
            }
            if program.ends_with("ubus") && args.first().map(String::as_str) == Some("call") && args.len() >= 3 {
                if let Some(ifname) = args[1].strip_prefix("network.interface.") {
                    if args[2] == "up" { self.existing.borrow_mut().insert(ifname.to_owned()); }
                    if args[2] == "down" { self.existing.borrow_mut().remove(ifname); }
                }
            }
            Ok(fake_output(true))
        }
    }

    fn fake_output(success: bool) -> Output {
        #[cfg(unix)]
        use std::os::unix::process::ExitStatusExt;
        let code: u32 = if success { 0 } else { 1 };
        #[cfg(unix)]
        let status = std::process::ExitStatus::from_raw(code << 8);
        #[cfg(windows)]
        let status = windows_exit_status(code);
        Output { status, stdout: Vec::new(), stderr: Vec::new() }
    }

    #[cfg(windows)]
    fn windows_exit_status(code: u32) -> std::process::ExitStatus {
        std::os::windows::process::ExitStatusExt::from_raw(code)
    }

    #[test]
    fn netifd_sync_materializes_uci_interface_and_is_idempotent_and_cleans_only_ours() {
        let dir = std::env::temp_dir().join(format!("purrwall-awg-test-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Pre-seed a stale managed interface + a foreign user interface.
        fs::write(dir.join("amneziawg-interfaces.json"), serde_json::to_vec(&vec!["pwawg000001".to_owned()]).unwrap()).unwrap();

        let mut profile = purrwall_core::amneziawg::parse_amneziawg_conf(CONF, Some("NL-Region")).unwrap();
        profile.interface = Some("NL".to_owned());
        assert_eq!(profile.interface_name(), "NL");
        let mock = MockExec::default();
        mock.existing.borrow_mut().insert("AmnesiaNL".to_owned());
        mock.existing.borrow_mut().insert("pwawg000001".to_owned());

        let mut mgr = AwgManager::with_executor(&dir, mock.clone());
        mgr.sync(std::slice::from_ref(&profile), Some(1200)).unwrap();
        mgr.sync(std::slice::from_ref(&profile), Some(1200)).unwrap();

        {
            let calls = mock.calls.borrow();
            let ifups: Vec<_> = calls.iter().filter(|(p, a, _)| p.ends_with("ubus") && a.len() >= 3 && a[1] == "network.interface.NL" && a[2] == "up").collect();
            assert_eq!(ifups.len(), 1, "unchanged interface must not be restarted on second sync");

            let batches: Vec<String> = calls.iter()
                .filter(|(p, a, _)| p.ends_with("uci") && a == &vec!["-q".to_owned(), "batch".to_owned()])
                .filter_map(|(_, _, stdin)| stdin.clone()).collect();
            assert_eq!(batches.len(), 1, "second identical sync must not write UCI again");
            let script = &batches[0];
            assert!(script.contains("set network.NL.proto='amneziawg'"), "{script}");
            assert!(script.contains("set network.NL.mtu='1200'"), "MTU ceiling must clamp to 1200: {script}");
            assert!(!script.contains("'1280'"), "{script}");
            assert!(script.contains("set network.NL.awg_s3='1224'"), "S3 preserved: {script}");
            assert!(script.contains("set network.NL.awg_s4='12'"), "S4 preserved: {script}");
            assert!(script.contains("set network.NL.awg_header_protection_key='BBBB"), "HeaderProtectionKey preserved");
            assert!(script.contains("set network.NL_peer=amneziawg_NL"), "{script}");
            assert!(script.contains("set network.NL_peer.route_allowed_ips='0'"), "{script}");
            assert!(script.contains("set network.NL_peer.persistent_keepalive='25-35'"), "{script}");
            assert!(script.contains("delete network.pwawg000001\n"), "stale managed interface removed: {script}");
            assert!(!calls.iter().any(|(_, a, _)| a.iter().any(|v| v.contains("AmnesiaNL"))), "foreign interface never touched");
        }

        // Deleting the profile via empty sync removes its UCI section.
        mgr.sync(&[], Some(1200)).unwrap();
        let calls = mock.calls.borrow();
        let last_batch = calls.iter().rev()
            .find(|(p, a, _)| p.ends_with("uci") && a == &vec!["-q".to_owned(), "batch".to_owned()])
            .and_then(|(_, _, s)| s.clone()).unwrap_or_default();
        assert!(last_batch.contains("delete network.NL_peer\ndelete network.NL\n"), "{last_batch}");
        drop(calls);

        let _ = fs::remove_dir_all(&dir);
    }
}
