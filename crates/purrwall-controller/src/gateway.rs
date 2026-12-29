use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use purrwall_core::config::{AppConfig, Proxy};
use purrwall_core::{Error, Result, validate};
use serde::{Deserialize, Serialize};

use crate::uci::ServiceSettings;

const TABLE: &str = "purrwall";
const EXEMPT4: &[&str] = &[
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.168.0.0/16", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4",
    "240.0.0.0/4",
];
const EXEMPT6: &[&str] = &[
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "2001:db8::/32",
];
/// Well-known public DoH resolver IPs (Cloudflare, Google, Quad9, OpenDNS,
/// AdGuard, Dyn, CleanBrowsing). Port 443 is blocked ONLY towards these IPs so
/// ordinary HTTPS websites are never affected.
const KNOWN_DOH4: &[&str] = &[
    "1.0.0.1", "1.1.1.1", "8.8.4.4", "8.8.8.8", "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15",
    "216.146.35.35", "216.146.36.36", "185.228.168.9", "185.228.169.9",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayPlan {
    pub enabled: bool,
    pub ipv6: bool,
    pub transparent: bool,
    pub udp: bool,
    pub dns_hijack: bool,
    pub kill_switch: bool,
    pub proxy_port: u16,
    pub dns_port: Option<u16>,
    pub routing_mark: u32,
    pub fwmark: u32,
    pub route_table: u32,
    pub interfaces: Vec<String>,
    pub upstream4: BTreeSet<IpAddr>,
    pub upstream6: BTreeSet<IpAddr>,
    #[serde(default)]
    pub previous_ipv4_forward: Option<String>,
    #[serde(default)]
    pub previous_ipv6_forward: Option<String>,
    #[serde(default = "default_flow_offload_compat")]
    pub flow_offload_compat: bool,
    #[serde(default)]
    pub vpn_interfaces: Vec<String>,
    #[serde(default)]
    pub fix_mtu: bool,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default)]
    pub block_doh: bool,
    #[serde(default)]
    pub block_quic: bool,
    #[serde(default)]
    pub block_ipv6_leak: bool,
}

fn default_flow_offload_compat() -> bool { true }
fn default_mtu() -> u16 { 1280 }

impl GatewayPlan {
    /// Firewall table is needed for transparent proxy OR standalone network fixes.
    pub fn is_active(&self) -> bool {
        self.enabled || self.fix_mtu || self.block_doh || self.block_quic || self.block_ipv6_leak
    }

    pub fn from_config(config: &AppConfig) -> Result<Self> {
        validate(config)?;
        let gateway = &config.transparent_proxy;
        let fwmark = config.general.routing_mark.checked_add(1)
            .ok_or_else(|| Error::Message("gateway fwmark overflow".to_owned()))?;
        let mut plan = Self {
            enabled: gateway.enabled,
            ipv6: config.general.ipv6,
            transparent: gateway.transparent,
            udp: gateway.transparent && gateway.udp,
            dns_hijack: gateway.enabled && gateway.dns_hijack && config.dns.enabled,
            kill_switch: gateway.enabled && gateway.kill_switch,
            proxy_port: gateway.port,
            dns_port: config.dns.listen.parse::<SocketAddr>().ok().map(|address| address.port()),
            routing_mark: config.general.routing_mark,
            fwmark,
            // BusyBox `ip` on OpenWrt (incl. 25.12) rejects numeric table IDs > 255
            // ("invalid argument ... to 'table ID'"). Keep table IDs in 200..=249:
            // below the 255 ceiling and clear of reserved 253/254/255 and 128 prelocal.
            route_table: 200 + config.general.routing_mark % 50,
            interfaces: gateway.interfaces.clone(),
            upstream4: BTreeSet::new(),
            upstream6: BTreeSet::new(),
            previous_ipv4_forward: None,
            previous_ipv6_forward: None,
            flow_offload_compat: gateway.flow_offload_compat,
            vpn_interfaces: gateway.vpn_interfaces.clone(),
            fix_mtu: config.general.fix_mtu,
            mtu: config.general.mtu,
            block_doh: config.network_compat.block_lan_doh,
            block_quic: config.network_compat.block_quic,
            block_ipv6_leak: config.general.block_ipv6_leak,
        };
        for profile in &config.amneziawg {
            let iface = profile.interface_name();
            if !plan.vpn_interfaces.contains(&iface) {
                plan.vpn_interfaces.push(iface);
            }
        }
        plan.vpn_interfaces.sort();
        plan.vpn_interfaces.dedup();
        if plan.enabled {
            let mut endpoint_count = 0_usize;
            let endpoints_list: Vec<(&str, u16)> = config.proxies.iter().filter_map(proxy_endpoint)
                .chain(config.amneziawg.iter().map(|profile| (profile.server.as_str(), profile.port)))
                .collect();
            endpoint_count += endpoints_list.len();
            for (server, port) in endpoints_list {
                let endpoints = (server, port).to_socket_addrs()
                    .map_err(|error| Error::Message(format!("cannot resolve upstream/AWG endpoint {server}: {error}")))?;
                for endpoint in endpoints {
                    match endpoint.ip() {
                        IpAddr::V4(_) => { plan.upstream4.insert(endpoint.ip()); }
                        IpAddr::V6(_) => { plan.upstream6.insert(endpoint.ip()); }
                    }
                }
            }
            if plan.upstream4.is_empty() && plan.upstream6.is_empty() && endpoint_count > 0 {
                return Err(Error::Message("no upstream proxy or AWG endpoint resolved to an IP address".to_owned()));
            }
        }
        Ok(plan)
    }

    pub fn nft_script(&self, table_exists: bool, guard: bool) -> Result<String> {
        if !self.is_active() {
            return Err(Error::Message("cannot render nftables for a disabled gateway".to_owned()));
        }
        if self.enabled && (self.interfaces.is_empty() || self.proxy_port == 0) {
            return Err(Error::Message("incomplete gateway plan".to_owned()));
        }
        if self.dns_hijack && self.dns_port.is_none() {
            return Err(Error::Message("DNS hijack requires a valid DNS listener".to_owned()));
        }
        let interfaces = quote_set(self.interfaces.iter().map(String::as_str));
        let upstream4 = address_set(self.upstream4.iter());
        let upstream6 = address_set(self.upstream6.iter());
        let mut output = String::new();
        if !table_exists {
            output.push_str("add table inet purrwall\n");
        }
        output.push_str("flush table inet purrwall\n");
        output.push_str("table inet purrwall {\n");
        output.push_str(&format!("  set exempt4 {{ type ipv4_addr; flags interval; elements = {{ {} }} }}\n", EXEMPT4.join(", ")));
        output.push_str("  set exempt6 { type ipv6_addr; flags interval; elements = { ");
        output.push_str(&EXEMPT6.join(", "));
        output.push_str(" } }\n");
        output.push_str(&format!("  set upstream4 {{ type ipv4_addr; flags interval;{} }}\n", elements_suffix(&upstream4)));
        output.push_str(&format!("  set upstream6 {{ type ipv6_addr; flags interval;{} }}\n", elements_suffix(&upstream6)));
        if self.block_doh {
            output.push_str(&format!("  set blocked_doh4 {{ type ipv4_addr; flags interval; elements = {{ {} }} }}\n", KNOWN_DOH4.join(", ")));
        }
        if self.enabled {
        // NAT redirects and TPROXY require different chain types, so they never
        // share a chain. Counters precede terminal verdict statements.
        output.push_str("  chain dns_redirect_nat {\n");
        output.push_str("    type nat hook prerouting priority dstnat; policy accept;\n");
        output.push_str(&format!("    iifname != {interfaces} return\n"));
        output.push_str(&format!("    meta mark == {} return\n", self.routing_mark));
        // Local services are exempt after DNS rules (so gateway :53 is hijacked).
        if self.dns_hijack {
            let port = self.dns_port.expect("checked above");
            output.push_str(&format!("    meta nfproto ipv4 udp dport 53 counter redirect to :{port}\n    meta nfproto ipv4 tcp dport 53 counter redirect to :{port}\n"));
            if self.ipv6 {
                output.push_str(&format!("    meta nfproto ipv6 udp dport 53 counter redirect to :{port}\n    meta nfproto ipv6 tcp dport 53 counter redirect to :{port}\n"));
            }
        }
        output.push_str("    fib daddr type local return\n");
        if !self.transparent {
            output.push_str("    ip daddr @exempt4 return\n    ip daddr @upstream4 return\n");
            if self.ipv6 {
                output.push_str("    ip6 daddr @exempt6 return\n    ip6 daddr @upstream6 return\n");
            }
            output.push_str(&format!("    meta nfproto ipv4 meta l4proto tcp counter redirect to :{}\n", self.proxy_port));
            if self.ipv6 {
                output.push_str(&format!("    meta nfproto ipv6 meta l4proto tcp counter redirect to :{}\n", self.proxy_port));
            }
        }
        output.push_str("  }\n  chain prerouting {\n");
        output.push_str("    type filter hook prerouting priority mangle; policy accept;\n");
        output.push_str(&format!("    iifname != {interfaces} return\n"));
        output.push_str(&format!("    meta mark == {} return\n", self.routing_mark));
        if self.dns_hijack {
            // Mangle TPROXY must never intercept traffic intended for DNS NAT.
            output.push_str("    udp dport 53 return\n    tcp dport 53 return\n");
        }
        output.push_str("    fib daddr type local return\n");
        output.push_str("    ip daddr @exempt4 return\n    ip daddr @upstream4 return\n");
        if self.ipv6 {
            output.push_str("    ip6 daddr @exempt6 return\n    ip6 daddr @upstream6 return\n");
        }
        if self.transparent {
            output.push_str(&format!("    meta l4proto tcp tproxy ip to 127.0.0.1:{} meta mark set {} counter accept\n", self.proxy_port, self.fwmark));
            if self.udp {
                output.push_str(&format!("    meta l4proto udp tproxy ip to 127.0.0.1:{} meta mark set {} counter accept\n", self.proxy_port, self.fwmark));
            }
            if self.ipv6 {
                output.push_str(&format!("    meta l4proto tcp tproxy ip6 to [::1]:{} meta mark set {} counter accept\n", self.proxy_port, self.fwmark));
                if self.udp {
                    output.push_str(&format!("    meta l4proto udp tproxy ip6 to [::1]:{} meta mark set {} counter accept\n", self.proxy_port, self.fwmark));
                }
            }
        }
        output.push_str("  }\n  chain forward {\n");
        output.push_str("    type filter hook forward priority filter + 10; policy accept;\n");
        if guard && self.kill_switch {
            output.push_str(&format!("    iifname {interfaces} ip daddr @exempt4 return\n"));
            output.push_str(&format!("    iifname {interfaces} ip6 daddr @exempt6 return\n"));
            output.push_str(&format!("    iifname {interfaces} drop\n"));
        }
        output.push_str("  }\n");
        }
        if self.fix_mtu {
            let mss = self.mtu.saturating_sub(40).max(536);
            output.push_str("  chain mss_fix {\n");
            output.push_str("    type filter hook postrouting priority mangle; policy accept;\n");
            output.push_str(&format!("    oifname != \"lo\" tcp flags syn tcp option mss size set {mss} counter\n"));
            output.push_str("  }\n");
        }
        if self.block_doh {
            // Runs before offload_guard and before OpenWrt fw4 (priority filter = 0),
            // so already-established third-party DoH flows cannot enter a flowtable.
            // Meow's own traffic is exempt: router-local sockets never traverse
            // forward and additionally carry routing_mark.
            output.push_str("  chain doh_guard {\n");
            output.push_str("    type filter hook forward priority filter - 15; policy accept;\n");
            output.push_str(&format!("    iifname != {interfaces} return\n"));
            output.push_str(&format!("    meta mark == {} return\n", self.routing_mark));
            output.push_str("    tcp dport 853 counter reject\n");
            output.push_str("    udp dport 853 counter reject\n");
            output.push_str("    ip daddr @blocked_doh4 tcp dport 443 counter reject\n");
            output.push_str("    ip daddr @blocked_doh4 udp dport 443 counter reject\n");
            output.push_str("  }\n");
        }
        if self.block_quic {
            // Prerouting at mangle - 10 runs BEFORE TPROXY (mangle = -150). Local
            // destinations and upstream server IPs are exempt, and router-local
            // sockets (Meow itself) never traverse prerouting and also carry mark.
            output.push_str("  chain quic_guard {\n");
            output.push_str("    type filter hook prerouting priority mangle - 10; policy accept;\n");
            output.push_str(&format!("    iifname != {interfaces} return\n"));
            output.push_str(&format!("    meta mark == {} return\n", self.routing_mark));
            output.push_str("    ip daddr @exempt4 return\n");
            output.push_str("    ip daddr @upstream4 return\n");
            output.push_str("    udp dport 443 counter reject\n");
            if self.ipv6 {
                output.push_str("    ip6 daddr @exempt6 return\n");
                output.push_str("    ip6 daddr @upstream6 return\n");
                output.push_str("    meta nfproto ipv6 udp dport 443 counter reject\n");
            }
            output.push_str("  }\n");
        }
        if self.block_ipv6_leak {
            // Rejects transit IPv6 from LAN (except local ULA/link-local/multicast)
            // with ICMPv6 unreachable so clients fall back to IPv4 instantly.
            output.push_str("  chain ipv6_leak_guard {\n");
            output.push_str("    type filter hook forward priority filter - 14; policy accept;\n");
            output.push_str(&format!("    iifname != {interfaces} return\n"));
            output.push_str("    meta nfproto ipv6 ip6 daddr @exempt6 return\n");
            output.push_str("    meta nfproto ipv6 counter reject\n");
            output.push_str("  }\n");
        }
        // Runs strictly before OpenWrt fw4 `chain forward` (priority filter = 0).
        // Only VPN tunnel egress is marked untracked, which makes it ineligible for
        // both software flowtable and hardware PPE/chip offload. Ordinary DIRECT
        // kernel forwarding keeps its conntrack and is offloaded normally.
        output.push_str("  chain offload_guard {\n");
        output.push_str("    type filter hook forward priority filter - 10; policy accept;\n");
        if self.flow_offload_compat && !self.vpn_interfaces.is_empty() {
            output.push_str(&format!("    oifname {} meta l4proto {{ tcp, udp }} notrack counter\n", quote_set(self.vpn_interfaces.iter().map(String::as_str))));
        }
        output.push_str("  }\n}\n");
        Ok(output)
    }
}

fn proxy_endpoint(proxy: &Proxy) -> Option<(&str, u16)> {
    match proxy {
        Proxy::Vless(proxy) => Some((&proxy.server, proxy.port)),
        Proxy::Shadowsocks(proxy) => Some((&proxy.server, proxy.port)),
        Proxy::Trojan(proxy) => Some((&proxy.server, proxy.port)),
        Proxy::Vmess(proxy) => Some((&proxy.server, proxy.port)),
        Proxy::Hysteria2(proxy) => Some((&proxy.server, proxy.port)),
        Proxy::Direct(_) => None,
    }
}

fn quote_set<'a>(values: impl Iterator<Item = &'a str>) -> String {
    let values = values.map(|value| format!("\"{value}\"")).collect::<Vec<_>>().join(", ");
    format!("{{ {values} }}")
}

fn address_set<'a>(values: impl Iterator<Item = &'a IpAddr>) -> String {
    values.map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

fn elements_suffix(elements: &str) -> String {
    if elements.is_empty() { String::new() } else { format!(" elements = {{ {elements} }}") }
}

/// Narrow command boundary. All arguments are passed directly, never through a shell.
pub trait CommandExecutor {
    fn run(&mut self, program: &str, args: &[String], stdin: Option<&str>) -> Result<Output>;
}

#[derive(Default)]
pub struct SystemExecutor;

impl CommandExecutor for SystemExecutor {
    fn run(&mut self, program: &str, args: &[String], stdin: Option<&str>) -> Result<Output> {
        use std::process::Stdio;
        let mut command = Command::new(program);
        command.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        if stdin.is_some() { command.stdin(Stdio::piped()); }
        let mut child = command.spawn().map_err(|error| Error::Message(format!("cannot execute {program}: {error}")))?;
        if let Some(input) = stdin {
            child.stdin.take().expect("piped stdin").write_all(input.as_bytes())?;
        }
        Ok(child.wait_with_output()?)
    }
}

pub struct SystemGateway<E = SystemExecutor> {
    state_path: PathBuf,
    executor: E,
}

impl SystemGateway<SystemExecutor> {
    pub fn new(settings: &ServiceSettings) -> Self {
        Self { state_path: Path::new(&settings.state_dir).join("gateway.json"), executor: SystemExecutor }
    }
}

impl<E: CommandExecutor> SystemGateway<E> {
    pub fn apply(&mut self, config: &AppConfig) -> Result<()> {
        let mut next = GatewayPlan::from_config(config)?;
        let previous = self.stored()?;
        if !next.is_active() {
            return self.disable();
        }
        if next.transparent {
            next.previous_ipv4_forward = previous.as_ref().and_then(|plan| plan.previous_ipv4_forward.clone()).or_else(|| self.read_sysctl("net.ipv4.ip_forward"));
            self.set_sysctl("net.ipv4.ip_forward", "1")?;
            self.ensure_routes(&next)?;
            if next.ipv6 {
                next.previous_ipv6_forward = previous.as_ref().and_then(|plan| plan.previous_ipv6_forward.clone()).or_else(|| self.read_sysctl("net.ipv6.conf.all.forwarding"));
                self.set_sysctl("net.ipv6.conf.all.forwarding", "1")?;
            }
        }
        let exists = self.table_exists()?;
        self.nft(&next.nft_script(exists, true)?)?;
        if let Some(previous) = previous {
            if previous.transparent && routes_differ(&previous, &next) {
                self.remove_routes(&previous);
            }
        }
        self.save(&next)?;
        Ok(())
    }

    /// Remove the temporary forward guard only after Meow readiness succeeds.
    pub fn ready(&mut self) -> Result<()> {
        let Some(plan) = self.stored()? else { return Ok(()) };
        if plan.enabled && plan.kill_switch {
            self.nft("flush chain inet purrwall forward\n")?;
        }
        Ok(())
    }

    pub fn arm_boot_guard(&mut self) -> Result<()> {
        let Some(plan) = self.stored()? else { return Ok(()) };
        if plan.enabled && plan.kill_switch {
            self.ensure_routes_if_needed(&plan)?;
            let exists = self.table_exists()?;
            self.nft(&plan.nft_script(exists, true)?)?;
        }
        Ok(())
    }

    pub fn stop(&mut self) -> Result<()> {
        let Some(plan) = self.stored()? else { return Ok(()) };
        if plan.enabled && plan.kill_switch {
            self.ensure_routes_if_needed(&plan)?;
            let exists = self.table_exists()?;
            self.nft(&plan.nft_script(exists, true)?)
        } else {
            self.disable()
        }
    }

    /// WAN hotplug recovery: re-assert policy routes (ip rule / ip route local default)
    /// and refresh upstream/AWG endpoint IPs in nft sets without flushing tables
    /// or disrupting active connections. Recreates rules only if table vanished.
    pub fn hotplug_repair(&mut self, config: &AppConfig) -> Result<()> {
        let next = GatewayPlan::from_config(config)?;
        if next.transparent {
            self.set_sysctl("net.ipv4.ip_forward", "1")?;
            self.ensure_routes(&next)?;
            if next.ipv6 {
                self.set_sysctl("net.ipv6.conf.all.forwarding", "1")?;
            }
        }
        if !next.is_active() {
            return Ok(());
        }
        if !self.table_exists()? {
            self.nft(&next.nft_script(false, false)?)?;
            self.save(&next)?;
            return Ok(());
        }
        // Update endpoint sets atomically inside a single nft transaction.
        let u4 = address_set(next.upstream4.iter());
        let u6 = address_set(next.upstream6.iter());
        let mut script = String::from("flush set inet purrwall upstream4\n");
        if !u4.is_empty() { script.push_str(&format!("add element inet purrwall upstream4 {{ {u4} }}\n")); }
        script.push_str("flush set inet purrwall upstream6\n");
        if !u6.is_empty() { script.push_str(&format!("add element inet purrwall upstream6 {{ {u6} }}\n")); }
        self.nft(&script)?;
        Ok(())
    }

    pub fn disable(&mut self) -> Result<()> {
        let previous = self.stored()?;
        // Cleanup is idempotent. A missing table is already the desired state.
        let _ = self.executor.run("/usr/sbin/nft", &strings(&["delete", "table", "inet", TABLE]), None);
        if let Some(ref plan) = previous { self.remove_routes(plan); }
        if let Some(ref plan) = previous { self.restore_forwarding(plan); }
        match fs::remove_file(&self.state_path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    fn stored(&self) -> Result<Option<GatewayPlan>> {
        match fs::read(&self.state_path) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn save(&self, plan: &GatewayPlan) -> Result<()> {
        if let Some(parent) = self.state_path.parent() { fs::create_dir_all(parent)?; }
        let temporary = self.state_path.with_extension(format!("{}.tmp", std::process::id()));
        let mut file = OpenOptions::new().write(true).create_new(true).open(&temporary)?;
        file.write_all(&serde_json::to_vec_pretty(plan)?)?;
        file.sync_all()?;
        replace_file(&temporary, &self.state_path)?;
        Ok(())
    }

    fn table_exists(&mut self) -> Result<bool> {
        let output = self.executor.run("/usr/sbin/nft", &strings(&["list", "table", "inet", TABLE]), None)?;
        Ok(output.status.success())
    }

    fn nft(&mut self, script: &str) -> Result<()> {
        let output = self.executor.run("/usr/sbin/nft", &strings(&["-f", "-"]), Some(script))?;
        require(output, "nftables apply").map(|_| ())
    }

    fn read_sysctl(&mut self, name: &str) -> Option<String> {
        let output = self.executor.run("/sbin/sysctl", &strings(&["-n", name]), None).ok()?;
        if !output.status.success() { return None; }
        let value = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        matches!(value.as_str(), "0" | "1").then_some(value)
    }

    fn set_sysctl(&mut self, name: &str, value: &str) -> Result<()> {
        let setting = format!("{name}={value}");
        let output = self.executor.run("/sbin/sysctl", &strings(&["-w", &setting]), None)?;
        require(output, "forwarding sysctl").map(|_| ())
    }

    fn restore_forwarding(&mut self, plan: &GatewayPlan) {
        for (name, previous) in [
            ("net.ipv4.ip_forward", &plan.previous_ipv4_forward),
            ("net.ipv6.conf.all.forwarding", &plan.previous_ipv6_forward),
        ] {
            if let Some(previous) = previous {
                if self.read_sysctl(name).as_deref() == Some("1") {
                    let _ = self.set_sysctl(name, previous);
                }
            }
        }
    }

    fn ensure_routes_if_needed(&mut self, plan: &GatewayPlan) -> Result<()> {
        if plan.transparent { self.ensure_routes(plan) } else { Ok(()) }
    }

    fn ensure_routes(&mut self, plan: &GatewayPlan) -> Result<()> {
        self.ensure_rule(false, plan)?;
        let table = plan.route_table.to_string();
        let output = self.executor.run("/sbin/ip", &strings(&["route", "replace", "local", "default", "dev", "lo", "table", &table]), None)?;
        require(output, "IPv4 TPROXY route")?;
        if plan.ipv6 {
            self.ensure_rule(true, plan)?;
            let output = self.executor.run("/sbin/ip", &strings(&["-6", "route", "replace", "local", "default", "dev", "lo", "table", &table]), None)?;
            require(output, "IPv6 TPROXY route")?;
        }
        Ok(())
    }

    fn ensure_rule(&mut self, ipv6: bool, plan: &GatewayPlan) -> Result<()> {
        let prefix = if ipv6 { vec!["-6"] } else { Vec::new() };
        let mut show = prefix.clone();
        show.extend(["rule", "show"]);
        let output = self.executor.run("/sbin/ip", &strings(&show), None)?;
        let output = require(output, "TPROXY rule query")?;
        let text = String::from_utf8_lossy(&output.stdout);
        let priority = plan.route_table.to_string();
        let present = text.lines().any(|line| line.trim_start().starts_with(&format!("{priority}:"))
            && line.contains(&format!("lookup {priority}")));
        if !present {
            let mark = plan.fwmark.to_string();
            let mut args = prefix;
            args.extend(["rule", "add", "fwmark", &mark, "table", &priority, "priority", &priority]);
            let output = self.executor.run("/sbin/ip", &strings(&args), None)?;
            require(output, "TPROXY rule add")?;
        }
        Ok(())
    }

    fn remove_routes(&mut self, plan: &GatewayPlan) {
        let table = plan.route_table.to_string();
        let mark = plan.fwmark.to_string();
        for ipv6 in [false, true] {
            let mut rule = if ipv6 { vec!["-6"] } else { Vec::new() };
            rule.extend(["rule", "delete", "fwmark", &mark, "table", &table, "priority", &table]);
            let _ = self.executor.run("/sbin/ip", &strings(&rule), None);
            let mut route = if ipv6 { vec!["-6"] } else { Vec::new() };
            route.extend(["route", "delete", "local", "default", "dev", "lo", "table", &table]);
            let _ = self.executor.run("/sbin/ip", &strings(&route), None);
        }
    }
}

fn routes_differ(left: &GatewayPlan, right: &GatewayPlan) -> bool {
    left.fwmark != right.fwmark || left.route_table != right.route_table || left.ipv6 != right.ipv6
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

fn require(output: Output, operation: &str) -> Result<Output> {
    if output.status.success() { return Ok(output); }
    let detail = String::from_utf8_lossy(&output.stderr);
    Err(Error::Message(format!("{operation} failed: {}", detail.trim())))
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use purrwall_core::config::{Rule, TransparentProxyConfig};

    fn gateway_config() -> AppConfig {
        let mut config = AppConfig::example();
        config.proxies.clear();
        config.proxy_groups.clear();
        config.rules = vec![Rule::catch_all("DIRECT")];
        config.transparent_proxy = TransparentProxyConfig {
            enabled: true,
            transparent: true,
            dns_hijack: true,
            kill_switch: true,
            ..TransparentProxyConfig::default()
        };
        config.general.ipv6 = true;
        config.dns.listen = "[::]:1053".to_owned();
        config
    }

    #[test]
    fn route_table_id_stays_within_busybox_255_limit() {
        for mark in [9527_u32, 1, 100, 65_535] {
            let mut config = gateway_config();
            config.general.routing_mark = mark;
            let plan = GatewayPlan::from_config(&config).unwrap();
            assert!((200..=249).contains(&plan.route_table), "route_table {} out of safe range", plan.route_table);
        }
    }

    #[test]
    fn tproxy_script_has_lan_boundary_exempt_dns_and_guard() {
        let plan = GatewayPlan::from_config(&gateway_config()).unwrap();
        let script = plan.nft_script(false, true).unwrap();
        assert!(script.starts_with("add table inet purrwall\nflush table"));
        assert!(script.contains("iifname != { \"br-lan\" } return"));
        assert!(script.contains("tproxy ip to 127.0.0.1:7893"));
        assert!(script.contains("meta l4proto udp") && script.contains("tproxy ip to 127.0.0.1:7893"));
        assert!(script.contains("udp dport 53 counter redirect to :1053"));
        assert!(script.contains("ip daddr @exempt4 return"));
        assert!(script.contains("iifname { \"br-lan\" } drop"));
        assert!(script.contains("meta mark == 9527 return"));
        assert!(script.contains("meta mark set 9528"));
        assert!(!script.contains("198.18.0.0/15"));
    }

    #[test]
    fn redirect_disables_udp_and_ipv6_stays_explicit() {
        let mut config = gateway_config();
        config.transparent_proxy.transparent = false;
        config.general.ipv6 = false;
        config.dns.listen = "0.0.0.0:1053".to_owned();
        let plan = GatewayPlan::from_config(&config).unwrap();
        assert!(!plan.udp);
        let script = plan.nft_script(true, false).unwrap();
        assert!(!script.starts_with("add table"));
        assert!(script.contains("type nat hook prerouting"));
        assert!(script.contains("meta nfproto ipv4 meta l4proto tcp counter redirect"));
        assert!(!script.contains("tproxy to"));
        assert!(!script.contains("ip6 daddr @upstream6 return"));
        assert!(!script.contains("iifname { \"br-lan\" } drop"));
    }

    #[test]
    fn offload_guard_marks_only_vpn_interfaces_notrack() {
        let mut config = gateway_config();
        config.transparent_proxy.vpn_interfaces = vec!["AmnesiaNL".to_owned()];
        let plan = GatewayPlan::from_config(&config).unwrap();
        let script = plan.nft_script(false, true).unwrap();
        assert!(script.contains("chain offload_guard"));
        assert!(script.contains("priority filter - 10"));
        assert!(script.contains("oifname { \"AmnesiaNL\" } meta l4proto { tcp, udp } notrack"));

        config.transparent_proxy.flow_offload_compat = false;
        let plan2 = GatewayPlan::from_config(&config).unwrap();
        let script2 = plan2.nft_script(false, true).unwrap();
        assert!(!script2.contains("notrack"));
    }

    #[test]
    fn proxy_endpoint_addresses_become_upstream_exempt() {
        let mut config = gateway_config();
        config.proxies = AppConfig::example().proxies;
        config.proxies.clear();
        let mut proxy = match AppConfig::example().proxies.into_iter().next().unwrap() {
            Proxy::Vless(proxy) => proxy,
            _ => unreachable!(),
        };
        proxy.server = "203.0.113.8".to_owned();
        config.proxies.push(Proxy::Vless(proxy));
        // Documentation ranges are excluded from interception so test traffic stays local
        // the explicit upstream set for clear diagnostics and policy inspection.
        let plan = GatewayPlan::from_config(&config).unwrap();
        assert!(plan.upstream4.contains(&"203.0.113.8".parse().unwrap()));
        assert!(plan.nft_script(false, true).unwrap().contains("set upstream4 { type ipv4_addr; flags interval; elements = { 203.0.113.8 } }"));
    }

    struct MockExecutor {
        table_exists: bool,
        fail_nft: bool,
        calls: Vec<(String, Vec<String>, Option<String>)>,
    }

    impl CommandExecutor for MockExecutor {
        fn run(&mut self, program: &str, args: &[String], stdin: Option<&str>) -> Result<Output> {
            self.calls.push((program.to_owned(), args.to_vec(), stdin.map(str::to_owned)));
            if program.ends_with("nft") && args.first().map(String::as_str) == Some("list") {
                return Ok(command_output(if self.table_exists { 0 } else { 1 }, ""));
            }
            if program.ends_with("nft") && self.fail_nft {
                return Ok(command_output(1, "injected nft failure"));
            }
            Ok(command_output(0, ""))
        }
    }

    fn command_output(code: i32, stderr: &str) -> Output {
        #[cfg(unix)]
        use std::os::unix::process::ExitStatusExt;
        #[cfg(windows)]
        use std::os::windows::process::ExitStatusExt;
        Output { status: std::process::ExitStatus::from_raw((code << 8) as _), stdout: Vec::new(), stderr: stderr.as_bytes().to_vec() }
    }

    fn mock_gateway(name: &str, table_exists: bool) -> SystemGateway<MockExecutor> {
        let state_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/test-data").join(format!("gateway-{name}-{}.json", std::process::id()));
        let _ = fs::remove_file(&state_path);
        SystemGateway { state_path, executor: MockExecutor { table_exists, fail_nft: false, calls: Vec::new() } }
    }

    #[test]
    fn system_gateway_arms_guard_then_readiness_removes_it() {
        let mut gateway = mock_gateway("guard", false);
        gateway.apply(&gateway_config()).unwrap();
        assert!(gateway.state_path.exists());
        let scripts = gateway.executor.calls.iter().filter_map(|(_, _, input)| input.as_ref()).collect::<Vec<_>>();
        assert_eq!(scripts.len(), 1);
        assert!(scripts[0].contains("iifname { \"br-lan\" } drop"));
        gateway.ready().unwrap();
        let last = gateway.executor.calls.last().unwrap();
        assert!(last.2.as_deref().is_some_and(|script| script.contains("forward")));
        assert_eq!(last.2.as_deref(), Some("flush chain inet purrwall forward\n"));
        gateway.apply(&gateway_config()).unwrap();
        gateway.executor.table_exists = true;
        gateway.stop().unwrap();
        assert!(gateway.state_path.exists(), "kill-switch guard persists across stop");
        let stop_script = gateway.executor.calls.iter().filter_map(|(_, _, input)| input.as_ref()).last().unwrap();
        assert!(stop_script.contains("drop"));
        fs::remove_file(&gateway.state_path).ok();
    }

    #[test]
    fn failed_nft_apply_does_not_write_gateway_state() {
        let mut gateway = mock_gateway("nft-failure", false);
        gateway.executor.fail_nft = true;
        assert!(gateway.apply(&gateway_config()).is_err());
        assert!(!gateway.state_path.exists());
    }

    #[test]
    fn fix_mtu_and_doh_guard_work_without_transparent_proxy() {
        let mut config = gateway_config();
        config.transparent_proxy.enabled = false;
        config.transparent_proxy.kill_switch = false;
        config.general.fix_mtu = true;
        config.general.mtu = 1280;
        config.network_compat.block_lan_doh = true;
        let plan = GatewayPlan::from_config(&config).unwrap();
        assert!(plan.is_active());
        let script = plan.nft_script(false, true).unwrap();
        assert!(script.contains("chain mss_fix"));
        assert!(script.contains("oifname != \"lo\" tcp flags syn tcp option mss size set 1240 counter"));
        assert!(script.contains("chain doh_guard"));
        assert!(script.contains("priority filter - 15"));
        assert!(script.contains("tcp dport 853 counter reject"));
        assert!(script.contains("udp dport 853 counter reject"));
        assert!(script.contains("ip daddr @blocked_doh4 tcp dport 443 counter reject"));
        assert!(script.contains("meta mark == 9527 return"));
        assert!(!script.contains("tproxy ip to"));
        assert!(!script.contains("chain forward"));
        assert!(!script.contains("flush flowtable"));

        config.general.fix_mtu = false;
        config.network_compat.block_lan_doh = false;
        config.network_compat.block_quic = true;
        config.general.block_ipv6_leak = true;
        let plan_guards = GatewayPlan::from_config(&config).unwrap();
        assert!(plan_guards.is_active());
        let gs = plan_guards.nft_script(false, true).unwrap();
        assert!(gs.contains("chain quic_guard") && gs.contains("priority mangle - 10"));
        assert!(gs.contains("ip daddr @exempt4 return") && gs.contains("udp dport 443 counter reject"));
        assert!(gs.contains("chain ipv6_leak_guard") && gs.contains("meta nfproto ipv6 counter reject"));

        config.network_compat.block_quic = false;
        config.general.block_ipv6_leak = false;
        let plan_off = GatewayPlan::from_config(&config).unwrap();
        assert!(!plan_off.is_active());
    }

    #[test]
    fn hotplug_repair_restores_routes_and_sets_without_flushing_table() {
        let mut gateway = mock_gateway("hotplug-repair", true);
        gateway.apply(&gateway_config()).unwrap();
        gateway.executor.calls.clear();
        gateway.hotplug_repair(&gateway_config()).unwrap();
        let calls = &gateway.executor.calls;
        assert!(calls.iter().any(|(prog, args, _)| prog.ends_with("ip") && args.iter().any(|a| a == "replace")));
        let scripts: Vec<&str> = calls.iter().filter_map(|(_, _, input)| input.as_deref()).collect();
        assert!(scripts.iter().any(|s| s.contains("flush set inet purrwall upstream4")));
        assert!(scripts.iter().all(|s| !s.contains("flush table inet purrwall")), "hotplug must never flush whole table");

        // If the nft table vanished during outage, recreate it WITHOUT arming kill-switch drop.
        gateway.executor.calls.clear();
        gateway.executor.table_exists = false;
        gateway.hotplug_repair(&gateway_config()).unwrap();
        let scripts2: Vec<&str> = gateway.executor.calls.iter().filter_map(|(_, _, input)| input.as_deref()).collect();
        assert!(scripts2.iter().any(|s| s.contains("table inet purrwall") && !s.contains("drop")));
        fs::remove_file(&gateway.state_path).ok();
    }
}
