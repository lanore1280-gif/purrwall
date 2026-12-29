import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.request

NETSHIFT = "/input/target/x86_64-unknown-linux-musl/release/purrwall"
MEOW = "/input/target/meow/linux/meow-v0.33.3-x86_64-unknown-linux-musl/meow"
HELPERS = "/input/tests/linux-gateway/helpers.py"
WORK = Path("/work")
SCENARIO = sys.argv[1]


def run(args, check=True, env=None):
    result = subprocess.run([str(a) for a in args], text=True, capture_output=True, env=env)
    if check and result.returncode != 0:
        raise RuntimeError(f"command failed ({result.returncode}): {' '.join(str(a) for a in args)}\n{result.stdout}\n{result.stderr}")
    return result


def ns(pid, args, check=True):
    return run(["nsenter", "-t", str(pid), "-n", "--", *args], check)


def write(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, (dict, list)):
        path.write_text(json.dumps(data, indent=2))
    else:
        path.write_text(data)


def topology():
    holders = [subprocess.Popen(["unshare", "--net", "sleep", "3600"]) for _ in range(3)]
    client_pid, router_pid, server_pid = [p.pid for p in holders]
    v6 = SCENARIO == "ipv6"
    # veth pairs created in this isolated container network namespace, then moved.
    run(["ip", "link", "add", "vr-lan", "type", "veth", "peer", "name", "vc-lan"])
    run(["ip", "link", "set", "vr-lan", "netns", str(router_pid)])
    run(["ip", "link", "set", "vc-lan", "netns", str(client_pid)])
    run(["ip", "link", "add", "vr-wan", "type", "veth", "peer", "name", "vs-wan"])
    run(["ip", "link", "set", "vr-wan", "netns", str(router_pid)])
    run(["ip", "link", "set", "vs-wan", "netns", str(server_pid)])
    for pid in (client_pid, router_pid, server_pid):
        ns(pid, ["ip", "link", "set", "lo", "up"])
    ns(router_pid, ["ip", "link", "set", "vr-lan", "name", "br-lan"])
    ns(router_pid, ["ip", "link", "set", "vr-wan", "name", "wan0"])
    ns(client_pid, ["ip", "link", "set", "vc-lan", "name", "eth0"])
    ns(server_pid, ["ip", "link", "set", "vs-wan", "name", "eth0"])
    for pid, iface in [(router_pid, "br-lan"), (router_pid, "wan0"), (client_pid, "eth0"), (server_pid, "eth0")]:
        ns(pid, ["ip", "link", "set", iface, "up"])

    if not v6:
        values = {
            "router_lan": "192.168.50.1", "client_ip": "192.168.50.2", "router_wan": "93.184.216.1", "server": "93.184.216.2",
            "dns_query": "198.51.100.53",
        }
        for pid, address in [(router_pid, "192.168.50.1/24"), (router_pid, "93.184.216.1/24"), (client_pid, "192.168.50.2/24"), (server_pid, "93.184.216.2/24")]:
            ns(pid, ["ip", "addr", "add", address, "dev", "br-lan" if address == "192.168.50.1/24" else "wan0" if address == "93.184.216.1/24" else "eth0"])
        ns(client_pid, ["ip", "route", "add", "default", "via", "192.168.50.1"])
        ns(server_pid, ["ip", "route", "add", "default", "via", "93.184.216.1"])
    else:
        values = {
            "router_lan": "fd00:50::1", "client_ip": "fd00:50::2", "router_wan": "2001:4860:4860::1", "server": "2001:4860:4860::2",
            "dns_query": "2001:4860:4860::9999",
        }
        ns(router_pid, ["ip", "-6", "addr", "add", "fd00:50::1/64", "dev", "br-lan", "nodad"])
        ns(router_pid, ["ip", "-6", "addr", "add", "2001:4860:4860::1/64", "dev", "wan0", "nodad"])
        ns(client_pid, ["ip", "-6", "addr", "add", "fd00:50::2/64", "dev", "eth0", "nodad"])
        ns(server_pid, ["ip", "-6", "addr", "add", "2001:4860:4860::2/64", "dev", "eth0", "nodad"])
        ns(client_pid, ["ip", "-6", "route", "add", "default", "via", "fd00:50::1"])
        ns(server_pid, ["ip", "-6", "route", "add", "default", "via", "2001:4860:4860::1"])
    if SCENARIO == "netcompat":
        ns(router_pid, ["ip", "-6", "addr", "add", "fd00:50::1/64", "dev", "br-lan", "nodad"])
        ns(router_pid, ["ip", "-6", "addr", "add", "2001:4860:4860::1/64", "dev", "wan0", "nodad"])
        ns(client_pid, ["ip", "-6", "addr", "add", "fd00:50::2/64", "dev", "eth0", "nodad"])
        ns(server_pid, ["ip", "-6", "addr", "add", "2001:4860:4860::2/64", "dev", "eth0", "nodad"])
        ns(client_pid, ["ip", "-6", "route", "add", "default", "via", "fd00:50::1"])
        ns(server_pid, ["ip", "-6", "route", "add", "default", "via", "2001:4860:4860::1"])
    return holders, (client_pid, router_pid, server_pid), values


def config_for(values):
    v6 = SCENARIO == "ipv6"
    fake = SCENARIO == "fakeip"
    redirect = SCENARIO == "redirect"
    nameserver = values["server"]
    config = {
        "schema_version": 1,
        "backend": "meow",
        "general": {
            "mixed_port": 17890, "allow_lan": True, "bind_address": "0.0.0.0",
            "external_controller": "127.0.0.1:19090", "secret": "ns-test-secret-0123456789",
            "log_level": "info", "ipv6": v6, "routing_mark": 9527,
        },
        "dns": {
            "enabled": True, "listen": f"[::]:11053" if v6 else "0.0.0.0:11053",
            "enhanced_mode": "fake-ip" if fake else "redir-host", "fake_ip_range": "198.18.0.0/16",
            "nameserver": [nameserver],
        },
        "transparent_proxy": {
            "enabled": True, "name": "tproxy-lan", "listen": "0.0.0.0", "port": 17893,
            "interfaces": ["br-lan"], "dns_hijack": True, "kill_switch": SCENARIO == "tproxy",
            "udp": True, "transparent": not redirect,
        },
        "proxies": [], "proxy_providers": [], "subscriptions": [],
        "proxy_groups": [{"name": "Proxy", "type": "select", "proxies": ["DIRECT"], "url": f"http://{nameserver}:8080/"}],
        "rules": [
            {"type": "DOMAIN-SUFFIX", "value": "direct.test", "target": "Proxy", "no_resolve": False},
            {"type": "MATCH", "value": None, "target": "Proxy", "no_resolve": False},
        ],
    }
    return config


def topology_router_pid(holders):
    # Holders are ordered client, router, server.
    return holders[1].pid


def start_meow(config, holders):
    work = WORK
    work.mkdir(parents=True, exist_ok=True)
    input_path = work / "config.json"
    write(input_path, config)
    settings = {
        "enabled": False, "config_path": str(input_path), "state_dir": str(work / "state"),
        "working_dir": str(work / "var"), "meow_path": MEOW, "apply_timeout_secs": 5,
    }
    uci = "config service 'main'\n"
    for key, value in settings.items():
        uci += f"\toption {key} '{int(value) if isinstance(value, bool) else value}'\n"
    Path("/etc/config").mkdir(parents=True, exist_ok=True)
    Path("/etc/config/purrwall").write_text(uci)
    run([NETSHIFT, "check", input_path])
    rendered = work / "rendered.meow.json"
    run([NETSHIFT, "render", input_path, "--output", rendered])
    document = json.loads(rendered.read_text())
    if config["general"]["ipv6"]:
        assert len(document["listeners"]) == 1 and document["listeners"][0]["listen"] == "::", document["listeners"]
    meow_dir = work / "meow-data"
    meow_dir.mkdir(exist_ok=True)
    run([MEOW, "--pin-routing-mark", "-d", meow_dir, "-f", rendered, "-t"])
    meow_log = open(work / "meow.log", "w")
    router_pid = topology_router_pid(holders)
    meow = subprocess.Popen(["nsenter", "-t", str(router_pid), "-n", "--", MEOW, "--pin-routing-mark", "-d", str(meow_dir), "-f", str(rendered)], stdout=meow_log, stderr=subprocess.STDOUT)
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            ns(router_pid, [sys.executable, "-c", "import urllib.request; r=urllib.request.Request('http://127.0.0.1:19090/version',headers={'Authorization':'Bearer ns-test-secret-0123456789'}); assert urllib.request.urlopen(r,timeout=1).status==200"])
            break
        except Exception:
            if meow.poll() is not None:
                raise RuntimeError("Meow exited early:\n" + (work / "meow.log").read_text())
            time.sleep(0.1)
    else:
        raise RuntimeError("Meow did not become ready: " + (work / "meow.log").read_text())
    return meow, meow_log


ROUTER_PID = None


def cli(*args):
    return ns(ROUTER_PID, [NETSHIFT, *args])


def rpc(method, params=None):
    input_json = json.dumps(params or {})
    result = subprocess.run(["nsenter", "-t", str(ROUTER_PID), "-n", "--", NETSHIFT, "rpc", method], input=input_json, text=True, capture_output=True)
    if result.returncode != 0:
        raise RuntimeError(f"RPC failed: {result.stderr}")
    value = json.loads(result.stdout)
    if "error" in value:
        raise RuntimeError(f"RPC error: {value}")
    return value


def client(client_pid, mode, values):
    ns(client_pid, [sys.executable, HELPERS, "client", mode, values["server"], values["router_lan"]])


def check_server_stats(values, after_index=0, udp=True):
    stats = json.loads(Path("/work/stats.json").read_text())
    http_peers = stats["http_peers"][after_index:]
    assert http_peers and all(peer == values["router_wan"] for peer in http_peers), ("HTTP was not captured by Meow", http_peers, values["router_wan"])
    if udp:
        udp_peers = stats["udp_peers"][-1:]
        assert udp_peers and all(peer == values["router_wan"] for peer in udp_peers), ("UDP was not captured by Meow", udp_peers)
    print(f"PEERS_OK http={http_peers} udp={stats['udp_peers'][-1:]}")



def run_netcompat_scenario(holders, client_pid, router_pid, server_pid, values):
    extra_log = open(WORK / "extra-server.log", "w")
    proc_extra = subprocess.Popen(["nsenter", "-t", str(server_pid), "-n", "--", sys.executable, HELPERS, "server-extra"], stdout=extra_log, stderr=extra_log)
    ns(server_pid, ["ip", "addr", "add", "1.1.1.1/32", "dev", "eth0"])
    ns(router_pid, ["ip", "route", "add", "1.1.1.1/32", "via", values["server"], "dev", "wan0"])
    ns(router_pid, ["sysctl", "-w", "net.ipv4.conf.all.rp_filter=0"])
    ns(router_pid, ["sysctl", "-w", "net.ipv4.ip_forward=1"])
    ns(router_pid, ["sysctl", "-w", "net.ipv6.conf.all.forwarding=1"])
    time.sleep(0.6)

    def stats():
        p = Path("/work/extra-stats.json")
        if not p.exists():
            return {"tcp443": 0, "tcp853": 0, "udp443": 0, "udp853": 0}
        return json.loads(p.read_text())

    def client_tcp(host, port):
        code = "import sys; sys.path.insert(0, '/input/tests/linux-gateway'); import helpers; print('1' if helpers.tcp_probe(sys.argv[1], int(sys.argv[2])) else '0')"
        out = ns(client_pid, [sys.executable, "-c", code, host, str(port)]).stdout.strip()
        return out == "1"

    def client_udp(host, port):
        code = "import sys; sys.path.insert(0, '/input/tests/linux-gateway'); import helpers\ntry:\n helpers.udp_get(sys.argv[1], int(sys.argv[2])); print('1')\nexcept Exception:\n print('0')"
        out = ns(client_pid, [sys.executable, "-c", code, host, str(port)]).stdout.strip()
        return out == "1"

    def apply_with(flags):
        cfg = config_for(values)
        cfg["transparent_proxy"]["enabled"] = False
        cfg["transparent_proxy"]["kill_switch"] = False
        cfg["dns"]["enabled"] = True
        cfg["network_compat"] = flags.get("netcompat", {})
        cfg["general"]["fix_mtu"] = flags.get("fix_mtu", False)
        cfg["general"]["mtu"] = flags.get("mtu", 1280)
        cfg["general"]["block_ipv6_leak"] = flags.get("block_ipv6_leak", False)
        write(WORK / "config.json", cfg)
        settings = {
            "enabled": False, "config_path": str(WORK / "config.json"), "state_dir": str(WORK / "state"),
            "working_dir": str(WORK / "var"), "meow_path": MEOW, "apply_timeout_secs": 5,
        }
        uci = "config service 'main'\n" + "".join(f"\toption {k} '{int(v) if isinstance(v, bool) else v}'\n" for k, v in settings.items())
        Path("/etc/config").mkdir(parents=True, exist_ok=True)
        Path("/etc/config/purrwall").write_text(uci)
        cli("gateway", "apply", WORK / "config.json")
        return cfg

    try:
        apply_with({})
        before = stats()
        assert client_tcp(values["server"], 853), "baseline TCP 853 should connect"
        assert client_tcp("1.1.1.1", 443), "baseline DoH IP TCP 443 should connect"
        assert client_udp(values["server"], 443), "baseline QUIC UDP 443 should connect"
        v6_ping = ns(client_pid, ["ping", "-c", "1", "-W", "2", "2001:4860:4860::2"], check=False)
        assert v6_ping.returncode == 0, f"baseline IPv6 forward should work: {v6_ping.stderr}"
        after_base = stats()
        assert after_base["tcp853"] > before["tcp853"], after_base
        assert after_base["tcp443"] > before["tcp443"], after_base
        assert after_base["udp443"] > before["udp443"], after_base
        print("DPI_BASELINE_ALL_REACHABLE_OK")

        apply_with({
            "netcompat": {"block_lan_doh": True, "block_quic": True},
            "fix_mtu": True, "mtu": 1280, "block_ipv6_leak": True,
        })
        nft_table = ns(router_pid, ["nft", "list", "table", "inet", "purrwall"]).stdout
        for chain in ("mss_fix", "doh_guard", "quic_guard", "ipv6_leak_guard"):
            assert chain in nft_table, (chain, nft_table)
        assert "tproxy" not in nft_table, "tproxy rules must not exist when transparent proxy disabled"

        s0 = stats()
        code_http = "import sys; sys.path.insert(0,'/input/tests/linux-gateway'); import helpers; assert helpers.http_get('93.184.216.2', 8080) == 'origin-ok'; assert helpers.tcp_probe('93.184.216.2', 443)"
        assert ns(client_pid, [sys.executable, "-c", code_http]).returncode == 0, "normal HTTP / non-DoH HTTPS from LAN was broken"
        assert client_udp(values["server"], 5300), "non-443 UDP from LAN was broken"

        assert not client_tcp(values["server"], 853), "DoT TCP 853 was not rejected"
        assert not client_tcp("1.1.1.1", 443), "DoH to 1.1.1.1:443 was not rejected"
        assert not client_udp(values["server"], 443), "QUIC UDP 443 was not rejected"

        v6_after = ns(client_pid, ["ping", "-c", "1", "-W", "2", "2001:4860:4860::2"], check=False)
        assert v6_after.returncode != 0, "transit IPv6 leak still reachable"
        v6_local = ns(client_pid, ["ping", "-c", "1", "-W", "2", "fd00:50::1"], check=False)
        assert v6_local.returncode == 0, "local LAN IPv6 gateway should remain reachable"

        time.sleep(0.2)
        s1 = stats()
        assert s1["tcp853"] == s0["tcp853"], ("server received blocked DoT packets", s0, s1)
        assert s1["udp853"] == s0["udp853"], ("server received blocked UDP 853 packets", s0, s1)
        assert s1["udp443"] == s0["udp443"], ("server received blocked QUIC packets", s0, s1)
        assert s1["tcp443"] - s0["tcp443"] <= 1, ("DoH packets leaked to server", s0, s1)

        mss_out = ns(router_pid, ["nft", "list", "chain", "inet", "purrwall", "mss_fix"]).stdout
        assert "size set 1240" in mss_out, mss_out
        import re
        m = re.search(r"counter packets (\d+)", mss_out)
        assert m and int(m.group(1)) > 0, ("MSS counter did not match SYN packets", mss_out)
        print("DPI_GUARDS_BLOCK_QUIC_DOH_DOT_IPV6_AND_MSS_OK")

        cli("gateway", "hotplug")
        after_hotplug = ns(router_pid, ["nft", "list", "table", "inet", "purrwall"]).stdout
        assert "mss_fix" in after_hotplug and "doh_guard" in after_hotplug
        assert client_udp(values["server"], 5300), "UDP broke after hotplug repair"
        print("HOTPLUG_REPAIR_LIVE_OK")

        cfg2 = json.loads(Path(WORK / "config.json").read_text())
        cfg2["network_compat"]["dns_tunnel_isolation"] = True
        cfg2["network_compat"]["utls_fingerprint"] = True
        cfg2["network_compat"]["utls_profile"] = "random"
        cfg2["proxy_groups"][0]["proxies"] = ["edge-test", "DIRECT"]
        cfg2["proxies"] = [{
            "type": "vless", "name": "edge-test", "server": values["server"], "port": 443,
            "uuid": "11111111-1111-4111-8111-111111111111", "security": "tls", "servername": "origin.example", "udp": True,
        }]
        cfg2["rules"][-1]["target"] = "Proxy"
        write(WORK / "netcompat-meow-src.json", cfg2)
        rendered_path = WORK / "netcompat-rendered.json"
        run([NETSHIFT, "render", WORK / "netcompat-meow-src.json", "--output", rendered_path])
        doc = json.loads(rendered_path.read_text())
        assert doc["dns"]["respect-rules"] is True and "proxy=" in doc["dns"]["nameserver"][0], doc["dns"]
        assert doc["global-client-fingerprint"] == "random"
        meow_check = ns(router_pid, [MEOW, "-d", str(WORK / "meow-netcompat-check"), "-f", str(rendered_path), "-t"])
        assert "unknown keys" not in meow_check.stderr and "not a supported uTLS" not in meow_check.stderr, (meow_check.stdout, meow_check.stderr)
        print("DPI_DNS_ISOLATION_UTLS_MEOW_T_CLEAN_OK")
    finally:
        proc_extra.terminate()
        cli("gateway", "disable")
        extra_log.close()


def main():
    global ROUTER_PID
    holders, (client_pid, router_pid, server_pid), values = topology()
    ROUTER_PID = router_pid
    procs = []
    try:
        server_log = open(WORK / "server.log", "w")
        local_log = open(WORK / "local.log", "w")
        procs.append(subprocess.Popen(["nsenter", "-t", str(server_pid), "-n", "--", sys.executable, HELPERS, "server", values["server"]], stdout=server_log, stderr=server_log))
        procs.append(subprocess.Popen(["nsenter", "-t", str(router_pid), "-n", "--", sys.executable, HELPERS, "local", values["router_lan"]], stdout=local_log, stderr=local_log))
        time.sleep(0.5)
        if procs[0].poll() is not None:
            raise RuntimeError("origin server exited: " + (WORK / "server.log").read_text())
        if procs[1].poll() is not None:
            raise RuntimeError("local server exited: " + (WORK / "local.log").read_text())
        if SCENARIO == "netcompat":
            run_netcompat_scenario(holders, client_pid, router_pid, server_pid, values)
            print(f"SCENARIO_{SCENARIO.upper()}_PASS")
            return
        if SCENARIO != "ipv6":
            client(client_pid, "direct-dns", values)
        initial_forward = ns(router_pid, ["sysctl", "-n", "net.ipv4.ip_forward"]).stdout.strip()
        config = config_for(values)
        meow, meow_log = start_meow(config, holders)
        try:
            cli("gateway", "apply")
            cli("service", "ready")
            if SCENARIO == "tproxy":
                client(client_pid, "verify4", values)
                check_server_stats(values)
                # Exercise production RPC against real Meow and real nftables.
                for method, params in [
                    ("select_proxy", {"group": "Proxy", "proxy": "DIRECT"}),
                    ("test_proxy", {"proxy": "DIRECT"}),
                    ("test_group", {"group": "Proxy"}),
                    ("validate", {}),
                ]:
                    value = rpc(method, params)
                    assert value.get("snapshot"), value
                diag = rpc("diagnostics")
                statuses = {item["id"]: item["status"] for item in diag["snapshot"]["diagnostics"]}
                print("RPC_DIAGNOSTICS", statuses)
                for key in ("meow", "api", "dns", "gateway"):
                    assert statuses.get(key) == "passed", (key, statuses)
                # Stop Meow and gateway. Guard must block non-TPROXY ICMP as well.
                meow.terminate(); meow.wait(timeout=5)
                cli("gateway", "stop")
                client(client_pid, "blocked", values)
                print("KILL_SWITCH_STOP_OK")
                # Restart Meow on the known-good current files; readiness disarms only the guard.
                rendered = WORK / "rendered.meow.json"
                meow_log = open(WORK / "meow-restart.log", "w")
                meow = subprocess.Popen(["nsenter", "-t", str(router_pid), "-n", "--", MEOW, "--pin-routing-mark", "-d", str(WORK / "meow-data"), "-f", str(rendered)], stdout=meow_log, stderr=subprocess.STDOUT)
                cli("service", "ready")
                client(client_pid, "http4", values)
                print("RECOVERY_AFTER_KILL_SWITCH_OK")
            elif SCENARIO == "fakeip":
                client(client_pid, "fakeip", values)
                check_server_stats(values)
                print("FAKE_IP_TCP_UDP_DNS_OK")
            elif SCENARIO == "redirect":
                client(client_pid, "verify4", values)
                check_server_stats(values, udp=False)
                meow.terminate(); meow.wait(timeout=5)
                cli("gateway", "stop")
                assert ns(router_pid, ["sysctl", "-n", "net.ipv4.ip_forward"]).stdout.strip() == initial_forward, "original sysctl value was not restored"
                ns(router_pid, ["sysctl", "-w", "net.ipv4.ip_forward=1"])
                client(client_pid, "http4", values)
                stats = json.loads(Path("/work/stats.json").read_text())
                assert stats["http_peers"][-1] == values["client_ip"], ("cleanup did not restore direct path", stats)
                print("REDIRECT_AND_CLEANUP_OK")
            elif SCENARIO == "ipv6":
                client(client_pid, "verify6", values)
                check_server_stats(values)
                print("IPV6_TPROXY_DNS_UDP_OK")
        finally:
            if meow.poll() is None:
                meow.terminate()
                try: meow.wait(timeout=5)
                except subprocess.TimeoutExpired: meow.kill()
            meow_log.close()
            for proc in procs:
                proc.terminate()
    finally:
        for proc in holders:
            proc.terminate()
        # Print logs only on failure (outer wrapper will preserve /work logs on errors).
    print(f"SCENARIO_{SCENARIO.upper()}_PASS")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        for name in ("meow.log", "meow-restart.log"):
            log = WORK / name
            if log.exists():
                print(f"--- {name} ---\n" + log.read_text()[-8000:], file=sys.stderr)
        raise
