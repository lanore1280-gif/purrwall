import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

PKG = Path("/tmp/pkg")
ENV = dict(os.environ, PATH="/usr/local/bin:" + os.environ["PATH"])


def run(cmd, expect=0, input_text=None):
    p = subprocess.run(cmd, input=input_text, capture_output=True, text=True, env=ENV)
    if expect is not None and p.returncode != expect:
        raise AssertionError(
            f"command {cmd} exited {p.returncode} (expected {expect})\n"
            f"stdout: {p.stdout}\nstderr: {p.stderr}"
        )
    return p


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def mode(path):
    return stat.S_IMODE(Path(path).stat().st_mode)


def snapshot_managed():
    paths = [
        "/etc/config/purrwall",
        "/etc/init.d/purrwall",
        "/etc/init.d/purrwall-firewall",
        "/etc/init.d/purrwall-watchdog",
        "/usr/libexec/purrwall-watchdog.sh",
        "/usr/bin/purrwall",
        "/usr/libexec/rpcd/purrwall",
        "/usr/share/rpcd/acl.d/luci-app-purrwall.json",
        "/usr/share/luci/menu.d/luci-app-purrwall.json",
        "/www/luci-static/resources/view/purrwall/main.js",
        "/www/luci-static/resources/view/purrwall/assets/app.js",
        "/www/luci-static/resources/view/purrwall/assets/app.css",
        "/etc/purrwall/config.json",
    ]
    return {p: sha(p) if Path(p).exists() else None for p in paths}


# ---------------------------------------------------------------- Case A
print("=== Case A: fresh install ===")
assert not Path("/etc/config/purrwall").exists()
run([str(PKG / "install.sh")])

assert Path("/usr/bin/purrwall").is_file()
assert mode("/usr/bin/purrwall") == 0o755
assert mode("/etc/config/purrwall") == 0o600
assert mode("/etc/purrwall/config.json") == 0o600
uci = Path("/etc/config/purrwall").read_text()
assert "config service 'main'" in uci and "option enabled '1'" in uci
assert "option config_path '/etc/purrwall/config.json'" in uci
assert Path("/etc/rc.d/S99purrwall").is_symlink()
assert Path("/etc/rc.d/S11purrwall-firewall").is_symlink()
assert Path("/etc/rc.d/S98purrwall-watchdog").is_symlink()
# Fresh install must run init.d start -> meow -t validation + render + gateway apply.
assert Path("/etc/purrwall/state/current.meow.json").is_file()
cfg_now = json.loads(Path("/etc/purrwall/config.json").read_text())
assert cfg_now["transparent_proxy"]["enabled"] is True
assert cfg_now["transparent_proxy"]["transparent"] is True, "TCP TPROXY must be on by default"
assert cfg_now["transparent_proxy"]["udp"] is True
assert cfg_now["transparent_proxy"]["dns_hijack"] is True
assert cfg_now["dns"]["enabled"] is True
for k in ("dns_tunnel_isolation", "block_lan_doh", "utls_fingerprint", "block_quic"):
    assert cfg_now["network_compat"][k] is True, k
assert Path("/usr/libexec/rpcd/purrwall").stat().st_mode & 0o111
assert run(["sh", "-c", "pidof meow || true"]).stdout.strip() == ""
assert Path("/usr/libexec/rpcd/purrwall").stat().st_mode & 0o111
assert mode("/etc/hotplug.d/iface/95-purrwall") == 0o755
assert "purrwall-update-check" in Path("/etc/crontabs/root").read_text()
assert not Path("/tmp/pkg/meow.apk").exists(), "archive must ship clean meow binary, not meow.apk"
assert mode("/usr/bin/meow") == 0o755
run(["sh", "-c", "cd /tmp/pkg && sha256sum -c MANIFEST.sha256 >/dev/null"])
# Manual snapshots on call should never fail with a gateway error.
res_test_group = run(["/usr/libexec/rpcd/purrwall", "call", "test_group"], input_text='{"group":"Proxy"}')
print("TEST_GROUP_RPC_RAW:", res_test_group.stdout[:160])
assert Path("/www/luci-static/resources/view/purrwall/assets/app.js").stat().st_size > 100_000

acl = json.loads(Path("/usr/share/rpcd/acl.d/luci-app-purrwall.json").read_text())
read_ubus = acl["luci-app-purrwall"]["read"]["ubus"]
assert set(read_ubus) == {"purrwall"} and read_ubus["purrwall"] == ["snapshot", "traffic", "adblock_check"]
for section in acl["luci-app-purrwall"].values():
    if isinstance(section, dict):
        assert "file" not in section and "uci" not in section, section

plugin_list = json.loads(run(["/usr/libexec/rpcd/purrwall", "list"]).stdout)
expected_methods = set("""snapshot service set_service_flags traffic delete_proxy select_proxy test_proxy test_group update_settings update_dns save_rule delete_rule move_rule save_user_list delete_user_list move_user_list save apply revert validate diagnostics import_proxy save_subscription delete_subscription import_amneziawg delete_amneziawg check_updates update_meow update_purrwall update_adblock adblock_refresh adblock_check set_doh amnezia_premium_login amnezia_premium_catalog amnezia_premium_import amnezia_premium_revoke amnezia_premium_switch amnezia_premium_clear dns_probe""".split())
assert set(plugin_list) == expected_methods, set(plugin_list) ^ expected_methods

snap = run(["/usr/libexec/rpcd/purrwall", "call", "snapshot"], input_text="{}")
snap_json = json.loads(snap.stdout)
assert "error" not in snap_json, snap_json
assert snap_json["dirty"] is False
for flag in ("enabled", "transparentProxy", "udp", "dnsHijack", "dnsTunnelIsolation", "blockLanDoh", "utlsFingerprint", "blockQuic"):
    assert snap_json["settings"][flag] is True, f"default {flag} should be true"
assert snap_json["settings"]["tcpMode"] == "tproxy"

# User routing lists through the real rpcd wrapper and controller binary.
saved_ul = run(
    ["/usr/libexec/rpcd/purrwall", "call", "save_user_list"],
    input_text=json.dumps({"list": {
        "name": "Тест списков", "target": "DIRECT",
        "communityLists": ["youtube"], "domainsText": "my-example.org\nfull:exact.my-example.org",
        "subnetsText": "203.0.113.0/24", "noResolve": True,
    }}),
)
ul_json = json.loads(saved_ul.stdout)
assert "error" not in ul_json, ul_json
assert ul_json["snapshot"]["userLists"][0]["id"] == "u1"
vals = [r["value"] for r in ul_json["snapshot"]["rules"]]
assert "my-example.org" in vals and "exact.my-example.org" in vals and "203.0.113.0/24" in vals and "ul-u1-d-youtube" in vals
assert ul_json["snapshot"]["rules"][-1]["type"] == "MATCH"
reverted_ul = run(["/usr/libexec/rpcd/purrwall", "call", "revert"], input_text="{}")
assert json.loads(reverted_ul.stdout)["snapshot"]["dirty"] is False
assert "SECRET" not in snap.stdout
# Unknown RPC method must be refused by the plugin.
run(["/usr/libexec/rpcd/purrwall", "call", "exec_anything"], expect=1)
print("CASE_A_FRESH_INSTALL_PASS")

# ---------------------------------------------------------------- Case B
print("=== Case B: upgrade preserves config/UCI and migrates legacy UCI ===")
custom_cfg = json.loads(Path("/etc/purrwall/config.json").read_text())
custom_cfg["general"]["log_level"] = "debug"
custom_cfg["transparent_proxy"]["port"] = 17890
Path("/etc/purrwall/config.json").write_text(json.dumps(custom_cfg, indent=2) + "\n")
custom_cfg_bytes = Path("/etc/purrwall/config.json").read_bytes()

uci_custom = Path("/etc/config/purrwall").read_text().replace(
    "option apply_timeout_secs '20'", "option apply_timeout_secs '37'"
).replace("option enabled '1'", "option enabled '0'")
Path("/etc/config/purrwall").write_text(uci_custom)
run([str(PKG / "install.sh")])
assert Path("/etc/purrwall/config.json").read_bytes() == custom_cfg_bytes
uci_after = Path("/etc/config/purrwall").read_text()
assert "option apply_timeout_secs '37'" in uci_after and "option enabled '0'" in uci_after

Path("/etc/config/purrwall").write_text(
    "config main 'main'\n"
    "\toption enabled '0'\n"
    "\toption config '/etc/purrwall/config.json'\n"
    "\toption apply_timeout_secs '25'\n"
)
run([str(PKG / "install.sh")])
uci_migrated = Path("/etc/config/purrwall").read_text()
assert "config service 'main'" in uci_migrated
assert "option config_path '/etc/purrwall/config.json'" in uci_migrated
assert "option apply_timeout_secs '25'" in uci_migrated
assert Path("/etc/purrwall/config.json").read_bytes() == custom_cfg_bytes
print("CASE_B_UPGRADE_MIGRATION_PASS")

# ---------------------------------------------------------------- Case C
print("=== Case C: unsafe/unknown UCI fails cleanly and rolls back files ===")
for bad_uci in (
    "config service 'main'\n\toption enabled '0'\n\toption state_dir '../../etc'\n",
    "config service 'main'\n\toption enabled '0'\n\toption unknown_opt '1'\n",
):
    before = snapshot_managed()
    Path("/etc/config/purrwall").write_text(bad_uci)
    before_bad = sha("/etc/config/purrwall")
    before = {**before, "/etc/config/purrwall": before_bad}
    run([str(PKG / "install.sh")], expect=1)
    after = snapshot_managed()
    assert after == before, f"rollback mismatch: {[(k) for k in before if before[k] != after[k]]}"
    assert not Path("/tmp/pwned").exists()
    # Controller remained valid and no partial binary corruption.
    run(["/usr/bin/purrwall", "uci-check", "/etc/config/purrwall"], expect=1)
assert Path("/usr/bin/meow").exists(), "Meow package must not be removed by rollback"
print("CASE_C_UCI_ROLLBACK_PASS")

# ---------------------------------------------------------------- Case D
print("=== Case D: failed rpcd registration rolls back live files ===")
# Restore a valid UCI first.
run(["/usr/bin/purrwall", "uci-normalize", "/etc/config/purrwall"], expect=1)
Path("/etc/config/purrwall").write_text(
    "config service 'main'\n\toption enabled '0'\n\toption apply_timeout_secs '31'\n"
)
before = snapshot_managed()
Path("/tmp/fail-ubus").write_text("1")
run([str(PKG / "install.sh")], expect=1)
Path("/tmp/fail-ubus").unlink()
after = snapshot_managed()
assert after == before, f"rpcd failure rollback mismatch: {[k for k in before if before[k] != after[k]]}"
# Install once more cleanly for gateway tests.
run([str(PKG / "install.sh")])
print("CASE_D_RPCD_ROLLBACK_PASS")

# ---------------------------------------------------------------- Case D2
print("=== Case D2: clean meow install, no overwrite, opkg-only compatibility ===")
orig_meow_bytes = Path("/usr/bin/meow").read_bytes()
# 1) If /usr/bin/meow is absent, install.sh copies bundled clean meow (0755).
Path("/usr/bin/meow").unlink()
p_d2 = run([str(PKG / "install.sh")])
assert Path("/usr/bin/meow").exists() and mode("/usr/bin/meow") == 0o755
assert Path("/usr/bin/meow").read_bytes() == Path("/tmp/pkg/meow").read_bytes()

# 2) Existing /usr/bin/meow is NEVER overwritten by install.sh.
Path("/usr/bin/meow").write_text("#!/bin/sh\necho custom-existing-meow\n")
os.chmod("/usr/bin/meow", 0o755)
run([str(PKG / "install.sh")])
assert "custom-existing-meow" in Path("/usr/bin/meow").read_text(), "existing meow was overwritten"
Path("/usr/bin/meow").write_bytes(orig_meow_bytes)
os.chmod("/usr/bin/meow", 0o755)

# 3) opkg-only system without apk installs cleanly (simulate missing apk + opkg presence).
shutil.move("/usr/local/bin/apk", "/tmp/apk.saved")
Path("/usr/local/bin/opkg").write_text(
    "#!/bin/sh\n"
    "echo \"opkg $*\" >> /tmp/opkg.log\n"
    "mkdir -p /tmp/fake-pkg-installed\n"
    "case \"${1:-}\" in\n"
    "  update) exit 0 ;;\n"
    "  status) [ -f \"/tmp/fake-pkg-installed/$2\" ] && { echo 'Status: install ok installed'; exit 0; }; exit 1 ;;\n"
    "  install)\n"
    "    shift\n"
    "    for p in \"$@\"; do\n"
    "      case \"$p\" in -*) continue ;; esac\n"
    "      [ ! -f \"/tmp/fake-pkg-unavailable/$p\" ] || exit 1\n"
    "      : > \"/tmp/fake-pkg-installed/$p\"\n"
    "    done\n"
    "    exit 0 ;;\n"
    "esac\n"
    "exit 0\n"
)
os.chmod("/usr/local/bin/opkg", 0o755)
Path("/usr/bin/meow").unlink()
for _d in ("/tmp/fake-pkg-installed", "/tmp/fake-pkg-unavailable"):
    Path(_d).mkdir(parents=True, exist_ok=True)
    for _f in Path(_d).iterdir():
        _f.unlink()
# Hide real Alpine /sbin/apk too so this is a genuine opkg-only system.
_real_apks = []
for _sys_apk in ("/sbin/apk", "/usr/sbin/apk"):
    if Path(_sys_apk).exists() and not Path(_sys_apk).is_symlink():
        _saved = f"/tmp/sys-apk-{Path(_sys_apk).name}-{len(_real_apks)}.bak"
        shutil.move(_sys_apk, _saved)
        _real_apks.append((_sys_apk, _saved))
Path("/tmp/opkg.log").unlink(missing_ok=True)
try:
    p_opkg = run([str(PKG / "install.sh")])
finally:
    for _orig, _saved in _real_apks:
        shutil.move(_saved, _orig)
assert Path("/usr/bin/meow").exists() and mode("/usr/bin/meow") == 0o755
assert "opkg install" in Path("/tmp/opkg.log").read_text(), "opkg auto-install was not attempted"
# Restore package-manager stubs and meow binary.
Path("/usr/local/bin/opkg").unlink(missing_ok=True)
shutil.move("/tmp/apk.saved", "/usr/local/bin/apk")
Path("/usr/bin/meow").write_bytes(orig_meow_bytes)
os.chmod("/usr/bin/meow", 0o755)
print("CASE_D2_CLEAN_MEOW_AND_OPKG_PASS")

# ---------------------------------------------------------------- Case D3
print("=== Case D3: auto-install missing kmods/AWG packages; graceful warnings for unavailable ===")
inst_dir = Path("/tmp/fake-pkg-installed")
unavail_dir = Path("/tmp/fake-pkg-unavailable")
for d in (inst_dir, unavail_dir):
    d.mkdir(parents=True, exist_ok=True)
    for f in d.iterdir():
        f.unlink()

# TPROXY modules available, AmneziaWG packages absent from repo (as on stock OpenWrt 25.12).
(unavail_dir / "kmod-amneziawg").touch()
(unavail_dir / "amneziawg-tools").touch()
Path("/tmp/apk.log").unlink(missing_ok=True)

# Note: in this privileged container earlier gateway applies may have auto-loaded
# host kernel modules nft_tproxy/nft_socket (visible in /proc/modules). install.sh
# rightly skips kernel packages whose modules are already live in the kernel.
proc_modules = Path("/proc/modules").read_text()
tproxy_live = "nft_tproxy " in proc_modules
socket_live = "nft_socket " in proc_modules

p1 = run([str(PKG / "install.sh")], expect=0)
assert (inst_dir / "kmod-nft-tproxy").exists() or tproxy_live, "kmod-nft-tproxy neither installed nor live"
assert (inst_dir / "kmod-nft-socket").exists() or socket_live, "kmod-nft-socket neither installed nor live"
assert "Auto-installed package: kmod-nft-tproxy" in p1.stdout or tproxy_live
assert "WARNING" in p1.stderr and "kmod-amneziawg" in p1.stderr and "continuing anyway" in p1.stderr
assert "still missing after auto-install attempt" in p1.stderr

# Second run must skip already-installed packages: make amneziawg-tools available,
# install once, then verify it is NOT installed again on the next run.
(unavail_dir / "amneziawg-tools").unlink()
run([str(PKG / "install.sh")], expect=0)
assert (inst_dir / "amneziawg-tools").exists()
Path("/tmp/apk.log").unlink(missing_ok=True)
run([str(PKG / "install.sh")], expect=0)
log2 = Path("/tmp/apk.log").read_text()
assert "apk add amneziawg-tools" not in log2, f"already installed package reinstalled: {log2}"

# Now make kmod-amneziawg available too -> install.sh fetches it without failing.
(unavail_dir / "kmod-amneziawg").unlink()
p3 = run([str(PKG / "install.sh")], expect=0)
assert (inst_dir / "kmod-amneziawg").exists()
# Next run: nothing missing -> no apk add at all.
Path("/tmp/apk.log").unlink(missing_ok=True)
run([str(PKG / "install.sh")], expect=0)
log4 = Path("/tmp/apk.log").read_text()
assert "apk add " not in log4, f"unexpected apk add when all packages present: {log4}"

# Also verify opkg auto-install path explicitly on a clean marker set.
shutil.move("/usr/local/bin/apk", "/tmp/apk.saved2")
_real_apks2 = []
for _sys_apk in ("/sbin/apk", "/usr/sbin/apk"):
    if Path(_sys_apk).exists() and not Path(_sys_apk).is_symlink():
        _saved = f"/tmp/sys-apk2-{Path(_sys_apk).name}-{len(_real_apks2)}.bak"
        shutil.move(_sys_apk, _saved)
        _real_apks2.append((_sys_apk, _saved))
Path("/usr/local/bin/opkg").write_text(
    "#!/bin/sh\n"
    "mkdir -p /tmp/fake-pkg-installed\n"
    "case \"${1:-}\" in\n"
    "  update) exit 0 ;;\n"
    "  status) [ -f \"/tmp/fake-pkg-installed/$2\" ] && { echo 'Status: install ok installed'; exit 0; }; exit 1 ;;\n"
    "  install)\n"
    "    shift\n"
    "    for p in \"$@\"; do\n"
    "      case \"$p\" in -*) continue ;; esac\n"
    "      [ ! -f \"/tmp/fake-pkg-unavailable/$p\" ] || exit 1\n"
    "      : > \"/tmp/fake-pkg-installed/$p\"\n"
    "    done\n"
    "    exit 0 ;;\n"
    "esac\n"
    "exit 0\n"
)
os.chmod("/usr/local/bin/opkg", 0o755)
for f in inst_dir.iterdir():
    f.unlink()
(unavail_dir / "kmod-amneziawg").touch()
(unavail_dir / "amneziawg-tools").touch()
try:
    p_opkg_auto = run([str(PKG / "install.sh")], expect=0)
    assert "kmod-amneziawg" in p_opkg_auto.stderr and "amneziawg-tools" in p_opkg_auto.stderr
    (unavail_dir / "amneziawg-tools").unlink()
    p_opkg_auto2 = run([str(PKG / "install.sh")], expect=0)
finally:
    for _orig, _saved in _real_apks2:
        shutil.move(_saved, _orig)
if not tproxy_live:
    assert (inst_dir / "kmod-nft-tproxy").exists()
if not socket_live:
    assert (inst_dir / "kmod-nft-socket").exists()
assert (inst_dir / "amneziawg-tools").exists() and "Auto-installed package: amneziawg-tools" in p_opkg_auto2.stdout
Path("/usr/local/bin/opkg").unlink()
shutil.move("/tmp/apk.saved2", "/usr/local/bin/apk")
for d in (inst_dir, unavail_dir):
    for f in d.iterdir():
        f.unlink()
print("CASE_D3_AUTO_INSTALL_KMODS_PASS")

# ---------------------------------------------------------------- Case E
print("=== Case E: kill-switch uninstall cleans firewall and honours --purge ===")
subprocess.run(["ip", "link", "add", "br-lan", "type", "dummy"], check=True)
subprocess.run(["ip", "link", "set", "br-lan", "up"], check=True)

ks_cfg = {
    "schema_version": 1,
    "backend": "meow",
    "general": {
        "mixed_port": 17890, "allow_lan": False, "bind_address": "127.0.0.1",
        "external_controller": "127.0.0.1:19090", "secret": "", "log_level": "info",
        "ipv6": False, "routing_mark": 9527,
    },
    "dns": {
        "enabled": True, "listen": "0.0.0.0:15353", "enhanced_mode": "fake-ip",
        "fake_ip_range": "198.18.0.0/16", "nameserver": ["1.1.1.1"],
    },
    "transparent_proxy": {
        "enabled": True, "name": "tproxy-lan", "listen": "0.0.0.0", "port": 17893,
        "interfaces": ["br-lan"], "dns_hijack": True, "kill_switch": True,
        "udp": True, "transparent": True,
    },
    "proxies": [],
    "proxy_groups": [],
    "rules": [{"type": "MATCH", "value": None, "target": "DIRECT", "no_resolve": False}],
}
cfg_path = Path("/etc/purrwall/config.json")
cfg_path.write_text(json.dumps(ks_cfg))
run(["/usr/bin/purrwall", "check", str(cfg_path)])
orig_forward = run(["sysctl", "-n", "net.ipv4.ip_forward"]).stdout.strip()

run(["/usr/bin/purrwall", "gateway", "apply"])
assert run(["nft", "list", "table", "inet", "purrwall"]).returncode == 0
# Service stop with kill switch must keep a forward drop guard.
run(["/etc/init.d/purrwall", "stop"])
fwd_rules = run(["nft", "list", "chain", "inet", "purrwall", "forward"]).stdout
assert "drop" in fwd_rules, fwd_rules
assert Path("/etc/purrwall/state/gateway.json").exists()
run(["/etc/init.d/purrwall", "disable"])
run(["/etc/init.d/purrwall-firewall", "disable"])

# Uninstall WITHOUT --purge.
run([str(PKG / "uninstall.sh")])
assert run(["nft", "list", "table", "inet", "purrwall"], expect=1).returncode != 0
assert "purrwall" not in run(["ip", "rule"]).stdout
now_forward = run(["sysctl", "-n", "net.ipv4.ip_forward"]).stdout.strip()
assert now_forward == orig_forward, (orig_forward, now_forward)
for gone in (
    "/usr/bin/purrwall",
    "/etc/init.d/purrwall",
    "/etc/init.d/purrwall-firewall",
    "/etc/init.d/purrwall-watchdog",
    "/usr/libexec/purrwall-watchdog.sh",
    "/usr/libexec/rpcd/purrwall",
    "/usr/share/rpcd/acl.d/luci-app-purrwall.json",
    "/usr/share/luci/menu.d/luci-app-purrwall.json",
    "/www/luci-static/resources/view/purrwall",
):
    assert not Path(gone).exists(), f"not removed: {gone}"
assert Path("/etc/config/purrwall").exists(), "UCI must survive non-purge uninstall"
assert cfg_path.exists(), "config.json must survive non-purge uninstall"
assert Path("/usr/bin/meow").exists(), "shared Meow must survive uninstall without --purge"
assert not Path("/etc/hotplug.d/iface/95-purrwall").exists(), "hotplug hook must be removed"
assert "purrwall-update-check" not in Path("/etc/crontabs/root").read_text(), "cron check must be removed on uninstall"
assert not list(Path("/etc/rc.d").glob("*purrwall*"))
assert run(["sh", "-c", "pidof meow || true"]).stdout.strip() == ""

# Reinstall over preserved config, apply kill switch again, then --purge.
run([str(PKG / "install.sh")])
assert json.loads(cfg_path.read_text())["transparent_proxy"]["kill_switch"] is True
run(["/usr/bin/purrwall", "gateway", "apply"])
Path("/usr/bin/meow.bak").write_text("backup-copy")
run([str(PKG / "uninstall.sh"), "--purge"])
assert run(["nft", "list", "table", "inet", "purrwall"], expect=1).returncode != 0
assert not Path("/etc/config/purrwall").exists()
assert not Path("/etc/purrwall").exists()
assert not Path("/usr/bin/meow").exists(), "meow binary must be removed on --purge"
assert not Path("/usr/bin/meow.bak").exists(), "meow.bak must be removed on --purge"
print("CASE_E_UNINSTALL_KILL_SWITCH_PURGE_PASS")

# ---------------------------------------------------------------- Case F
print("=== Case F: failed fresh install leaves ZERO files, links or cron traces ===")
cron_path = Path("/etc/crontabs/root")
cron_saved = cron_path.read_bytes() if cron_path.exists() else None
try:
    # Simulate a router that never had /etc/crontabs/root.
    cron_path.unlink(missing_ok=True)
    Path("/tmp/fail-ubus").write_text("1")
    run([str(PKG / "install.sh")], expect=1)
    Path("/tmp/fail-ubus").unlink()

    for gone in (
        "/etc/config/purrwall",
        "/etc/init.d/purrwall",
        "/etc/init.d/purrwall-firewall",
        "/etc/init.d/purrwall-watchdog",
        "/usr/libexec/purrwall-watchdog.sh",
        "/usr/bin/purrwall",
        "/usr/libexec/rpcd/purrwall",
        "/usr/share/rpcd/acl.d/luci-app-purrwall.json",
        "/usr/share/luci/menu.d/luci-app-purrwall.json",
        "/www/luci-static/resources/view/purrwall",
        "/etc/purrwall",
        "/etc/hotplug.d/iface/95-purrwall",
        "/usr/bin/meow",
        "/etc/crontabs/root",
        "/var/lib/purrwall",
    ):
        assert not Path(gone).exists(), f"fresh rollback left {gone}"
    assert not list(Path("/etc/rc.d").glob("*purrwall*")), "fresh rollback left rc.d symlinks"
    assert run(["nft", "list", "table", "inet", "purrwall"], expect=None).returncode != 0, "nft table purrwall left after rollback"
    assert "purrwall" not in run(["ip", "rule"]).stdout
finally:
    Path("/tmp/fail-ubus").unlink(missing_ok=True)
    if cron_saved is not None:
        cron_path.parent.mkdir(parents=True, exist_ok=True)
        cron_path.write_bytes(cron_saved)
print("CASE_F_PRISTINE_ROLLBACK_PASS")

print("ALL_PACKAGE_LIFECYCLE_CASES_PASS")
