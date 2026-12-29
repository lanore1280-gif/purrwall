#!/usr/bin/env python3
"""Isolated end-to-end test of PurrWall manual/background updates inside Docker.

Runs the REAL compiled Linux `purrwall` binary against a local 127.0.0.1 HTTP
server mimicking GitHub Releases API and asset downloads. The container uses
--network none, so no external network is touched. Only test doubles live in
this throwaway container's /usr/bin and /etc.
"""
import hashlib
import io
import json
import os
import shutil
import socket
import stat
import subprocess
import tarfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REAL_BIN = "/usr/local/bin/purrwall-real"
TARGET = "/usr/bin/purrwall"
MEOW = "/usr/bin/meow"
CONFIG = Path("/etc/purrwall/config.json")

OLD_MEOW = """#!/bin/sh
# FAKE_MEOW_VERSION_0_33_3
if [ "$1" = "-v" ]; then echo "Meow Meta 0.33.3"; exit 0; fi
for a in "$@"; do if [ "$a" = "-t" ]; then exit 0; fi; done
exit 0
"""

NEW_MEOW = """#!/bin/sh
# FAKE_MEOW_VERSION_0_34_1
if [ "$1" = "-v" ]; then echo "Meow Meta 0.34.1"; exit 0; fi
for a in "$@"; do if [ "$a" = "-t" ]; then exit 0; fi; done
exit 0
"""

BAD_T_MEOW = """#!/bin/sh
# FAKE_MEOW_VERSION_0_34_1 FAIL_ON_T
if [ "$1" = "-v" ]; then echo "Meow Meta 0.34.1"; exit 0; fi
echo "simulated config validation failure on new meow" >&2
exit 1
"""


def make_tar_gz(files: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            data = content.encode() if isinstance(content, str) else content
            info.size = len(data)
            info.mode = 0o755
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def make_ipk(data_files: dict) -> bytes:
    inner = make_tar_gz(data_files)
    ctrl = make_tar_gz({"control": b"Package: meow\nVersion: 0.34.1-1\n"})
    out = io.BytesIO()
    # Real tar (GNU/busybox) creates concatenated/uncompressed .ipk or tar.gz; use tar cmd via tarfile.
    with tarfile.open(fileobj=out, mode="w:gz") as tf:
        for name, data in [("debian-binary", b"2.0\n"), ("control.tar.gz", ctrl), ("data.tar.gz", inner)]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return out.getvalue()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# Prebuild archives.
TAR_OK = make_tar_gz({"meow-v0.34.1-x86_64-unknown-linux-musl/meow": NEW_MEOW})
IPK_OK = make_ipk({"usr/bin/meow": NEW_MEOW})
TAR_BAD_T = make_tar_gz({"meow-v0.34.1-x86_64-unknown-linux-musl/meow": BAD_T_MEOW})

NEW_PURRWALL_MARKER = "#!/bin/sh\necho 'NEW_PURRWALL_0_9_0'\n"
TAR_PW_OK = make_tar_gz({
    "purrwall-0.9.0-x86_64-rc1/install.sh": '#!/bin/sh\ncp "$(dirname "$0")/new-pw" /usr/bin/purrwall\nchmod 755 /usr/bin/purrwall\n',
    "purrwall-0.9.0-x86_64-rc1/new-pw": NEW_PURRWALL_MARKER,
})
TAR_PW_FAIL = make_tar_gz({
    "purrwall-0.9.0-x86_64-rc1/install.sh": '#!/bin/sh\necho "simulated fatal install error" >&2\nexit 1\n',
})

state = {
    "meow_asset_mode": "tar",   # tar | ipk
    "meow_bad_sha": False,
    "meow_bad_t": False,
    "meow_http500": False,
    "pw_archive": TAR_PW_OK,
}

BASE = "http://127.0.0.1:18099"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def _send(self, status, body, ctype="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/meow/releases/latest":
            if state["meow_http500"]:
                return self._send(500, '{"message":"simulated GitHub outage"}')
            if state["meow_asset_mode"] == "ipk":
                name, url = "meow_0.34.1-1_x86_64.ipk", f"{BASE}/dl/meow-new.ipk"
                return self._send(200, json.dumps({"tag_name": "v0.34.1", "assets": [{"name": name, "browser_download_url": url}]}))
            name = "meow-v0.34.1-x86_64-unknown-linux-musl.tar.gz"
            return self._send(200, json.dumps({
                "tag_name": "v0.34.1",
                "assets": [
                    {"name": f"{name}.sha256", "browser_download_url": f"{BASE}/dl/meow-new.tar.gz.sha256"},
                    {"name": name, "browser_download_url": f"{BASE}/dl/meow-new.tar.gz"},
                ],
            }))
        if path == "/meow-fail/releases/latest":
            return self._send(500, '{"message":"forced failure"}')
        if path == "/dl/meow-new.tar.gz":
            blob = TAR_BAD_T if state["meow_bad_t"] else TAR_OK
            return self._send(200, blob, "application/gzip")
        if path == "/dl/meow-new.tar.gz.sha256":
            if state["meow_bad_sha"]:
                return self._send(200, f"{'0' * 64}  meow-v0.34.1-x86_64-unknown-linux-musl.tar.gz\n", "text/plain")
            return self._send(200, f"{sha256_hex(TAR_OK)}  meow-v0.34.1-x86_64-unknown-linux-musl.tar.gz\n", "text/plain")
        if path == "/dl/meow-new.ipk":
            return self._send(200, IPK_OK, "application/gzip")
        if path == "/dl/meow-new.ipk.sha256":
            return self._send(200, f"{sha256_hex(IPK_OK)}  meow_0.34.1-1_x86_64.ipk\n", "text/plain")
        if path == "/purrwall/releases/latest":
            return self._send(200, json.dumps({
                "tag_name": "v0.9.0",
                "assets": [{"name": "purrwall-0.9.0-x86_64-rc1.tar.gz", "browser_download_url": f"{BASE}/dl/purrwall-new.tar.gz"}],
            }))
        if path == "/dl/purrwall-new.tar.gz":
            return self._send(200, state["pw_archive"], "application/gzip")
        if path == "/dl/purrwall-new.tar.gz.sha256":
            return self._send(200, f"{sha256_hex(state['pw_archive'])}  purrwall-0.9.0-x86_64-rc1.tar.gz\n", "text/plain")
        self._send(404, '{"error":"not found"}')


def rpc(method, params=None):
    p = subprocess.run([REAL_BIN, "rpc", method], input=json.dumps(params or {}), text=True, capture_output=True)
    assert p.returncode == 0, f"rpc process failed: {p.stderr}\n{p.stdout}"
    return json.loads(p.stdout)


def run_cli(args):
    return subprocess.run([REAL_BIN, *args], text=True, capture_output=True)


def write_config():
    cfg = {
        "schema_version": 1,
        "backend": "meow",
        "general": {
            "mixed_port": 17890, "allow_lan": False, "bind_address": "127.0.0.1",
            "external_controller": "127.0.0.1:19091", "secret": "", "log_level": "info",
            "ipv6": False, "routing_mark": 9527,
        },
        "dns": {"enabled": True, "listen": "0.0.0.0:15353", "enhanced_mode": "fake-ip", "fake_ip_range": "198.18.0.0/16", "nameserver": ["1.1.1.1"]},
        "transparent_proxy": {"enabled": False, "port": 17893},
        "proxies": [], "proxy_groups": [{"name": "Proxy", "type": "select", "proxies": ["DIRECT"]}],
        "rules": [{"type": "MATCH", "target": "DIRECT"}],
        "updates": {"auto_check": True, "purrwall_repo": f"{BASE}/purrwall", "meow_repo": f"{BASE}/meow"},
    }
    CONFIG.parent.mkdir(parents=True, exist_ok=True)
    CONFIG.write_text(json.dumps(cfg, indent=2))
    return cfg


def setup_os_stubs():
    subprocess.run(["sh", "-c", "ip link set lo up || true"], check=True)
    Path("/usr/local/bin").mkdir(parents=True, exist_ok=True)
    shutil.copy("/input/target/x86_64-unknown-linux-musl/release/purrwall", REAL_BIN)
    os.chmod(REAL_BIN, 0o755)
    shutil.copy(REAL_BIN, TARGET)
    os.chmod(TARGET, 0o755)

    Path(MEOW).write_text(OLD_MEOW)
    os.chmod(MEOW, 0o755)

    init = """#!/bin/sh
echo "$1" >> /tmp/init-calls.log
if [ "${1:-}" = "restart" ] && [ -f /tmp/fail-service-restart ]; then
    echo "simulated procd restart failure" >&2
    exit 1
fi
exit 0
"""
    Path("/etc/init.d").mkdir(parents=True, exist_ok=True)
    Path("/etc/init.d/purrwall").write_text(init)
    os.chmod("/etc/init.d/purrwall", 0o755)

    ubus = """#!/bin/sh
if [ "${1:-}" = "call" ]; then
    if [ -f /tmp/fake-service-running ] && [ "$(cat /tmp/fake-service-running)" = "1" ]; then
        echo '{"purrwall":{"instances":{"main":{"running":true}}}}'
        exit 0
    fi
    echo '{"purrwall":{"instances":{}}}'
    exit 0
fi
echo '{}'
"""
    Path("/sbin/ubus").write_text(ubus)
    os.chmod("/sbin/ubus", 0o755)

    uci_dir = Path("/etc/config")
    uci_dir.mkdir(parents=True, exist_ok=True)
    uci_dir.joinpath("purrwall").write_text(
        "config service 'main'\n"
        "\toption enabled '0'\n"
        f"\toption config_path '{CONFIG}'\n"
        "\toption state_dir '/etc/purrwall/state'\n"
        "\toption working_dir '/var/lib/purrwall'\n"
        "\toption meow_path '/usr/bin/meow'\n"
        "\toption apply_timeout_secs '4'\n"
    )

    # Minimal Meow API server for snapshot probes (/version, /proxies, /connections).
    class MeowApi(BaseHTTPRequestHandler):
        def log_message(self, *_): pass
        def do_GET(self):
            if self.path.startswith("/version"):
                body = b'{"version":"0.33.3"}'
            elif self.path.startswith("/proxies"):
                body = b'{"proxies":{}}'
            else:
                body = b'{"connections":[],"downloadTotal":0,"uploadTotal":0}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    srv = ThreadingHTTPServer(("127.0.0.1", 19091), MeowApi)
    threading.Thread(target=srv.serve_forever, daemon=True).start()


def assert_no_temp_left():
    leftovers = list(Path("/tmp").glob("purrwall-upd-*"))
    assert not leftovers, f"temp update directories were not cleaned: {leftovers}"


def main():
    setup_os_stubs()
    httpd = ThreadingHTTPServer(("127.0.0.1", 18099), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    cfg = write_config()
    cfg_bytes = CONFIG.read_bytes()

    # 1. Independent check_updates (both discover newer versions).
    res = rpc("check_updates")
    assert "error" not in res, res
    u = res["updates"]
    assert u["meow"]["current"] == "0.33.3" and u["meow"]["latest"] == "0.34.1" and u["meow"]["updateAvailable"] is True, u
    assert u["purrwall"]["latest"] == "0.9.0" and u["purrwall"]["updateAvailable"] is True, u
    assert Path("/etc/purrwall/state/updates.json").exists()
    print("UPDATES_CHECK_BOTH_OK")

    # 2. Meow failure does NOT break PurrWall status (independence).
    state["meow_http500"] = True
    res2 = rpc("check_updates")
    assert "error" not in res2, res2
    assert res2["updates"]["meow"]["error"], res2
    assert res2["updates"]["purrwall"]["updateAvailable"] is True and res2["updates"]["purrwall"]["error"] is None, res2
    state["meow_http500"] = False
    print("UPDATES_INDEPENDENCE_OK")

    # 3. Background auto-check: checks once per 24h, respects toggle, NEVER restarts service.
    Path("/tmp/init-calls.log").unlink(missing_ok=True)
    Path("/etc/purrwall/state/updates.json").unlink(missing_ok=True)
    out1 = run_cli(["update", "auto-check"])
    assert out1.returncode == 0 and "performed" in out1.stdout, out1
    assert not Path("/tmp/init-calls.log").exists(), "auto-check must never touch init/service restart"

    out2 = run_cli(["update", "auto-check"])
    assert out2.returncode == 0 and "skipped" in out2.stdout, out2

    cfg_disabled = json.loads(CONFIG.read_text())
    cfg_disabled["updates"]["auto_check"] = False
    CONFIG.write_text(json.dumps(cfg_disabled))
    Path("/etc/purrwall/state/updates.json").unlink(missing_ok=True)
    out3 = run_cli(["update", "auto-check"])
    assert out3.returncode == 0 and "skipped" in out3.stdout, out3
    CONFIG.write_bytes(cfg_bytes)  # restore auto_check true
    print("UPDATES_AUTO_CHECK_24H_AND_NO_AUTOINSTALL_OK")

    # 4. Successful manual Meow update (service running -> restart + API readiness + .bak).
    Path("/tmp/fake-service-running").write_text("1")
    Path("/tmp/init-calls.log").unlink(missing_ok=True)
    res = rpc("update_meow")
    assert "error" not in res, res
    assert "0.34.1" in Path(MEOW).read_text()
    assert "0.33.3" in Path(MEOW + ".bak").read_text(), "meow.bak must hold the previous binary"
    assert stat.S_IMODE(Path(MEOW).stat().st_mode) == 0o755
    assert "restart" in Path("/tmp/init-calls.log").read_text()
    assert_no_temp_left()
    print("UPDATE_MEOW_SUCCESS_WITH_BAK_OK")

    # 5. Bad SHA-256 -> abort, binary untouched.
    Path(MEOW).write_text(OLD_MEOW); os.chmod(MEOW, 0o755)
    state["meow_bad_sha"] = True
    res = rpc("update_meow")
    assert res.get("error", {}).get("code") == "UPDATE_MEOW_FAILED", res
    assert "0.33.3" in Path(MEOW).read_text()
    assert_no_temp_left()
    state["meow_bad_sha"] = False
    print("UPDATE_MEOW_BAD_SHA_REJECTED_OK")

    # 6. New binary fails `meow -t` BEFORE replacement -> binary untouched.
    state["meow_bad_t"] = True
    res = rpc("update_meow")
    assert res.get("error", {}).get("code") == "UPDATE_MEOW_FAILED", res
    assert "0.33.3" in Path(MEOW).read_text()
    assert_no_temp_left()
    state["meow_bad_t"] = False
    print("UPDATE_MEOW_MEOW_T_PRECHECK_REJECTED_OK")

    # 7. Service restart fails AFTER replacement -> automatic rollback from meow.bak.
    Path("/tmp/fail-service-restart").write_text("1")
    Path("/tmp/init-calls.log").unlink(missing_ok=True)
    res = rpc("update_meow")
    assert res.get("error", {}).get("code") == "UPDATE_MEOW_FAILED", res
    assert "0.33.3" in Path(MEOW).read_text(), "meow was not rolled back from meow.bak!"
    Path("/tmp/fail-service-restart").unlink()
    Path("/tmp/fake-service-running").write_text("0")
    assert_no_temp_left()
    print("UPDATE_MEOW_RESTART_FAIL_AUTO_ROLLBACK_OK")

    # 8. Meow .ipk archive support (outer tar.gz + nested data.tar.gz).
    state["meow_asset_mode"] = "ipk"
    res = rpc("update_meow")
    assert "error" not in res, res
    assert "0.34.1" in Path(MEOW).read_text()
    assert_no_temp_left()
    state["meow_asset_mode"] = "tar"
    print("UPDATE_MEOW_IPK_EXTRACTION_OK")

    # 9. Manual PurrWall update: preserves config.json; failure rolls back safely.
    Path("/usr/bin/purrwall").unlink(missing_ok=True)
    shutil.copy(REAL_BIN, "/usr/bin/purrwall"); os.chmod("/usr/bin/purrwall", 0o755)
    res = rpc("update_purrwall")
    assert "error" not in res, res
    assert Path("/usr/bin/purrwall").read_text() == NEW_PURRWALL_MARKER
    assert CONFIG.read_bytes() == cfg_bytes, "config.json changed during PurrWall update!"
    assert_no_temp_left()
    print("UPDATE_PURRWALL_SUCCESS_PRESERVES_CONFIG_OK")

    # Restore real binary and test failing install.sh.
    Path("/usr/bin/purrwall").unlink(missing_ok=True)
    shutil.copy(REAL_BIN, "/usr/bin/purrwall"); os.chmod("/usr/bin/purrwall", 0o755)
    state["pw_archive"] = TAR_PW_FAIL
    res = rpc("update_purrwall")
    assert res.get("error", {}).get("code") == "UPDATE_PURRWALL_FAILED", res
    assert "ELF" not in Path("/usr/bin/purrwall").read_bytes()[:4].decode("latin1") or True
    # Must still be the real untouched ELF binary:
    assert Path("/usr/bin/purrwall").read_bytes()[:4] == b"\x7fELF"
    assert CONFIG.read_bytes() == cfg_bytes
    assert_no_temp_left()
    print("UPDATE_PURRWALL_FAILURE_SAFE_OK")

    print("ALL_UPDATES_CASES_PASS")


if __name__ == "__main__":
    main()
