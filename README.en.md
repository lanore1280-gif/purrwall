<div align="center">

<img src="app/public/assets/logo.png" alt="PurrWall" width="96" />

# PurrWall

**Traffic routing and VPN gateway for OpenWrt: a Rust controller, Meow core, native AmneziaWG via netifd/UCI, and a modern LuCI web UI.**

[Русский](README.md) · [English](README.en.md)

![OpenWrt](https://img.shields.io/badge/OpenWrt-23.05%2B%20%7C%2025.12-00B5E2?logo=openwrt&logoColor=white)
![Rust](https://img.shields.io/badge/Rust-static%20musl-DEA584?logo=rust&logoColor=black)
![LuCI](https://img.shields.io/badge/LuCI-React%20UI-61DAFB?logo=react&logoColor=black)
![Arch](https://img.shields.io/badge/Release%20arch-aarch64-orange)
![License](https://img.shields.io/badge/License-MIT-green)

</div>

---

> **Status:** `0.1.0-rc1` (Release Candidate 1) · **ARM64 (`aarch64`, musl)** architecture  
> Supports both OpenWrt package managers — **`opkg`** (23.05 / 24.10) and **`apk`** (25.12+).

## Contents

- [Features](#features)
- [Screenshots](#screenshots)
- [Install from release](#install-from-release)
- [First-time setup](#first-time-setup)
- [Updating and uninstalling](#updating-and-uninstalling)
- [Build from source](#build-from-source)
- [Privacy and architecture](#privacy-and-architecture)

## Features

- **Native AmneziaWG in the Linux kernel via netifd/UCI**
  - Profiles are created as standard OpenWrt interfaces (`proto amneziawg`) and appear in **LuCI → Network → Interfaces**.
  - Import from `.conf` files, raw configuration text, or `vpn://` links, including AmneziaWG 3.1 parameters.
  - Instant active-tunnel switching on the Overview page through a Meow `select` group — **no service restart and no dropped connections**.
  - Targeted `network.interface.<if> up/down` calls instead of global `network reload` — netifd and Wi-Fi stay untouched when switching profiles.
- **Policy routing and the `VPN-ROUTE` gateway**
  - Two modes: **Routing list only** (list routes apply, everything else goes direct) and **All traffic**.
  - Named user lists with their own target (`VPN`, `DIRECT`, `REJECT`), domains, subnets/IPs, and **community lists** (`.mrs` format).
  - Inline editing directly on the page (no modal pop-ups), plus extra direct-route lists for specific domains or game downloads.
  - The **Disable / Enable VPN** button flips the gateway immediately; behavior when disabled follows **Kill Switch** (fail-open direct or restrict list traffic).
- **Protocols and subscriptions via Meow**
  - VLESS (TCP, WebSocket, XHTTP, TLS, REALITY), Trojan, Shadowsocks, VMess, Hysteria2.
  - Share-link import (`vless://`, `ss://`, `trojan://`, `vmess://`, `hy2://`), subscriptions, `select` / `url-test` / `fallback` groups.
- **Network compatibility and DNS** (each option is independently configurable)
  - **MTU / TCP MSS tuning** (576–1500, default 1280) in nftables plus an MTU ceiling for AmneziaWG interfaces.
  - **DNS over the VPN tunnel** with routing-rule compliance (`respect-rules`).
  - **External DoH/DoT control in LAN**, **uTLS client profile** (`chrome` / `random`), **QUIC to TCP** option, and forwarded-IPv6 limiting for IPv4-only tunnels.
  - DNS modes: `fake-ip` or `redir-host`, with automatic DNS redirection for LAN clients.
- **Transparent gateway and resilience**
  - TPROXY (TCP/UDP) or REDIRECT, transactional apply validated with `meow -t`, and automatic **rollback on failure**.
  - Compatible with OpenWrt **Software/Hardware Flow Offloading** (VPN interfaces are marked `notrack` while direct traffic keeps accelerating; `nft flush flowtable` is never used).
  - WAN hotplug repair restores policy routes and endpoint address sets without resetting active connections.
- **Modern LuCI interface (React)**
  - Dark and light themes, isolated CSS so the LuCI Bootstrap theme never breaks the layout.
  - Interactive speed chart: download/upload markers glide along the curves with your cursor, with a hover tooltip showing time and speeds.
  - Router telemetry: CPU load, temperature, RAM, flash, DNS latency, and tunnel latency.
  - Polling automatically pauses while the browser tab is hidden.
- **Manual updates with integrity checks**
  - Independent **PurrWall** and **Meow** updates via the official GitHub Releases API, with a background progress bar.
  - **SHA-256** verification against the release `.sha256` asset. Updates are **manual by default**; separate **Auto-update Meow (daily)** and **Auto-update PurrWall (daily)** switches enable independent daily installation of newer releases (both off by default).
  - Meow updates run `meow -t` before replacing the binary, keep `/usr/bin/meow.bak`, and roll back automatically on failure. PurrWall updates preserve all user configurations and lists.

## Screenshots

| Overview — dark theme | Overview — light theme |
| :---: | :---: |
| ![Overview dark](docs/screenshots/overview-dark.png) | ![Overview light](docs/screenshots/overview-light.png) |

| Routing lists and rules | Network and compatibility settings |
| :---: | :---: |
| ![Routing](docs/screenshots/routing-dark.png) | ![Settings](docs/screenshots/settings-dark.png) |


![Meow and PurrWall updates](docs/screenshots/updates-panel-dark.png)

## Install from release

### Requirements

- OpenWrt **23.05+** or **25.12+** on **aarch64** (for example, MediaTek Filogic boards), ~12–16 MB of free flash and ~50 MB RAM for the Meow process.
- AmneziaWG requires `kmod-amneziawg` and `amneziawg-tools` (the installer uses verified bundled packages for supported OpenWrt versions or the standard package manager).

### SSH installer directly on the router (menu 1–5 and y/n)

The `installer/purrwall-ssh.sh` script runs **directly on the OpenWrt router** inside an SSH session (BusyBox `ash`; no `scp`, `sftp`, or `python` needed on the router). The **router itself downloads** the package and checksum straight from GitHub's official Releases API. You only press menu keys (`1`–`5`, `0` to quit) and answer `y` / `n` (`Enter` accepts the default):

- `1` — install or update PurrWall (configs, lists, and profiles are preserved; config backup saved in `/tmp` on the router);
- `2` — check router, service, interface, and routing-list status (read-only);
- `3` — download the package to `/tmp` on the router and verify SHA-256 without installing;
- `4` — save a backup of configs on the router (`/tmp`);
- `5` — uninstall PurrWall (`y/n` choice: keep configs or remove everything).

**Windows — one click:** download `Install-PurrWall-SSH.cmd` from the [latest release](https://github.com/lanore1280-gif/purrwall/releases/latest) and double-click it (defaults to `192.168.1.1` and `root` — just press Enter or type your own values). Or run in PowerShell:

```powershell
irm https://github.com/lanore1280-gif/purrwall/releases/latest/download/Install-PurrWall-SSH.cmd -OutFile "$env:TEMP\Install-PurrWall-SSH.cmd"; & "$env:TEMP\Install-PurrWall-SSH.cmd"
```

**Linux / macOS — one command in your PC terminal:**

```sh
curl -fsSL https://raw.githubusercontent.com/lanore1280-gif/purrwall/main/installer/purrwall-ssh.sh -o /tmp/purrwall-ssh.sh && ssh root@192.168.1.1 'cat > /tmp/purrwall-ssh.sh' < /tmp/purrwall-ssh.sh && ssh -t root@192.168.1.1 'sh /tmp/purrwall-ssh.sh; rc=$?; rm -f /tmp/purrwall-ssh.sh; exit $rc'
```

**If you are already inside an SSH session on the router** (`ssh root@192.168.1.1`), run two commands right on the router:

```sh
uclient-fetch -q -O /tmp/purrwall-ssh.sh https://raw.githubusercontent.com/lanore1280-gif/purrwall/main/installer/purrwall-ssh.sh
sh /tmp/purrwall-ssh.sh
```

### Commands (on the router over SSH)

Download `purrwall-0.1.0-aarch64-rc1.tar.gz` and `purrwall-0.1.0-aarch64-rc1.tar.gz.sha256` from the [Releases page](https://github.com/lanore1280-gif/purrwall/releases) and copy them to `/tmp` on your router (or download directly on the router with `uclient-fetch`).

```sh
cd /tmp
sha256sum -c purrwall-0.1.0-aarch64-rc1.tar.gz.sha256
tar -xzf purrwall-0.1.0-aarch64-rc1.tar.gz -C /tmp
cd /tmp/purrwall-0.1.0-aarch64-rc1
./install.sh
```

Then open **LuCI → Services → PurrWall**  
or visit `http://<router-ip>/cgi-bin/luci/admin/services/purrwall`.

> **Tip:** press **Ctrl+F5** in your browser after installing to refresh cached LuCI assets.

## First-time setup

A fresh installation enables autostart and starts in a **safe state**:

- `MATCH → DIRECT` (**Routing list only**) — regular internet traffic goes directly until you add routes;
- Meow's control API listens on loopback `127.0.0.1` only, built-in DNS listens on port `1053`, and `user_lists` is empty.

Next, inside the PurrWall UI:

1. **Proxies** — add a node via link or import an AmneziaWG profile (`.conf` / `vpn://`) and select it in the `VPN` group.
2. **Routing** — enter domains/subnets in the main list (`VPN`) or add community lists, optionally add extra `DIRECT` lists (for example, for game downloads), and click **Save and apply now**.
3. **Overview** — switch between *Routing list only* and *All traffic*, or switch tunnels instantly without restarting the service.

## Updating and uninstalling

- **Updating:** use the *Update PurrWall* / *Update Meow* buttons in the Updates panel (Overview and Settings), or run `./install.sh` from a newer archive. The update repository defaults to `https://github.com/lanore1280-gif/purrwall` (an empty value in an older config automatically falls back to this URL). **Two independent daily auto-update switches** — one for Meow and one for PurrWall — are available and off by default. Both `/etc/config/purrwall` and `/etc/purrwall/config.json` are preserved on upgrade. The bundle ships official Meow `v0.33.3`, which can be updated to a newer release (verified with `v0.34.1`) right from the UI.
- **Uninstall (keep configuration):**
  ```sh
  /tmp/purrwall-0.1.0-aarch64-rc1/uninstall.sh
  ```
- **Full purge (remove configs, Meow, and PurrWall-managed UCI profiles):**
  ```sh
  ./uninstall.sh --purge
  ```
  AmneziaWG interfaces you manage manually outside PurrWall are left untouched.

## Build from source

Build prerequisites on your PC: Rust `1.101.0` (GNU toolchain with `rust-lld` and the `aarch64-unknown-linux-musl` target), Node.js + npm, and Git Bash (on Windows).

```bash
cd purrwall
PATH="/c/Program Files/nodejs:$PATH" bash openwrt/build-bundle.sh
```

Output in `dist/`:

- `dist/purrwall-0.1.0-aarch64-rc1.tar.gz`
- `dist/purrwall-0.1.0-aarch64-rc1.tar.gz.sha256`

The official update repository `https://github.com/lanore1280-gif/purrwall` is preconfigured in the build (editable in Settings).

The build script verifies the static ELF binary (`EM_AARCH64`, no `PT_INTERP`), verifies the official Meow tarball SHA-256, normalizes line endings to **LF**, and regenerates `MANIFEST.sha256`.

Frontend checks and Rust tests:

```bash
cd app && npm run lint && npx tsc -b
cd .. && cargo test --workspace
```

Developer docs: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/RPC.md`](docs/RPC.md), [`docs/DESIGN.md`](docs/DESIGN.md), [`openwrt/README.md`](openwrt/README.md).

## Privacy and architecture

- The archive **contains no** personal VPN keys, tunnel configurations, or user domain lists: `proxies`, `amneziawg`, and `user_lists` are empty in the package defaults. Your profiles and lists stay only on your own router.
- The `purrwall migrate-netshift` command can import settings and lists from an existing NetShift installation on the same router.

```text
LuCI (React SPA)
   │  ubus / rpcd (ACL)
   ▼
purrwall-controller (Rust, static musl binary)
   ├── purrwall-core   (config model, parsers, Meow JSON renderer, validation)
   ├── AwgManager      → netifd / UCI → kernel AmneziaWG interface
   ├── GatewayManager  → nftables TPROXY / REDIRECT / MSS / Kill Switch
   └── Meow API        → select_proxy, delay test, traffic / connections
```

---

## License

Distributed under the [MIT License](LICENSE). The bundled **Meow** core (`madeye/meow-rs`, by Max Lv) is also licensed under MIT — see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
