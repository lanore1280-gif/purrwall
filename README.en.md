<div align="center">

<img src="app/public/assets/logo.png" alt="PurrWall" width="96" />

# PurrWall

**Traffic routing and VPN gateway for OpenWrt: a Rust controller, Meow core, native AmneziaWG via netifd/UCI, and a modern LuCI web UI.**

[Русский](README.md) · [English](README.en.md)

![OpenWrt](https://img.shields.io/badge/OpenWrt-23.05%2B%20%7C%2025.12-00B5E2?logo=openwrt&logoColor=white)
![Rust](https://img.shields.io/badge/Rust-static%20musl-DEA584?logo=rust&logoColor=black)
![LuCI](https://img.shields.io/badge/LuCI-React%20UI-61DAFB?logo=react&logoColor=black)
[![Download release](https://img.shields.io/badge/Download-0.1.2%20Full%20%2F%20Lite-orange?logo=github&logoColor=white)](https://github.com/lanore1280-gif/purrwall/releases/latest)
[![GitHub Release](https://img.shields.io/github/v/release/lanore1280-gif/purrwall?label=GitHub%20Release&logo=github)](https://github.com/lanore1280-gif/purrwall/releases)
![Arch](https://img.shields.io/badge/Arch-aarch64%20%7C%20armv7%20%7C%20riscv64%20%7C%20x86__64-blue)
![License](https://img.shields.io/badge/License-MIT-green)

### ⬇️ [Download PurrWall 0.1.2 — Full & Lite archives (one click)](https://github.com/lanore1280-gif/purrwall/releases/latest) · [All releases](https://github.com/lanore1280-gif/purrwall/releases)

</div>

---

> **Status:** `0.1.2` (stable release) · architectures **ARM64 (`aarch64`), ARMv7 (`armv7`), RISC-V 64 (`riscv64`), x86-64 (`x86_64`)** (musl)  
> Supports both OpenWrt package managers — **`opkg`** (23.05 / 24.10) and **`apk`** (25.12+).  
> **Where to get packages:** the **[Releases page on GitHub](https://github.com/lanore1280-gif/purrwall/releases)** or the **Download** button above — all CPU-specific Full/Lite archives and installers are attached there.

## Contents

- [What's new in 0.1.2](#whats-new-in-012)
- [What's new in 0.1.1](#whats-new-in-011)
- [Full / Lite editions](docs/EDITIONS_AND_PLAN.md)
- [Features](#features)
- [Screenshots](#screenshots)
- [Install from release](#install-from-release)
- [First-time setup](#first-time-setup)
- [Updating and uninstalling](#updating-and-uninstalling)
- [Build from source](#build-from-source)
- [Privacy and architecture](#privacy-and-architecture)

## What's new in 0.1.2

- **More routers supported, plus a lightweight build**: alongside ARM64 (`aarch64`) there are now builds for ARMv7 (`armv7`), RISC-V (`riscv64`) and x86-64 (`x86_64`). The installer offers **Full** (everything included) or **Lite** (VPN and tunnels only — for small flash and RAM, extras can be turned on if needed).
- **The installer detects your router itself**: it picks the right download for the CPU, RAM and flash size. Run it right on the router (`purrwall-ssh.sh`) and just press `1`–`5` and `y`/`n`.
- **Meow kernel picker with sizes**: see which kernel build is installed, its file size and live RAM usage, and switch between heavy and lean (`meow-tiny`) builds. Failed switches roll back automatically, and daily auto-update keeps your chosen kernel type.
- **One consistent ping number**: list rows, Overview cards and pop-up messages now show the same value. AmneziaWG uses ICMP ping through the tunnel; Meow nodes use HTTP delay through the node. `DIRECT` shows “direct” instead of `0 ms`, and the DNS ping card is labelled as a direct (non-VPN) ping.
- **Cleaner UI**: removed duplicate Save / Save & apply buttons and the second identical link-import form. A single apply bar appears only when there are unsaved changes.
- **Amnezia `vpn://` subscription keys, ad blocking with stats, DNS-over-HTTPS with an iOS profile, and priority DNS list** are all included in `0.1.2` as well.

## What's new in 0.1.1

- **Amnezia Premium `vpn://` subscription keys via the official gateway**: replaces the web cabinet with AmneziaVPN's native in-app protocol (RSA-4096 + AES-256-CBC envelope to `v1/account_info`, `v1/native_config`, `v1/revoke_native_config`). Requests use the bundled static `curl` via Meow's local HTTP proxy so the ISP cannot hijack or reset gateway traffic on direct WAN. The key is entered only by the user (never auto-filled) and validation spends **0 slots**.
- **Reliable one-click country switching**: profile and interface names always match the selected country (`Premium-XX` / `<XX>`) instead of keeping a stale name. The backend starts background apply atomically (no second browser `apply` call to time out or hit `BUSY`), `apply-worker` waits out lock contention instead of aborting, and after applying it performs a **forced PurrWall service restart** and selects the tunnel in group `VPN` — the new region passes traffic immediately without a manual restart. The manager-owned slot rotates cleanly (previous slot released, balance does not grow); user `.conf` files and official app devices are never touched.
- **Ad-blocking section**: blocked stats for 1 hour / 24 hours / week plus the top-3 devices by blocks in one card next to the DNS ping, and an instantly updating whitelist counter.
- **DNS-over-HTTPS section**: on/off toggle (off by default), iOS/Android configuration profile & certificate download, custom external IP field for the server address, and traffic usage indicator.
- **Priority VPN DNS**: list with **+ Add**, **↑ / ↓** priority arrows and **Check ping**; `dns-priority-daemon` fails over to the next reachable server and returns to the highest-priority one without restarting Meow.
- **UI and stability**: contrast and overlap fixes, removed duplicate ping and redundant panels, country/service pills, and `rpcd` wrapper + ACL synced to exactly 40 methods.

### Local bundle sizes, unified ping and UI deduplication (working tree update)

Local `.tar.gz` sizes (MiB = 1 048 576 bytes, exact bytes in parentheses) from the latest rebuild with the current Rust controller and UI:

| Архитектура CPU | Full `.tar.gz` | Lite `.tar.gz` | Контроллер внутри | Ядро внутри архива |
| --- | --- | --- | --- | --- |
| `aarch64` | 14.18 МиБ (14863608 Б) | 5.66 МиБ (5929987 Б) | 1.85 МиБ | Full: 15.21 МиБ; Lite: 7.59 МиБ |
| `armv7` | 1.40 МиБ (1465975 Б) | 5.79 МиБ (6066695 Б) | 1.97 МиБ | Full: без ядра (`--no-kernel`, докачивается на роутере); Lite: 8.87 МиБ |
| `riscv64` | 1.41 МиБ (1482860 Б) | 9.91 МиБ (10393202 Б) | 1.83 МиБ | Full: без ядра (`--no-kernel`, докачивается на роутере); Lite: 17.19 МиБ |
| `x86_64` | 1.44 МиБ (1506977 Б) | 1.37 МиБ (1432303 Б) | 2.26 МиБ | Full: без ядра (`--no-kernel`, докачивается на роутере); Lite: без ядра (`--no-kernel`, скачивается на роутере) |

- **Kernel switcher menu now shows sizes**: every dropdown option includes the approximate on-flash binary size for your router's exact CPU (for `tiny-upx` both extracted binary and download package size). Fork raw profiles that do not exist for the CPU (`riscv64`, `x86_64`) are marked “not available for this CPU” and disabled instead of failing at download time.
- **One consistent ping everywhere**:
  - AmneziaWG profiles are measured by **ICMP ping from the router through the tunnel interface to `1.1.1.1`** — in the list row, on the Overview region cards, and when clicking the per-row gauge (`test_proxy` on an AWG profile name runs the same interface ICMP probe instead of Meow's HTTP delay to a different URL). That removes the old 47 ms vs 98 ms split.
  - Meow proxy nodes are measured by **HTTP delay through the node to `generate_204`**; `test_proxy` and `test_group` persist measured delays in `working_dir/proxy-delay.json` (fresh <30 min samples win over older `history.last()`), so rows, cards and toasts match. `0` is never treated as a valid ping.
  - `DIRECT` renders **“напрямую”** (direct, `latency: null`) instead of `0 мс`. The Overview **DNS ping** card measures direct ICMP from the router to the DNS resolver outside the tunnel, so its number legitimately differs from VPN latency.
- **No duplicate Save/Apply buttons or forms**: verified across all 9 sections in headless Chrome loading the real LuCI Bootstrap `cascade.css` (0 duplicate save/apply buttons in normal state, 0 low-contrast text nodes). The header no longer shows a permanent “Check” button or a disabled “Save” button; a single compact “unsaved draft” bar (`Revert` + `Save & apply`) appears only when `snapshot.dirty` is true. The duplicate second link-import form on Proxies is removed. Routing form buttons are “Apply list now” / “Save to draft only” / “Apply rule”. AdBlock exceptions use the single shared “Save and apply” button.

## Full / Lite editions & multi-arch support (published in release 0.1.2)

> **Release status:** **published on GitHub as release [`v0.1.2`](https://github.com/lanore1280-gif/purrwall/releases/tag/v0.1.2)**. The release page contains Full and Lite archives for `aarch64`, `armv7`, `riscv64` and `x86_64`, the `purrwall-ssh.sh` script and SHA-256 checksums. MIPS (`mipsel`/`mips`) builds are not included in release `0.1.2` and will be added separately via CI. Details: **[docs/EDITIONS_AND_PLAN.md](docs/EDITIONS_AND_PLAN.md)** (Russian detail + English tables) and **[openwrt/README.md](openwrt/README.md)**.

- **Build architectures (`openwrt/build-variant.sh`)**: `aarch64`, `armv7` (one static musl softfloat controller `armv7-unknown-linux-musleabi`, plus exact Meow kernel `armv7` / `armv7-a9` / `armv7-sf` matched to router VFP/FPU), `riscv64`, `x86_64`, plus `mips` (`mips_24kc`) and `mipsel` (`mipsel_24kc`). Both controller and Meow cores are **Rust**; shell is only the OpenWrt OS boundary (`install.sh`, `init.d`, hotplug, `rpcd` wrapper).
- **Package names**: `purrwall-<version>-<arch>.tar.gz` (Full) and `purrwall-<version>-<arch>-lite.tar.gz` (Lite), each with `.sha256`.
- **Kernel profiles offered by the installer** (explicit choice, never forced UPX):
  1. **`meow-tiny`** (Lite default): VLESS Reality/Vision, Hysteria2, Trojan, mux, DoH/DoT, TProxy/TUN; **no Shadowsocks/VMess/AnyTLS/ShadowTLS**. Raw ELF is ~7.96 MB on aarch64; measured live `VmRSS` on router was ~7.5–8 MB without blocklists and ~16.8 MB with blocklists loaded.
  2. **`meow`** (fork `lightweight` profile): `tiny` **plus Shadowsocks, AnyTLS, VMess and ShadowTLS** (~9 MB raw on aarch64).
  3. **`meow-full`**: logbook, traffic ledger, kernel WireGuard and extended fork extras — powerful high-flash/high-RAM routers only.
  4. **`meow-tiny-upx`**: prebuilt UPX-packed tiny package (~3.6–3.8 MB), extracted only after verifying package SHA-256. Choose only for very tight non-compressed flash because UPX decompresses fully into RAM at startup. **We never apply UPX to binaries ourselves.**
  5. **`upstream`**: official full `meow-rs` (~15–18 MB ELF, ~36 MB RSS measured in heavy config) for high-end devices and architectures like `riscv64`/`x86_64` where the fork ships no raw binary.
- **VPN is always included in Lite**: Meow kernel, TPROXY policy routing, native AmneziaWG `.conf` / `vpn://` tunnels, one-click Amnezia Premium country switching, Rust controller and lightweight LuCI UI. Lite omits the 10 MB static `curl` — Amnezia gateway calls use the built-in **pure-Rust HTTP/1.1 client** through Meow's local proxy (verified live on the router with `curl` removed). Fonts use the system font stack instead of `.woff2` files.
- **Extras prompted with `y/n`**: ad blocking, ad-block statistics daemon (asked when ad-block is on), DoH server and iOS/Android profiles (default `n`), background DNS priority daemon, watchdog and update auto-checks. Lite defaults extras to **off** (VPN works immediately); Full defaults them **on** and preserves existing `config.json` byte-for-byte on non-interactive upgrades.
- **Kernel build switcher in the LuCI UI (“Ядро Meow” card)**: shows **which kernel build is currently installed** (`meow-tiny`, `meow` lightweight, `meow-full`, `tiny-upx` or official `meow-rs`) with its file size and live RSS, plus a **dropdown to switch to another kernel build** (e.g. heavy full ↔ lean tiny). Switching verifies SHA-256 and runs `meow -t` on your config before replacing, warns about unsupported `tiny` protocols and UPX trade-offs in a confirmation box, and auto-rolls back to `meow.bak` if the new kernel fails to start. Regular “Update Meow” and daily auto-update upgrade the *same* build profile rather than replacing tiny with heavy upstream.
- **`install.sh` auto-detects the router**: OpenWrt `DISTRIB_ARCH` + `uname -m` + VFP/FPU presence (`armv7-sf` softfloat for Cortex-A9 without FPU), free flash space and filesystem type, total/available RAM (explicit warning when `< 32 MB` RAM). Menu uses numbers and `y/n` (Enter accepts the shown default): PurrWall version (`0`/Enter = offline local archive), Full/Lite, Meow profile and release version (verified available for your CPU before install), extras. CLI flags (`--non-interactive`, `--lite`, `--kernel=tiny`, `--meow-version`, `--with-adblock`, `--no-doh`, etc.) and `--dry-run` (zero system changes) are supported. The on-router `installer/purrwall-ssh.sh` wizard also auto-detects CPU architecture and offers Lite/Full, staging downloads on flash rather than `/tmp` RAM.

## Features

- **Native AmneziaWG in the Linux kernel via netifd/UCI**
  - Profiles are created as standard OpenWrt interfaces (`proto amneziawg`) and appear in **LuCI → Network → Interfaces**.
  - Import from `.conf` files, raw configuration text, or `vpn://` links, including AmneziaWG 3.1 parameters.
  - **Amnezia Premium subscription keys (`vpn://`)**: the subscription key is **entered by the user** (the input field is never auto-filled from the stored key). Validating or pasting it **spends 0 slots** and opens a subscription card (expiry date, slot counter `X of 7`, AmneziaWG country list). Country switching is **one click on a country pill** (with name search): the manager issues and adds the selected country, activates its tunnel in group `VPN` right after the background apply finishes, and **automatically releases the previous managed tunnel's slot** so slots never accumulate (e.g. Netherlands → India → any other, endlessly). Clicking the already-active country switches the Meow selector instantly without a restart. The **Remove subscription** button deletes the key and cached catalog from the router without revoking anything on the gateway. **Strict boundary**: the switcher only overwrites and auto-releases **its own single tracked profile** (badged «Подписка», slot marked manager-owned with a `lastDownloaded` guard). **Your manual `.conf` files and manual downloads are never replaced, deleted, or revoked** — you add and remove them yourself with the trash icon. Explicit per-slot **Release slot** buttons are also provided. Communication uses **Amnezia's official API gateway** directly (the same protocol as the AmneziaVPN app: RSA-4096 PKCS#1 v1.5 + AES-256-CBC envelope to `v1/account_info`, `v1/native_config`, `v1/revoke_native_config`) — no web cabinet or session cookies. Requests are sent by the bundled `curl` via Meow's local HTTP proxy (`general.mixed_port`, default `127.0.0.1:7890`) so traffic exits inside the VPN tunnel (direct WAN often blocks or resets the gateway), with a single direct retry if the local Meow proxy is unreachable.
  - Instant active-tunnel switching on the Overview page through a Meow `select` group — **no service restart and no dropped connections**.
  - Targeted `network.interface.<if> up/down` calls instead of global `network reload` — netifd and Wi-Fi stay untouched when switching profiles.
- **Policy routing and the `VPN-ROUTE` gateway**
  - Two modes: **Routing list only** (list routes apply, everything else goes direct) and **All traffic**.
  - Named user lists with their own target (`VPN`, `DIRECT`, `REJECT`), domains, subnets/IPs, and **community lists** (`.mrs` format).
  - Inline editing directly on the page (no modal pop-ups), plus extra direct-route lists for specific domains or game downloads.
  - The **Disable / Enable VPN** button flips the gateway immediately; behavior when disabled follows **Kill Switch** (fail-open direct or restrict list traffic).
- **Ad blocking (DNS-level inside Meow)**
  - New **Ad blocking** (Блокировка рекламы) section in the LuCI sidebar: runs inside Meow's built-in DNS server (port `1053`) using `response-rules` and local `file` rule-providers — no dnsmasq configuration edits and no nftables changes.
  - Five base presets (**Light / Multi / Pro / Pro++ / Ultimate**), a phishing/malware list (TIF mini), external DoH server list, and themed lists (Android in-app ads, mobile telemetry, Windows telemetry, Smart TV ads, gambling).
  - User allowlist and extra blocklist (subdomain-aware), a built-in safe list for OS connectivity checks and NTP, a **Check domain** tool, and per-source domain counts and list versions.
  - Lists are downloaded by the router itself from public sources in a background worker with a progress bar (no ubus/rpcd 30s timeout) and cached in RAM (`/var/lib/purrwall/adblock`), never written to flash. **Daily auto-update** (separate toggle, on by default) refreshes providers in Meow via API **without restarting the service**. Lists are rebuilt automatically after a router reboot.
- **Protocols and subscriptions via Meow**
  - VLESS (TCP, WebSocket, XHTTP, TLS, REALITY), Trojan, Shadowsocks, VMess, Hysteria2.
  - Share-link import (`vless://`, `ss://`, `trojan://`, `vmess://`, `hy2://`), subscriptions, `select` / `url-test` / `fallback` groups.
- **Network compatibility and DNS** (each option is independently configurable)
  - **MTU / TCP MSS tuning** (576–1500, default 1280) in nftables plus an MTU ceiling for AmneziaWG interfaces.
  - **Priority-ordered VPN DNS** (**DNS** section): server list with **+ Add**, **↑ / ↓ priority arrows** (top entry used first, then down the list) and a **Check ping** button (real DNS-query RTT for plain IPs, TCP handshake RTT for DoH URLs). A background `dns-priority-daemon` procd service probes the list top-to-bottom and applies the **first reachable** server in Meow via `PATCH /configs` with no Meow restart: if a server goes down it moves to the next one down the list and returns to the higher-priority server as soon as it recovers. The active server and failover state are shown above the list. Tunnel DNS honors `respect-rules` (`?proxy=…` for DoH URLs, `#…` for plain DNS/DoT).
  - **External DoH/DoT control in LAN**, **uTLS client profile** (`chrome` / `random`), **QUIC to TCP** option, and forwarded-IPv6 limiting for IPv4-only tunnels.
  - DNS modes: `fake-ip` or `redir-host`, with automatic DNS redirection for LAN clients.
- **DNS over HTTPS (server section for iOS and Android)**
  - Dedicated **DNS over HTTPS** section: master toggle (off by default), custom client IP/hostname or full URL override, and a live **DoH traffic indicator** (queries received/answered, client IP, last domain, active-now state).
  - Real local root CA (`CA:TRUE`, `keyCertSign`) and server certificate (`CA:FALSE`, `serverAuth`, IP and DNS SANs). Leaf covers the entered address, `<IP>.sslip.io` domain, LAN IP, WAN IP, and `purrwall.local`. The iOS `.mobileconfig` follows Apple's reference scheme: domain in `ServerURL` on default port `443` plus direct IP in `ServerAddresses` (connects straight to IP without bootstrap DNS). Fresh `PayloadUUID`s on every rebuild with strict `PayloadVersion = 1`.
  - When enabled, UCI firewall automatically allows the DoH port on `wan` and redirects external TCP port `443` to the DoH port (default `8443`) — **LAN LuCI ports 80/443 are untouched and never exposed**. Works directly from mobile internet whenever the router's WAN holds a public IP (or a port forward exists on an upstream router).
  - Illustrated step-by-step iOS and Android guides sit inside modal dialogs. Separate profile buttons exist for home Wi-Fi and for the entered address, plus a direct HTTPS profile URL to open in Safari on the iPhone. DoH queries go through Meow's DNS, so routing rules and ad blocking also apply to DoH clients.
- **Transparent gateway and resilience**
  - TPROXY (TCP/UDP) or REDIRECT, transactional apply validated with `meow -t`, and automatic **rollback on failure**.
  - Compatible with OpenWrt **Software/Hardware Flow Offloading** (VPN interfaces are marked `notrack` while direct traffic keeps accelerating; `nft flush flowtable` is never used).
  - WAN hotplug repair restores policy routes and endpoint address sets without resetting active connections.
- **Modern LuCI interface (React)**
  - Dark and light themes, isolated CSS so the LuCI Bootstrap theme never breaks the layout.
  - Interactive speed chart: download/upload markers glide along the curves with your cursor, with a hover tooltip showing time and speeds.
  - Router telemetry: CPU load, temperature, RAM, flash, DNS latency, and tunnel latency.
  - No duplicate Save / Save & Apply buttons (header page actions hidden on Overview, Ad blocking, DoH, and DNS where each section has its own single save action); a non-blocking banner and disabled apply buttons are shown while background `apply` is running, preventing `an apply is currently in progress` errors.
  - Community routing lists are selected from a single clickable chip cloud (`+` to add / `✓` to remove) instead of per-row dropdowns; redundant mode-switch and Active route panels removed from Routing and Overview; higher-contrast borders, active states, button labels, search field, client name/IP text, and router lightning icon in both LuCI themes.
  - Passive ad-block statistics (`adblock-stats-daemon` counts matching DNS queries without modifying packets): `adblock.stats` exposes **1h / 24h / week** windows and **top-3 devices** by blocked queries — rendered in a dedicated **Blocked ads** card right next to the DNS ping card on Overview (a single, clearly labelled direct-DNS ping card, with VPN tunnel latency kept on VPN region cards).
  - Background apply: RPC `apply` spawns a detached apply worker and immediately returns a `applyJob` progress object instead of blocking the browser until the ubus timeout.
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

- OpenWrt **23.05 / 24.10 / 25.12+** (musl, `opkg` or `apk`). CPUs: **`aarch64` (ARM64)** — MediaTek Filogic, Rockchip, Raspberry Pi 4/5, etc.; **`armv7` (ARMv7 with VFP/FPU)**; **`riscv64`**; **`x86_64`** (mini PCs and x86 routers). `mips`/`mipsel` builds are not in release `0.1.2` yet (handled separately via CI).
- RAM and flash requirements are much lower with **Lite + the lean `meow-tiny` kernel**. Measured kernel footprint (OpenWrt OS and dnsmasq themselves use another ~20–30 MB on top):

| Edition and kernel | Meow process RAM | Recommended total router RAM | Free flash space |
| --- | --- | --- | --- |
| **Lite + `meow-tiny`** (VLESS Reality/Vision, Trojan, Hysteria2) | **~7.5–8 MB** idle without ad-block rule lists (~17–20 MB with ad lists loaded) | **64 MB or more** (32–64 MB possible very lean with extras off; 16 MB RAM risks OOM and is not recommended) | **~14–16 MB** with embedded kernel (less on compressed UBIFS/JFFS2) |
| **Full + official `meow-rs`** (all protocols + extras) | **~36–39 MB RSS** on a config with lists | **128 MB or more** (comfortably **256+ MB**) | **~40 MB or more** free (for controller, `curl`, kernel and lists; more for `meow-full`) |

The `install.sh` installer checks actual `df` on your filesystem and available RAM, warns explicitly below 32 MB RAM, and never overwrites an existing kernel unless you choose to.
- AmneziaWG requires `kmod-amneziawg` and `amneziawg-tools` (the installer uses verified bundled packages for supported OpenWrt versions or the standard package manager).

### SSH installer directly on the router (menu 1–5 and y/n)

The `installer/purrwall-ssh.sh` script runs **directly on the OpenWrt router** inside an SSH session (BusyBox `ash`; no `scp`, `sftp`, or `python` needed on the router). The **router itself downloads** the package and checksum straight from GitHub's official Releases API. You only press menu keys (`1`–`5`, `0` to quit) and answer `y` / `n` (`Enter` accepts the default):

- `1` — install or update PurrWall (configs, lists, and profiles are preserved; config backup saved on router flash in `/etc/.purrwall-ssh-stage`, not in `/tmp` RAM);
- `2` — check router, service, interface, and routing-list status (read-only);
- `3` — download the package onto router flash (`/etc/.purrwall-ssh-stage`) and verify SHA-256 without installing;
- `4` — save a backup of configs on the router (to flash in `/etc/.purrwall-ssh-stage`);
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

Download `purrwall-0.1.2-aarch64.tar.gz` and `purrwall-0.1.2-aarch64.tar.gz.sha256` from the [Releases page](https://github.com/lanore1280-gif/purrwall/releases) and copy them to flash on your router (e.g. `/etc/.pw-install` instead of `/tmp` RAM disk).

```sh
mkdir -p /etc/.pw-install && cd /etc/.pw-install
sha256sum -c purrwall-0.1.2-aarch64.tar.gz.sha256
tar -xzf purrwall-0.1.2-aarch64.tar.gz
cd purrwall-0.1.2-aarch64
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
  /etc/.pw-install/purrwall-0.1.2-aarch64/uninstall.sh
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

- `dist/purrwall-0.1.2-aarch64.tar.gz`
- `dist/purrwall-0.1.2-aarch64.tar.gz.sha256`

The official update repository `https://github.com/lanore1280-gif/purrwall` is preconfigured in the build (editable in Settings).

The build script verifies the static ELF binary (`EM_AARCH64`, no `PT_INTERP`), verifies the official Meow tarball SHA-256, normalizes line endings to **LF**, and regenerates `MANIFEST.sha256`.

Frontend checks and Rust tests:

```bash
cd app && npm run lint && npx tsc -b
cd .. && cargo test --workspace
```

Developer docs: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/RPC.md`](docs/RPC.md), [`docs/DESIGN.md`](docs/DESIGN.md), [`openwrt/README.md`](openwrt/README.md).

## Privacy and architecture

- The Amnezia Premium subscription key is stored separately at `/etc/purrwall/amnezia-premium.key` (`0600`, root only) and is **never** written to `config.json`, tunnel `.conf` files (`vpn://` comment lines are stripped), `snapshot` responses, or error messages.
- Amnezia gateway requests go through Meow's local HTTP proxy in one of two ways depending on the edition: **Full** bundles a static `curl` (`/usr/libexec/purrwall/curl`, SHA-256 checked at build time), while **Lite** (no `curl` binary, saving ~10 MB of flash) uses the **built-in pure-Rust HTTP/1.1 client** inside the controller itself (`amnezia_gateway.rs`). With the Rust client no external process is spawned at all, so secrets never leave controller memory; with `curl` the encrypted envelope (`key_payload`/`api_payload`) is piped via stdin only (`--data-binary @-`). In both cases decrypted `auth_data.api_key` and `vpn://` links never appear in process argv and are redacted from error messages.
- Local DoH CA secret and server key (`/etc/purrwall/doh-ca.secret`, `doh.key`) are stored with `0600` permissions; profiles embed only the public root CA certificate.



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
