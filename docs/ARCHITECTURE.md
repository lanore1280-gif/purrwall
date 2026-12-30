# PurrWall Architecture

PurrWall is an OpenWrt controller for policy-based traffic routing and VPN gateways. It combines a static Rust controller, the **Meow** dataplane, native **AmneziaWG** interfaces managed by **netifd/UCI**, and a LuCI React UI.

## Components

- **Meow (`meow-rs`)** — proxy dataplane (VLESS, Trojan, Shadowsocks, VMess, Hysteria2, subscriptions, `.mrs` rule providers, fake-ip / redir-host DNS, `select` groups, `respect-rules` DNS). The controller validates rendered configs with `meow -t` and talks to Meow's REST API for instant selector switching and latency checks.
- **Amnezia Premium gateway client (`amnezia_gateway.rs`, `amnezia_premium.rs`)** — speaks the official in-app gateway protocol (`v1/account_info`, `v1/native_config`, `v1/revoke_native_config`) using an RSA-4096 PKCS#1 v1.5 + AES-256-CBC JSON envelope (pure-Rust `rsa`, `aes`, `cbc`, X25519 via `x25519-dalek`, CSPRNG via `getrandom` — no system `openssl` needed on OpenWrt). Requests are sent through bundled `curl` via Meow's local HTTP proxy with stdin body delivery and a direct fallback. Switch rotation (`plan_switch`) only touches the single manager-owned profile/slot (`portal_owned_slot` + `lastDownloaded` guard); manual user configs and `gateway_account` app devices are never revoked.
- **Native AmneziaWG via netifd/UCI (`awg.rs`)** — profiles imported from `.conf` files or `vpn://` links are materialized as standard OpenWrt interfaces (`network.<ifname>` with `proto 'amneziawg'`, `option purrwall '1'`, peer `network.<ifname>_peer` of type `amneziawg_<ifname>`). Because they are real netifd interfaces, they appear in **LuCI → Network → Interfaces**. Each interface gets a low-priority default route (`metric 10000`) and `route_allowed_ips='0'` on the peer; Meow reaches it through a `direct` outbound leaf with `interface-name: <ifname>` and a wrapper `select` group.
  - State transitions use targeted `ubus call network.interface.<if> up|down` rather than `/sbin/ifup` or `/sbin/ifdown` (which trigger a global `network reload`).
  - A global `ubus call network reload` runs at most once per sync, and only when UCI configuration actually changed.
  - Profiles are hash-tracked (`amneziawg-hashes.json`): unchanged and ready interfaces are not restarted.
- **Controller (`purrwall` Rust workspace)**:
  - `purrwall-core` — config model (`config.rs` with `deny_unknown_fields` and `#[serde(default)]` for compatibility), validation (`validate.rs`), share-link parsers, AmneziaWG `.conf` / `vpn://` parser, NetShift migration (`migrate.rs`), Meow JSON config renderer, user lists and community catalog.
  - `purrwall-controller` — transactional store with rollback (`store.rs`), procd runtime and stale-process cleanup (`runtime.rs`), nftables and policy routing (`gateway.rs`), AmneziaWG UCI manager (`awg.rs`), LuCI RPC methods (`rpc.rs`), manual updates with progress reporting (`updates.rs`), UCI service settings (`uci.rs`).
  - `purrwall-cli` — `purrwall` binary entry point (`rpc`, `apply`, `awg sync`, `gateway apply|disable`, `update-worker`, `migrate-netshift`, `uci-normalize`).
- **LuCI React UI (`app/`)** — dark/light themes, CSS isolation from LuCI Bootstrap theme, live traffic chart with interactive hover points, region selector without service restarts, routing lists editor (inline, no blocking modal dialogs), proxy/AWG management, updates panel.

## Routing model (`VPN-ROUTE` gateway)

- `VPN-ROUTE` is a hidden Meow selector group with options `VPN`, `DIRECT`, and `REJECT`.
- User lists with target `VPN` render their rules to `VPN-ROUTE`. Lists targeting `DIRECT` or `REJECT` render directly to those targets.
- The main mode toggle switches the `MATCH` rule target:
  - `MATCH → DIRECT` (**From routing list**): only destinations in lists use their list routes; all other traffic goes directly.
  - `MATCH → VPN` (**All traffic**): all non-exempt traffic goes through the `VPN` group; lists targeting `DIRECT` remain direct.
- The **Disable / Enable VPN** button moves `VPN-ROUTE` (and `VPN` in full-tunnel mode) instantly via Meow's API without restarting the core. When VPN is disabled, `VPN-ROUTE` points to `DIRECT` (fail-open) or `REJECT` (Kill Switch) depending on `killSwitch`.

## nftables table (`inet purrwall`)

Lower numeric priority runs earlier. OpenWrt `fw4` forward chains run at `priority filter` (0).

- `dns_redirect_nat` (`nat prerouting`, priority `dstnat`) — DNS redirection to Meow's DNS listener and REDIRECT mode.
- `prerouting` (`filter prerouting`, priority `mangle` = -150) — TPROXY TCP/UDP for LAN interfaces, excluding Meow sockets (`meta mark == routing_mark`), local/exempt networks (`exempt4`/`exempt6`) and server endpoint addresses (`upstream4`/`upstream6`).
- `quic_guard` (`filter prerouting`, priority `mangle - 10` = -160) — optional handling of QUIC (UDP 443) for LAN clients before TPROXY.
- `offload_guard` (`filter forward`, priority `filter - 10` = -10) — marks VPN-bound traffic `notrack` so VPN packets bypass flowtable offloading while direct traffic can still use software/hardware flow offload. `nft flush flowtable` is never called.
- `ipv6_guard` (`filter forward`, priority `filter - 14` = -14) — optional restriction of forwarded IPv6 when `block_ipv6_leak` is enabled (local IPv6 ranges excluded).
- `doh_guard` (`filter forward`, priority `filter - 15` = -15) — optional control of external DoH/DoT from LAN when `network_compat.block_lan_doh` is enabled. Router-originated Meow traffic uses `output`, not `forward`, so it is unaffected.
- `forward` (`filter forward`, priority `filter + 10` = +10) — temporary hold chain during apply, released after Meow API readiness is confirmed (`ready()`), or configured by the kill-switch policy.
- `mss_fix` (`filter postrouting`, priority `mangle` = -150) — TCP MSS adjustment for MTU when `general.fix_mtu` is enabled.

Hotplug `/etc/hotplug.d/iface/95-purrwall` updates `ip rule` / `ip route` and refreshes endpoint address sets after WAN reconnects without flushing the table or resetting active flows.

## Safety and updates

- Updates of **Meow** and **PurrWall** are manual by default. Independent daily auto-update switches (`auto_update_meow`, `auto_update_purrwall`, default off) install only when a newer version is available; availability check (`auto_check`) runs every 24 h without installing. Cron ticks hourly and throttles by per-component timestamps.
- Downloads use GitHub's official Releases API asset endpoint with `Accept: application/octet-stream` and SHA-256 verification from `<asset>.sha256`.
- Download and installation run in a detached `update-worker` process so RPC never hits the 30-second rpcd timeout; progress is reported via `snapshot.updateJob`.
- Meow updates verify the archive SHA-256, run `meow -t` before replacing the binary, keep `/usr/bin/meow.bak`, and roll back automatically if readiness checks fail.
- PurrWall updates run `install.sh` with configuration preservation and automatic rollback on failure.
