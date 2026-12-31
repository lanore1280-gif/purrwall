# Third-party notices

PurrWall bundles and works with third-party open-source components.

## Meow (`meow-rs`)

- Project: https://github.com/madeye/meow-rs
- Copyright (c) 2026 Max Lv
- License: MIT

The bundled Meow binary is built from and packaged from the official upstream release tarball with SHA-256 verification (`openwrt/build-bundle.sh`). Its license text is reproduced below:

```text
MIT License

Copyright (c) 2026 Max Lv

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Meow OpenWrt profile fork (`mrFrok/meow-openwrt`)

- Project: https://github.com/mrFrok/meow-openwrt
- License: GPL-3.0
- How it is used: `openwrt/build-variant.sh` and `openwrt/install.sh` offer optional kernel profiles (`tiny` → raw `meow-tiny-<arch>`, `meow` → raw `meow-lightweight-<arch>`, `full` → raw `meow-full-<arch>` and `tiny-upx` extracted from the `.ipk`/`.apk` package) downloaded from the project's GitHub releases after verifying the release `SHA256SUMS`. No fork code is vendored into this repository, and `install.sh` never runs `opkg install`/`apk add` for these profiles (it extracts or downloads the single `/usr/bin/meow` binary with the user's explicit choice). When selected, the binary remains under its original GPL-3.0 license and upstream project notices.

## AmneziaWG packages (OpenWrt `vendor/` directory)

OpenWrt kernel module and tools packages for AmneziaWG (`kmod-amneziawg`, `amneziawg-tools`) in `openwrt/vendor/` originate from the AmneziaWG OpenWrt packaging project (`https://github.com/2Grey/awg-openwrt` and upstream AmneziaWG repositories). All applicable GPL and other license terms of those packages remain in effect.

## Runtime-downloaded domain blocklists (not bundled in PurrWall)

The optional *Ad blocking* section downloads public domain lists on the router itself at runtime (and caches them in RAM). Their files are **not** included in the PurrWall repository or release archives.

- **HaGeZi DNS Blocklists** — https://github.com/hagezi/dns-blocklists (upstream license: GPL-3.0). Preset lists `light.txt`, `multi.txt`, `pro.txt`, `pro.plus.txt`, `ultimate.txt`, plus `tif.mini.txt` and `doh.txt`.
- **Tachyon Lists** — https://github.com/Dushnilin/tachyon-lists (domain lists `android_ads_block.lst`, `telemetry_mobile_block.lst`, `win_spy.lst`, `xiaomi_smarttv_ads.lst`, `gambling_block.lst`).

Preset structure and feature ideas were inspired by the `adblock` module of a general-purpose OpenWrt service manager; PurrWall's Rust/Meow implementation is original code and uses Meow `dns.response-rules` rather than dnsmasq configuration files.



## curl (static helper for Amnezia Premium gateway transport)

- Version: 8.24.0 (`curl-linux-aarch64-musl`, via stunnel/static-curl release packaging)
- Source: https://github.com/curl/curl and https://github.com/stunnel/static-curl
- License: curl license (MIT/X-style permissive), bundled with Apache-2.0 OpenSSL 4.x, zlib license, BSD libssh2, MIT c-ares.
- Bundled as a private helper at `/usr/libexec/purrwall/curl` and used only for HTTPS requests to the Amnezia Personal Dashboard portal on behalf of the device owner.

## Rust cryptography crates (`rsa`, `aes`, `cbc`, `x25519-dalek`, `rand_core`, `getrandom`)

Pure-Rust cryptographic primitives used by `amnezia_gateway` for the Amnezia gateway envelope and X25519 key generation. Licensed under MIT / Apache-2.0.
