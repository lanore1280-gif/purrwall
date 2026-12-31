#!/usr/bin/env bash
# Build a PurrWall OpenWrt bundle for a chosen CPU architecture and edition.
# Works on Windows Git Bash (with the local rustup toolchain) and Linux CI/dev hosts.
set -euo pipefail
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL='*'

ROOT=$(cd "$(dirname "$0")/.." && pwd)
# On Windows make ROOT a C:/... path valid for both MSYS tools and native Windows Python/cargo.
if command -v cygpath >/dev/null 2>&1; then ROOT=$(cygpath -m "$ROOT"); fi
VERSION=$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$ROOT/Cargo.toml" | head -n 1)
VERSION=${VERSION:-0.1.2}

ARCH="aarch64"
EDITION="full"
KERNEL_PROFILE=""
KERNEL_BINARY=""
CONTROLLER_BINARY=""
FORK_SUFFIX_OVERRIDE=""
PKG_ARCH_OVERRIDE=""
FORK_TAG="owrt-v0.33.3-3"
MEOW_VERSION="0.33.3"
NO_KERNEL=0
SKIP_FRONTEND="${PURRWALL_SKIP_FRONTEND:-0}"
FORK_REPO="${MEOW_FORK_REPO:-mrFrok/meow-openwrt}"
UPSTREAM_REPO="${MEOW_UPSTREAM_REPO:-madeye/meow-rs}"

usage() {
    cat <<EOF
Usage: $0 [options]
  --arch ARCH             aarch64 | armv7 | riscv64 | x86_64 | mips | mipsel (default: aarch64)
  --lite | --full         Edition (default: full; env PURRWALL_LITE=1 selects lite)
  --kernel-profile ID     tiny | meow | full | tiny-upx | upstream (default: tiny for lite, upstream for full)
  --no-kernel             Omit meow binary from archive (install.sh downloads selected kernel on router)
  --kernel-binary PATH    Use an already downloaded local meow binary
  --controller-binary PATH Use a prebuilt controller ELF (required for mips/mipsel locally)
  --fork-suffix SUF       Fork CPU suffix override (armv7, armv7-a9, armv7-sf, aarch64, mips, mipsel)
  --pkg-arch ARCH         OpenWrt package arch override for tiny-upx package lookup
  --fork-tag TAG          meow-openwrt fork tag (default: $FORK_TAG)
  --meow-version VER      upstream meow-rs version (default: $MEOW_VERSION)
  --skip-frontend         Skip npm build/lint when app/dist is already current
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --arch) ARCH="$2"; shift 2 ;;
        --arch=*) ARCH="${1#*=}"; shift ;;
        --lite) EDITION="lite"; shift ;;
        --full) EDITION="full"; shift ;;
        --kernel-profile) KERNEL_PROFILE="$2"; shift 2 ;;
        --kernel-profile=*) KERNEL_PROFILE="${1#*=}"; shift ;;
        --no-kernel) NO_KERNEL=1; shift ;;
        --kernel-binary) KERNEL_BINARY="$2"; shift 2 ;;
        --kernel-binary=*) KERNEL_BINARY="${1#*=}"; shift ;;
        --controller-binary) CONTROLLER_BINARY="$2"; shift 2 ;;
        --controller-binary=*) CONTROLLER_BINARY="${1#*=}"; shift ;;
        --fork-suffix) FORK_SUFFIX_OVERRIDE="$2"; shift 2 ;;
        --fork-suffix=*) FORK_SUFFIX_OVERRIDE="${1#*=}"; shift ;;
        --pkg-arch) PKG_ARCH_OVERRIDE="$2"; shift 2 ;;
        --pkg-arch=*) PKG_ARCH_OVERRIDE="${1#*=}"; shift ;;
        --fork-tag) FORK_TAG="$2"; shift 2 ;;
        --fork-tag=*) FORK_TAG="${1#*=}"; shift ;;
        --meow-version) MEOW_VERSION="$2"; shift 2 ;;
        --meow-version=*) MEOW_VERSION="${1#*=}"; shift ;;
        --skip-frontend) SKIP_FRONTEND=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done
[ "${PURRWALL_LITE:-0}" = "1" ] && EDITION="lite"
[ -z "$KERNEL_PROFILE" ] && { [ "$EDITION" = "lite" ] && KERNEL_PROFILE="tiny" || KERNEL_PROFILE="upstream"; }

case "$ARCH" in
    aarch64)
        RUST_TRIPLE="aarch64-unknown-linux-musl"; EM=183; ELF_CLASS=2; FORK_SUFFIX="aarch64"
        MEO_TRIPLE="aarch64-unknown-linux-musl"; PKG_ARCH="aarch64_generic" ;;
    armv7)
        RUST_TRIPLE="armv7-unknown-linux-musleabi"; EM=40; ELF_CLASS=1; FORK_SUFFIX="armv7"
        MEO_TRIPLE="armv7-unknown-linux-musleabihf"; PKG_ARCH="arm_cortex-a7_neon-vfpv4" ;;
    riscv64)
        RUST_TRIPLE="riscv64gc-unknown-linux-musl"; EM=243; ELF_CLASS=2; FORK_SUFFIX=""
        MEO_TRIPLE="riscv64gc-unknown-linux-musl"; PKG_ARCH="riscv64_generic" ;;
    x86_64)
        RUST_TRIPLE="x86_64-unknown-linux-musl"; EM=62; ELF_CLASS=2; FORK_SUFFIX=""
        MEO_TRIPLE="x86_64-unknown-linux-musl"; PKG_ARCH="x86_64" ;;
    mips)
        RUST_TRIPLE="mips-unknown-linux-musl"; EM=8; ELF_CLASS=1; FORK_SUFFIX="mips"
        MEO_TRIPLE=""; PKG_ARCH="mips_24kc" ;;
    mipsel)
        RUST_TRIPLE="mipsel-unknown-linux-musl"; EM=8; ELF_CLASS=1; FORK_SUFFIX="mipsel"
        MEO_TRIPLE=""; PKG_ARCH="mipsel_24kc" ;;
    *) echo "Unsupported arch: $ARCH" >&2; exit 2 ;;
esac
[ -n "$FORK_SUFFIX_OVERRIDE" ] && FORK_SUFFIX="$FORK_SUFFIX_OVERRIDE"
[ -n "$PKG_ARCH_OVERRIDE" ] && PKG_ARCH="$PKG_ARCH_OVERRIDE"

SUFFIX="-$ARCH"
[ "$EDITION" = "lite" ] && SUFFIX="$SUFFIX-lite"
OUT="$ROOT/dist/purrwall-$VERSION$SUFFIX"
ARCHIVE="$OUT.tar.gz"

# 1. Frontend production build and lint (once per build matrix run if skipped).
if [ "$SKIP_FRONTEND" != "1" ]; then
    (cd "$ROOT/app" && npm run build && npm run lint)
fi
[ -f "$ROOT/app/dist/assets/app.js" ] || { echo "Missing app/dist/assets/app.js" >&2; exit 1; }

# 2. Static musl Rust controller.
PY_BIN=$(command -v python3 || command -v python)
TC="$ROOT/target/rustup-local/toolchains/1.101.0-x86_64-pc-windows-gnu"
if [ -z "$CONTROLLER_BINARY" ] && [ -x "$TC/bin/cargo.exe" ]; then
    # Resolve physical paths of junctioned caches; ROOT is already C:/... on Windows.
    TC_REAL_WIN=$("$PY_BIN" -c "import os,sys;print(os.path.realpath(sys.argv[1]))" "$TC")
    CH_REAL_WIN=$("$PY_BIN" -c "import os,sys;print(os.path.realpath(sys.argv[1]))" "$ROOT/target/cargo-local")
    RH_REAL_WIN=$("$PY_BIN" -c "import os,sys;print(os.path.realpath(sys.argv[1]))" "$ROOT/target/rustup-local")
    RUSTC_BIN=$(cygpath -w "$TC_REAL_WIN/bin/rustc.exe" 2>/dev/null || echo "$TC_REAL_WIN/bin/rustc.exe")
    CARGO_EXE=$(cygpath -u "$TC_REAL_WIN/bin/cargo.exe" 2>/dev/null || echo "$TC_REAL_WIN/bin/cargo.exe")
    ROOT_POSIX=$(cygpath -u "$ROOT" 2>/dev/null || echo "$ROOT")
    ROOT_NATIVE=$(cygpath -m "$ROOT" 2>/dev/null || echo "$ROOT")
    USER_POSIX=$(printf '%s' "$ROOT_POSIX" | cut -d/ -f1-4)
    USER_MIX=$(printf '%s' "$ROOT_NATIVE" | cut -d/ -f1-3)
    USER_WIN=$(cygpath -w "$USER_POSIX" 2>/dev/null || echo "$USER_POSIX")
    TARGET_UPPER=$(printf "%s" "$RUST_TRIPLE" | tr 'a-z-' 'A-Z_')
    EXTRA_FLAGS="-C link-self-contained=yes"
    if [ "$ARCH" = "riscv64" ]; then
        EXTRA_FLAGS="$EXTRA_FLAGS -C target-feature=+crt-static -C panic=abort"
    fi
    TARGET_DIR="$ROOT/target/arch-build/$ARCH"
    export CARGO_HOME="$CH_REAL_WIN"
    export RUSTUP_HOME="$RH_REAL_WIN"
    export RUSTC="$RUSTC_BIN"
    export "CARGO_TARGET_${TARGET_UPPER}_LINKER=rust-lld"
    CH_MIX=$(cygpath -m "$CH_REAL_WIN"); RH_MIX=$(cygpath -m "$RH_REAL_WIN")
    # rustc applies remaps in reverse order: most specific physical cargo/rustup dirs go LAST.
    export RUSTFLAGS="$EXTRA_FLAGS --remap-path-prefix=$USER_POSIX=/build --remap-path-prefix=$USER_MIX=/build --remap-path-prefix=$USER_WIN=/build --remap-path-prefix=$ROOT_NATIVE=. --remap-path-prefix=$ROOT=. --remap-path-prefix=$CH_MIX=/cargo --remap-path-prefix=$CH_REAL_WIN=/cargo --remap-path-prefix=$RH_MIX=/rustup --remap-path-prefix=$RH_REAL_WIN=/rustup"
    "$CARGO_EXE" build --release --target "$RUST_TRIPLE" --bin purrwall --target-dir "$TARGET_DIR"
    BINARY="$TARGET_DIR/$RUST_TRIPLE/release/purrwall"
elif [ -n "$CONTROLLER_BINARY" ]; then
    [ -f "$CONTROLLER_BINARY" ] || { echo "Missing controller binary: $CONTROLLER_BINARY" >&2; exit 1; }
    BINARY="$CONTROLLER_BINARY"
else
    if ! rustup target list --installed 2>/dev/null | grep -qx "$RUST_TRIPLE"; then
        echo "Installing rust target $RUST_TRIPLE via rustup..." >&2
        rustup target add "$RUST_TRIPLE"
    fi
    EXTRA_FLAGS="-C target-feature=+crt-static"
    case "$RUST_TRIPLE" in *musl*) EXTRA_FLAGS="-C link-self-contained=yes -C target-feature=+crt-static" ;; esac
    [ "$ARCH" = "riscv64" ] && EXTRA_FLAGS="$EXTRA_FLAGS -C panic=abort"
    TARGET_UPPER=$(printf "%s" "$RUST_TRIPLE" | tr 'a-z-' 'A-Z_')
    (
        cd "$ROOT"
        export RUSTFLAGS="$EXTRA_FLAGS"
        export "CARGO_TARGET_${TARGET_UPPER}_LINKER=rust-lld"
        cargo build --release --target "$RUST_TRIPLE" --bin purrwall
    )
    BINARY="$ROOT/target/$RUST_TRIPLE/release/purrwall"
fi

"$PY_BIN" - "$BINARY" "$EM" "$ELF_CLASS" <<'PY'
import struct, sys
path, em, eclass = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
data = open(path, "rb").read()
assert data[:4] == b"\x7fELF" and data[4] == eclass, f"bad ELF class: expected {eclass}"
machine = struct.unpack_from("<H", data, 18)[0]
assert machine == em, f"machine mismatch: expected {em}, got {machine}"
if eclass == 2:
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
else:
    phoff = struct.unpack_from("<I", data, 28)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 42)
types = [struct.unpack_from("<I", data, phoff + i * phentsize)[0] for i in range(phnum)]
assert 3 not in types, f"PT_INTERP present; binary is dynamically linked: {types}"
import os
username = os.environ.get("USERNAME") or os.environ.get("USER") or ""
assert b"/Users/" not in data and b"kimi/tasks/" not in data, "local user/build path leaked into binary"
if username and username.encode() in data:
    raise AssertionError("build username string leaked into binary")
print(f"Controller ELF OK: EM={machine}, static ({len(data)} bytes), clean strings")
PY

# 3. Kernel binary (never UPX-compress it ourselves; only the explicit tiny-upx profile uses upstream UPX packages).
verify_elf() {
    "$PY_BIN" - "$1" "$EM" "$ELF_CLASS" <<'PY'
import struct, sys
path, em, eclass = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
data = open(path, "rb").read()
assert data[:4] == b"\x7fELF" and data[4] == eclass, f"kernel bad ELF class: expected {eclass}"
machine = struct.unpack_from("<H", data, 18)[0]
assert machine == em, f"kernel machine mismatch: expected {em}, got {machine}"
if eclass == 2:
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
else:
    phoff = struct.unpack_from("<I", data, 28)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 42)
types = [struct.unpack_from("<I", data, phoff + i * phentsize)[0] for i in range(phnum)]
assert 3 not in types, f"kernel PT_INTERP present: {types}"
print(f"Kernel ELF OK: EM={machine}, static ({len(data)} bytes)")
PY
}

extract_from_pkg_py() {
    "$PY_BIN" - "$1" "$2" "$EM" "$ELF_CLASS" <<'PY'
import io, os, struct, sys, tarfile
src, dst, em, eclass = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
raw = open(src, "rb").read()

def find_in_tar(tf):
    for m in tf.getmembers():
        name = m.name.lstrip("./")
        if m.isfile() and name.endswith("usr/bin/meow"):
            return tf.extractfile(m).read()
        if m.isfile() and name.endswith("data.tar.gz"):
            inner_raw = tf.extractfile(m).read()
            with tarfile.open(fileobj=io.BytesIO(inner_raw), mode="r:gz") as inner:
                found = find_in_tar(inner)
                if found:
                    return found
    return None

data = None
with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
    data = find_in_tar(tf)
assert data, "usr/bin/meow not found in package"
assert data[:4] == b"\x7fELF" and data[4] == eclass
assert struct.unpack_from("<H", data, 18)[0] == em
open(dst, "wb").write(data)
print(f"Extracted meow from package: {len(data)} bytes")
PY
}

fetch_checked_upstream() {
    local ver="${MEOW_VERSION#v}"
    local triple="$MEO_TRIPLE"
    [ -n "$triple" ] || { echo "Upstream meow-rs has no prebuilt musl target for $ARCH" >&2; return 1; }
    local asset="meow-v${ver}-${triple}.tar.gz"
    local cache="$ROOT/target/meow/upstream"
    mkdir -p "$cache"
    if [ ! -f "$cache/$asset" ]; then
        curl -fSL --retry 3 -m 300 -o "$cache/$asset" "https://github.com/$UPSTREAM_REPO/releases/download/v${ver}/$asset"
    fi
    curl -fSL --retry 3 -m 60 -o "$cache/$asset.sha256" "https://github.com/$UPSTREAM_REPO/releases/download/v${ver}/$asset.sha256"
    local exp act
    exp=$(awk '{print $1}' "$cache/$asset.sha256" | head -n 1)
    act=$(sha256sum "$cache/$asset" | awk '{print $1}')
    [ -n "$exp" ] && [ "$exp" = "$act" ] || { echo "Upstream SHA-256 mismatch" >&2; return 1; }
    "$PY_BIN" - "$cache/$asset" "$cache/meow-${ver}-${ARCH}" "$EM" "$ELF_CLASS" <<'PY'
import sys, tarfile
src, dst, em, eclass = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
with tarfile.open(src, "r:gz") as tf:
    ms = [m for m in tf.getmembers() if m.isfile() and (m.name.rstrip("/").endswith("/meow") or m.name == "meow")]
    assert ms, "meow not found in tarball"
    open(dst, "wb").write(tf.extractfile(ms[0]).read())
PY
    printf "%s\n" "$cache/meow-${ver}-${ARCH}"
}

fetch_checked_fork_raw() {
    local profile="$1"
    local f_suffix="$FORK_SUFFIX"
    [ -n "$f_suffix" ] || { echo "Fork has no raw binary for this CPU; use --kernel-profile upstream or --no-kernel" >&2; return 1; }
    local asset=""
    case "$profile" in
        tiny) asset="meow-tiny-$f_suffix" ;;
        meow) asset="meow-lightweight-$f_suffix" ;;
        full) asset="meow-full-$f_suffix" ;;
        *) return 1 ;;
    esac
    local cache="$ROOT/target/meow/fork/$FORK_TAG"
    mkdir -p "$cache"
    curl -fSL --retry 3 -m 60 -o "$cache/SHA256SUMS" "https://github.com/$FORK_REPO/releases/download/$FORK_TAG/SHA256SUMS"
    curl -fSL --retry 3 -m 300 -o "$cache/$asset" "https://github.com/$FORK_REPO/releases/download/$FORK_TAG/$asset"
    local exp act
    exp=$(awk -v a="$asset" '$2 == a || $2 == "*"a {print $1}' "$cache/SHA256SUMS" | head -n 1)
    act=$(sha256sum "$cache/$asset" | awk '{print $1}')
    [ -n "$exp" ] && [ "$exp" = "$act" ] || { echo "Fork SHA-256 mismatch for $asset: expected $exp got $act" >&2; return 1; }
    printf "%s\n" "$cache/$asset"
}

MEOW_OUT=""
if [ "$NO_KERNEL" != "1" ]; then
    if [ -n "$KERNEL_BINARY" ]; then
        MEOW_OUT="$KERNEL_BINARY"
    else
        case "$KERNEL_PROFILE" in
            tiny|meow|full)
                if [ -z "$FORK_SUFFIX" ]; then
                    echo "Fork raw profile '$KERNEL_PROFILE' unavailable for $ARCH; using upstream for bundle kernel." >&2
                    MEOW_OUT=$(fetch_checked_upstream)
                else
                    MEOW_OUT=$(fetch_checked_fork_raw "$KERNEL_PROFILE")
                fi
                ;;
            upstream) MEOW_OUT=$(fetch_checked_upstream) ;;
            tiny-upx)
                cache="$ROOT/target/meow/fork/$FORK_TAG"
                mkdir -p "$cache"
                curl -fSL --retry 3 -m 60 -o "$cache/SHA256SUMS" "https://github.com/$FORK_REPO/releases/download/$FORK_TAG/SHA256SUMS"
                rel="https://github.com/$FORK_REPO/releases/download/$FORK_TAG"
                pkg_name=""
                for cand in $(awk -v s="_${PKG_ARCH}.ipk" 'index($2,s)==length($2)-length(s)+1 && $2 ~ /^meow-tiny-upx_/ {print $2}' "$cache/SHA256SUMS"); do pkg_name="$cand"; break; done
                if [ -z "$pkg_name" ]; then
                    for cand in $(awk -v s="_${PKG_ARCH}.apk" 'index($2,s)==length($2)-length(s)+1 && $2 ~ /^meow-tiny-upx-/ {print $2}' "$cache/SHA256SUMS"); do pkg_name="$cand"; break; done
                fi
                [ -n "$pkg_name" ] || { echo "No tiny-upx package for $PKG_ARCH in SHA256SUMS" >&2; exit 1; }
                curl -fSL --retry 3 -m 300 -o "$cache/$pkg_name" "$rel/$pkg_name"
                exp=$(awk -v a="$pkg_name" '$2 == a || $2 == "*"a {print $1}' "$cache/SHA256SUMS" | head -n 1)
                act=$(sha256sum "$cache/$pkg_name" | awk '{print $1}')
                [ -n "$exp" ] && [ "$exp" = "$act" ] || { echo "tiny-upx package SHA-256 mismatch" >&2; exit 1; }
                mkdir -p "$cache/extracted"
                extract_from_pkg_py "$cache/$pkg_name" "$cache/extracted/meow-tiny-upx-$PKG_ARCH"
                MEOW_OUT="$cache/extracted/meow-tiny-upx-$PKG_ARCH"
                ;;
            *) echo "Unknown kernel profile: $KERNEL_PROFILE" >&2; exit 2 ;;
        esac
    fi
    verify_elf "$MEOW_OUT"
fi

# 4. Stage bundle rootfs.
rm -rf "$OUT"
mkdir -p "$OUT/rootfs/usr/bin" "$OUT/rootfs/www/luci-static/resources/view/purrwall/assets"
cp -R "$ROOT/openwrt/rootfs/." "$OUT/rootfs/"
cp "$BINARY" "$OUT/rootfs/usr/bin/purrwall"
cp "$ROOT/app/dist/assets/app.js" "$ROOT/app/dist/assets/app.css" "$OUT/rootfs/www/luci-static/resources/view/purrwall/assets/"
cp "$ROOT/app/public/assets/logo.png" "$ROOT/app/public/assets/favicon.png" "$OUT/rootfs/www/luci-static/resources/view/purrwall/assets/"

if [ "$EDITION" = "lite" ]; then
    : > "$OUT/LITE"
    # System fonts save ~100 KB flash and font-decompression RAM; pure-Rust HTTP needs no bundled curl.
    printf '\nbody { font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif !important; }\n' >> "$OUT/rootfs/www/luci-static/resources/view/purrwall/assets/app.css"
else
    for font in "$ROOT/app/dist/assets/"*.woff2; do
        [ -f "$font" ] || continue
        cp "$font" "$OUT/rootfs/www/luci-static/resources/view/purrwall/assets/"
    done
    # Bundled static curl is currently shipped only for aarch64 Full; other arches use pure-Rust HTTP fallback.
    if [ "$ARCH" = "aarch64" ] && [ -d "$ROOT/openwrt" ]; then
        CURL_DIR="$ROOT/target/curl/aarch64"
        CURL_TARBALL="$CURL_DIR/curl-linux-aarch64-musl-8.24.0.tar.xz"
        CURL_EXPECTED_SHA="1ff775b469c890c308c60aa00ce4f1cd418540087ec505ddf3b918515b9c1fe0"
        mkdir -p "$CURL_DIR"
        if [ ! -f "$CURL_TARBALL" ]; then
            curl -fSL --retry 3 -m 300 -o "$CURL_TARBALL" \
                "https://github.com/stunnel/static-curl/releases/download/8.24.0/curl-linux-aarch64-musl-8.24.0.tar.xz"
        fi
        ACTUAL_CURL_SHA=$(sha256sum "$CURL_TARBALL" | awk '{print $1}')
        [ "$CURL_EXPECTED_SHA" = "$ACTUAL_CURL_SHA" ] || { echo "Static curl SHA-256 mismatch" >&2; exit 1; }
        "$PY_BIN" - "$CURL_TARBALL" "$OUT/curl" <<'PY'
import sys, tarfile
with tarfile.open(sys.argv[1], "r:xz") as tf:
    ms = [m for m in tf.getmembers() if m.isfile() and m.name.rstrip("/") == "curl"]
    assert len(ms) == 1
    open(sys.argv[2], "wb").write(tf.extractfile(ms[0]).read())
PY
        chmod 755 "$OUT/curl"
    fi
fi

chmod 755 "$OUT/rootfs/usr/bin/purrwall" \
    "$OUT/rootfs/etc/init.d/purrwall" "$OUT/rootfs/etc/init.d/purrwall-doh" "$OUT/rootfs/etc/init.d/purrwall-firewall" \
    "$OUT/rootfs/usr/libexec/rpcd/purrwall"
chmod 0644 "$OUT/rootfs/www/luci-static/resources/view/purrwall/main.js" "$OUT/rootfs/www/luci-static/resources/view/purrwall/assets/"*

"$PY_BIN" - "$OUT/rootfs/www/luci-static/resources/view/purrwall" <<'PY'
import hashlib, pathlib, sys
d = pathlib.Path(sys.argv[1])
bid = hashlib.sha256((d / "assets/app.js").read_bytes() + (d / "assets/app.css").read_bytes()).hexdigest()[:16]
mj = d / "main.js"
mj.write_bytes(mj.read_text(encoding="utf-8").replace("__PW_BUILD_ID__", bid).replace("\r\n", "\n").encode("utf-8"))
print("LuCI main.js build id:", bid)
PY

cp "$ROOT/openwrt/install.sh" "$OUT/install.sh"
if [ -d "$ROOT/openwrt/vendor" ]; then
    cp -R "$ROOT/openwrt/vendor" "$OUT/vendor"
fi
cp "$ROOT/openwrt/uninstall.sh" "$OUT/uninstall.sh"
cp "$ROOT/openwrt/conffiles" "$OUT/conffiles"
chmod 755 "$OUT/rootfs/etc/hotplug.d/iface/95-purrwall"

if [ -n "$MEOW_OUT" ]; then
    cp "$MEOW_OUT" "$OUT/meow"
    chmod 755 "$OUT/meow"
fi

"$PY_BIN" - "$OUT" <<'PY'
import os, sys
root = sys.argv[1]
for dp, _, fns in os.walk(root):
    for fn in fns:
        fp = os.path.join(dp, fn)
        raw = open(fp, "rb").read()
        if bytes([0]) in raw[:8000]:
            continue
        if bytes([13]) in raw:
            open(fp, "wb").write(raw.replace(bytes([13,10]), bytes([10])).replace(bytes([13]), bytes([10])))
PY
chmod 755 "$OUT/install.sh" "$OUT/uninstall.sh"
(
    cd "$OUT"
    find rootfs -type f | sort | xargs sha256sum > MANIFEST.sha256
    [ ! -f meow ] || sha256sum meow >> MANIFEST.sha256
    [ ! -f curl ] || sha256sum curl >> MANIFEST.sha256
)
(cd "$ROOT/dist" && tar -czf "$(basename "$ARCHIVE")" "$(basename "$OUT")")
(cd "$ROOT/dist" && sha256sum "$(basename "$ARCHIVE")" > "$(basename "$ARCHIVE").sha256")
echo "Built bundle: $ARCHIVE (edition=$EDITION, kernel_profile=$KERNEL_PROFILE, no_kernel=$NO_KERNEL)"
cat "$ARCHIVE.sha256"
