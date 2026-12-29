#!/usr/bin/env bash
set -euo pipefail
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL='*'

ROOT=$(cd "$(dirname "$0")/.." && pwd)
if command -v cygpath >/dev/null 2>&1; then
    ROOT_NATIVE=$(cygpath -m "$ROOT")
elif command -v pwd >/dev/null 2>&1 && pwd -W >/dev/null 2>&1; then
    ROOT_NATIVE=$(cd "$ROOT" && pwd -W | tr '\\' '/')
else
    ROOT_NATIVE="$ROOT"
fi
VERSION=0.1.0
OUT="$ROOT/dist/purrwall-$VERSION-aarch64-rc1"
ARCHIVE="$ROOT/dist/purrwall-$VERSION-aarch64-rc1.tar.gz"

# 1. Reproducible production frontend and static lint.
(cd "$ROOT/app" && npm run build && npm run lint)

# 2. ARM64 static musl controller from the project-local GNU toolchain.
TC="$ROOT_NATIVE/target/rustup-local/toolchains/1.101.0-x86_64-pc-windows-gnu"
CARGO_HOME="$ROOT_NATIVE/target/cargo-local" RUSTUP_HOME="$ROOT_NATIVE/target/rustup-local" \
RUSTC="$TC/bin/rustc.exe" CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
RUSTFLAGS="-C link-self-contained=yes" "$TC/bin/cargo.exe" build --release \
    --target aarch64-unknown-linux-musl --bin purrwall
BINARY="$ROOT/target/aarch64-unknown-linux-musl/release/purrwall"
PY_BIN=$(command -v python3 || command -v python)
"$PY_BIN" - "$ROOT_NATIVE/target/aarch64-unknown-linux-musl/release/purrwall" <<'PY'
import struct, sys
data = open(sys.argv[1], "rb").read(4096)
assert data[:4] == b"\x7fELF" and data[4] == 2, "not a 64-bit ELF"
machine = struct.unpack_from("<H", data, 18)[0]
assert machine == 183, f"expected EM_AARCH64 (183), got {machine}"
# Static-pie musl binaries have no PT_INTERP program header.
e_phoff = struct.unpack_from("<Q", data, 32)[0]
e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
blob = open(sys.argv[1], "rb").read(e_phoff + e_phentsize * e_phnum)
types = [struct.unpack_from("<I", blob, e_phoff + i * e_phentsize)[0] for i in range(e_phnum)]
assert 3 not in types, f"PT_INTERP present ({types}); binary is dynamically linked"
print(f"ELF check OK: EM_AARCH64, static (no PT_INTERP), phnum={e_phnum}")
PY

# 3. Extract clean official Meow aarch64 musl ELF binary ON THE BUILD PC so the
# router needs neither apk nor opkg nor tar extraction of OpenWrt package formats.
MEOW_DIR="$ROOT/target/meow/aarch64"
MEOW_TARBALL="$MEOW_DIR/meow-v0.33.3-aarch64-unknown-linux-musl.tar.gz"
MEOW_TARBALL_SHA="$MEOW_TARBALL.sha256"
mkdir -p "$MEOW_DIR"
if [ ! -f "$MEOW_TARBALL" ] || [ ! -f "$MEOW_TARBALL_SHA" ]; then
    echo "Downloading official Meow v0.33.3 aarch64 musl release..."
    curl -fSL --retry 3 -m 300 -o "$MEOW_TARBALL" \
        "https://github.com/madeye/meow-rs/releases/download/v0.33.3/meow-v0.33.3-aarch64-unknown-linux-musl.tar.gz"
    curl -fSL --retry 3 -m 60 -o "$MEOW_TARBALL_SHA" \
        "https://github.com/madeye/meow-rs/releases/download/v0.33.3/meow-v0.33.3-aarch64-unknown-linux-musl.tar.gz.sha256"
fi
EXPECTED_SHA=$(awk '{print $1}' "$MEOW_TARBALL_SHA")
ACTUAL_SHA=$(sha256sum "$MEOW_TARBALL" | awk '{print $1}')
[ -n "$EXPECTED_SHA" ] && [ "$EXPECTED_SHA" = "$ACTUAL_SHA" ] || {
    echo "Meow tarball SHA-256 mismatch: expected $EXPECTED_SHA, got $ACTUAL_SHA" >&2
    exit 1
}
echo "Meow source tarball SHA-256 verified: $ACTUAL_SHA"

# 4. Stage a clean rootfs with the compiled assets and every wrapper.
rm -rf "$OUT"
mkdir -p "$OUT/rootfs/usr/bin" "$OUT/rootfs/www/luci-static/resources/view/purrwall/assets"
cp -R "$ROOT/openwrt/rootfs/." "$OUT/rootfs/"
cp "$BINARY" "$OUT/rootfs/usr/bin/purrwall"
cp "$ROOT/app/dist/assets/app.js" "$ROOT/app/dist/assets/app.css" "$OUT/rootfs/www/luci-static/resources/view/purrwall/assets/"
cp "$ROOT/app/public/assets/logo.png" "$ROOT/app/public/assets/favicon.png" "$OUT/rootfs/www/luci-static/resources/view/purrwall/assets/"
for font in "$ROOT/app/dist/assets/"*.woff2; do
    [ -f "$font" ] || continue
    cp "$font" "$OUT/rootfs/www/luci-static/resources/view/purrwall/assets/"
done
chmod 755 "$OUT/rootfs/usr/bin/purrwall" \
    "$OUT/rootfs/etc/init.d/purrwall" "$OUT/rootfs/etc/init.d/purrwall-firewall" \
    "$OUT/rootfs/usr/libexec/rpcd/purrwall"
chmod 0644 "$OUT/rootfs/www/luci-static/resources/view/purrwall/main.js" \
    "$OUT/rootfs/www/luci-static/resources/view/purrwall/assets/"*
# Inject content-addressed cache-busting build id so browsers never serve stale app.js/app.css.
PY_BIN_CACHE=$(command -v python3 || command -v python)
"$PY_BIN_CACHE" - "$ROOT_NATIVE/dist/purrwall-$VERSION-aarch64-rc1/rootfs/www/luci-static/resources/view/purrwall" <<'PY'
import hashlib, pathlib, sys
d = pathlib.Path(sys.argv[1])
bid = hashlib.sha256((d / "assets/app.js").read_bytes() + (d / "assets/app.css").read_bytes()).hexdigest()[:16]
mj = d / "main.js"
mj.write_text(mj.read_text(encoding="utf-8").replace("__PW_BUILD_ID__", bid), encoding="utf-8")
print("LuCI main.js build id:", bid)
PY

cp "$ROOT/openwrt/install.sh" "$OUT/install.sh"
if [ -d "$ROOT/openwrt/vendor" ]; then
    cp -R "$ROOT/openwrt/vendor" "$OUT/vendor"
fi
cp "$ROOT/openwrt/uninstall.sh" "$OUT/uninstall.sh"
cp "$ROOT/openwrt/conffiles" "$OUT/conffiles"
chmod 755 "$OUT/rootfs/etc/hotplug.d/iface/95-purrwall"

# Extract only the `meow` binary from the verified musl tarball into $OUT/meow.
PY_BIN=$(command -v python3 || command -v python)
"$PY_BIN" - "$ROOT_NATIVE/target/meow/aarch64/meow-v0.33.3-aarch64-unknown-linux-musl.tar.gz" "$ROOT_NATIVE/dist/purrwall-$VERSION-aarch64-rc1/meow" <<'PY'
import io, struct, sys, tarfile
src, dst = sys.argv[1], sys.argv[2]
with tarfile.open(src, "r:gz") as tf:
    members = [m for m in tf.getmembers() if m.isfile() and m.name.rstrip("/").endswith("/meow")]
    assert len(members) == 1, f"expected exactly one meow binary, found {len(members)}"
    data = tf.extractfile(members[0]).read()
assert data[:4] == b"\x7fELF" and data[4] == 2, "not a 64-bit ELF"
machine = struct.unpack_from("<H", data, 18)[0]
assert machine == 183, f"expected EM_AARCH64 (183), got {machine}"
e_phoff = struct.unpack_from("<Q", data, 32)[0]
e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
types = [struct.unpack_from("<I", data, e_phoff + i * e_phentsize)[0] for i in range(e_phnum)]
assert 3 not in types, f"PT_INTERP present ({types}); meow is not static"
open(dst, "wb").write(data)
print(f"Extracted clean static aarch64 meow: {len(data)} bytes, no PT_INTERP")
PY
chmod 755 "$OUT/meow"
# Normalize LF line endings for every text file in the package (Windows-safe).
PY_BIN=$(command -v python3 || command -v python)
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
    sha256sum meow >> MANIFEST.sha256
)
(cd "$ROOT/dist" && tar -czf "$(basename "$ARCHIVE")" "$(basename "$OUT")")
(cd "$ROOT/dist" && sha256sum "$(basename "$ARCHIVE")" > "$(basename "$ARCHIVE").sha256")
cat "$ARCHIVE.sha256"
