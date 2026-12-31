#!/bin/sh
# PurrWall OpenWrt installer: multi-arch, Lite/Full, kernel profiles and extras menu.
# Interactive menu only runs on a real TTY (or explicit --interactive on a TTY).
# Non-interactive default preserves existing /usr/bin/meow and existing config.json bytes.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PKG_DIR="$HERE"

PW_REPO="${PURRWALL_REPO:-lanore1280-gif/purrwall}"
FORK_REPO="${MEOW_FORK_REPO:-mrFrok/meow-openwrt}"
UPSTREAM_REPO="${MEOW_UPSTREAM_REPO:-madeye/meow-rs}"
DEFAULT_FORK_TAG="owrt-v0.33.3-3"

ARG_NONINTERACTIVE=0
ARG_INTERACTIVE=0
DRY_RUN=0
MODE_OPT=""
KERNEL_PROFILE=""
MEOW_VERSION_OPT=""
PW_VERSION_OPT=""
NO_MEOW=0
F_ADBLOCK=""
F_AB_STATS=""
F_DOH=""
F_DNS_PRIO=""
F_WATCHDOG=""
KP_DOWNLOADED_PROFILE=""
ANY_FEATURE_FLAG=0

usage() {
    cat <<'EOF'
Usage: install.sh [options]
  --non-interactive, --interactive   Force unattended mode or menu on TTY
  --dry-run                          Detect CPU/RAM/flash, run menu, print summary, change nothing
  --lite | --full                    Edition preset (Lite keeps VPN; extras off by default)
  --kernel ID                        tiny | meow | full | tiny-upx | upstream | keep | bundled
  --meow-version TAG                 Kernel release tag (fork owrt-... or upstream v0.33.3 / 0.33.3)
  --purrwall-version TAG             PurrWall release tag to download from GitHub (e.g. v0.1.2)
  --with-adblock / --no-adblock      Ad-block rules in core config (VPN always stays on)
  --with-adblock-stats / --no-adblock-stats
  --with-doh / --no-doh              DNS-over-HTTPS server + profiles (runtime on only with --with-doh)
  --with-dns-priority / --no-dns-priority
  --with-watchdog / --no-watchdog    Background watchdog + hourly update auto-check cron
  --no-meow                          Do not install or replace Meow core
  --repo owner/repo                  PurrWall GitHub repository
  --fork-repo owner/repo             OpenWrt Meow fork repository (kernel profiles tiny/meow/full/tiny-upx)
  --upstream-meow-repo owner/repo    Official meow-rs repository (kernel profile upstream)
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --non-interactive) ARG_NONINTERACTIVE=1; shift ;;
        --interactive) ARG_INTERACTIVE=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --lite) MODE_OPT="lite"; shift ;;
        --full) MODE_OPT="full"; shift ;;
        --kernel) KERNEL_PROFILE="$2"; shift 2 ;;
        --kernel=*) KERNEL_PROFILE="${1#*=}"; shift ;;
        --meow-version) MEOW_VERSION_OPT="$2"; shift 2 ;;
        --meow-version=*) MEOW_VERSION_OPT="${1#*=}"; shift ;;
        --purrwall-version) PW_VERSION_OPT="$2"; shift 2 ;;
        --purrwall-version=*) PW_VERSION_OPT="${1#*=}"; shift ;;
        --no-meow) NO_MEOW=1; shift ;;
        --with-adblock) F_ADBLOCK="on"; ANY_FEATURE_FLAG=1; shift ;;
        --no-adblock) F_ADBLOCK="off"; ANY_FEATURE_FLAG=1; shift ;;
        --adblock=on|--adblock=true) F_ADBLOCK="on"; ANY_FEATURE_FLAG=1; shift ;;
        --adblock=off|--adblock=false) F_ADBLOCK="off"; ANY_FEATURE_FLAG=1; shift ;;
        --with-adblock-stats) F_AB_STATS="on"; ANY_FEATURE_FLAG=1; shift ;;
        --no-adblock-stats) F_AB_STATS="off"; ANY_FEATURE_FLAG=1; shift ;;
        --adblock-stats=on|--adblock-stats=true) F_AB_STATS="on"; ANY_FEATURE_FLAG=1; shift ;;
        --adblock-stats=off|--adblock-stats=false) F_AB_STATS="off"; ANY_FEATURE_FLAG=1; shift ;;
        --with-doh) F_DOH="on"; ANY_FEATURE_FLAG=1; shift ;;
        --no-doh) F_DOH="off"; ANY_FEATURE_FLAG=1; shift ;;
        --doh=on|--doh=true) F_DOH="on"; ANY_FEATURE_FLAG=1; shift ;;
        --doh=off|--doh=false) F_DOH="off"; ANY_FEATURE_FLAG=1; shift ;;
        --with-dns-priority) F_DNS_PRIO="on"; ANY_FEATURE_FLAG=1; shift ;;
        --no-dns-priority) F_DNS_PRIO="off"; ANY_FEATURE_FLAG=1; shift ;;
        --dns-priority=on|--dns-priority=true) F_DNS_PRIO="on"; ANY_FEATURE_FLAG=1; shift ;;
        --dns-priority=off|--dns-priority=false) F_DNS_PRIO="off"; ANY_FEATURE_FLAG=1; shift ;;
        --with-watchdog) F_WATCHDOG="on"; ANY_FEATURE_FLAG=1; shift ;;
        --no-watchdog) F_WATCHDOG="off"; ANY_FEATURE_FLAG=1; shift ;;
        --watchdog=on|--watchdog=true) F_WATCHDOG="on"; ANY_FEATURE_FLAG=1; shift ;;
        --watchdog=off|--watchdog=false) F_WATCHDOG="off"; ANY_FEATURE_FLAG=1; shift ;;
        --repo) PW_REPO="$2"; shift 2 ;;
        --repo=*) PW_REPO="${1#*=}"; shift ;;
        --fork-repo) FORK_REPO="$2"; shift 2 ;;
        --fork-repo=*) FORK_REPO="${1#*=}"; shift ;;
        --upstream-meow-repo) UPSTREAM_REPO="$2"; shift 2 ;;
        --upstream-meow-repo=*) UPSTREAM_REPO="${1#*=}"; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown install.sh option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

case "$KERNEL_PROFILE" in
    ""|tiny|meow|full|tiny-upx|upstream|keep|bundled) ;;
    *) echo "Invalid --kernel profile: $KERNEL_PROFILE" >&2; exit 2 ;;
esac

NONINTERACTIVE=0
if [ "$ARG_NONINTERACTIVE" = "1" ] || [ "${PURRWALL_NONINTERACTIVE:-0}" = "1" ] || [ "${PW_YES:-0}" = "1" ] || [ "${CI:-}" = "true" ]; then
    NONINTERACTIVE=1
fi
if [ ! -t 0 ] || [ ! -t 1 ]; then
    NONINTERACTIVE=1
fi
if [ "$ARG_INTERACTIVE" = "1" ] && [ -t 0 ] && [ -t 1 ] && [ "${PURRWALL_NONINTERACTIVE:-0}" != "1" ] && [ "${PW_YES:-0}" != "1" ]; then
    NONINTERACTIVE=0
fi

[ "$(id -u)" = "0" ] || { echo "run as root on OpenWrt" >&2; exit 1; }
[ -f /etc/openwrt_release ] || { echo "OpenWrt is required" >&2; exit 1; }

# ---------------- Hardware and resource detection ----------------
ow_rel_field() {
    sed -n "s/^$1=['\"]*\([^'\"]*\)['\"]*.*/\1/p" /etc/openwrt_release 2>/dev/null | head -n 1
}
DISTRIB_ARCH=$(ow_rel_field DISTRIB_ARCH)
UNAME_M=$(uname -m)
ARCH_SRC="$DISTRIB_ARCH $UNAME_M"

PW_ARCH=""
FORK_SUFFIX=""
MEO_TRIPLE=""
HAS_VFP=0
if grep -i -m 1 '^Features' /proc/cpuinfo 2>/dev/null | grep -qi 'vfp'; then HAS_VFP=1; fi

case "$ARCH_SRC" in
    *aarch64*|*arm64*)
        PW_ARCH="aarch64"; FORK_SUFFIX="aarch64"; MEO_TRIPLE="aarch64-unknown-linux-musl" ;;
    *x86_64*|*amd64*)
        PW_ARCH="x86_64"; FORK_SUFFIX=""; MEO_TRIPLE="x86_64-unknown-linux-musl" ;;
    *riscv64*)
        PW_ARCH="riscv64"; FORK_SUFFIX=""; MEO_TRIPLE="riscv64gc-unknown-linux-musl" ;;
    *mipsel*)
        PW_ARCH="mipsel"; FORK_SUFFIX="mipsel"; MEO_TRIPLE="" ;;
    *mips*)
        PW_ARCH="mips"; FORK_SUFFIX="mips"; MEO_TRIPLE="" ;;
    *arm_cortex-a9*)
        PW_ARCH="armv7"
        case "$DISTRIB_ARCH" in
            arm_cortex-a9)
                if [ "$HAS_VFP" = "1" ]; then FORK_SUFFIX="armv7-a9"; MEO_TRIPLE="armv7-unknown-linux-musleabihf"
                else FORK_SUFFIX="armv7-sf"; MEO_TRIPLE=""; fi ;;
            *) FORK_SUFFIX="armv7-a9"; MEO_TRIPLE="armv7-unknown-linux-musleabihf" ;;
        esac ;;
    *armv7*|*arm_cortex-a7*|*arm_cortex-a15*|*armv7l*|*arm*)
        PW_ARCH="armv7"
        if [ "$HAS_VFP" = "1" ] || [ "${DISTRIB_ARCH#arm_cortex-a}" != "$DISTRIB_ARCH" ]; then
            FORK_SUFFIX="armv7"; MEO_TRIPLE="armv7-unknown-linux-musleabihf"
        else
            FORK_SUFFIX="armv7-sf"; MEO_TRIPLE=""
        fi ;;
    *)
        echo "Unsupported CPU architecture: uname=$UNAME_M DISTRIB_ARCH=${DISTRIB_ARCH:-none}" >&2
        exit 1 ;;
esac

# Package arch for .ipk/.apk kernel lookup (exact OpenWrt target package architecture).
PKG_ARCH_REAL="$DISTRIB_ARCH"
if [ -z "$PKG_ARCH_REAL" ]; then
    case "$PW_ARCH" in
        aarch64) PKG_ARCH_REAL="aarch64_generic" ;;
        armv7) case "$FORK_SUFFIX" in armv7-a9) PKG_ARCH_REAL="arm_cortex-a9" ;; armv7-sf) PKG_ARCH_REAL="arm_cortex-a7" ;; *) PKG_ARCH_REAL="arm_cortex-a7_neon-vfpv4" ;; esac ;;
        mips) PKG_ARCH_REAL="mips_24kc" ;;
        mipsel) PKG_ARCH_REAL="mipsel_24kc" ;;
        x86_64) PKG_ARCH_REAL="x86_64" ;;
        riscv64) PKG_ARCH_REAL="riscv64_generic" ;;
    esac
fi

FREE_KB=$(df -kP /overlay 2>/dev/null | awk 'NR==2{print $4}' || true)
[ -n "$FREE_KB" ] || FREE_KB=$(df -kP / 2>/dev/null | awk 'NR==2{print $4}' || true)
FREE_KB=${FREE_KB:-0}
FS_TYPE=$(awk '$2=="/overlay"{print $3; exit}' /proc/mounts 2>/dev/null || true)
[ -n "$FS_TYPE" ] || FS_TYPE=$(awk '$2=="/"{print $3; exit}' /proc/mounts 2>/dev/null || true)
MEM_TOTAL_MB=$(awk '/^MemTotal:/{printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)
MEM_AVAIL_MB=$(awk '/^MemAvailable:/{printf "%d", $2/1024; f=1} END{if(!f) print 0}' /proc/meminfo 2>/dev/null || echo 0)
[ -n "$MEM_TOTAL_MB" ] || MEM_TOTAL_MB=0
[ -n "$MEM_AVAIL_MB" ] || MEM_AVAIL_MB=0

REC_MODE="full"
if [ -f "$HERE/LITE" ] || [ "$FREE_KB" -lt 35000 ] 2>/dev/null || [ "$MEM_TOTAL_MB" -lt 128 ] 2>/dev/null; then
    REC_MODE="lite"
fi

UI_EN=0
[ "${PURRWALL_LANG:-ru}" = "en" ] && UI_EN=1
p() { if [ "$UI_EN" = "1" ]; then printf '%s\n' "$2"; else printf '%s\n' "$1"; fi; }

# ---------------- Temp dirs and download helpers ----------------
WORK=$(mktemp -d /tmp/purrwall-install.XXXXXX)
DL_DIR=$(mktemp -d /etc/.purrwall-dl.XXXXXX 2>/dev/null || mktemp -d /tmp/purrwall-dl.XXXXXX)
BACKUP="$WORK/backup"
ROLLBACK=0
INSTALLED_MEOW=0
MEOW_REPLACED=0
STARTED_BY_INSTALL=0
WAS_RUNNING=0
HAD_WORK_DIR=0
HAD_STATE_DIR=0
HAD_STATE_CONFIG=0

managed_files="
/etc/config/purrwall
/etc/init.d/purrwall
/etc/init.d/purrwall-firewall
/etc/init.d/purrwall-doh
/etc/init.d/purrwall-watchdog
/etc/hotplug.d/iface/95-purrwall
/usr/bin/purrwall
/usr/libexec/rpcd/purrwall
/usr/libexec/purrwall-watchdog.sh
/usr/libexec/purrwall/curl
/usr/share/rpcd/acl.d/luci-app-purrwall.json
/usr/share/luci/menu.d/luci-app-purrwall.json
/www/luci-static/resources/view/purrwall/main.js
/etc/purrwall/features.json
/etc/purrwall/lite
/etc/purrwall/state/meow-kernel.json
"
CRON_MARKER="# purrwall-update-check"

add_cron_check() {
    mkdir -p /etc/crontabs
    [ -f /etc/crontabs/root ] || : > /etc/crontabs/root
    if [ -f /etc/crontabs/root ]; then
        grep -v "$CRON_MARKER" /etc/crontabs/root > "$WORK/crontab.new" 2>/dev/null || true
        cat "$WORK/crontab.new" > /etc/crontabs/root
    fi
    if [ "$WATCHDOG_ON" = "1" ]; then
        echo "23 * * * * /usr/bin/purrwall update auto-check >/dev/null 2>&1 $CRON_MARKER" >> /etc/crontabs/root
    fi
    /etc/init.d/cron restart >/dev/null 2>&1 || /etc/init.d/cron reload >/dev/null 2>&1 || true
}

rollback() {
    [ "$ROLLBACK" = "1" ] || return 0
    if [ "$STARTED_BY_INSTALL" = "1" ] || [ "$HAD_STATE_DIR" != "1" ]; then
        [ -x /etc/init.d/purrwall ] && /etc/init.d/purrwall stop >/dev/null 2>&1 || true
        [ -x /etc/init.d/purrwall-watchdog ] && /etc/init.d/purrwall-watchdog stop >/dev/null 2>&1 || true
        if [ -x "$WORK/purrwall" ]; then
            "$WORK/purrwall" gateway disable >/dev/null 2>&1 || true
            "$WORK/purrwall" awg down >/dev/null 2>&1 || true
        fi
        rm -rf /tmp/purrwall-hotplug.lock
    fi
    for path in $managed_files; do
        if [ -f "$BACKUP/files$path" ]; then
            mkdir -p "$(dirname "$path")"
            cp -p "$BACKUP/files$path" "$path"
        else
            rm -f "$path"
        fi
    done
    if [ "$INSTALLED_MEOW" = "1" ]; then
        rm -f /usr/bin/meow
    elif [ "$MEOW_REPLACED" = "1" ] && [ -f "$BACKUP/meow" ]; then
        cp "$BACKUP/meow" /usr/bin/.meow.restore.$$ 2>/dev/null && chmod 755 /usr/bin/.meow.restore.$$ && mv -f /usr/bin/.meow.restore.$$ /usr/bin/meow || true
    fi
    rm -rf /www/luci-static/resources/view/purrwall
    if [ -d "$BACKUP/files/www/luci-static/resources/view/purrwall" ]; then
        mkdir -p /www/luci-static/resources/view
        cp -R "$BACKUP/files/www/luci-static/resources/view/purrwall" /www/luci-static/resources/view/
    fi
    for link in /etc/rc.d/*purrwall*; do
        [ -L "$link" ] && rm -f "$link"
    done
    if [ -f "$BACKUP/rc.list" ]; then
        while read -r lnk tgt; do
            [ -n "$lnk" ] && [ -n "$tgt" ] && ln -sf "$tgt" "$lnk"
        done < "$BACKUP/rc.list"
    fi
    if [ "$HAD_STATE_CONFIG" = "1" ] && [ -f "$BACKUP/config.json" ]; then
        mkdir -p /etc/purrwall
        cp -p "$BACKUP/config.json" /etc/purrwall/config.json
    else
        rm -f /etc/purrwall/config.json
    fi
    if [ "$HAD_STATE_DIR" != "1" ]; then
        rm -rf /etc/purrwall
    fi
    if [ "$HAD_WORK_DIR" != "1" ]; then
        rm -rf /var/lib/purrwall
    fi
    if [ -f "$BACKUP/crontabs.root" ]; then
        mkdir -p /etc/crontabs
        cp -p "$BACKUP/crontabs.root" /etc/crontabs/root
        /etc/init.d/cron restart >/dev/null 2>&1 || /etc/init.d/cron reload >/dev/null 2>&1 || true
    elif [ -f /etc/crontabs/root ]; then
        grep -v "$CRON_MARKER" /etc/crontabs/root > "$WORK/crontab.rollback" 2>/dev/null || true
        cat "$WORK/crontab.rollback" > /etc/crontabs/root
        [ "${HAD_CRONTAB:-0}" = "1" ] || rm -f /etc/crontabs/root
        /etc/init.d/cron restart >/dev/null 2>&1 || /etc/init.d/cron reload >/dev/null 2>&1 || true
    fi
    /etc/init.d/rpcd restart >/dev/null 2>&1 || true
    if [ "$WAS_RUNNING" = "1" ] && [ -x /etc/init.d/purrwall ]; then
        /etc/init.d/purrwall restart >/dev/null 2>&1 || true
    fi
}
cleanup() {
    rollback
    rm -rf "$WORK" "$DL_DIR"
}
trap cleanup EXIT INT TERM

fetch_url() {
    # $1 = url, $2 = dest path, $3 = timeout sec (optional, default 120)
    _url="$1"; _dst="$2"; _to="${3:-120}"
    rm -f "$_dst"
    if command -v curl >/dev/null 2>&1; then
        curl -fSL --retry 2 -m "$_to" -o "$_dst" "$_url" 2>/dev/null && [ -s "$_dst" ] && return 0
    fi
    if [ -x /usr/libexec/purrwall/curl ]; then
        /usr/libexec/purrwall/curl -fSL --retry 2 -m "$_to" -o "$_dst" "$_url" 2>/dev/null && [ -s "$_dst" ] && return 0
    fi
    if command -v wget >/dev/null 2>&1; then
        wget -q -T 45 -O "$_dst" "$_url" 2>/dev/null && [ -s "$_dst" ] && return 0
    fi
    if command -v uclient-fetch >/dev/null 2>&1; then
        uclient-fetch -q -T "$_to" -O "$_dst" "$_url" 2>/dev/null && [ -s "$_dst" ] && return 0
        uclient-fetch -q -T "$_to" --no-check-certificate -O "$_dst" "$_url" 2>/dev/null && [ -s "$_dst" ] && return 0
    fi
    rm -f "$_dst"
    return 1
}

fetch_with_header() {
    # $1 = url, $2 = dest, $3 = header string, $4 = timeout sec
    _url="$1"; _dst="$2"; _hdr="$3"; _to="${4:-60}"
    rm -f "$_dst"
    if command -v uclient-fetch >/dev/null 2>&1; then
        uclient-fetch -q -T "$_to" --header="$_hdr" -O "$_dst" "$_url" 2>/dev/null && [ -s "$_dst" ] && return 0
    fi
    if command -v curl >/dev/null 2>&1; then
        curl -fSL --connect-timeout 15 -m "$_to" -H "$_hdr" -o "$_dst" "$_url" 2>/dev/null && [ -s "$_dst" ] && return 0
    fi
    if [ -x /usr/libexec/purrwall/curl ]; then
        /usr/libexec/purrwall/curl -fSL --connect-timeout 15 -m "$_to" -H "$_hdr" -o "$_dst" "$_url" 2>/dev/null && [ -s "$_dst" ] && return 0
    fi
    rm -f "$_dst"
    return 1
}

release_json_file() {
    # $1 = owner/repo, $2 = tag | latest | list -> prints cached JSON path
    case "$2" in
        latest) _u="https://api.github.com/repos/$1/releases/latest"; _f="$DL_DIR/gh-latest-$(printf '%s' "$1" | tr '/' '_').json" ;;
        list) _u="https://api.github.com/repos/$1/releases?per_page=15"; _f="$DL_DIR/gh-list-$(printf '%s' "$1" | tr '/' '_').json" ;;
        *) _u="https://api.github.com/repos/$1/releases/tags/$2"; _f="$DL_DIR/gh-rel-$(printf '%s' "$1" | tr '/' '_')-$2.json" ;;
    esac
    if [ -s "$_f" ] || fetch_url "$_u" "$_f" 15; then
        printf '%s
' "$_f"
        return 0
    fi
    return 1
}

json_tag_name() {
    if command -v jsonfilter >/dev/null 2>&1; then
        _t=$(jsonfilter -i "$1" -e '@.tag_name' 2>/dev/null || true)
        [ -z "$_t" ] && _t=$(jsonfilter -i "$1" -e '@[0].tag_name' 2>/dev/null || true)
        if [ -n "$_t" ]; then printf '%s
' "$_t"; return 0; fi
    fi
    tr ',' '\n' < "$1" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1
}

list_tags_from_json() {
    # $1 = JSON file of release array -> one tag per line
    if command -v jsonfilter >/dev/null 2>&1; then
        jsonfilter -i "$1" -e '@[*].tag_name' 2>/dev/null || true
        return 0
    fi
    tr ',' '\n' < "$1" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p'
}

fetch_github_asset() {
    # $1 = owner/repo, $2 = release tag, $3 = exact asset name, $4 = dest path.
    # Uses official GitHub API asset endpoint (works directly where github.com web URLs time out).
    _repo="$1"; _tag="$2"; _name="$3"; _dst="$4"
    _jf=$(release_json_file "$_repo" "$_tag") || { echo "GitHub release info unavailable: $_repo tag $_tag" >&2; return 1; }
    _au=""
    if command -v jsonfilter >/dev/null 2>&1; then
        jsonfilter -i "$_jf" -e '@.assets[*].name' > "$DL_DIR/asset-names.txt" 2>/dev/null || true
        _ln=$(grep -n -x "$_name" "$DL_DIR/asset-names.txt" 2>/dev/null | head -n 1 | cut -d: -f1 || true)
        if [ -n "$_ln" ]; then
            _au=$(jsonfilter -i "$_jf" -e "@.assets[$((_ln - 1))].url" 2>/dev/null || true)
        fi
    fi
    if [ -z "$_au" ]; then
        _au=$(tr ',' '\n' < "$_jf" | awk -v wantname="$_name" '
            /"url":"https:\/\/api\.github\.com\/repos\/[^"]*\/releases\/assets\/[0-9]+"/ {
                u=$0; sub(/.*"url":"/,"",u); sub(/".*/,"",u)
            }
            /"name":/ {
                n=$0; sub(/.*"name":"/,"",n); sub(/".*/,"",n)
                if (n == wantname) { print u; exit }
            }')
    fi
    [ -n "$_au" ] || { echo "Asset $_name not found in release $_tag of $_repo" >&2; return 1; }
    fetch_with_header "$_au" "$_dst" "Accept: application/octet-stream" 180 && return 0
    echo "API asset endpoint failed for $_name; trying browser download URL..." >&2
    fetch_url "https://github.com/$_repo/releases/download/$_tag/$_name" "$_dst" 45
}

verify_hash() {
    # $1 = file, $2 = expected sha256 hex
    _exp=$(printf '%s' "$2" | tr 'A-F' 'a-f')
    _act=$(sha256sum "$1" | awk '{print $1}' | tr 'A-F' 'a-f')
    if [ -z "$_exp" ] || [ "$_exp" != "$_act" ]; then
        echo "SHA-256 mismatch for $(basename "$1"): expected ${_exp:-none}, got $_act" >&2
        return 1
    fi
    echo "[OK] SHA-256 verified: $_act" >&2
}

sha_from_sums() {
    # $1 = SHA256SUMS file, $2 = exact asset name
    awk -v want="$2" '{name=$2; sub(/^\*/,"",name); if (name==want) {print $1; exit}}' "$1"
}

extract_meow_from_pkg() {
    # $1 = .ipk/.apk package path, $2 = output meow binary path
    _pkg="$1"; _out="$2"
    _xdir="$DL_DIR/pkg-unpack.$$"
    rm -rf "$_xdir"; mkdir -p "$_xdir/data"
    tar -xzf "$_pkg" -C "$_xdir" 2>/dev/null || tar -xf "$_pkg" -C "$_xdir" || return 1
    if [ -f "$_xdir/data.tar.gz" ]; then
        tar -xzf "$_xdir/data.tar.gz" -C "$_xdir/data" 2>/dev/null || tar -xf "$_xdir/data.tar.gz" -C "$_xdir/data" || return 1
    elif [ -f "$_xdir/data.tar.zst" ] && command -v zstd >/dev/null 2>&1; then
        zstd -dc "$_xdir/data.tar.zst" | tar -xf - -C "$_xdir/data" || return 1
    else
        cp -R "$_xdir"/usr "$_xdir/data/" 2>/dev/null || true
    fi
    _bin=$(find "$_xdir/data" -type f -name meow 2>/dev/null | head -n 1)
    [ -n "$_bin" ] || { echo "meow binary not found inside $(basename "$_pkg")" >&2; return 1; }
    cp "$_bin" "$_out"
    chmod 755 "$_out"
}

resolve_fork_tag() {
    # $1 = optional version/tag hint -> prints exact release tag of fork
    _hint="$1"
    case "$_hint" in
        owrt-*) printf '%s\n' "$_hint"; return 0 ;;
    esac
    if [ -n "$_hint" ]; then
        _vnum=$(printf '%s' "$_hint" | sed 's/^v//')
        if _jf=$(release_json_file "$FORK_REPO" list); then
            _found=$(list_tags_from_json "$_jf" | grep "^owrt-v${_vnum}" | head -n 1 || true)
            if [ -n "$_found" ]; then printf '%s\n' "$_found"; return 0; fi
        fi
    elif _jf=$(release_json_file "$FORK_REPO" latest); then
        _latest=$(json_tag_name "$_jf")
        if [ -n "$_latest" ]; then printf '%s\n' "$_latest"; return 0; fi
    fi
    printf '%s\n' "$DEFAULT_FORK_TAG"
}

download_kernel() {
    # $1 = profile, $2 = version hint (optional) -> prints path to verified candidate binary
    _kp="$1"; _vh="$2"
    _out="$DL_DIR/meow-$_kp"
    case "$_kp" in
        tiny|meow|full)
            [ -n "$FORK_SUFFIX" ] || { echo "Fork raw kernel '$_kp' has no build for $PW_ARCH ($UNAME_M); choose upstream or bundled." >&2; return 1; }
            _tag=$(resolve_fork_tag "$_vh")
            _sums="$DL_DIR/SHA256SUMS-$_tag"
            fetch_github_asset "$FORK_REPO" "$_tag" "SHA256SUMS" "$_sums" || { echo "Cannot fetch SHA256SUMS for fork release $_tag" >&2; return 1; }
            case "$_kp" in
                tiny) _asset="meow-tiny-$FORK_SUFFIX" ;;
                meow) _asset="meow-lightweight-$FORK_SUFFIX" ;;
                full) _asset="meow-full-$FORK_SUFFIX" ;;
            esac
            _exp=$(sha_from_sums "$_sums" "$_asset")
            [ -n "$_exp" ] || { echo "Asset $_asset is not published in fork release $_tag" >&2; return 1; }
            _raw="$DL_DIR/$_asset"
            fetch_github_asset "$FORK_REPO" "$_tag" "$_asset" "$_raw" || { echo "Failed to download kernel $_asset" >&2; return 1; }
            verify_hash "$_raw" "$_exp" || return 1
            cp "$_raw" "$_out"; chmod 755 "$_out"
            printf '%s\n' "$_out" ;;
        tiny-upx)
            _tag=$(resolve_fork_tag "$_vh")
            _sums="$DL_DIR/SHA256SUMS-$_tag"
            fetch_github_asset "$FORK_REPO" "$_tag" "SHA256SUMS" "$_sums" || { echo "Cannot fetch SHA256SUMS for fork release $_tag" >&2; return 1; }
            _isuf="_${PKG_ARCH_REAL}.ipk"
            _asuf="_${PKG_ARCH_REAL}.apk"
            _pkg=$(awk -v s="$_isuf" 'substr($2,length($2)-length(s)+1)==s && $2 ~ /^meow-tiny-upx_/ {print $2; exit}' "$_sums")
            if [ -z "$_pkg" ]; then
                _pkg=$(awk -v s="$_asuf" 'substr($2,length($2)-length(s)+1)==s && $2 ~ /^meow-tiny-upx-/ {print $2; exit}' "$_sums")
            fi
            [ -n "$_pkg" ] || { echo "No tiny-upx package for package-arch $PKG_ARCH_REAL in fork release $_tag" >&2; return 1; }
            _exp=$(sha_from_sums "$_sums" "$_pkg")
            _pfile="$DL_DIR/$_pkg"
            fetch_github_asset "$FORK_REPO" "$_tag" "$_pkg" "$_pfile" || { echo "Failed to download $_pkg" >&2; return 1; }
            verify_hash "$_pfile" "$_exp" || return 1
            extract_meow_from_pkg "$_pfile" "$_out" || return 1
            printf '%s\n' "$_out" ;;
        upstream)
            _triple="$MEO_TRIPLE"
            [ -n "$_triple" ] || { echo "Official upstream meow-rs has no prebuilt musl build for this softfloat/CPU ($DISTRIB_ARCH)." >&2; return 1; }
            if [ -n "$_vh" ]; then
                _vnum=$(printf '%s' "$_vh" | sed 's/^v//')
            else
                _tag="v0.33.3"
                if _jf=$(release_json_file "$UPSTREAM_REPO" latest); then
                    _latest=$(json_tag_name "$_jf")
                    [ -n "$_latest" ] && _tag="$_latest"
                fi
                _vnum=$(printf '%s' "$_tag" | sed 's/^v//')
            fi
            _tag="v${_vnum}"
            _asset="meow-v${_vnum}-${_triple}.tar.gz"
            _tgz="$DL_DIR/$_asset"
            fetch_github_asset "$UPSTREAM_REPO" "$_tag" "$_asset" "$_tgz" || { echo "Upstream asset $_asset not found for version $_tag" >&2; return 1; }
            _exp=""
            _shf="$DL_DIR/$_asset.sha256"
            if fetch_github_asset "$UPSTREAM_REPO" "$_tag" "$_asset.sha256" "$_shf"; then
                _exp=$(awk '{print $1}' "$_shf" | head -n 1)
            fi
            [ -n "$_exp" ] || { echo "Cannot fetch .sha256 for upstream kernel $_asset" >&2; return 1; }
            verify_hash "$_tgz" "$_exp" || return 1
            _udir="$DL_DIR/up-unpack"; mkdir -p "$_udir"
            tar -xzf "$_tgz" -C "$_udir" || return 1
            _bin=$(find "$_udir" -type f -name meow | head -n 1)
            [ -n "$_bin" ] || { echo "meow binary not found inside $_asset" >&2; return 1; }
            cp "$_bin" "$_out"; chmod 755 "$_out"
            printf '%s\n' "$_out" ;;
        *) echo "download_kernel called with unsupported profile $_kp" >&2; return 1 ;;
    esac
}

candidate_runs() {
    # Verify candidate binary actually executes on this CPU (never UPX our own files).
    "$1" --version >/dev/null 2>&1 || "$1" -v >/dev/null 2>&1
}

# ---------------- Interactive menu (TTY only, before any system changes) ----------------
ask_input() {
    # prints prompt on stderr; sets REPLY
    printf '%s' "$1" >&2
    if [ -r /dev/tty ]; then
        IFS= read -r REPLY </dev/tty || REPLY=""
    else
        IFS= read -r REPLY || REPLY=""
    fi
    REPLY=$(printf '%s' "$REPLY" | tr -d '\r')
}

ask_yn_menu() {
    # $1 = prompt (without [Y/n]), $2 = default y/n -> returns 0/1
    while :; do
        if [ "$2" = "y" ]; then _p="$1 [Y/n]: "; else _p="$1 [y/N]: "; fi
        ask_input "$_p"
        _a=$(printf '%s' "$REPLY" | tr '[:upper:]' '[:lower:]' | tr -d ' \t')
        [ -z "$_a" ] && _a="$2"
        case "$_a" in
            y|yes|д|да|1) return 0 ;;
            n|no|н|нет|0) return 1 ;;
            *) p "Введите y или n (или Enter для дефолта)." "Type y or n (or Enter for default)." ;;
        esac
    done
}

list_release_tags() {
    # $1 = owner/repo, $2 = optional prefix filter -> prints up to 8 tag names
    _repo="$1"; _pref="${2:-}"
    _jf=$(release_json_file "$_repo" list) || return 1
    list_tags_from_json "$_jf" | while IFS= read -r _t; do
        [ -n "$_t" ] || continue
        case "$_t" in
            $_pref*) printf '%s\n' "$_t" ;;
        esac
    done | head -n 8
}

check_kernel_tag_available() {
    # $1 = profile, $2 = exact tag -> checks release manifest or .sha256 presence
    _kp="$1"; _tag="$2"
    case "$_kp" in
        tiny|meow|full)
            _sums="$DL_DIR/check-SHA256SUMS-$_tag"
            fetch_github_asset "$FORK_REPO" "$_tag" "SHA256SUMS" "$_sums" || return 1
            case "$_kp" in
                tiny) _an="meow-tiny-$FORK_SUFFIX" ;;
                meow) _an="meow-lightweight-$FORK_SUFFIX" ;;
                full) _an="meow-full-$FORK_SUFFIX" ;;
            esac
            [ -n "$(sha_from_sums "$_sums" "$_an")" ] ;;
        tiny-upx)
            _sums="$DL_DIR/check-SHA256SUMS-$_tag"
            fetch_github_asset "$FORK_REPO" "$_tag" "SHA256SUMS" "$_sums" || return 1
            grep -q "meow-tiny-upx_.*_${PKG_ARCH_REAL}\.ipk" "$_sums" || grep -q "meow-tiny-upx-.*_${PKG_ARCH_REAL}\.apk" "$_sums" ;;
        upstream)
            [ -n "$MEO_TRIPLE" ] || return 1
            _vn=$(printf '%s' "$_tag" | sed 's/^v//')
            _an="meow-v${_vn}-${MEO_TRIPLE}.tar.gz"
            fetch_github_asset "$UPSTREAM_REPO" "$_tag" "$_an.sha256" "$DL_DIR/check-$_an.sha256" ;;
        *) return 1 ;;
    esac
}

# Gather choices into SEL_* variables (defaults for non-interactive; menu for TTY).
SEL_MODE="${MODE_OPT:-}"
[ -z "$SEL_MODE" ] && { [ -f "$HERE/LITE" ] && SEL_MODE="lite" || SEL_MODE="full"; }
SEL_KERNEL="$KERNEL_PROFILE"
SEL_MEOW_VER="$MEOW_VERSION_OPT"
SEL_PW_TAG=""
SEL_ADBLOCK="$F_ADBLOCK"
SEL_AB_STATS="$F_AB_STATS"
SEL_DOH="$F_DOH"
SEL_DNS_PRIO="$F_DNS_PRIO"
SEL_WATCHDOG="$F_WATCHDOG"

if [ "$NONINTERACTIVE" = "0" ]; then
    p "" ""
    p "================ Установщик PurrWall (OpenWrt) ================" "================ PurrWall OpenWrt Installer ================"
    p "CPU: uname=$UNAME_M, OpenWrt arch=${DISTRIB_ARCH:-auto} -> пакет $PW_ARCH, ядро форка ${FORK_SUFFIX:-нет}" \
      "CPU: uname=$UNAME_M, OpenWrt arch=${DISTRIB_ARCH:-auto} -> bundle $PW_ARCH, fork suffix ${FORK_SUFFIX:-none}"
    p "Flash свободно: $((FREE_KB / 1024)) МБ ($FS_TYPE) · ОЗУ: всего ${MEM_TOTAL_MB} МБ, доступно ${MEM_AVAIL_MB} МБ · рекомендация: $REC_MODE" \
      "Flash free: $((FREE_KB / 1024)) MB ($FS_TYPE) · RAM: total ${MEM_TOTAL_MB} MB, available ${MEM_AVAIL_MB} MB · recommended: $REC_MODE"
    if [ "$MEM_TOTAL_MB" -gt 0 ] && [ "$MEM_TOTAL_MB" -lt 32 ]; then
        p "ВНИМАНИЕ: ОЗУ меньше 32 МБ! Ядро в пике занимает ~14–17 МБ + ОС. Настоятельно рекомендуется Lite без допов (16 МБ ОЗУ работает на грани OOM)." \
          "WARNING: RAM < 32 MB! Kernel peak is ~14-17 MB plus OS. Lite with extras OFF is strongly advised (16 MB RAM risks OOM)."
    fi

    # Step 1: PurrWall version
    p "" ""
    p "--- Шаг 1/4: версия PurrWall ---" "--- Step 1/4: PurrWall version ---"
    p "  [0] Локальный пакет из этого архива (без скачивания с GitHub) [Enter]" "  [0] Local package from this archive (no GitHub download) [Enter]"
    PW_TAGS=$(list_release_tags "$PW_REPO" "" || true)
    _idx=1
    for _t in $PW_TAGS; do
        case "$_t" in *v*.*.*) printf '  [%d] %s\n' "$_idx" "$_t" >&2; _idx=$((_idx + 1)) ;; esac
    done
    if [ "$_idx" = "1" ]; then
        p "  (список релизов GitHub сейчас недоступен — используем локальный пакет)" "  (GitHub release list unavailable — local package will be used)"
    fi
    if [ -n "$PW_VERSION_OPT" ]; then
        SEL_PW_TAG="$PW_VERSION_OPT"
        p "Выбрано параметром --purrwall-version: $SEL_PW_TAG" "Selected via --purrwall-version: $SEL_PW_TAG"
    else
        ask_input "Выберите пункт [0]: "
        case "$REPLY" in
            ""|0) SEL_PW_TAG="" ;;
            *)
                if [ "$REPLY" -ge 1 ] 2>/dev/null && [ "$REPLY" -lt "$_idx" ] 2>/dev/null; then
                    SEL_PW_TAG=$(printf '%s\n' "$PW_TAGS" | sed -n "${REPLY}p")
                fi
                ;;
        esac
    fi

    # Step 2: Lite or Full
    p "" ""
    p "--- Шаг 2/4: редакция (VPN встроен в обе) ---" "--- Step 2/4: edition (VPN is built into both) ---"
    p "  [1] Full — полный функционал + все сервисы мониторинга (для роутеров с >= 64 МБ RAM и запасом flash)" "  [1] Full — all features and background services (>= 64 MB RAM recommended)"
    p "  [2] Lite — только VPN и туннели в ядре; допы можно включить ниже вручную (для 8–16 МБ flash и 16–32 МБ RAM)" "  [2] Lite — VPN in core; optional extras can be enabled below (8-16 MB flash, 16-32 MB RAM)"
    _rec_def="1"; [ "$REC_MODE" = "lite" ] && _rec_def="2"
    [ "$SEL_MODE" = "lite" ] && _rec_def="2"
    [ -n "$MODE_OPT" ] && _rec_def="$([ "$MODE_OPT" = lite ] && echo 2 || echo 1)"
    ask_input "Выберите 1 или 2 [Enter = $_rec_def]: "
    case "${REPLY:-$_rec_def}" in
        2|l|lite) SEL_MODE="lite" ;;
        *) SEL_MODE="full" ;;
    esac

    # Step 3: Meow kernel profile and version
    p "" ""
    p "--- Шаг 3/4: ядро Meow (сжатие UPX сами не делаем — только готовый профиль) ---" "--- Step 3/4: Meow core (we never apply UPX ourselves) ---"
    _cur_mv=""
    if [ -x /usr/bin/meow ]; then _cur_mv=$(/usr/bin/meow --version 2>/dev/null | head -n 1 || echo installed); fi
    if [ -n "$_cur_mv" ]; then p "  [0] Оставить текущее ядро без замены (${_cur_mv})" "  [0] Keep current installed Meow (${_cur_mv})"; fi
    p "  [1] meow-tiny — VLESS Vision/Reality, Hysteria2, Trojan, mux, DoH/DoT, TProxy/TUN; БЕЗ Shadowsocks/VMess/AnyTLS/ShadowTLS. ~7,5–8 МБ RAM в простое (~17 МБ с рекламой), raw ~7–11 МБ. Для слабых роутеров." "  [1] meow-tiny — VLESS/Hysteria2/Trojan/mux (no SS/VMess/AnyTLS/ShadowTLS). ~7.5-8 MB idle RSS. For low-RAM/flash routers."
    p "  [2] meow (lightweight) — tiny + Shadowsocks, VMess, AnyTLS, ShadowTLS. ~5–8 МБ RAM в простое, raw ~9–12 МБ. Когда нужны SS/VMess/AnyTLS." "  [2] meow (lightweight) — tiny + SS, VMess, AnyTLS, ShadowTLS. Raw ~9-12 MB. When you need SS/VMess/AnyTLS."
    p "  [3] meow-full — максимальный набор форка (logbook, traffic ledger, kernel WG; без userspace-WG upstream). ~6 МБ idle RAM, raw ~12,5–18 МБ. Только для мощных роутеров." "  [3] meow-full — fork full set (logbook, ledger, kernel WG). Raw ~12.5-18 MB. Powerful routers only."
    p "  [4] meow-tiny-upx — tiny, сжатый UPX (~3,6–3,8 МБ в пакете), НО распаковывается целиком в ОЗУ при запуске. Только если критична flash и есть запас RAM." "  [4] meow-tiny-upx — UPX-compressed tiny (~3.6-3.8 MB package) but decompresses fully into RAM at startup. Only when flash is tight and RAM is spare."
    p "  [5] upstream (meow-rs) — официальный полный Meow, максимальная совместимость протоколов, ~17–20 МБ на flash и больше ОЗУ. Для мощных роутеров и x86_64/riscv64." "  [5] upstream (meow-rs) — official full Meow, broadest protocol support, ~17-20 MB flash and more RAM. Powerful routers, x86_64/riscv64."
    [ -f "$PKG_DIR/meow" ] && p "  [6] Ядро, вшитое в этот пакет" "  [6] Kernel bundled inside this archive"
    _kdef="1"
    [ -n "$_cur_mv" ] && _kdef="0"
    [ -n "$SEL_KERNEL" ] && case "$SEL_KERNEL" in
        tiny) _kdef=1 ;; meow) _kdef=2 ;; full) _kdef=3 ;; tiny-upx) _kdef=4 ;; upstream) _kdef=5 ;; keep) _kdef=0 ;; bundled) _kdef=6 ;;
    esac
    ask_input "Выберите ядро [Enter = $_kdef]: "
    case "${REPLY:-$_kdef}" in
        0) SEL_KERNEL="keep" ;;
        1) SEL_KERNEL="tiny" ;;
        2) SEL_KERNEL="meow" ;;
        3) SEL_KERNEL="full" ;;
        4) SEL_KERNEL="tiny-upx" ;;
        5) SEL_KERNEL="upstream" ;;
        6) SEL_KERNEL="bundled" ;;
        *) p "Неизвестный пункт, оставляем выбор по умолчанию ($_kdef)." "Unknown choice, using default."; case "$_kdef" in 0) SEL_KERNEL="keep" ;; 1) SEL_KERNEL="tiny" ;; 2) SEL_KERNEL="meow" ;; 3) SEL_KERNEL="full" ;; 4) SEL_KERNEL="tiny-upx" ;; 5) SEL_KERNEL="upstream" ;; 6) SEL_KERNEL="bundled" ;; esac ;;
    esac

    if [ -z "$SEL_MEOW_VER" ] && { [ "$SEL_KERNEL" = "tiny" ] || [ "$SEL_KERNEL" = "meow" ] || [ "$SEL_KERNEL" = "full" ] || [ "$SEL_KERNEL" = "tiny-upx" ] || [ "$SEL_KERNEL" = "upstream" ]; }; then
        _ktags=""
        _krepo="$FORK_REPO"; _kpref="owrt-"
        if [ "$SEL_KERNEL" = "upstream" ]; then _krepo="$UPSTREAM_REPO"; _kpref=""; fi
        p "Получаю доступные версии ядра..." "Fetching available kernel versions..."
        _ktags=$(list_release_tags "$_krepo" "$_kpref" || true)
        _ki=1
        _tagarr=""
        for _t in $_ktags; do
            [ "$_ki" -le 5 ] || break
            if [ "$SEL_KERNEL" = "tiny-upx" ] && printf '%s' "$_t" | grep -q "^owrt-"; then :; fi
            printf '  [%d] %s\n' "$_ki" "$_t" >&2
            _tagarr="$_tagarr $_t"
            _ki=$((_ki + 1))
        done
        if [ "$_ki" -gt 1 ]; then
            ask_input "Выберите версию ядра 1-$((_ki - 1)) [Enter = 1, последняя]: "
            _pick="${REPLY:-1}"
            _n=1
            _chosen=""
            for _t in $_tagarr; do
                [ "$_n" = "$_pick" ] && _chosen="$_t"
                _n=$((_n + 1))
            done
            [ -n "$_chosen" ] && SEL_MEOW_VER="$_chosen"
            # Verify the exact asset exists for this CPU/tag before committing.
            if [ -n "$SEL_MEOW_VER" ] && ! check_kernel_tag_available "$SEL_KERNEL" "$SEL_MEOW_VER"; then
                p "Для выбранного тега нет сборки под ваш CPU ($SEL_MEOW_VER). Пробую найти свежий подходящий релиз автоматически..." \
                  "Selected tag has no binary for your CPU ($SEL_MEOW_VER). Trying to find a compatible release..."
                SEL_MEOW_VER=""
            fi
        else
            p "Список версий недоступен — при установке будет взят свежий релиз с проверкой SHA-256." "Release list unavailable — installer will use latest release with SHA-256 verification."
        fi
    fi

    # Step 4: Optional extras (VPN always included)
    p "" ""
    p "--- Шаг 4/4: дополнительные функции (y/n). VPN и маршрутизация уже включены! ---" "--- Step 4/4: optional extras (y/n). VPN and routing are already ON! ---"
    _d=y; [ "$SEL_MODE" = "lite" ] && _d=n
    if [ -z "$SEL_ADBLOCK" ]; then if ask_yn_menu "Блокировщик рекламы (фильтрация рекламных доменов в ядре)" "$_d"; then SEL_ADBLOCK="on"; else SEL_ADBLOCK="off"; fi; fi
    if [ -z "$SEL_AB_STATS" ] && [ "$SEL_ADBLOCK" = "on" ]; then if ask_yn_menu "Фоновый демон статистики рекламы (счётчики 1ч/24ч/неделя и топ устройств)" "$_d"; then SEL_AB_STATS="on"; else SEL_AB_STATS="off"; fi; fi
    if [ -z "$SEL_DOH" ]; then if ask_yn_menu "DNS-over-HTTPS сервер и профили iOS/Android (по умолчанию выключено)" "n"; then SEL_DOH="on"; else SEL_DOH="off"; fi; fi
    if [ -z "$SEL_DNS_PRIO" ]; then if ask_yn_menu "Фоновый демон приоритета DNS (проверка пинга и перебор списка DNS)" "$_d"; then SEL_DNS_PRIO="on"; else SEL_DNS_PRIO="off"; fi; fi
    if [ -z "$SEL_WATCHDOG" ]; then if ask_yn_menu "Watchdog и авто-проверка обновлений раз в сутки" "$_d"; then SEL_WATCHDOG="on"; else SEL_WATCHDOG="off"; fi; fi
fi

# Non-interactive defaults for unspecified extras: leave them unset so
# existing config.json is never rewritten on Full upgrades.
# Interactive menu always sets all of them explicitly above.
if [ "$SEL_MODE" = "lite" ] && [ "$SEL_DOH" = "" ] && [ "$NONINTERACTIVE" = "0" ]; then SEL_DOH="off"; fi

# Summary before doing anything.
p "" ""
p "================ Итоговая конфигурация ================" "================ Installation summary ================"
p "Пакет: ${SEL_PW_TAG:-локальный из архива ($HERE)}" "Package: ${SEL_PW_TAG:-local archive ($HERE)}"
p "Режим: $SEL_MODE · CPU: $PW_ARCH (fork: ${FORK_SUFFIX:-none})" "Edition: $SEL_MODE · CPU: $PW_ARCH (fork: ${FORK_SUFFIX:-none})"
case "${NO_MEOW}:${SEL_KERNEL:-auto}" in
    1:*) p "Meow: ядро не устанавливается и не заменяется (--no-meow)" "Meow: --no-meow (leave untouched)" ;;
    *:keep) p "Meow: оставить текущее ядро (если отсутствует — установить из пакета)" "Meow: keep current core (install bundled if missing)" ;;
    *:bundled) p "Meow: ядро из пакета" "Meow: bundled core from package" ;;
    *:auto) p "Meow: не переопределять (существующее сохраняется, при отсутствии ставится из пакета)" "Meow: auto (preserve existing; install bundled if missing)" ;;
    *) p "Meow: профиль ${SEL_KERNEL}, версия ${SEL_MEOW_VER:-latest}" "Meow: profile ${SEL_KERNEL}, version ${SEL_MEOW_VER:-latest}" ;;
esac
p "Реклама: ${SEL_ADBLOCK:-default} · Стат. рекламы: ${SEL_AB_STATS:-default} · DoH: ${SEL_DOH:-off} · DNS-prio: ${SEL_DNS_PRIO:-default} · Watchdog: ${SEL_WATCHDOG:-default}" \
  "Adblock: ${SEL_ADBLOCK:-default} · Ad-stats: ${SEL_AB_STATS:-default} · DoH: ${SEL_DOH:-off} · DNS-prio: ${SEL_DNS_PRIO:-default} · Watchdog: ${SEL_WATCHDOG:-default}"

if [ "$DRY_RUN" = "1" ]; then
    p "Режим --dry-run: системные файлы не изменялись. Выход." "Dry-run mode: no system changes made. Exiting."
    exit 0
fi

if [ "$NONINTERACTIVE" = "0" ]; then
    if ! ask_yn_menu "Начать установку с этими параметрами?" "y"; then
        p "Установка отменена пользователем, ничего не изменено." "Installation cancelled by user; nothing changed."
        exit 0
    fi
fi

# ---------------- Optional download of chosen PurrWall release (on flash overlay) ----------------
if [ -n "$SEL_PW_TAG" ] || [ -n "$PW_VERSION_OPT" ]; then
    _tag="${SEL_PW_TAG:-$PW_VERSION_OPT}"
    _tag=$(printf '%s' "$_tag" | tr -cd 'A-Za-z0-9._-')
    _ver_num=$(printf '%s' "$_tag" | sed 's/^v//')
    _asset_lite="purrwall-${_ver_num}-${PW_ARCH}-lite.tar.gz"
    _asset_full="purrwall-${_ver_num}-${PW_ARCH}.tar.gz"
    _chosen_asset="$_asset_full"
    [ "$SEL_MODE" = "lite" ] && _chosen_asset="$_asset_lite"
    p "Скачиваю пакет $_chosen_asset (тег $_tag) на flash роутера..." "Downloading $_chosen_asset (tag $_tag) to router flash..."
    if ! fetch_github_asset "$PW_REPO" "$_tag" "$_chosen_asset" "$DL_DIR/$_chosen_asset"; then
        if [ "$_chosen_asset" = "$_asset_lite" ]; then
            echo "Lite archive not published for $_tag/$PW_ARCH; falling back to Full bundle for $PW_ARCH." >&2
            _chosen_asset="$_asset_full"
        fi
        fetch_github_asset "$PW_REPO" "$_tag" "$_chosen_asset" "$DL_DIR/$_chosen_asset" || { echo "Cannot download PurrWall archive $_chosen_asset for tag $_tag" >&2; exit 1; }
    fi
    fetch_github_asset "$PW_REPO" "$_tag" "$_chosen_asset.sha256" "$DL_DIR/pkg.sha256" || { echo "Cannot fetch SHA256 file for $_chosen_asset" >&2; exit 1; }
    _exp_sha=$(awk '{print $1}' "$DL_DIR/pkg.sha256" | head -n 1)
    verify_hash "$DL_DIR/$_chosen_asset" "$_exp_sha"
    _rdir="$DL_DIR/remote"; mkdir -p "$_rdir"
    tar -xzf "$DL_DIR/$_chosen_asset" -C "$_rdir" || { echo "Cannot extract downloaded archive" >&2; exit 1; }
    _found_dir=""
    for _cand in "$_rdir"/*; do
        [ -f "$_cand/install.sh" ] && _found_dir="$_cand"
    done
    [ -n "$_found_dir" ] || { echo "Extracted archive does not contain install.sh" >&2; exit 1; }
    PKG_DIR="$_found_dir"
    echo "Using package payload: $PKG_DIR"
fi

# ---------------- Staged controller check and backup ----------------
cp "$PKG_DIR/rootfs/usr/bin/purrwall" "$WORK/purrwall"
chmod 755 "$WORK/purrwall"
"$WORK/purrwall" --version >/dev/null 2>&1 || { echo "staged purrwall binary cannot execute on this router" >&2; exit 1; }

mkdir -p "$BACKUP"
for path in $managed_files; do
    if [ -f "$path" ]; then
        mkdir -p "$BACKUP/files$(dirname "$path")"
        cp -p "$path" "$BACKUP/files$path"
    fi
done
HAD_CRONTAB=0
if [ -f /etc/crontabs/root ]; then
    HAD_CRONTAB=1
    cp -p /etc/crontabs/root "$BACKUP/crontabs.root"
fi
HAD_STATE_DIR=0
[ -d /etc/purrwall ] && HAD_STATE_DIR=1
HAD_STATE_CONFIG=0
if [ -f /etc/purrwall/config.json ]; then
    HAD_STATE_CONFIG=1
    cp -p /etc/purrwall/config.json "$BACKUP/config.json"
fi
[ -d /var/lib/purrwall ] && HAD_WORK_DIR=1
if pidof meow >/dev/null 2>&1; then WAS_RUNNING=1; fi
: > "$BACKUP/rc.list"
for link in /etc/rc.d/*purrwall*; do
    [ -L "$link" ] && echo "$link $(readlink "$link")" >> "$BACKUP/rc.list"
done
if [ -d /www/luci-static/resources/view/purrwall ]; then
    mkdir -p "$BACKUP/files/www/luci-static/resources/view"
    cp -R /www/luci-static/resources/view/purrwall "$BACKUP/files/www/luci-static/resources/view/"
fi
ROLLBACK=1

# ---------------- Meow kernel installation / preservation ----------------
install_bundled_meow_if_missing() {
    if [ ! -x /usr/bin/meow ] && [ -f "$PKG_DIR/meow" ]; then
        cp "$PKG_DIR/meow" /usr/bin/meow
        chmod 0755 /usr/bin/meow
        INSTALLED_MEOW=1
        echo "Installed clean Meow binary into /usr/bin/meow (0755)."
    fi
}

replace_live_meow() {
    # $1 = verified candidate path; always prove it executes on this CPU before touching live meow
    _cand="$1"
    if ! candidate_runs "$_cand"; then
        echo "Selected Meow binary does not run on this CPU — keeping existing Meow untouched and aborting." >&2
        return 1
    fi
    if [ -f /usr/bin/meow ]; then
        cp -p /usr/bin/meow "$BACKUP/meow"
        cp "$_cand" "/usr/bin/.meow.new.$$"
        chmod 0755 "/usr/bin/.meow.new.$$"
        mv -f "/usr/bin/.meow.new.$$" /usr/bin/meow
        MEOW_REPLACED=1
        echo "Replaced /usr/bin/meow atomically with selected kernel (previous copy kept for rollback)."
    else
        cp "$_cand" /usr/bin/meow
        chmod 0755 /usr/bin/meow
        INSTALLED_MEOW=1
        echo "Installed selected Meow binary into /usr/bin/meow (0755)."
    fi
}

if [ "$NO_MEOW" = "1" ]; then
    echo "--no-meow: leaving Meow core untouched."
elif [ "$SEL_KERNEL" = "bundled" ]; then
    KP_DOWNLOADED_PROFILE="bundled"
    if [ ! -f "$PKG_DIR/meow" ]; then
        echo "Bundle has no embedded meow (--no-kernel build); downloading default tiny/upstream profile instead." >&2
        _bp="tiny"; [ -z "$FORK_SUFFIX" ] && _bp="upstream"
        _cand=$(download_kernel "$_bp" "$SEL_MEOW_VER") || exit 1
        KP_DOWNLOADED_PROFILE="$_bp"
        replace_live_meow "$_cand"
    elif [ -x /usr/bin/meow ] && [ "$NONINTERACTIVE" = "1" ] && [ "$KERNEL_PROFILE" != "bundled" ]; then
        # Never overwrite an existing Meow unless explicitly requested.
        echo "Existing /usr/bin/meow kept (non-interactive default)."
    else
        replace_live_meow "$PKG_DIR/meow"
    fi
elif [ -n "$SEL_KERNEL" ] && [ "$SEL_KERNEL" != "keep" ]; then
    _cand=$(download_kernel "$SEL_KERNEL" "$SEL_MEOW_VER") || exit 1
    KP_DOWNLOADED_PROFILE="$SEL_KERNEL"
    replace_live_meow "$_cand"
else
    # Default: preserve existing /usr/bin/meow byte-for-byte. If absent, use bundled binary byte-for-byte,
    # or download tiny (Lite) / upstream if package shipped without an embedded kernel.
    if [ -x /usr/bin/meow ]; then
        echo "Existing /usr/bin/meow found; leaving it untouched (separate updates)."
    elif [ -f "$PKG_DIR/meow" ]; then
        cp "$PKG_DIR/meow" /usr/bin/meow
        chmod 0755 /usr/bin/meow
        INSTALLED_MEOW=1
        echo "Installed clean Meow binary into /usr/bin/meow (0755)."
    else
        _dk="tiny"; [ -z "$FORK_SUFFIX" ] && _dk="upstream"
        _cand=$(download_kernel "$_dk" "$SEL_MEOW_VER") || exit 1
        KP_DOWNLOADED_PROFILE="$_dk"
        replace_live_meow "$_cand"
    fi
fi

# Record which kernel profile is currently on disk (SHA-256 matched by snapshot.kernel).
record_kernel_state() {
    _kp_rec="upstream"
    case "$SEL_KERNEL" in
        tiny|meow|full|tiny-upx|upstream) _kp_rec="$SEL_KERNEL" ;;
        bundled) _kp_rec="${KP_DOWNLOADED_PROFILE}"; [ "$_kp_rec" = "bundled" ] && { [ -f "$PKG_DIR/LITE" ] && _kp_rec="tiny" || _kp_rec="upstream"; } ;;
        keep|"")
            if [ "$INSTALLED_MEOW" != "1" ] && [ "$MEOW_REPLACED" != "1" ]; then
                [ -f /etc/purrwall/state/meow-kernel.json ] && return 0
                _kp_rec="upstream"
            elif [ -n "$KP_DOWNLOADED_PROFILE" ]; then
                _kp_rec="$KP_DOWNLOADED_PROFILE"
            elif [ -f "$PKG_DIR/LITE" ]; then
                _kp_rec="tiny"
            else
                _kp_rec="upstream"
            fi ;;
    esac
    [ "$NO_MEOW" = "1" ] && [ -f /etc/purrwall/state/meow-kernel.json ] && return 0
    [ -f /usr/bin/meow ] || return 0
    mkdir -p /etc/purrwall/state
    _sha=$(sha256sum /usr/bin/meow | awk '{print $1}')
    _lbl=$(echo "$_kp_rec" | tr 'A-Z' 'a-z')
    cat > /etc/purrwall/state/meow-kernel.json.tmp.$$ <<EOF
{"profile":"$_lbl","sha256":"$_sha","source":"installer","updatedEpoch":$(date +%s 2>/dev/null || echo 0)}
EOF
    chmod 0600 /etc/purrwall/state/meow-kernel.json.tmp.$$
    mv -f /etc/purrwall/state/meow-kernel.json.tmp.$$ /etc/purrwall/state/meow-kernel.json
}

# ---------------- Kernel modules (TPROXY) and native AmneziaWG tools (unchanged policy) ----------------
modprobe nft_tproxy >/dev/null 2>&1 || true
modprobe nft_socket >/dev/null 2>&1 || true
modprobe amneziawg >/dev/null 2>&1 || true

pkg_installed() {
    _pkg="$1"
    if command -v opkg >/dev/null 2>&1 && opkg status "$_pkg" 2>/dev/null | grep -q "Status: install ok installed"; then return 0; fi
    if command -v apk >/dev/null 2>&1 && apk info -e "$_pkg" >/dev/null 2>&1; then return 0; fi
    return 1
}
kmod_present() {
    _mod="$1"; _pkg="$2"
    if [ -r /proc/modules ] && grep -q "^${_mod} " /proc/modules 2>/dev/null; then return 0; fi
    if ls /lib/modules/*/"${_mod}".ko* >/dev/null 2>&1; then return 0; fi
    pkg_installed "$_pkg"
}
awg_tools_present() {
    command -v awg >/dev/null 2>&1 && return 0
    pkg_installed amneziawg-tools
}
collect_missing_pkgs() {
    _m=""
    kmod_present nft_tproxy kmod-nft-tproxy || _m="$_m kmod-nft-tproxy"
    kmod_present nft_socket kmod-nft-socket || _m="$_m kmod-nft-socket"
    kmod_present amneziawg kmod-amneziawg || _m="$_m kmod-amneziawg"
    awg_tools_present || _m="$_m amneziawg-tools"
    echo "$_m" | sed 's/^ *//;s/  */ /g'
}

missing_pkgs=$(collect_missing_pkgs)
if [ -n "$missing_pkgs" ]; then
    PM=""
    if command -v apk >/dev/null 2>&1; then PM="apk"; elif command -v opkg >/dev/null 2>&1; then PM="opkg"; fi
    if [ -n "$PM" ]; then
        echo "Missing packages:$missing_pkgs — trying automatic install via $PM..."
        if [ "$PM" = "apk" ]; then
            apk update >/dev/null 2>&1 || echo "WARNING: 'apk update' failed; trying cached package lists." >&2
        else
            opkg update >/dev/null 2>&1 || echo "WARNING: 'opkg update' failed; trying cached package lists." >&2
        fi
        for pkg in $missing_pkgs; do
            ok=0
            if [ "$PM" = "apk" ]; then
                if apk add "$pkg" >/dev/null 2>&1; then ok=1; fi
            else
                if opkg install "$pkg" >/dev/null 2>&1; then ok=1; fi
            fi
            if [ "$ok" = "1" ]; then
                echo "Auto-installed package: $pkg"
            else
                echo "WARNING: package '$pkg' not found in $PM repositories or failed to install; continuing anyway." >&2
            fi
        done
    else
        echo "WARNING: neither apk nor opkg found on this system; cannot auto-install:$missing_pkgs. Continuing anyway." >&2
    fi

    modprobe nft_tproxy >/dev/null 2>&1 || true
    modprobe nft_socket >/dev/null 2>&1 || true
    modprobe amneziawg >/dev/null 2>&1 || true

    still_missing=$(collect_missing_pkgs)
    if [ -n "$still_missing" ]; then
        echo "WARNING: still missing after auto-install attempt:$still_missing" >&2
        echo "  - kmod-nft-tproxy and kmod-nft-socket are required for transparent TPROXY interception (install via: $PM install ... or $PM add ...)." >&2
        echo "  - kmod-amneziawg and amneziawg-tools are needed for native kernel AmneziaWG .conf tunnels (can be installed from bundled packages below). Proxying through Meow core works without them." >&2
    fi
fi

fetch_awg_file() {
    _url="$1"; _dst="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -m 25 -o "$_dst" "$_url" 2>/dev/null
    elif [ -x /usr/libexec/purrwall/curl ]; then
        /usr/libexec/purrwall/curl -fsSL -m 25 -o "$_dst" "$_url" 2>/dev/null
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 20 -O "$_dst" "$_url" 2>/dev/null
    else
        return 1
    fi
}

install_local_awg_pkgs() {
    _dir="$1"
    _kmod=$(ls "$_dir"/kmod-amneziawg*.apk "$_dir"/kmod-amneziawg*.ipk 2>/dev/null | head -n 1)
    _tools=$(ls "$_dir"/amneziawg-tools*.apk "$_dir"/amneziawg-tools*.ipk 2>/dev/null | head -n 1)
    [ -n "$_kmod" ] && [ -n "$_tools" ] || return 1
    if command -v apk >/dev/null 2>&1; then
        apk add --allow-untrusted "$_kmod" "$_tools" >/dev/null 2>&1
    elif command -v opkg >/dev/null 2>&1; then
        opkg install "$_kmod" "$_tools" >/dev/null 2>&1
    else
        return 1
    fi
}

if ! kmod_present amneziawg kmod-amneziawg || ! awg_tools_present; then
    ow_rel=$(sed -n "s/^DISTRIB_RELEASE=['\"]*\([^'\"]*\)['\"]*/\1/p" /etc/openwrt_release 2>/dev/null | head -n 1)
    ow_target=$(sed -n "s/^DISTRIB_TARGET=['\"]*\([^'\"]*\)['\"]*/\1/p" /etc/openwrt_release 2>/dev/null | head -n 1)
    ow_arch=$(sed -n "s/^DISTRIB_ARCH=['\"]*\([^'\"]*\)['\"]*/\1/p" /etc/openwrt_release 2>/dev/null | head -n 1)
    awg_done=0

    for adir in "$PKG_DIR"/vendor/awg/*/; do
        [ -d "$adir" ] && [ -f "$adir/MANIFEST" ] || continue
        m_rel=$(sed -n 's/^openwrt_release=//p' "$adir/MANIFEST" | head -n 1)
        m_target=$(sed -n 's/^target=//p' "$adir/MANIFEST" | head -n 1)
        m_arch=$(sed -n 's/^arch=//p' "$adir/MANIFEST" | head -n 1)
        if [ -n "$ow_rel" ] && [ "$m_rel" = "$ow_rel" ] && [ "$m_target" = "$ow_target" ] && [ "$m_arch" = "$ow_arch" ]; then
            if [ ! -f "$adir/SHA256SUMS" ] || ! (cd "$adir" && sha256sum -c SHA256SUMS >/dev/null 2>&1); then
                echo "WARNING: bundled AmneziaWG package checksum mismatch; skipping bundled copy." >&2
                continue
            fi
            echo "Installing bundled AmneziaWG packages for OpenWrt $m_rel ($m_target, $m_arch)..."
            if install_local_awg_pkgs "$adir"; then awg_done=1; fi
        fi
    done

    if ! kmod_present amneziawg kmod-amneziawg || ! awg_tools_present; then
        if [ "${PURRWALL_NO_AWG_DOWNLOAD:-0}" != "1" ] && [ -n "$ow_rel" ] && [ -n "$ow_target" ] && [ -n "$ow_arch" ]; then
            case "$ow_target" in */*) ;; *) ow_target="" ;; esac
        fi
        if [ "${PURRWALL_NO_AWG_DOWNLOAD:-0}" != "1" ] && [ -n "${ow_target:-}" ]; then
            ow_target_u=$(echo "$ow_target" | tr '/' '_')
            dl_dir="$WORK/awg-online"
            mkdir -p "$dl_dir"
            for gh_repo in 2Grey/awg-openwrt Slava-Shchipunov/awg-openwrt; do
                ok_dl=0
                for prefix in kmod-amneziawg amneziawg-tools; do
                    if command -v apk >/dev/null 2>&1; then ext=apk; else ext=ipk; fi
                    fname="${prefix}_v${ow_rel}_${ow_arch}_${ow_target_u}.${ext}"
                    base_url="https://github.com/${gh_repo}/releases/download/v${ow_rel}/${fname}"
                    if fetch_awg_file "$base_url" "$dl_dir/$fname"; then
                        ok_dl=$((ok_dl + 1))
                    fi
                done
                if [ "$ok_dl" = "2" ]; then
                    echo "Installing downloaded AmneziaWG packages from $gh_repo (OpenWrt $ow_rel, $ow_target)..."
                    if install_local_awg_pkgs "$dl_dir"; then awg_done=1; break; fi
                fi
                rm -f "$dl_dir"/kmod-amneziawg* "$dl_dir"/amneziawg-tools* 2>/dev/null || true
            done
        fi
    fi

    modprobe amneziawg >/dev/null 2>&1 || true
    if kmod_present amneziawg kmod-amneziawg && awg_tools_present; then
        echo "AmneziaWG kernel module and awg tools are READY (native .conf and vpn:// support enabled)."
    else
        echo "WARNING: AmneziaWG kernel module is still unavailable for OpenWrt ${ow_rel:-?} ($ow_target). TPROXY/proxy protocols work normally; for native AmneziaWG .conf install kmod-amneziawg + amneziawg-tools built for your exact OpenWrt version." >&2
    fi
fi

# ---------------- UCI normalization ----------------
if [ -f /etc/config/purrwall ]; then
    cp /etc/config/purrwall "$WORK/uci.source"
    sed -i -e "s/^config main 'main'/config service 'main'/" -e "s/option config '/option config_path '/" "$WORK/uci.source"
else
    cp "$PKG_DIR/rootfs/etc/config/purrwall" "$WORK/uci.source"
fi
if ! "$WORK/purrwall" uci-normalize "$WORK/uci.source" "$WORK/uci.rendered" >/dev/null; then
    echo "Existing UCI purrwall has unknown or unsafe fields; it was left unchanged." >&2
    exit 1
fi
if [ "$NO_MEOW" = "1" ] && [ ! -x /usr/bin/meow ]; then
    sed -i "s/option enabled '1'/option enabled '0'/" "$WORK/uci.rendered"
fi

record_kernel_state

# ---------------- Install files ----------------
mkdir -p /etc/config /usr/bin /usr/libexec/rpcd /usr/share/rpcd/acl.d /usr/share/luci/menu.d /www/luci-static/resources/view/purrwall /etc/purrwall /etc/hotplug.d/iface
cp "$WORK/purrwall" /usr/bin/purrwall
chmod 755 /usr/bin/purrwall
mkdir -p /usr/libexec/purrwall
if [ -f "$PKG_DIR/curl" ] && [ "$SEL_MODE" != "lite" ]; then
    cp "$PKG_DIR/curl" /usr/libexec/purrwall/curl
    chmod 755 /usr/libexec/purrwall/curl
elif [ "$SEL_MODE" = "lite" ]; then
    # Lite relies on the controller's built-in pure-Rust HTTP client (no ~10 MB curl binary).
    rm -f /usr/libexec/purrwall/curl
fi
for path in /etc/init.d/purrwall /etc/init.d/purrwall-doh /etc/init.d/purrwall-firewall /etc/init.d/purrwall-watchdog /usr/libexec/rpcd/purrwall /usr/libexec/purrwall-watchdog.sh /etc/hotplug.d/iface/95-purrwall; do
    cp "$PKG_DIR/rootfs$path" "$path"
    chmod 755 "$path"
done
cp "$PKG_DIR/rootfs/usr/share/rpcd/acl.d/luci-app-purrwall.json" /usr/share/rpcd/acl.d/luci-app-purrwall.json
cp "$PKG_DIR/rootfs/usr/share/luci/menu.d/luci-app-purrwall.json" /usr/share/luci/menu.d/luci-app-purrwall.json
cp "$PKG_DIR/rootfs/www/luci-static/resources/view/purrwall/main.js" /www/luci-static/resources/view/purrwall/main.js

rm -rf /www/luci-static/resources/view/purrwall/assets
mkdir -p /www/luci-static/resources/view/purrwall/assets
cp -R "$PKG_DIR/rootfs/www/luci-static/resources/view/purrwall/assets/." /www/luci-static/resources/view/purrwall/assets/
chmod 0644 /usr/share/rpcd/acl.d/luci-app-purrwall.json /usr/share/luci/menu.d/luci-app-purrwall.json /www/luci-static/resources/view/purrwall/main.js
chmod 0644 /www/luci-static/resources/view/purrwall/assets/*
chmod 0600 "$WORK/uci.rendered"
cp "$WORK/uci.rendered" /etc/config/purrwall
chmod 600 /etc/config/purrwall

if [ ! -f /etc/purrwall/config.json ]; then
    cp "$PKG_DIR/rootfs/etc/purrwall/config.json" /etc/purrwall/config.json
    chmod 0600 /etc/purrwall/config.json
fi

# ---------------- Apply optional-feature choices ----------------
feature_is_on() {
    [ -f /etc/purrwall/features.json ] && grep -Eq "\"$1\"[[:space:]]*:[[:space:]]*true" /etc/purrwall/features.json 2>/dev/null
}

write_full_features_json() {
    _kp=""; [ -n "$KERNEL_PROFILE" ] && _kp="$KERNEL_PROFILE"
    cat > /etc/purrwall/features.json.tmp.$$ <<EOF
{
  "lite": false,
  "adblockStats": true,
  "dohServer": true,
  "dnsPriorityDaemon": true,
  "watchdog": true,
  "kernelProfile": "$_kp"
}
EOF
    chmod 0600 /etc/purrwall/features.json.tmp.$$
    mv -f /etc/purrwall/features.json.tmp.$$ /etc/purrwall/features.json
    rm -f /etc/purrwall/lite
}

if [ "$NONINTERACTIVE" = "1" ] && [ "$SEL_MODE" = "full" ] && [ "$ANY_FEATURE_FLAG" != "1" ] && [ "$SEL_KERNEL" = "" -o "$SEL_KERNEL" = "keep" ]; then
    # Non-interactive Full default: never touch existing config.json bytes.
    write_full_features_json
elif [ "$SEL_MODE" = "lite" ] && [ "$ANY_FEATURE_FLAG" != "1" ] && [ -z "$SEL_ADBLOCK$SEL_AB_STATS$SEL_DOH$SEL_DNS_PRIO$SEL_WATCHDOG" ]; then
    # Lite default: VPN stays, optional extras off.
    /usr/bin/purrwall features --lite >/dev/null
else
    _preset="--full"; [ "$SEL_MODE" = "lite" ] && _preset="--lite"
    _fa=""
    [ -n "$SEL_ADBLOCK" ] && _fa="$_fa --adblock=$SEL_ADBLOCK"
    [ -n "$SEL_AB_STATS" ] && _fa="$_fa --adblock-stats=$SEL_AB_STATS"
    [ -n "$SEL_DOH" ] && _fa="$_fa --doh=$SEL_DOH"
    [ -n "$SEL_DNS_PRIO" ] && _fa="$_fa --dns-priority=$SEL_DNS_PRIO"
    [ -n "$SEL_WATCHDOG" ] && _fa="$_fa --watchdog=$SEL_WATCHDOG"
    _fk=""
    if [ -n "$SEL_KERNEL" ] && [ "$SEL_KERNEL" != "keep" ] && [ "$SEL_KERNEL" != "bundled" ]; then
        _fk="--kernel=$SEL_KERNEL"
    fi
    # Flags are restricted to fixed on/off and validated profile identifiers.
    # shellcheck disable=SC2086
    /usr/bin/purrwall features "$_preset" $_fa $_fk >/dev/null
fi

WATCHDOG_ON=0
if feature_is_on watchdog; then WATCHDOG_ON=1; fi

# ---------------- Service autostart ----------------
/etc/init.d/purrwall enable
/etc/init.d/purrwall-firewall enable
if [ "$WATCHDOG_ON" = "1" ]; then
    /etc/init.d/purrwall-watchdog enable
    /etc/init.d/purrwall-watchdog restart >/dev/null 2>&1 || /etc/init.d/purrwall-watchdog start >/dev/null 2>&1 || true
else
    /etc/init.d/purrwall-watchdog stop >/dev/null 2>&1 || true
    /etc/init.d/purrwall-watchdog disable >/dev/null 2>&1 || true
fi

add_cron_check

/etc/init.d/rpcd restart
REGISTERED=0
i=0
while [ "$i" -lt 15 ]; do
    if ubus list purrwall >/dev/null 2>&1; then
        REGISTERED=1
        break
    fi
    i=$((i + 1))
    sleep 1
done
if [ "$REGISTERED" != "1" ]; then
    echo "rpcd plugin 'purrwall' did not register" >&2
    exit 1
fi

CURRENT_ENABLED=$(sed -n "s/^.*option enabled '\([^']*\)'.*/\1/p" /etc/config/purrwall | head -n 1)
if [ "$CURRENT_ENABLED" = "1" ]; then
    STARTED_BY_INSTALL=1
    echo "Starting PurrWall (UCI enabled=1)..."
    if [ "$WAS_RUNNING" = "1" ]; then
        if ! /etc/init.d/purrwall restart; then
            echo "PurrWall service failed to restart after install" >&2
            exit 1
        fi
    else
        if ! /etc/init.d/purrwall start; then
            echo "PurrWall service failed to start after install" >&2
            exit 1
        fi
    fi
fi

/usr/bin/purrwall doh-sync >/dev/null 2>&1 || true

ROLLBACK=0
echo "PurrWall installed ($SEL_MODE, $PW_ARCH). LuCI -> Services -> PurrWall (works with opkg and apk)."
if [ "$CURRENT_ENABLED" = "1" ]; then
    echo "PurrWall is enabled at boot and running. Control API is loopback-only."
else
    echo "Existing UCI enabled=0 preserved; PurrWall service left stopped."
fi
echo "Configuration and state were preserved on upgrade."
