#!/bin/sh
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
WORK=$(mktemp -d /tmp/purrwall-install.XXXXXX)
BACKUP="$WORK/backup"
ROLLBACK=0
INSTALLED_MEOW=0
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
/usr/share/rpcd/acl.d/luci-app-purrwall.json
/usr/share/luci/menu.d/luci-app-purrwall.json
/www/luci-static/resources/view/purrwall/main.js
"
CRON_MARKER="# purrwall-update-check"

add_cron_check() {
    mkdir -p /etc/crontabs
    [ -f /etc/crontabs/root ] || : > /etc/crontabs/root
    if [ -f /etc/crontabs/root ]; then
        grep -v "$CRON_MARKER" /etc/crontabs/root > "$WORK/crontab.new" 2>/dev/null || true
        cat "$WORK/crontab.new" > /etc/crontabs/root
    fi
    echo "23 * * * * /usr/bin/purrwall update auto-check >/dev/null 2>&1 $CRON_MARKER" >> /etc/crontabs/root
    /etc/init.d/cron restart >/dev/null 2>&1 || /etc/init.d/cron reload >/dev/null 2>&1 || true
}

rollback() {
    [ "$ROLLBACK" = "1" ] || return 0
    # If we started PurrWall (or a fresh-install start touched firewall/routes), stop
    # processes and remove gateway state BEFORE restoring previous files.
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
    fi
    rm -rf /www/luci-static/resources/view/purrwall
    if [ -d "$BACKUP/files/www/luci-static/resources/view/purrwall" ]; then
        mkdir -p /www/luci-static/resources/view
        cp -R "$BACKUP/files/www/luci-static/resources/view/purrwall" /www/luci-static/resources/view/
    fi
    # Remove any rc.d symlinks we created and restore pre-install symlinks.
    for link in /etc/rc.d/*purrwall*; do
        [ -L "$link" ] && rm -f "$link"
    done
    if [ -f "$BACKUP/rc.list" ]; then
        while read -r lnk tgt; do
            [ -n "$lnk" ] && [ -n "$tgt" ] && ln -sf "$tgt" "$lnk"
        done < "$BACKUP/rc.list"
    fi
    # Restore/remove fresh-install state config, state directory and work directory.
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
    # Restore crontab, or strip our marker / remove file we created from scratch.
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
    rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

[ "$(id -u)" = "0" ] || { echo "run as root on OpenWrt" >&2; exit 1; }
[ -f /etc/openwrt_release ] || { echo "OpenWrt is required" >&2; exit 1; }
# Works on BOTH opkg (OpenWrt 23.05 / 24.10) and apk (OpenWrt 25.12+) systems.
case "$(uname -m)" in aarch64|arm64) ;; *) echo "this bundle is only for aarch64" >&2; exit 1 ;; esac
[ -f "$HERE/meow" ] || { echo "missing bundled clean meow binary ($HERE/meow)" >&2; exit 1; }

# Stage and validate the new controller before touching live files.
cp "$HERE/rootfs/usr/bin/purrwall" "$WORK/purrwall"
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

# Install clean pre-extracted Meow binary ONLY if a system /usr/bin/meow is not
# already installed. Never overwrite a package-managed or manually placed Meow.
if [ ! -x /usr/bin/meow ]; then
    cp "$HERE/meow" /usr/bin/meow
    chmod 0755 /usr/bin/meow
    INSTALLED_MEOW=1
    echo "Installed clean Meow binary into /usr/bin/meow (0755)."
else
    echo "Existing /usr/bin/meow found; leaving it untouched (separate updates)."
fi

# Kernel modules (TPROXY) and native AmneziaWG tools.
# - Missing packages are auto-installed on the router via the system package manager
#   (apk on OpenWrt 25.12+, opkg on 23.05/24.10).
# - AmneziaWG kernel module + tools are ALSO bundled under vendor/awg for supported
#   OpenWrt releases/targets (stock OpenWrt repos do not ship kmod-amneziawg), with
#   online fallback to matching release assets for other targets. Failures never abort.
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
        # Install one-by-one: an unavailable kmod-amneziawg must never block tproxy packages.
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

# Bundled / online AmneziaWG kernel module + tools for native `.conf` profiles.
fetch_awg_file() {
    _url="$1"; _dst="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -m 25 -o "$_dst" "$_url" 2>/dev/null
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

    # 1. Bundled offline packages matching exact OpenWrt release, target and CPU arch.
    for adir in "$HERE"/vendor/awg/*/; do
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

    # 2. Online release assets from community OpenWrt AWG builders matching exact release/target/arch.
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

# UCI: preserve an existing file and normalize only a strict valid subset.
# Migrate the exact old test section spelling before strict validation.
if [ -f /etc/config/purrwall ]; then
    cp /etc/config/purrwall "$WORK/uci.source"
    sed -i -e "s/^config main 'main'/config service 'main'/" -e "s/option config '/option config_path '/" "$WORK/uci.source"
else
    cp "$HERE/rootfs/etc/config/purrwall" "$WORK/uci.source"
fi
if ! "$WORK/purrwall" uci-normalize "$WORK/uci.source" "$WORK/uci.rendered" >/dev/null; then
    echo "Existing UCI purrwall has unknown or unsafe fields; it was left unchanged." >&2
    exit 1
fi

mkdir -p /etc/config /usr/bin /usr/libexec/rpcd /usr/share/rpcd/acl.d /usr/share/luci/menu.d /www/luci-static/resources/view/purrwall /etc/purrwall /etc/hotplug.d/iface
cp "$WORK/purrwall" /usr/bin/purrwall
chmod 755 /usr/bin/purrwall
mkdir -p /usr/libexec/purrwall
if [ -f "$HERE/curl" ]; then
    cp "$HERE/curl" /usr/libexec/purrwall/curl
    chmod 755 /usr/libexec/purrwall/curl
fi
for path in /etc/init.d/purrwall /etc/init.d/purrwall-doh /etc/init.d/purrwall-firewall /etc/init.d/purrwall-watchdog /usr/libexec/rpcd/purrwall /usr/libexec/purrwall-watchdog.sh /etc/hotplug.d/iface/95-purrwall; do
    cp "$HERE/rootfs$path" "$path"
    chmod 755 "$path"
done
cp "$HERE/rootfs/usr/share/rpcd/acl.d/luci-app-purrwall.json" /usr/share/rpcd/acl.d/luci-app-purrwall.json
cp "$HERE/rootfs/usr/share/luci/menu.d/luci-app-purrwall.json" /usr/share/luci/menu.d/luci-app-purrwall.json
cp "$HERE/rootfs/www/luci-static/resources/view/purrwall/main.js" /www/luci-static/resources/view/purrwall/main.js

# Static assets are installed from rootfs; clear stale files before copy.
rm -rf /www/luci-static/resources/view/purrwall/assets
mkdir -p /www/luci-static/resources/view/purrwall/assets
cp -R "$HERE/rootfs/www/luci-static/resources/view/purrwall/assets/." /www/luci-static/resources/view/purrwall/assets/
chmod 0644 /usr/share/rpcd/acl.d/luci-app-purrwall.json /usr/share/luci/menu.d/luci-app-purrwall.json /www/luci-static/resources/view/purrwall/main.js
chmod 0644 /www/luci-static/resources/view/purrwall/assets/*
chmod 0600 "$WORK/uci.rendered"
cp "$WORK/uci.rendered" /etc/config/purrwall

# Fresh install only: preserve an existing user configuration on upgrade.
if [ ! -f /etc/purrwall/config.json ]; then
    cp "$HERE/rootfs/etc/purrwall/config.json" /etc/purrwall/config.json
    chmod 0600 /etc/purrwall/config.json
fi

# Enable rc symlinks for autostart (UCI enabled defaults to 1 on fresh install).
/etc/init.d/purrwall enable
/etc/init.d/purrwall-firewall enable
/etc/init.d/purrwall-watchdog enable
/etc/init.d/purrwall-watchdog restart >/dev/null 2>&1 || /etc/init.d/purrwall-watchdog start >/dev/null 2>&1 || true

# Hourly cron tick: local check of 24h intervals; optional per-component auto-update.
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
    # BusyBox sleep on OpenWrt may be built without fractional-second support.
    sleep 1
done
if [ "$REGISTERED" != "1" ]; then
    echo "rpcd plugin 'purrwall' did not register" >&2
    exit 1
fi

# Start (or restart when already running) immediately when UCI enabled=1. Fresh
# installation defaults to enabled=1 with LAN TPROXY and network compatibility options ON.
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
echo "PurrWall installed. LuCI -> Services -> PurrWall (works with opkg and apk)."
if [ "$CURRENT_ENABLED" = "1" ]; then
    echo "PurrWall is enabled at boot and running. Control API is loopback-only."
else
    echo "Existing UCI enabled=0 preserved; PurrWall service left stopped."
fi
echo "Configuration and state were preserved on upgrade."
