#!/bin/sh
set -eu
export PURRWALL_NO_AWG_DOWNLOAD=1

# Package lifecycle simulation on Alpine + real Linux nftables.
# This is NOT a real OpenWrt procd/rpcd/apk environment; OS boundaries are stubbed,
# while install.sh, uninstall.sh, the init scripts, rpcd plugin, strict UCI parser,
# controller binary and nftables gateway cleanup are real.

mkdir -p /usr/local/bin /etc/init.d /etc/rc.d /var/log
echo 'DISTRIB_ID="OpenWrt"' > /etc/openwrt_release

cat > /usr/local/bin/uname <<'EOF'
#!/bin/sh
if [ "${1:-}" = "-m" ]; then echo aarch64; else exec /bin/uname "$@"; fi
EOF
chmod 755 /usr/local/bin/uname

mkdir -p /tmp/fake-pkg-installed /tmp/fake-pkg-unavailable
cat > /usr/local/bin/apk <<'EOF'
#!/bin/sh
echo "apk $*" >> /tmp/apk.log
case "${1:-}" in
    update) exit 0 ;;
    info)
        pkg="${3:-}"
        [ -n "$pkg" ] && [ -f "/tmp/fake-pkg-installed/$pkg" ] && exit 0
        exit 1
        ;;
    add)
        shift
        for pkg in "$@"; do
            case "$pkg" in -*) continue ;; esac
            if [ -f "/tmp/fake-pkg-unavailable/$pkg" ]; then
                echo "ERROR: unable to select packages: $pkg (no such package)" >&2
                exit 1
            fi
            mkdir -p /tmp/fake-pkg-installed
            : > "/tmp/fake-pkg-installed/$pkg"
        done
        exit 0
        ;;
esac
exit 0
EOF
chmod 755 /usr/local/bin/apk

cat > /usr/local/bin/ubus <<'EOF'
#!/bin/sh
[ ! -f /tmp/fail-ubus ] || exit 1
if [ "${1:-}" = "list" ]; then
    if [ -x /usr/libexec/rpcd/purrwall ] && /usr/libexec/rpcd/purrwall list 2>/dev/null | python3 -c 'import sys,json; d=json.load(sys.stdin); assert "snapshot" in d and "apply" in d' 2>/dev/null; then
        echo "purrwall"
        exit 0
    fi
    exit 1
fi
if [ "${1:-}" = "call" ] && [ "${2:-}" = "service" ]; then
    echo '{"purrwall":{"instances":{}}}'
    exit 0
fi
echo '{}'
EOF
chmod 755 /usr/local/bin/ubus
ln -sf /usr/local/bin/ubus /sbin/ubus

cat > /etc/init.d/rpcd <<'EOF'
#!/bin/sh
if [ "${1:-}" = "restart" ]; then
    date +%s%N > /tmp/rpcd.restarted
fi
exit 0
EOF
chmod 755 /etc/init.d/rpcd

# Minimal rc.common shim: supports both procd scripts (start_service/stop_service)
# and plain scripts defining start/stop (purrwall-firewall).
cat > /etc/rc.common <<'EOF'
#!/bin/sh
config_load() { :; }
config_get() {
    _var="$1"; _sec="$2"; _opt="$3"; _def="${4:-}"
    _val=$(awk -v s="$_sec" -v o="$_opt" '
        { gsub(/\047/,"",$3) }
        $1=="config" { insec = ($3==s) }
        insec && $1=="option" && $2==o { print $3; exit }
    ' /etc/config/purrwall 2>/dev/null || true)
    eval "$_var=\"${_val:-$_def}\""
}
config_get_bool() {
    _cb_target="$1"
    config_get "$_cb_target" "$2" "$3" "${4:-0}"
    _cb_v=$(eval "printf '%s' \"\${$_cb_target:-}\"")
    case "$_cb_v" in 1|true|yes|on) eval "$_cb_target=1" ;; *) eval "$_cb_target=0" ;; esac
}
procd_open_instance() { :; }
procd_set_param() { :; }
procd_close_instance() { :; }
procd_add_reload_trigger() { :; }
start() { if command -v start_service >/dev/null 2>&1; then start_service; fi; }
stop() { if command -v stop_service >/dev/null 2>&1; then stop_service; fi; }
restart() { stop; start; }
enable() {
    _n=$(basename "$1" .sh)
    _p=$(grep -E '^START=' "$1" | head -n1 | cut -d= -f2)
    mkdir -p /etc/rc.d
    ln -sf "$1" "/etc/rc.d/S${_p:-99}$_n"
}
disable() {
    _n=$(basename "$1" .sh)
    rm -f /etc/rc.d/S*$_n /etc/rc.d/K*$_n
}
SCRIPT="$1"
ACTION="${2:-}"
. "$SCRIPT"
case "$ACTION" in
    start|stop|restart|enable|disable) "$ACTION" "$SCRIPT" ;;
    *) echo "unsupported init action: $ACTION" >&2; exit 1 ;;
esac
EOF
chmod 755 /etc/rc.common

# Real controller + real Linux Meow (x86_64) so strict UCI and real -t work.
mkdir -p /usr/bin
cp /input/target/x86_64-unknown-linux-musl/release/purrwall /usr/local/bin/purrwall-x86_64
cp /input/target/meow/linux/meow-v0.33.3-x86_64-unknown-linux-musl/meow /usr/bin/meow
chmod 755 /usr/local/bin/purrwall-x86_64 /usr/bin/meow
cp /input/target/meow/linux/meow-v0.33.3-x86_64-unknown-linux-musl/meow /tmp/meow-orig-bin
chmod 755 /tmp/meow-orig-bin

# Stage bundle from the built artifact and substitute ONLY the executable arch.
cp -R /input/dist/purrwall-0.1.0-aarch64-rc1 /tmp/pkg
rm -f /tmp/pkg/meow.apk
cp /usr/local/bin/purrwall-x86_64 /tmp/pkg/rootfs/usr/bin/purrwall
# Substitute bundled clean meow with x86_64 test binary so it can run in this container.
cp /tmp/meow-orig-bin /tmp/pkg/meow
chmod 755 /tmp/pkg/meow
(cd /tmp/pkg && find rootfs -type f | sort | xargs sha256sum > MANIFEST.sha256 && sha256sum meow >> MANIFEST.sha256)
chmod 755 /tmp/pkg/install.sh /tmp/pkg/uninstall.sh /tmp/pkg/rootfs/etc/init.d/* /tmp/pkg/rootfs/etc/hotplug.d/iface/95-purrwall

export PATH="/usr/local/bin:$PATH"
ip link set lo up
python3 /input/tests/package-lifecycle/test_lifecycle.py
