#!/bin/sh
set -eu

PURGE=0
case "${1:-}" in
    "") ;;
    --purge) PURGE=1 ;;
    *) echo "usage: uninstall.sh [--purge]" >&2; exit 2 ;;
esac
[ "$(id -u)" = "0" ] || { echo "run as root" >&2; exit 1; }

# Stop Meow first. stop intentionally leaves a fail-closed kill-switch guard,
# so explicitly disable the gateway (table, policy routes, sysctls) BEFORE
# removing /usr/bin/purrwall. Uninstall must never strand a forward drop.
if [ -x /etc/init.d/purrwall-watchdog ]; then
    /etc/init.d/purrwall-watchdog stop >/dev/null 2>&1 || true
    /etc/init.d/purrwall-watchdog disable >/dev/null 2>&1 || true
fi
if [ -x /etc/init.d/purrwall ]; then
    /etc/init.d/purrwall stop >/dev/null 2>&1 || true
fi
if [ -x /usr/bin/purrwall ]; then
    /usr/bin/purrwall gateway disable
    /usr/bin/purrwall awg down >/dev/null 2>&1 || true
fi
if [ -x /etc/init.d/purrwall ]; then
    /etc/init.d/purrwall disable >/dev/null 2>&1 || true
fi
if [ -x /etc/init.d/purrwall-firewall ]; then
    /etc/init.d/purrwall-firewall     /etc/init.d/purrwall-watchdog     /usr/libexec/purrwall-watchdog.sh disable >/dev/null 2>&1 || true
fi

# Remove scheduled background update checks.
if [ -f /etc/crontabs/root ] && grep -q "purrwall-update-check" /etc/crontabs/root 2>/dev/null; then
    TMP_CRON=$(mktemp /tmp/purrwall-cron.XXXXXX)
    grep -v "purrwall-update-check" /etc/crontabs/root > "$TMP_CRON" 2>/dev/null || true
    cat "$TMP_CRON" > /etc/crontabs/root
    rm -f "$TMP_CRON"
    /etc/init.d/cron restart >/dev/null 2>&1 || /etc/init.d/cron reload >/dev/null 2>&1 || true
fi

rm -f \
    /usr/libexec/purrwall/curl \
    /usr/bin/purrwall \
    /etc/init.d/purrwall \
    /etc/init.d/purrwall-firewall \
    /etc/hotplug.d/iface/95-purrwall \
    /usr/libexec/rpcd/purrwall \
    /usr/share/rpcd/acl.d/luci-app-purrwall.json \
    /usr/share/luci/menu.d/luci-app-purrwall.json
rm -rf /www/luci-static/resources/view/purrwall /tmp/purrwall-hotplug.lock

if [ "$PURGE" = "1" ]; then
    rm -f /etc/config/purrwall /etc/config/purrwall-apk-new /etc/config/purrwall-opkg-new
    rm -rf /etc/purrwall /var/lib/purrwall
    # Remove directly installed Meow binary and its automatic-update backups.
    # (For Meow managed by opkg/apk package database, remove via that package manager
    # if you want it gone too; PurrWall never breaks package-managed databases.)
    rm -f /usr/bin/meow /usr/bin/meow.bak /usr/bin/.meow.new.* 2>/dev/null || true
fi

if [ -x /etc/init.d/rpcd ]; then /etc/init.d/rpcd restart; fi
if [ "$PURGE" = "1" ]; then
    echo "PurrWall, /usr/bin/meow, its backups and configuration/state removed."
else
    echo "PurrWall removed. Configuration, state and /usr/bin/meow remain."
    echo "Run uninstall.sh --purge to also remove /etc/purrwall, state and /usr/bin/meow."
fi
