#!/bin/sh
# PurrWall auto-reconnect watchdog.
# Checks internet every 15 seconds when enabled (UCI purrwall.main.auto_reconnect = 1).
# Restarts PurrWall service only after 2 consecutive failed checks (30s outage) to avoid flapping.

fail_count=0
sleep 15

while true; do
    enabled=$(uci -q get purrwall.main.auto_reconnect 2>/dev/null || echo 1)
    if [ "$enabled" != "1" ]; then
        fail_count=0
        sleep 15
        continue
    fi

    ok=1
    uci_enabled=$(uci -q get purrwall.main.enabled 2>/dev/null || echo 1)
    if [ "$uci_enabled" = "1" ] && ! pidof meow >/dev/null 2>&1; then
        ok=0
    fi
    if ! ping -c 1 -W 2 1.1.1.1 >/dev/null 2>&1; then
        ok=0
    fi

    if [ "$ok" -eq 1 ]; then
        fail_count=0
    else
        fail_count=$((fail_count + 1))
        logger -t purrwall-watchdog "internet check failed ($fail_count/2)"
        if [ "$fail_count" -ge 2 ]; then
            logger -t purrwall-watchdog "auto-reconnect: restarting PurrWall service"
            PURRWALL_APPLY=1 /etc/init.d/purrwall restart >/dev/null 2>&1 || /etc/init.d/purrwall start >/dev/null 2>&1 || true
            fail_count=0
            sleep 45
            continue
        fi
    fi
    sleep 15
done
