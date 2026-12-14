#!/bin/sh
# Priority failover: my-wireguard (Tier 1) -> my-hysteria2 (Tier 2) -> pinned/auto (Tier 3)
# Анти-залипание на мёртвом pinned_node, гистерезис 3 проверки (45 с), без спама в syslog.

PATH=/opt/bin:/opt/sbin:/opt/usr/bin:/sbin:/bin:/usr/sbin:/usr/bin
API="http://127.0.0.1:9090"
PIN_FILE="/opt/etc/sing-box/pinned_node"
FAIL_THR=3
PASS_THR=3
WG_FAIL=0
WG_PASS=0
HY_FAIL=0
HY_PASS=0
PIN_FAIL=0
DEAD_PIN=""
LAST_PIN=""
CURRENT=""

check_node() {
    node="$1"
    res=$(/opt/bin/curl -s -m 8 "$API/proxies/$node/delay?timeout=6000&url=https://www.gstatic.com/generate_204" 2>/dev/null)
    echo "$res" | grep -qE '"delay":[1-9][0-9]*'
}

get_current() {
    /opt/bin/curl -s -m 3 "$API/proxies/proxy" 2>/dev/null | /opt/bin/jq -r '.now // empty'
}

put_proxy() {
    target="$1"
    cur=$(get_current)
    if [ -n "$target" ] && [ "$cur" != "$target" ]; then
        logger -t singbox-watchdog "Switching proxy from '$cur' to '$target'"
        /opt/bin/curl -s -m 3 -X PUT -H "Content-Type: application/json" -d "{\"name\": \"$target\"}" "$API/proxies/proxy" >/dev/null 2>&1
    fi
    CURRENT="$target"
}

read_pin() {
    [ -s "$PIN_FILE" ] && tr -d '\r\n ' < "$PIN_FILE" 2>/dev/null || true
}

set_tier3() {
    target="auto"
    pin=$(read_pin)
    if [ -n "$pin" ] && [ "$pin" != "auto" ] && [ "$pin" != "$DEAD_PIN" ] && check_node "$pin"; then
        target="$pin"
    fi
    PIN_FAIL=0
    put_proxy "$target"
}

while ! /opt/bin/curl -sf -m 2 "$API/proxies" >/dev/null 2>&1; do
    sleep 3
done

LAST_PIN=$(read_pin)
if check_node "my-wireguard"; then
    put_proxy "my-wireguard"
elif check_node "my-hysteria2"; then
    put_proxy "my-hysteria2"
else
    set_tier3
fi
logger -t singbox-watchdog "Started (current=$CURRENT)"

while true; do
    sleep 15

    if ! /opt/bin/curl -sf -m 2 "$API/proxies" >/dev/null 2>&1; then
        continue
    fi

    # При смене PIN_FILE (после обновления конфига) снимаем бан с прежнего DEAD_PIN
    new_pin=$(read_pin)
    if [ "$new_pin" != "$LAST_PIN" ]; then
        LAST_PIN="$new_pin"
        DEAD_PIN=""
        PIN_FAIL=0
    fi

    if check_node "my-wireguard"; then
        WG_FAIL=0
        WG_PASS=$((WG_PASS + 1))
        if [ "$WG_PASS" -ge "$PASS_THR" ]; then
            put_proxy "my-wireguard"
            WG_PASS=0
        fi
        continue
    fi

    WG_PASS=0
    WG_FAIL=$((WG_FAIL + 1))
    [ "$WG_FAIL" -eq 1 ] && logger -t singbox-watchdog "WireGuard check failed"

    if [ "$CURRENT" = "my-wireguard" ] && [ "$WG_FAIL" -ge "$FAIL_THR" ]; then
        if check_node "my-hysteria2"; then
            put_proxy "my-hysteria2"
            HY_FAIL=0
            HY_PASS=0
        else
            logger -t singbox-watchdog "WG & Hysteria2 down ($WG_FAIL checks), falling back to Tier 3"
            set_tier3
            HY_PASS=0
        fi
        continue
    fi

    if [ "$CURRENT" = "my-hysteria2" ]; then
        if check_node "my-hysteria2"; then
            HY_FAIL=0
        else
            HY_FAIL=$((HY_FAIL + 1))
            if [ "$HY_FAIL" -ge "$FAIL_THR" ]; then
                logger -t singbox-watchdog "Hysteria2 failed $HY_FAIL checks, falling back to Tier 3"
                set_tier3
                HY_PASS=0
            fi
        fi
        continue
    fi

    # Tier 3: пробуем восстановиться на my-hysteria2 (гистерезис PASS_THR)
    if check_node "my-hysteria2"; then
        HY_PASS=$((HY_PASS + 1))
        if [ "$HY_PASS" -ge "$PASS_THR" ]; then
            put_proxy "my-hysteria2"
            HY_PASS=0
            HY_FAIL=0
            continue
        fi
    else
        HY_PASS=0
    fi

    # Анти-залипание на мёртвой свободной ноде (pinned_node) в Tier 3
    cur=$(get_current)
    if [ -n "$cur" ] && [ "$cur" != "my-wireguard" ] && [ "$cur" != "my-hysteria2" ] && [ "$cur" != "auto" ]; then
        if check_node "$cur"; then
            PIN_FAIL=0
        else
            PIN_FAIL=$((PIN_FAIL + 1))
            if [ "$PIN_FAIL" -ge "$FAIL_THR" ]; then
                logger -t singbox-watchdog "Pinned node '$cur' failed $PIN_FAIL checks, failing over to auto"
                DEAD_PIN="$cur"
                PIN_FAIL=0
                put_proxy "auto"
            fi
        fi
    else
        PIN_FAIL=0
    fi
done
