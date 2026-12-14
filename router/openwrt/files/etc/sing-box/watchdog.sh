#!/bin/sh
# /etc/sing-box/watchdog.sh
# 3-Tier Priority Failover Watchdog:
# Tier 1: my-wireguard (Primary) -> Port 1081
# Tier 2: my-hysteria2 (Backup 1) -> Port 1082
# Tier 3: auto / (gcp-auto|auto) / video-auto (Backup 2, subscription)
# Анти-залипание на мёртвом pinned_node, совместим с gcp-auto и auto, без спама в syslog.

FAIL_THR=3
PASS_THR=3
WG_FAIL=0
WG_PASS=0
HY_FAIL=0
HY_PASS=0
PIN_FAIL=0
CURRENT="auto"
CLASH_API="http://127.0.0.1:9090"
INIT_DONE=0

log_msg() {
    logger -t singbox-watchdog "$*"
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"
}

check_node() {
    res=$(curl -s -m 8 "$CLASH_API/proxies/$1/delay?timeout=6000&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204" 2>/dev/null)
    echo "$res" | grep -qE '"delay":[1-9][0-9]*'
}

get_now() {
    curl -s -m 2 "$CLASH_API/proxies/$1" 2>/dev/null | sed -n 's/.*"now": *"\([^"]*\)".*/\1/p'
}

has_member() {
    curl -s -m 2 "$CLASH_API/proxies/$1" 2>/dev/null | grep -q "\"$2\""
}

put_sel() {
    curl -s -m 2 -X PUT -H "Content-Type: application/json" \
         -d "{\"name\": \"$2\"}" "$CLASH_API/proxies/$1" >/dev/null 2>&1
}

set_selectors() {
    NODE="$1"
    put_sel proxy "$NODE"
    if [ "$NODE" = "auto" ]; then
        if has_member gcp gcp-auto; then
            put_sel gcp gcp-auto
        else
            put_sel gcp auto
        fi
        if has_member video video-auto; then
            put_sel video video-auto
        else
            put_sel video auto
        fi
    else
        put_sel gcp "$NODE"
        put_sel video "$NODE"
    fi
}

log_msg "Starting Sing-Box Priority Watchdog (Tier 1: my-wireguard -> Tier 2: my-hysteria2 -> Tier 3: auto)..."

while true; do
    sleep 15

    if ! curl -sf -m 2 "$CLASH_API/proxies" >/dev/null 2>&1; then
        sleep 5
        continue
    fi

    if [ "$INIT_DONE" -eq 0 ]; then
        INIT_DONE=1
        W0=$(curl -4 -s -o /dev/null -w "%{http_code}" -m 4 --socks5 127.0.0.1:1081 "https://www.gstatic.com/generate_204" 2>/dev/null)
        if [ "$W0" = "204" ] && has_member proxy my-wireguard; then
            set_selectors "my-wireguard"
            CURRENT="my-wireguard"
            log_msg "Clash API ready, Tier 1 (my-wireguard) healthy."
        else
            H0=$(curl -4 -s -o /dev/null -w "%{http_code}" -m 4 --socks5 127.0.0.1:1082 "https://www.gstatic.com/generate_204" 2>/dev/null)
            if [ "$H0" = "204" ] && has_member proxy my-hysteria2; then
                set_selectors "my-hysteria2"
                CURRENT="my-hysteria2"
                log_msg "Clash API ready, Tier 1 down, initialized to Tier 2 (my-hysteria2)."
            else
                CURRENT="auto"
                cur_p=$(get_now proxy)
                if [ -z "$cur_p" ] || ! check_node "$cur_p"; then
                    set_selectors "auto"
                    log_msg "Clash API ready, VDS tunnels down — switched selectors to Tier 3 (auto)."
                else
                    log_msg "Clash API ready, keeping healthy free selector ($cur_p)."
                fi
            fi
        fi
    fi

    if ! ip route show table pbr_sbtun 2>/dev/null | grep -q "default dev sb0"; then
        if ip link show sb0 >/dev/null 2>&1; then
            ip route replace default dev sb0 table pbr_sbtun 2>/dev/null
            log_msg "Auto-healed missing default route in table pbr_sbtun for sb0"
        fi
    fi

    if ! ip rule show | grep -q "lookup pbr_sbtun"; then
        ip rule add fwmark 0x20000/0xff0000 pref 29999 table pbr_sbtun 2>/dev/null
        log_msg "Auto-healed missing ip rule for pbr_sbtun"
    fi

    WG_CODE="000"
    if has_member proxy my-wireguard; then
        WG_CODE=$(curl -4 -s -o /dev/null -w "%{http_code}" -m 6 --socks5 127.0.0.1:1081 "https://www.gstatic.com/generate_204" 2>/dev/null)
    fi

    if [ "$WG_CODE" = "204" ]; then
        WG_FAIL=0
        WG_PASS=$((WG_PASS + 1))
        NOW=$(get_now proxy)
        if [ "$WG_PASS" -ge "$PASS_THR" ] && { [ "$CURRENT" != "my-wireguard" ] || { [ -n "$NOW" ] && [ "$NOW" != "my-wireguard" ]; }; }; then
            log_msg "WireGuard healthy, selector drift ($CURRENT/${NOW:-?}) -> reverting to my-wireguard."
            set_selectors "my-wireguard"
            CURRENT="my-wireguard"
            WG_PASS=0
        fi
        continue
    fi

    WG_PASS=0
    WG_FAIL=$((WG_FAIL + 1))
    [ "$WG_FAIL" -eq 1 ] && has_member proxy my-wireguard && log_msg "WireGuard health check failed (code: ${WG_CODE:-none})"

    if [ "$CURRENT" = "my-wireguard" ] && [ "$WG_FAIL" -ge "$FAIL_THR" ]; then
        if has_member proxy my-hysteria2; then
            log_msg "WireGuard down ($WG_FAIL checks). Failing over to my-hysteria2."
            set_selectors "my-hysteria2"
            CURRENT="my-hysteria2"
            HY_FAIL=0
            HY_PASS=0
        else
            log_msg "WireGuard down ($WG_FAIL checks). Failing over to Tier 3 (auto)."
            set_selectors "auto"
            CURRENT="auto"
        fi
        continue
    fi

    if [ "$CURRENT" = "my-hysteria2" ]; then
        HY_CODE=$(curl -4 -s -o /dev/null -w "%{http_code}" -m 6 --socks5 127.0.0.1:1082 "https://www.gstatic.com/generate_204" 2>/dev/null)
        if [ "$HY_CODE" != "204" ]; then
            HY_FAIL=$((HY_FAIL + 1))
            if [ "$HY_FAIL" -ge "$FAIL_THR" ]; then
                log_msg "Hysteria2 failed ($HY_FAIL checks). Failing over to Tier 3 (auto)."
                set_selectors "auto"
                CURRENT="auto"
            fi
        else
            HY_FAIL=0
        fi
        continue
    fi

    # Tier 3: проверяем восстановление my-hysteria2
    if has_member proxy my-hysteria2; then
        HY_CODE=$(curl -4 -s -o /dev/null -w "%{http_code}" -m 6 --socks5 127.0.0.1:1082 "https://www.gstatic.com/generate_204" 2>/dev/null)
        if [ "$HY_CODE" = "204" ]; then
            HY_PASS=$((HY_PASS + 1))
            if [ "$HY_PASS" -ge "$PASS_THR" ]; then
                log_msg "Hysteria2 recovered. Promoting to Tier 2 (my-hysteria2)."
                set_selectors "my-hysteria2"
                CURRENT="my-hysteria2"
                HY_PASS=0
                HY_FAIL=0
                continue
            fi
        else
            HY_PASS=0
        fi
    fi

    # Анти-залипание на мёртвой свободной ноде (proxy или gcp) в Tier 3
    cur_p=$(get_now proxy)
    cur_g=$(get_now gcp)
    need_heal=0
    if [ -n "$cur_p" ] && [ "$cur_p" != "auto" ] && [ "$cur_p" != "my-wireguard" ] && [ "$cur_p" != "my-hysteria2" ]; then
        check_node "$cur_p" || need_heal=1
    fi
    if [ -n "$cur_g" ] && [ "$cur_g" != "auto" ] && [ "$cur_g" != "gcp-auto" ] && [ "$cur_g" != "my-wireguard" ] && [ "$cur_g" != "my-hysteria2" ]; then
        check_node "$cur_g" || need_heal=1
    fi
    if [ "$need_heal" -eq 1 ]; then
        PIN_FAIL=$((PIN_FAIL + 1))
        if [ "$PIN_FAIL" -ge "$FAIL_THR" ]; then
            log_msg "Free selector stalled (proxy=$cur_p gcp=$cur_g) for $PIN_FAIL checks -> switching to auto."
            set_selectors "auto"
            PIN_FAIL=0
        fi
    else
        PIN_FAIL=0
    fi
done
