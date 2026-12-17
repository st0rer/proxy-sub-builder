#!/bin/sh
# /etc/sing-box/watchdog.sh
# 3-Tier Priority Failover Watchdog:
# Tier 1: my-wireguard (Primary, MTU 1324) -> Port 1081
# Tier 2: storervpn-xhttp (Backup 1, Salamander) -> Port 1082
# Tier 3: auto / gcp-auto / video-auto (Backup 2, subscription)

WG_FAIL=0
WG_PASS=0
HY_FAIL=0
HY_PASS=0
CURRENT="my-wireguard"
CLASH_API="http://127.0.0.1:9090"
INIT_DONE=0
# Пин-нода: /etc/sing-box/pinned_node пишет update_from_github.sh после замера.
# Свои узлы (VDS 77.105.142.188) у МТС бывают недоступны, поэтому старт идёт
# не в my-wireguard, а в пин/urltest, иначе первые ~40 c трафик в мёртвый туннель.
PIN_FILE="/etc/sing-box/pinned_node"
USE_PIN=1
PIN_FAIL=0
PIN_PASS=0
PIN_TICK=0
GCP_TICK=0
LAST_PIN=""

log_msg() {
    logger -t singbox-watchdog "$*"
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"
}

# member_of <селектор> <тег> — входит ли тег в группу (точная проверка, не grep по подстроке)
member_of() {
    BODY=$(curl -s -m 3 "$CLASH_API/proxies/$1" 2>/dev/null)
    [ -z "$BODY" ] && return 1
    printf '%s' "$BODY" | python3 -c '
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit(1)
sys.exit(0 if sys.argv[1] in (d.get("all") or []) else 1)
' "$2" 2>/dev/null
}

# pick_live_member <селектор> — первый член группы с живым delay (свои узлы и *-auto пропускаем)
pick_live_member() {
    MEMBERS=$(curl -s -m 3 "$CLASH_API/proxies/$1" 2>/dev/null | python3 -c '
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit(0)
for m in (d.get("all") or []):
    if m.startswith("my-") or m.endswith("-auto") or m in ("auto","DIRECT","REJECT"): continue
    print(m)
' 2>/dev/null)
    for t in $MEMBERS; do
        D=$(curl -s -m 6 "$CLASH_API/proxies/$t/delay?url=https://www.gstatic.com/generate_204&timeout=4000" 2>/dev/null | grep -o '"delay":[0-9]*' | cut -d: -f2)
        case "$D" in ''|*[!0-9]*) continue;; esac
        [ "$D" -gt 0 ] 2>/dev/null && pin_throughput_ok "$t" && { echo "$t"; return 0; }
    done
    return 1
}

# pin_throughput_ok <тег> — пинг 204 проходит и у мёртвой по трафику ноды
# (vles-6: 391 мс и 2 КБ/с). Качаем 300 КБ: >6 с = ~50 КБ/с, нода не годится.
pin_throughput_ok() {
    local t="$1" d
    d=$(curl -s -m 14 "$CLASH_API/proxies/$t/delay?url=https%3A%2F%2Fspeed.cloudflare.com%2F__down%3Fbytes%3D300000&timeout=12000" 2>/dev/null | sed -n 's/.*"delay":\([0-9]*\).*/\1/p')
    case "$d" in ''|*[!0-9]*) return 1;; esac
    [ "$d" -gt 0 ] && [ "$d" -lt 6000 ]
}

# --- страна выхода для gcp: вердикт даёт сам Google -------------------------
# Гонконг проходит и пинг, и gemini=200, но Cloud Code отвечает
# «User location is not supported for the API use»; www.google.com при этом
# отдаёт Location на местный домен (google.com.hk / .ru / .cn / .ir / .kp).
google_loc() {
    curl -s -o /dev/null -D - -m 8 --socks5-hostname 127.0.0.1:1080 \
        https://www.google.com/ 2>/dev/null | tr -d '\r' \
        | grep -i '^location:' | grep -oE 'google\.[a-z.]+' | head -1
}

bad_cc() {
    case "$1" in *.hk|*.ru|*.cn|*.ir|*.kp) return 0;; esac
    return 1
}

# Вердикт Google о стране egress: policies.google.com/terms -> "Country version: X".
# Точнее google_loc: hyst-12 (ip-api DE) Google видел как Iran -> «страна не поддерживается».
gcountry() {
    curl -s -m 10 --socks5-hostname 127.0.0.1:1080 \
        -A 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36' \
        'https://policies.google.com/terms?hl=en' 2>/dev/null \
        | tr '\n' ' ' | sed -n 's/.*Country version[^>]*>\([^<]*\)<.*/\1/p' \
        | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | head -1
}

bad_gcountry() {
    case "$(printf '%s' "$1" | tr 'A-Z' 'a-z')" in
        "russia"|"belarus"|"iran"|"north korea"|"china"|"hong kong"|"macau"|"cuba"|"syria"|"yemen"|"turkmenistan"|"myanmar"|"burma"|"sudan"|"south sudan"|"venezuela"|"afghanistan"|"libya"|"nicaragua") return 0 ;;
    esac
    return 1
}

gcp_now() {
    curl -s -m 3 "$CLASH_API/proxies/gcp" 2>/dev/null | sed -n 's/.*"now": *"\([^"]*\)".*/\1/p'
}

# Ставим ноду в gcp на время замера, читаем вердикт Google, возвращаем прежнюю.
# Печатает домен (пусто = страна годится), код возврата 1 = страна не годится.
gcp_country_ok() {
    _t="$1"; _prev=$(gcp_now)
    curl -s -m 2 -X PUT -H "Content-Type: application/json" -d "{\"name\": \"$_t\"}" "$CLASH_API/proxies/gcp" >/dev/null 2>&1
    sleep 1
    _gc=$(gcountry)
    _loc=""
    [ -z "$_gc" ] && _loc=$(google_loc)
    if [ -n "$_prev" ] && [ "$_prev" != "$_t" ]; then
        curl -s -m 2 -X PUT -H "Content-Type: application/json" -d "{\"name\": \"$_prev\"}" "$CLASH_API/proxies/gcp" >/dev/null 2>&1
    fi
    if [ -n "$_gc" ]; then
        echo "$_gc"
        bad_gcountry "$_gc" && return 1
        return 0
    fi
    echo "$_loc"
    [ -z "$_loc" ] && return 0
    bad_cc "$_loc" && return 1
    return 0
}

pick_gcp_member() {
    _mem=$(curl -s -m 3 "$CLASH_API/proxies/gcp" 2>/dev/null | python3 -c '
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit(0)
for m in (d.get("all") or []):
    if m.startswith("my-") or m in ("auto","gcp-auto","DIRECT","REJECT"): continue
    print(m)
' 2>/dev/null)
    for _m in $_mem; do
        _d=$(curl -s -m 6 "$CLASH_API/proxies/$_m/delay?url=https://www.gstatic.com/generate_204&timeout=4000" 2>/dev/null | grep -o '"delay":[0-9]*' | cut -d: -f2)
        case "$_d" in ''|*[!0-9]*) continue;; esac
        [ "$_d" -gt 0 ] 2>/dev/null || continue
        pin_throughput_ok "$_m" || continue
        _geo=$(gcp_country_ok "$_m" 2>/dev/null) || continue
        # пустой вердикт = Google/страница не ответили (нода глючная) — не берём
        [ -n "$_geo" ] || continue
        echo "$_m"; return 0
    done
    return 1
}

set_selectors() {
    NODE="$1"
    GCP_NODE="$NODE"
    if [ "$NODE" = "auto" ]; then
        P=$(cat "$PIN_FILE" 2>/dev/null)
        # "auto" или пусто в файле пина = urltest-группы (автовыбор живой ноды)
        if [ -z "$P" ] || [ "$P" = "auto" ]; then
            USE_PIN=0
        elif [ "$USE_PIN" = "1" ]; then
            NODE="$P"
            GCP_NODE="$P"
        fi
    fi
    if [ "$NODE" = "my-wireguard" ] || [ "$NODE" = "storervpn-xhttp" ]; then
        # Свой VDS — первый приоритет для всего, включая gcp (Gemini/Antigravity):
        # 16.12.2026 проверено, Google AI его принимает (страна NL), и он быстрый.
        if member_of gcp "$NODE"; then
            GCP_NODE="$NODE"
        else
            P=$(cat "$PIN_FILE" 2>/dev/null)
            if [ -n "$P" ] && [ "$USE_PIN" = "1" ] && member_of gcp "$P"; then
                GCP_NODE="$P"
            elif member_of gcp gcp-auto; then GCP_NODE="gcp-auto"
            elif member_of gcp auto; then GCP_NODE="auto"
            else GCP_NODE=$(pick_live_member gcp); fi
            [ -z "$GCP_NODE" ] && GCP_NODE="$NODE"
        fi
        log_msg "own $NODE for proxy+gcp/video (gcp -> $GCP_NODE)"
    fi
    curl -s -m 2 -X PUT -H "Content-Type: application/json" \
         -d "{\"name\": \"$NODE\"}" "$CLASH_API/proxies/proxy" >/dev/null 2>&1
    if [ "$NODE" = "auto" ]; then
        # С 16.12 auto (urltest) в конфигах от N100 = free_sorted, т.е. только
        # gemini-ok + gcountry-годные ноды. Поэтому gcp=auto безопасен и
        # самоизлечивается; если auto в gcp нет (старый конфиг) — pick_gcp_member.
        # gcp: пул auto теперь только стабильные протоколы с проверенной страной (hysteria2 исключён),
        # поэтому безопаснее держать gcp=auto — urltest сам уходит с медленных/упавших нод.
        if member_of gcp auto; then GN="auto"; else GN=$(pick_gcp_member 2>/dev/null) || GN=""; fi
        if [ -n "$GN" ]; then
            log_msg "Tier3: gcp -> $GN (gemini-ok)"
        elif member_of gcp gcp-auto; then
            GN="gcp-auto"
        elif member_of gcp auto; then
            GN="auto"
        else
            GN=$(pick_live_member gcp)
            [ -z "$GN" ] && GN="vles-0"
            log_msg "gemini-ok членов нет — беру живой член gcp: $GN"
        fi
        curl -s -m 2 -X PUT -H "Content-Type: application/json" \
             -d "{\"name\": \"$GN\"}" "$CLASH_API/proxies/gcp" >/dev/null 2>&1
        if member_of video video-auto; then
            VN="video-auto"
        else
            VN="$NODE"
        fi
        curl -s -m 2 -X PUT -H "Content-Type: application/json" \
             -d "{\"name\": \"$VN\"}" "$CLASH_API/proxies/video" >/dev/null 2>&1
        curl -s -m 2 -X PUT -H "Content-Type: application/json" \
             -d "{\"name\": \"$VN\"}" "$CLASH_API/proxies/media" >/dev/null 2>&1
    else
        curl -s -m 2 -X PUT -H "Content-Type: application/json" \
             -d "{\"name\": \"$GCP_NODE\"}" "$CLASH_API/proxies/gcp" >/dev/null 2>&1
        curl -s -m 2 -X PUT -H "Content-Type: application/json" \
             -d "{\"name\": \"$NODE\"}" "$CLASH_API/proxies/video" >/dev/null 2>&1
        curl -s -m 2 -X PUT -H "Content-Type: application/json" \
             -d "{\"name\": \"$NODE\"}" "$CLASH_API/proxies/media" >/dev/null 2>&1
    fi
}

log_msg "Starting Sing-Box Priority Watchdog (Tier 1: my-wireguard -> Tier 2: storervpn-xhttp -> Tier 3: auto/gcp-auto)..."

while true; do
    sleep 10

    # Ensure Clash API is listening
    if ! curl -sf -m 2 "$CLASH_API/proxies" >/dev/null 2>&1; then
        sleep 5
        continue
    fi

    # Boot sync: ensure selectors are set once API is ready
    if [ "$INIT_DONE" -eq 0 ]; then
        LAST_PIN=$(cat "$PIN_FILE" 2>/dev/null)
        # Если пин-нода мертва — не сажаем старт на неё: сразу urltest-режим.
        if [ -n "$LAST_PIN" ] && [ "$LAST_PIN" != "auto" ]; then
            _dp0=$(curl -s -m 8 "$CLASH_API/proxies/$LAST_PIN/delay?url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=6000" 2>/dev/null | sed -n 's/.*"delay":\([0-9]*\).*/\1/p')
            if [ -z "$_dp0" ] || [ "$_dp0" -le 0 ] || ! pin_throughput_ok "$LAST_PIN"; then
                USE_PIN=0
                log_msg "init: пин $LAST_PIN не годится (delay=${_dp0:-none}/полоса) -> старт в urltest (USE_PIN=0)"
            fi
        fi
        set_selectors "auto"
        CURRENT="auto"
        INIT_DONE=1
        log_msg "Clash API ready, initialized selectors to ${LAST_PIN:-auto} (pin/urltest)."
    fi

    # Auto-heal table pbr_sbtun default route if missing
    if ! ip route show table pbr_sbtun 2>/dev/null | grep -q "default dev sb0"; then
        if ip link show sb0 >/dev/null 2>&1; then
            ip route replace default dev sb0 table pbr_sbtun 2>/dev/null
            log_msg "Auto-healed missing default route in table pbr_sbtun for sb0"
        fi
    fi

    # Check WireGuard via dedicated port 1081 (force IPv4 with -4, 6s timeout)
    WG_CODE=$(curl -4 -s -o /dev/null -w "%{http_code}" -m 6 --socks5 127.0.0.1:1081 "https://www.gstatic.com/generate_204" 2>/dev/null)

    if [ "$WG_CODE" = "204" ]; then
        WG_FAIL=0
        WG_PASS=$((WG_PASS + 1))
        # дрейф: селектор мог уехать на free-ноду (refresh, ручной PUT, рестарт).
        # Свой туннель жив — возвращаем, даже если CURRENT уже говорит my-wireguard.
        NOW=$(curl -s -m 2 "$CLASH_API/proxies/proxy" 2>/dev/null | sed -n 's/.*"now": *"\([^"]*\)".*/\1/p')
        if [ "$WG_PASS" -ge 3 ] && { [ "$CURRENT" != "my-wireguard" ] || { [ -n "$NOW" ] && [ "$NOW" != "my-wireguard" ]; }; }; then
            log_msg "WireGuard healthy, selector drift ($CURRENT/${NOW:-?}) -> reverting to my-wireguard."
            set_selectors "my-wireguard"
            CURRENT="my-wireguard"
            WG_PASS=0
        fi
    else
        WG_PASS=0
        WG_FAIL=$((WG_FAIL + 1))
        log_msg "WireGuard health check failed (code: ${WG_CODE:-none}, consecutive: $WG_FAIL)"

        if [ "$CURRENT" = "my-wireguard" ] && [ "$WG_FAIL" -ge 1 ]; then
            # Сразу проверяем hysteria2: если и она мертва, нет смысла сидеть на ней
            # два тика — на флапающем VDS это давало окна по 2 минуты без трафика.
            _hy=$(curl -4 -s -o /dev/null -w "%{http_code}" -m 6 --socks5 127.0.0.1:1082 \
                  "https://www.gstatic.com/generate_204" 2>/dev/null)
            if [ "$_hy" = "204" ]; then
                log_msg "WireGuard down, storervpn-xhttp alive -> failing over to storervpn-xhttp."
                set_selectors "storervpn-xhttp"
                CURRENT="storervpn-xhttp"
            else
                log_msg "WireGuard down and storervpn-xhttp dead -> Tier 3: urltest."
                set_selectors "auto"
                CURRENT="auto"
            fi
            HY_FAIL=0
            HY_PASS=0
        elif [ "$CURRENT" = "storervpn-xhttp" ]; then
            HY_CODE=$(curl -4 -s -o /dev/null -w "%{http_code}" -m 6 --socks5 127.0.0.1:1082 "https://www.gstatic.com/generate_204" 2>/dev/null)
            if [ "$HY_CODE" != "204" ]; then
                HY_FAIL=$((HY_FAIL + 1))
                if [ "$HY_FAIL" -ge 1 ]; then
                    log_msg "Hysteria2 also failed (2 checks). Failing over to Tier 3: auto/gcp-auto."
                    set_selectors "auto"
                    CURRENT="auto"
                fi
            else
                HY_FAIL=0
            fi
        elif [ "$CURRENT" = "auto" ]; then
            HY_CODE=$(curl -4 -s -o /dev/null -w "%{http_code}" -m 6 --socks5 127.0.0.1:1082 "https://www.gstatic.com/generate_204" 2>/dev/null)
            if [ "$HY_CODE" = "204" ]; then
                HY_PASS=$((HY_PASS + 1))
                if [ "$HY_PASS" -ge 6 ]; then
                    log_msg "Hysteria2 recovered while in Tier 3. Promoting to Tier 2: storervpn-xhttp."
                    set_selectors "storervpn-xhttp"
                    CURRENT="storervpn-xhttp"
                    HY_PASS=0
                    HY_FAIL=0
                fi
            else
                HY_PASS=0
            fi

            # Пин-нода: файл мог обновиться после refresh — возвращаемся на пин
            PIN_TICK=$((PIN_TICK + 1))
            if [ "$PIN_TICK" -ge 6 ]; then
                PIN_TICK=0
                NEW_PIN=$(cat "$PIN_FILE" 2>/dev/null)
                if [ "$NEW_PIN" != "$LAST_PIN" ]; then
                    LAST_PIN="$NEW_PIN"
                    USE_PIN=1
                    PIN_FAIL=0
                    if [ -n "$NEW_PIN" ]; then
                        set_selectors "auto"
                        log_msg "pinned node updated -> $NEW_PIN"
                    fi
                fi
                if [ -z "$NEW_PIN" ] || [ "$NEW_PIN" = "auto" ]; then
                    # режим urltest: пин не используется
                    USE_PIN=0
                elif [ "$USE_PIN" = "1" ]; then
                    # проверяем ИМЕННО пин-ноду, независимо от текущего селектора
                    PDELAY=$(curl -s -m 10 "$CLASH_API/proxies/$NEW_PIN/delay?url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=8000" 2>/dev/null | sed -n 's/.*"delay":\([0-9]*\).*/\1/p')
                    if [ -n "$PDELAY" ] && [ "$PDELAY" -gt 0 ]; then
                        if pin_throughput_ok "$NEW_PIN"; then
                            PIN_FAIL=0
                        else
                            PIN_FAIL=$((PIN_FAIL + 1))
                            log_msg "pinned node $NEW_PIN отвечает по пингу (${PDELAY}ms), но трафик не идёт (300КБ >6с), consecutive $PIN_FAIL"
                            if [ "$PIN_FAIL" -ge 3 ]; then
                                USE_PIN=0
                                PIN_PASS=0
                                PIN_FAIL=0
                                set_selectors "auto"
                                log_msg "pinned node без полосы -> fallback to urltest groups"
                            fi
                        fi
                    else
                        PIN_FAIL=$((PIN_FAIL + 1))
                        log_msg "pinned node $NEW_PIN dead (delay=${PDELAY:-none}), consecutive $PIN_FAIL"
                        if [ "$PIN_FAIL" -ge 3 ]; then
                            USE_PIN=0
                            PIN_PASS=0
                            PIN_FAIL=0
                            set_selectors "auto"
                            log_msg "pinned node dead -> fallback to urltest groups"
                        fi
                    fi
                elif [ -n "$NEW_PIN" ]; then
                    # USE_PIN=0: следим, не ожил ли пин — тогда возвращаемся на него
                    PDELAY=$(curl -s -m 10 "$CLASH_API/proxies/$NEW_PIN/delay?url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=8000" 2>/dev/null | sed -n 's/.*"delay":\([0-9]*\).*/\1/p')
                    if [ -n "$PDELAY" ] && [ "$PDELAY" -gt 0 ]; then
                        PIN_PASS=$((PIN_PASS + 1))
                        if [ "$PIN_PASS" -ge 3 ]; then
                            PIN_PASS=0
                            PIN_FAIL=0
                            USE_PIN=1
                            set_selectors "auto"
                            log_msg "pinned node $NEW_PIN recovered -> back to pin"
                        fi
                    else
                        PIN_PASS=0
                    fi
                fi
            fi


        fi
    fi

    # Реальный дрейф селекторов: после рестарта sing-box (OOM/procd respawn или
    # cron apply_prepared) селекторы сбрасываются на default из config.json —
    # там my-wireguard и пин. Если свой туннель сейчас не работает, нельзя
    # оставлять трафик на мёртвом my-*: уводим на urltest-группы (страна ок).
    if [ "$WG_CODE" != "204" ]; then
        _pn=$(curl -s -m 2 "$CLASH_API/proxies/proxy" 2>/dev/null | sed -n 's/.*"now": *"\([^"]*\)".*/\1/p')
        case "$_pn" in
            my-wireguard|my-hysteria2)
                curl -s -m 2 -X PUT -H "Content-Type: application/json" -d '{"name":"auto"}' "$CLASH_API/proxies/proxy" >/dev/null 2>&1
                log_msg "drift-heal: proxy $_pn (dead) -> auto" ;;
        esac
        _gn=$(gcp_now)
        case "$_gn" in
            my-wireguard|my-hysteria2)
                curl -s -m 2 -X PUT -H "Content-Type: application/json" -d '{"name":"auto"}' "$CLASH_API/proxies/gcp" >/dev/null 2>&1
                log_msg "drift-heal: gcp $_gn (dead) -> auto" ;;
        esac
        _vn=$(curl -s -m 2 "$CLASH_API/proxies/video" 2>/dev/null | sed -n 's/.*"now": *"\([^"]*\)".*/\1/p')
        case "$_vn" in
            my-wireguard|my-hysteria2)
                if member_of video video-auto; then
                    curl -s -m 2 -X PUT -H "Content-Type: application/json" -d '{"name":"video-auto"}' "$CLASH_API/proxies/video" >/dev/null 2>&1
                    log_msg "drift-heal: video $_vn (dead) -> video-auto"
                fi ;;
        esac
        _mn=$(curl -s -m 2 "$CLASH_API/proxies/media" 2>/dev/null | sed -n 's/.*"now": *"\([^"]*\)".*/\1/p')
        case "$_mn" in
            my-wireguard|my-hysteria2)
                if member_of media video-auto; then
                    curl -s -m 2 -X PUT -H "Content-Type: application/json" -d '{"name":"video-auto"}' "$CLASH_API/proxies/media" >/dev/null 2>&1
                    log_msg "drift-heal: media $_mn (dead) -> video-auto"
                fi ;;
        esac
    fi

    # gcp: единственный владелец страны выхода — этот сторож.
    # Гонконг проходит пинг и gemini=200, но Cloud Code его не принимает.
    GCP_TICK=$((GCP_TICK + 1))
    if [ "$GCP_TICK" -ge 12 ]; then
        GCP_TICK=0
        GCUR=$(gcp_now)
        if [ -n "$GCUR" ] && [ "$GCUR" != "auto" ] && [ "$GCUR" != "gcp-auto" ]; then
            # если выбранная gcp-нода умерла (delay=none) — сразу ротация на живую годную
            _gd=$(curl -s -m 8 "$CLASH_API/proxies/$GCUR/delay?url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=6000" 2>/dev/null | sed -n 's/.*"delay":\([0-9]*\).*/\1/p')
            if [ -z "$_gd" ] || [ "$_gd" -le 0 ]; then
                GBEST=$(pick_gcp_member) || GBEST=""
                if [ -n "$GBEST" ]; then
                    curl -s -m 2 -X PUT -H "Content-Type: application/json" -d "{\"name\": \"$GBEST\"}" "$CLASH_API/proxies/gcp" >/dev/null 2>&1
                    log_msg "gcp: $GCUR уже мёртв -> $GBEST"
                    GCUR="$GBEST"
                fi
            fi
            GLOC=$(gcp_country_ok "$GCUR")
            if [ -z "$GLOC" ]; then
                GBEST=$(pick_gcp_member) || GBEST=""
                if [ -n "$GBEST" ] && [ "$GBEST" != "$GCUR" ]; then
                    curl -s -m 2 -X PUT -H "Content-Type: application/json" -d "{\"name\": \"$GBEST\"}" "$CLASH_API/proxies/gcp" >/dev/null 2>&1
                    log_msg "gcp: $GCUR не ответил вердиктом страны -> $GBEST"
                fi
            elif [ -n "$GLOC" ] && bad_cc "$GLOC"; then
                log_msg "gcp: $GCUR отдаёт $GLOC — страна не годится, ищу замену"
                GBEST=$(pick_gcp_member) || GBEST=""
                if [ -n "$GBEST" ]; then
                    curl -s -m 2 -X PUT -H "Content-Type: application/json" \
                         -d "{\"name\": \"$GBEST\"}" "$CLASH_API/proxies/gcp" >/dev/null 2>&1
                    log_msg "gcp -> $GBEST (страна годна)"
                else
                    log_msg "gcp: годных по стране нод нет — оставляю $GCUR"
                fi
            else
                log_msg "gcp: $GCUR страна ок (${GLOC:-google.com})"
            fi
        fi
    fi
done
