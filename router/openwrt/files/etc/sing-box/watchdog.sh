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
CURRENT="auto"
CLASH_API="http://127.0.0.1:9090"
INIT_DONE=0
# Пин-нода: /etc/sing-box/pinned_node пишет update_from_github.sh после замера.
# Свои узлы (VDS) у МТС бывают недоступны, поэтому старт идёт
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

# pin_throughput_ok <тег> — пинг 204 проходит и у мёртвой по трафику ноды.
# Качаем 300 КБ: >2.5 с (~<120 КБ/с) = «еле живая», не годится (раньше порог 6с пускал тормоза).
pin_throughput_ok() {
    local t="$1" d
    d=$(curl -s -m 14 "$CLASH_API/proxies/$t/delay?url=https%3A%2F%2Fspeed.cloudflare.com%2F__down%3Fbytes%3D300000&timeout=12000" 2>/dev/null | sed -n 's/.*"delay":\([0-9]*\).*/\1/p')
    case "$d" in ''|*[!0-9]*) return 1;; esac
    [ "$d" -gt 0 ] && [ "$d" -lt 2500 ]
}

# pick_alt_member <исключить_тег> — живая альтернатива пинy из urltest-группы auto:
# сначала 204-пинг, потом реальные 300КБ; выбираем самую быструю из прошедших.
pick_alt_member() {
    _excl="$1"
    MEMBERS=$(curl -s -m 3 "$CLASH_API/proxies/auto" 2>/dev/null | python3 -c '
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit(0)
for m in (d.get("all") or []):
    if m.startswith("my-") or m.endswith("-auto") or m in ("auto","DIRECT","REJECT") or m == sys.argv[1]: continue
    print(m)
' "$_excl" 2>/dev/null)
    _best=""; _bd=""
    for _t in $MEMBERS; do
        _d=$(curl -s -m 6 "$CLASH_API/proxies/$_t/delay?url=https://www.gstatic.com/generate_204&timeout=4000" 2>/dev/null | grep -o '"delay":[0-9]*' | cut -d: -f2)
        case "$_d" in ''|*[!0-9]*) continue;; esac
        [ "$_d" -gt 0 ] 2>/dev/null || continue
        pin_throughput_ok "$_t" || continue
        if [ -z "$_best" ] || [ "$_d" -lt "$_bd" ]; then _best="$_t"; _bd="$_d"; fi
    done
    if [ -n "$_best" ]; then echo "$_best"; return 0; fi
    return 1
}

# pin_failover <пин> <причина> — уводим трафик с деградировавшей пин-ноды не в urltest
# (там снова выберется она же по пингу), а на лучшую живую по 300КБ ноду; если нет — urltest.
pin_failover() {
    _pin="$1"; _why="$2"; _alt=""
    USE_PIN=0; PIN_PASS=0; PIN_FAIL=0
    # Не возвращаемся на только что свалившийся пин 15 минут — иначе watchdog
    # флапает между пин-нодой и urltest на «еле живой» ноде.
    date +%s > /tmp/sb_pin_demote 2>/dev/null
    _alt=$(pick_alt_member "$_pin") || _alt=""
    if [ -n "$_alt" ]; then
        set_selectors "$_alt"
        log_msg "pinned node $_pin $_why -> failover to $_alt (300КБ ok)"
    else
        set_selectors "auto"
        log_msg "pinned node $_pin $_why -> fallback to urltest groups"
    fi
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
    case "$(printf '%s' "$1" | tr 'A-Z' 'a-z')" in
        "hong kong"|"russia"|"belarus"|"iran"|"north korea"|"china"|"macau"|\
        "cuba"|"syria"|"yemen"|"turkmenistan"|"myanmar"|"burma"|"sudan"|\
        "south sudan"|"venezuela"|"afghanistan"|"libya"|"nicaragua"|"hk"|"ru"|"cn"|"ir"|"kp")
            return 0 ;;
    esac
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
    # $1 — тег, который исключить (текущий gcp; нельзя «починить» мёртвую vles-1
    # выбором её же). Перебираем всех кандидатов, берём лучший по delay, только
    # быстрые (delay<=2500ms) и с реальной полосой 300КБ<2.5с, и годные по стране.
    _excl="${1:-}"
    _mem=$(curl -s -m 3 "$CLASH_API/proxies/gcp" 2>/dev/null | python3 -c '
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit(0)
for m in (d.get("all") or []):
    if m.startswith("my-") or m.startswith("storervpn-") or m in ("auto","gcp-auto","DIRECT","REJECT"): continue
    print(m)
' 2>/dev/null)
    _best=""; _bd=""
    for _m in $_mem; do
        [ -n "$_excl" ] && [ "$_m" = "$_excl" ] && continue
        _d=$(curl -s -m 6 "$CLASH_API/proxies/$_m/delay?url=https://www.gstatic.com/generate_204&timeout=4000" 2>/dev/null | grep -o '"delay":[0-9]*' | cut -d: -f2)
        case "$_d" in ''|*[!0-9]*) continue;; esac
        [ "$_d" -gt 0 ] 2>/dev/null || continue
        [ "$_d" -le 6000 ] || continue
        _geo=$(gcp_country_ok "$_m" 2>/dev/null) || continue
        # пустой вердикт = Google/страница не ответили (нода глючная) — не берём
        [ -n "$_geo" ] || continue
        if [ -z "$_best" ] || [ "$_d" -lt "$_bd" ]; then _best="$_m"; _bd="$_d"; fi
    done
    [ -n "$_best" ] && { echo "$_best"; return 0; }
    return 1
}

gcp_auto_healthy() {
    # gcp-auto — urltest; проверяем его фактическую now, а не просто наличие группы.
    _ga=$(curl -s -m 3 "$CLASH_API/proxies/gcp-auto" 2>/dev/null | sed -n 's/.*"now": *"\([^"]*\)".*/\1/p')
    [ -z "$_ga" ] && return 1
    _gd=$(curl -s -m 8 "$CLASH_API/proxies/$_ga/delay?url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=8000" 2>/dev/null | sed -n 's/.*"delay":\([0-9]*\).*/\1/p')
    [ -n "$_gd" ] && [ "$_gd" -gt 0 ] && [ "$_gd" -le 6000 ] || return 1
    return 0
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
    if [ "$NODE" = "my-naive-play2go" ] || [ "$NODE" = "my-naive" ] || [ "$NODE" = "my-wireguard" ] || [ "$NODE" = "storervpn-xhttp" ]; then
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
        # gcp-auto (с 18.12) — отдельный urltest ТОЛЬКО из строгих Google-safe нод
        # (gemini-ok, не google_bad, не hysteria2). Общий auto теперь быстрый пул,
        # поэтому gcp=auto нельзя; предпочитаем gcp-auto, иначе пин/живой член.
        if member_of gcp gcp-auto && gcp_auto_healthy; then GN="gcp-auto"
        elif member_of gcp auto; then
            GN="auto"
            log_msg "gcp авто-пул мёртв/тормозит -> временный fallback gcp=auto"
        elif member_of gcp gcp-auto; then GN="gcp-auto"
        else GN=$(pick_gcp_member 2>/dev/null) || GN=""; fi
        if [ -n "$GN" ]; then
            log_msg "Tier3: gcp -> $GN (Google-safe)"
        elif member_of gcp gcp-auto; then
            GN="gcp-auto"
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
        if member_of media video-auto; then
            VM="video-auto"
        else
            VM="$NODE"
        fi
        curl -s -m 2 -X PUT -H "Content-Type: application/json" \
             -d "{\"name\": \"$VM\"}" "$CLASH_API/proxies/media" >/dev/null 2>&1
    else
        curl -s -m 2 -X PUT -H "Content-Type: application/json" \
             -d "{\"name\": \"$GCP_NODE\"}" "$CLASH_API/proxies/gcp" >/dev/null 2>&1
        # Медиа/видео: сначала свой NaiveProxy (play2go или vdsina), сразу за ним
        # свободный быстрый video-auto. Для xhttp (не-naive) медиа оставляем на video-auto.
        case "$NODE" in
            my-wireguard|my-naive-play2go|my-naive)
                VN="$NODE"; VM="$NODE"
                member_of video "$VN" || VN="video-auto"
                member_of media "$VM" || VM="video-auto"
                ;;
            *)
                if member_of video video-auto; then VN="video-auto"; else VN="$NODE"; fi
                if member_of media video-auto; then VM="video-auto"; else VM="$NODE"; fi
                ;;
        esac
        curl -s -m 2 -X PUT -H "Content-Type: application/json" \
             -d "{\"name\": \"$VN\"}" "$CLASH_API/proxies/video" >/dev/null 2>&1
        curl -s -m 2 -X PUT -H "Content-Type: application/json" \
             -d "{\"name\": \"$VM\"}" "$CLASH_API/proxies/media" >/dev/null 2>&1
    fi
}

log_msg "Starting Sing-Box Priority Watchdog (own my-wireguard/my-naive-play2go -> my-naive -> storervpn-xhttp -> Tier auto/gcp-auto)..."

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
        if [ -z "$LAST_PIN" ] || [ "$LAST_PIN" = "auto" ]; then
            # Не сбрасываем текущие селекторы: media/video/config уже могут быть на своём naive.
            # Первый проход цикла сам выставит my-naive-play2go/vdsina/xhttp или fallback auto.
            CURRENT="auto"
            INIT_DONE=1
            log_msg "Clash API ready; селекторы сохранены до проверки своих узлов (pin=auto)."
        else
            # Если пин-нода мертва — не сажаем старт на неё: сразу urltest-режим.
            _dp0=$(curl -s -m 8 "$CLASH_API/proxies/$LAST_PIN/delay?url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=6000" 2>/dev/null | sed -n 's/.*"delay":\([0-9]*\).*/\1/p')
            if [ -z "$_dp0" ] || [ "$_dp0" -le 0 ] || ! pin_throughput_ok "$LAST_PIN"; then
                USE_PIN=0
                date +%s > /tmp/sb_pin_demote 2>/dev/null
                log_msg "init: пин $LAST_PIN не годится (delay=${_dp0:-none}/полоса) -> старт в urltest (USE_PIN=0, cooldown 15m)"
            fi
            set_selectors "auto"
            CURRENT="auto"
            INIT_DONE=1
            log_msg "Clash API ready, initialized selectors to ${LAST_PIN:-auto} (pin/urltest)."
        fi
    fi

    # Auto-heal table pbr_sbtun default route if missing
    if ! ip route show table pbr_sbtun 2>/dev/null | grep -q "default dev sb0"; then
        if ip link show sb0 >/dev/null 2>&1; then
            ip route replace default dev sb0 table pbr_sbtun 2>/dev/null
            log_msg "Auto-healed missing default route in table pbr_sbtun for sb0"
        fi
    fi

    # Свои узлы: P1 my-naive-play2go (socks-own1 1081), P2 my-naive/vdsina (socks-own2 1082),
    # P3 storervpn-xhttp (socks-own3 1083) -> затем auto/gcp (Tier3).
    P1_CODE=$(curl -4 -s -o /dev/null -w "%{http_code}" -m 4 --socks5 127.0.0.1:1081 "https://www.gstatic.com/generate_204" 2>/dev/null)
    # Экономим время/CPU: если P1 жив, P2/P3 не дёргаем; P2 — только при отказе P1, P3 — при отказе обоих.
    P2_CODE="-"; P3_CODE="-"
    if [ "$P1_CODE" != "204" ]; then
        P2_CODE=$(curl -4 -s -o /dev/null -w "%{http_code}" -m 4 --socks5 127.0.0.1:1082 "https://www.gstatic.com/generate_204" 2>/dev/null)
        if [ "$P2_CODE" != "204" ]; then
            P3_CODE=$(curl -4 -s -o /dev/null -w "%{http_code}" -m 4 --socks5 127.0.0.1:1083 "https://www.gstatic.com/generate_204" 2>/dev/null)
        fi
    fi
    NOW=$(curl -s -m 2 "$CLASH_API/proxies/proxy" 2>/dev/null | sed -n 's/.*"now": *"\([^"]*\)".*/\1/p')
    MEDIA_NOW=$(curl -s -m 2 "$CLASH_API/proxies/media" 2>/dev/null | sed -n 's/.*"now": *"\([^"]*\)".*/\1/p')
    VIDEO_NOW=$(curl -s -m 2 "$CLASH_API/proxies/video" 2>/dev/null | sed -n 's/.*"now": *"\([^"]*\)".*/\1/p')
    TARGET=""
    if [ "$P1_CODE" = "204" ]; then
        if member_of proxy my-wireguard; then TARGET="my-wireguard"; else TARGET="my-naive-play2go"; fi
    elif [ "$P2_CODE" = "204" ]; then TARGET="my-naive"
    elif [ "$P3_CODE" = "204" ]; then TARGET="storervpn-xhttp"
    else TARGET="auto"; fi
    DOWN=0
    case "$CURRENT:$TARGET" in
      my-wireguard:my-naive|my-wireguard:storervpn-xhttp|my-wireguard:auto) DOWN=1;;
      my-naive-play2go:my-naive|my-naive-play2go:storervpn-xhttp|my-naive-play2go:auto) DOWN=1;;
      my-naive:storervpn-xhttp|my-naive:auto) DOWN=1;;
      storervpn-xhttp:auto) DOWN=1;;
    esac
    OWNCAND="${OWNCAND:-}"; OWNCNT="${OWNCNT:-0}"
    if [ "$TARGET" = "$OWNCAND" ]; then OWNCNT=$((OWNCNT + 1)); else OWNCAND="$TARGET"; OWNCNT=1; fi
    NEED=2; [ "$TARGET" = "storervpn-xhttp" ] && NEED=3
    WANT_SWITCH=0
    if [ "$DOWN" = "1" ] || [ "$CURRENT" = "auto" ] || [ "$OWNCNT" -ge "$NEED" ]; then WANT_SWITCH=1; fi
    if [ "$TARGET" = "auto" ]; then
        # Fallback: даже если прокси уже auto, media/video могли остаться на дефолтном
        # мёртвом naive после рестарта — принудительно вернуть на video-auto.
        if [ "$CURRENT" = "auto" ] && [ "$NOW" = "auto" ] && [ "$MEDIA_NOW" = "video-auto" ] && [ "$VIDEO_NOW" = "video-auto" ]; then
            WANT_SWITCH=0
        else
            WANT_SWITCH=1
        fi
    else
        _mtarget="$TARGET"
        case "$TARGET" in my-wireguard|my-naive-play2go|my-naive) ;; *) _mtarget="video-auto" ;; esac
        if [ "$CURRENT" = "$TARGET" ] && [ "$NOW" = "$TARGET" ] && [ "$MEDIA_NOW" = "$_mtarget" ] && [ "$VIDEO_NOW" = "$_mtarget" ]; then
            WANT_SWITCH=0
        elif [ "$CURRENT" = "$TARGET" ]; then
            WANT_SWITCH=1
        fi
    fi
    if [ "$WANT_SWITCH" = "1" ]; then
        if [ "$TARGET" = "auto" ]; then
            set_selectors "auto"
            log_msg "свои узлы недоступны (P1=$P1_CODE P2=$P2_CODE P3=$P3_CODE) -> auto"
        else
            set_selectors "$TARGET"
            log_msg "own $TARGET жив (P1=$P1_CODE P2=$P2_CODE P3=$P3_CODE) -> selectors на $TARGET"
        fi
        CURRENT="$TARGET"
        OWNCNT=0
    fi

    # Дрейф-хил для my-* отключён: own-нода только storervpn-xhttp, проверяется выше.

    # gcp: единственный владелец страны выхода — этот сторож.
    # Гонконг проходит пинг и gemini=200, но Cloud Code его не принимает.
    GCP_TICK=$((GCP_TICK + 1))
    if [ "$GCP_TICK" -ge 3 ]; then
        GCP_TICK=0
        GRAW=$(gcp_now)
        GCUR="$GRAW"
        # Если gcp на временном fallback auto — не гоняем по нему country-проверку
        # (это обычный быстрый пул), а только пробуем вернуть живой gcp-auto.
        if [ "$GRAW" = "auto" ]; then
            if member_of gcp gcp-auto && gcp_auto_healthy; then
                _ga=$(curl -s -m 3 "$CLASH_API/proxies/gcp-auto" 2>/dev/null | sed -n 's/.*"now": *"\([^"]*\)".*/\1/p')
                _gl=$(gcp_country_ok "$_ga" 2>/dev/null)
                if [ -n "$_gl" ] && ! bad_cc "$_gl"; then
                    curl -s -m 2 -X PUT -H "Content-Type: application/json" -d "{\"name\": \"gcp-auto\"}" "$CLASH_API/proxies/gcp" >/dev/null 2>&1
                    log_msg "gcp-auto восстановился ($_ga, $_gl) -> gcp-auto"
                fi
            fi
            GCUR=""
        fi
        # gcp может указывать на urltest-группу (gcp-auto): проверяем её ФАКТИЧЕСКИЙ
        # now, иначе мёртвая нода внутри gcp-auto не лечится до 3-минутного интервала.
        if [ "$GCUR" = "auto" ] || [ "$GCUR" = "gcp-auto" ]; then
            GCUR=$(curl -s -m 3 "$CLASH_API/proxies/$GRAW" 2>/dev/null | sed -n 's/.*"now": *"\([^"]*\)".*/\1/p')
        fi
        if [ -n "$GCUR" ]; then
            # если выбранная gcp-нода умерла/тормозит (>2.5с или 300КБ >2.5с) —
            # сразу ротация на живую годную (исключая текущую, без «-> та же»)
            _gd=$(curl -s -m 8 "$CLASH_API/proxies/$GCUR/delay?url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=6000" 2>/dev/null | sed -n 's/.*"delay":\([0-9]*\).*/\1/p')
            if [ -z "$_gd" ] || [ "$_gd" -le 0 ] || [ "$_gd" -gt 6000 ]; then
                GBEST=$(pick_gcp_member "$GCUR") || GBEST=""
                if [ -n "$GBEST" ] && [ "$GBEST" != "$GCUR" ]; then
                    curl -s -m 2 -X PUT -H "Content-Type: application/json" -d "{\"name\": \"$GBEST\"}" "$CLASH_API/proxies/gcp" >/dev/null 2>&1
                    log_msg "gcp: $GCUR уже мёртв/медленный (delay=${_gd:-none}) -> $GBEST"
                    GCUR="$GBEST"
                elif member_of gcp auto && [ "$GRAW" != "auto" ]; then
                    curl -s -m 2 -X PUT -H "Content-Type: application/json" -d "{\"name\": \"auto\"}" "$CLASH_API/proxies/gcp" >/dev/null 2>&1
                    log_msg "gcp: $GCUR нет живой Google-safe замены -> auto fallback"
                    GCUR="auto"
                elif [ "$GRAW" != "gcp-auto" ] && member_of gcp gcp-auto; then
                    curl -s -m 2 -X PUT -H "Content-Type: application/json" -d "{\"name\": \"gcp-auto\"}" "$CLASH_API/proxies/gcp" >/dev/null 2>&1
                    log_msg "gcp: $GCUR уже мёртв -> gcp-auto (Google-safe urltest)"
                    GCUR="gcp-auto"
                else
                    log_msg "gcp: $GCUR уже мёртв/медленный (delay=${_gd:-none}), годной замены нет — не меняю"
                fi
            fi
            if [ "$GCUR" != "gcp-auto" ] && [ "$GCUR" != "auto" ]; then
            # Свой WireGuard — приоритет для gcp (Antigravity): если сторожа увели
            # gcp на свободную ноду, пробуем вернуть my-wireguard при живом P1.
            if [ "$GCUR" != "my-wireguard" ] && member_of gcp my-wireguard && [ "$P1_CODE" = "204" ]; then
                _wgv=$(gcp_country_ok my-wireguard)
                if [ -n "$_wgv" ] && ! bad_cc "$_wgv"; then
                    curl -s -m 2 -X PUT -H "Content-Type: application/json" -d "{\"name\": \"my-wireguard\"}" "$CLASH_API/proxies/gcp" >/dev/null 2>&1
                    log_msg "gcp: возврат на my-wireguard ($_wgv) — свой первым"
                    GCUR="my-wireguard"
                fi
            fi
            GLOC=$(gcp_country_ok "$GCUR")
            if [ -z "$GLOC" ] && [ "$GCUR" = "my-wireguard" ]; then
                sleep 1
                GLOC=$(gcp_country_ok "$GCUR")
            fi
            if [ -z "$GLOC" ]; then
                if [ "$GCUR" = "my-wireguard" ]; then
                    log_msg "gcp: my-wireguard без вердикта страны — оставляю свой"
                else
                    GBEST=$(pick_gcp_member "$GCUR") || GBEST=""
                    if [ -n "$GBEST" ] && [ "$GBEST" != "$GCUR" ]; then
                        curl -s -m 2 -X PUT -H "Content-Type: application/json" -d "{\"name\": \"$GBEST\"}" "$CLASH_API/proxies/gcp" >/dev/null 2>&1
                        log_msg "gcp: $GCUR не ответил вердиктом страны -> $GBEST"
                    fi
                fi
            elif [ -n "$GLOC" ] && bad_cc "$GLOC"; then
                log_msg "gcp: $GCUR отдаёт $GLOC — страна не годится, ищу замену"
                GBEST=$(pick_gcp_member "$GCUR") || GBEST=""
                if [ -n "$GBEST" ] && [ "$GBEST" != "$GCUR" ]; then
                    curl -s -m 2 -X PUT -H "Content-Type: application/json" \
                         -d "{\"name\": \"$GBEST\"}" "$CLASH_API/proxies/gcp" >/dev/null 2>&1
                    log_msg "gcp -> $GBEST (страна годна)"
                elif member_of gcp gcp-auto && gcp_auto_healthy; then
                    curl -s -m 2 -X PUT -H "Content-Type: application/json" \
                         -d "{\"name\": \"gcp-auto\"}" "$CLASH_API/proxies/gcp" >/dev/null 2>&1
                    log_msg "gcp -> gcp-auto (страна $GLOC не годится)"
                elif member_of gcp auto; then
                    curl -s -m 2 -X PUT -H "Content-Type: application/json" \
                         -d "{\"name\": \"auto\"}" "$CLASH_API/proxies/gcp" >/dev/null 2>&1
                    log_msg "gcp -> auto fallback (страна $GLOC не годится для gcp-auto)"
                else
                    log_msg "gcp: годных по стране нод нет — оставляю $GCUR"
                fi
            else
                log_msg "gcp: $GCUR страна ок (${GLOC:-google.com})"
            fi
            fi
        fi
    fi
done
