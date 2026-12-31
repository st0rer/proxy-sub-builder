#!/bin/sh
# /etc/sing-box/apply_prepared.sh
# Применяет конфиг, подготовленный на N100 (~/bin/router_refresh.py), и НЕ меряет ноды
# на роутере: замер на AX6S занимает WAN на 10-20 минут и роняет скорость всему дому.
#
# Ожидает в /etc/sing-box/prepared/: config.json + pinned_node (+ geo.json, не обязателен).
# Возвращает 0, если конфиг применён; иначе (нет файла / стар / не прошёл check) — 1,
# тогда вызывающий cron запускает штатный update_from_github.sh как фолбэк.
set -u

PREP="/etc/sing-box/prepared"
PCFG="$PREP/config.json"
PPIN="$PREP/pinned_node"
PAT_FILE="$PREP/prepared_at"
TARGET="/etc/sing-box/config.json"
PIN_FILE="/etc/sing-box/pinned_node"
APPLIED_FILE="/etc/sing-box/applied_at"
CLASH="http://127.0.0.1:9090"
MAX_AGE_MIN=200    # 3ч20м: refresh N100 идёт каждые 3ч; старый prepared не применяем — остаёмся на текущем (watchdog)
FORCE=0
[ "${1:-}" = "--force" ] && FORCE=1

log() { echo "[$(date -u +%F' '%T)UTC] [apply_prepared] $*"; }

[ -s "$PCFG" ] || { log "нет $PCFG — фолбэк на локальный замер"; exit 1; }
[ -n "$(find "$PCFG" -mmin -$MAX_AGE_MIN 2>/dev/null)" ] || { log "подготовленный конфиг старше $MAX_AGE_MIN мин — фолбэк"; exit 1; }

if ! sing-box check -c "$PCFG" >/dev/null 2>&1; then
    log "подготовленный конфиг не прошёл sing-box check — фолбэк"
    exit 1
fi

put_sel() {
    curl -s -m 3 -o /dev/null -X PUT -H "Content-Type: application/json" \
        -d "{\"name\":\"$2\"}" "$CLASH/proxies/$1" 2>/dev/null || true
}
pin_delay() {
    curl -s -m 10 "$CLASH/proxies/$1/delay?url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=8000" 2>/dev/null \
        | sed -n 's/.*"delay":\([0-9]*\).*/\1/p'
}
# gcp-auto — предпочтительный Google-safe urltest, НО только если его фактическая
# now-нода отвечает (иначе пул мёртв, Google падает у всех LAN-клиентов);
# тогда временный fallback на auto (в конфиге теперь есть как член gcp).
put_gcp_auto() {
    _ga=$(curl -s -m 3 "$CLASH/proxies/gcp-auto" 2>/dev/null | sed -n 's/.*"now": *"\([^"]*\)".*/\1/p')
    if [ -n "$_ga" ]; then
        _gd=$(pin_delay "$_ga")
        if [ -n "$_gd" ] && [ "$_gd" -gt 0 ] && [ "$_gd" -le 6000 ]; then
            _code=$(curl -s -m 3 -o /dev/null -w '%{http_code}' -X PUT -H "Content-Type: application/json" \
                -d '{"name":"gcp-auto"}' "$CLASH/proxies/gcp" 2>/dev/null)
            case "$_code" in 200|204) log "gcp -> gcp-auto (живой $_ga ${_gd}ms)"; return 0;; esac
        fi
    fi
    # gcp-auto мёртв/тормозит: пробуем auto-fallback (если auto есть среди членов gcp)
    _code=$(curl -s -m 3 -o /dev/null -w '%{http_code}' -X PUT -H "Content-Type: application/json" \
        -d '{"name":"auto"}' "$CLASH/proxies/gcp" 2>/dev/null)
    case "$_code" in 200|204) log "gcp-auto пул недоступен -> временный gcp=auto fallback"; return 0;; esac
    _p=$(cat "$PIN_FILE" 2>/dev/null)
    if [ -n "$_p" ] && [ "$_p" != "auto" ]; then
        _c2=$(curl -s -m 3 -o /dev/null -w '%{http_code}' -X PUT -H "Content-Type: application/json" \
            -d "{\"name\":\"$_p\"}" "$CLASH/proxies/gcp" 2>/dev/null)
        case "$_c2" in 200|204) log "gcp-auto/auto нет -> gcp на пин $_p"; return 0;; esac
    fi
    log "gcp-auto/auto недоступны — gcp оставляю дефолтом из конфига"
    return 1
}
to_urltest() {
    put_sel proxy auto; put_gcp_auto; put_sel video video-auto; put_sel media video-auto
    echo "auto" > "$PIN_FILE"
}
# Свои узлы (OpenWrt: play2go -> vdsina -> xhttp): если живы, proxy/gcp идут на них,
# а video/media — на первый живой NaiveProxy; свободный быстрый video-auto — только fallback.
own_video_target() {
    _ov=$(cat "$PREP/config.json" 2>/dev/null | python3 -c 'import json,sys
try:
 c=json.load(sys.stdin)
 for o in c.get("outbounds",[]):
  if o.get("tag") in ("media","video") and o.get("type")=="selector":
   m=[x for x in (o.get("outbounds") or []) if x in ("my-wireguard","my-naive-play2go","my-naive")]
   print(m[0] if m else "video-auto"); break
except Exception: print("video-auto")' 2>/dev/null)
    echo "${_ov:-video-auto}"
}

P_AT=$(cat "$PAT_FILE" 2>/dev/null || true)
A_AT=$(cat "$APPLIED_FILE" 2>/dev/null || true)
if [ "$FORCE" -ne 1 ] && [ -n "$P_AT" ] && [ "$P_AT" = "$A_AT" ]; then
    if curl -sf -m 2 "$CLASH/proxies" >/dev/null 2>&1; then
        _dp=$(pin_delay proxy)
        _dg=$(pin_delay gcp)
        if [ -n "$_dp" ] && [ "$_dp" -gt 0 ] && [ "$_dp" -le 2500 ] &&            [ -n "$_dg" ] && [ "$_dg" -gt 0 ] && [ "$_dg" -le 2500 ]; then
            log "конфиг $P_AT уже применён и селекторы здоровы (proxy=${_dp}ms gcp=${_dg}ms) — пропуск перезапуска"
            exit 0
        fi
        log "конфиг $P_AT уже был применён, но селекторы деградировали (proxy=${_dp:-0} gcp=${_dg:-0}) — переприменяю"
    fi
fi

log "применяю конфиг с N100 ($(wc -c < "$PCFG") байт, prepared_at=${P_AT:-unknown})"
/etc/init.d/singbox-watchdog stop >/dev/null 2>&1 || true
cp "$TARGET" "$TARGET.bak-apply" 2>/dev/null || true
cp "$PCFG" "$TARGET" && sync
cp "$PIN_FILE" "$TARGET.bak-pin" 2>/dev/null || true
[ -s "$PPIN" ] && cp "$PPIN" "$PIN_FILE"

/etc/init.d/sing-box restart >/dev/null 2>&1
OK=0
for _ in $(seq 1 20); do
    if curl -sf -m 2 "$CLASH/proxies" >/dev/null 2>&1; then OK=1; break; fi
    sleep 1
done
ip route replace default dev sb0 table pbr_sbtun 2>/dev/null || true

rollback_prev() {
    cp "$TARGET.bak-apply" "$TARGET" 2>/dev/null && sync
    [ -f "$TARGET.bak-pin" ] && cp "$TARGET.bak-pin" "$PIN_FILE" 2>/dev/null || true
    /etc/init.d/sing-box restart >/dev/null 2>&1
    for _i in $(seq 1 15); do curl -sf -m 2 "$CLASH/proxies" >/dev/null 2>&1 && break; sleep 1; done
    /etc/init.d/singbox-watchdog start >/dev/null 2>&1 || true
}
if [ "$OK" -ne 1 ]; then
    log "ОШИБКА: sing-box не поднялся — откат на прежний конфиг"
    rollback_prev
    exit 1
fi

PIN=$(cat "$PIN_FILE" 2>/dev/null)
# Свои узлы приоритетнее пина: если VDS жив именно сейчас, трафик должен идти через
# него, а не через free-ноду (это же правило соблюдает update_from_github.sh).
OWN=""
for _own in my-wireguard my-naive-play2go my-naive storervpn-xhttp; do
    _d=$(pin_delay "$_own")
    if [ -n "$_d" ] && [ "$_d" -gt 0 ] && [ "$_d" -le 2500 ]; then
        OWN="$_own"
        break
    fi
done

if [ -n "$OWN" ]; then
    put_sel proxy "$OWN"; put_sel gcp "$OWN"
    case "$OWN" in
        my-wireguard|my-naive-play2go|my-naive)
            put_sel video "$OWN"; put_sel media "$OWN"
            _vt="$OWN" ;;
        *)
            _vt=$(own_video_target)
            put_sel video "$_vt"; put_sel media "$_vt" ;;
    esac
    log "свой узел жив -> gcp/proxy=$OWN, video/media=$_vt"
elif [ -z "$PIN" ] || [ "$PIN" = "auto" ]; then
    to_urltest
    log "селекторы: urltest (proxy=auto/gcp-auto/video-media=video-auto)"
else
    put_sel proxy "$PIN"; put_sel gcp "$PIN"
    _vt=$(own_video_target)
    put_sel video "$_vt"; put_sel media "$_vt"
    log "селекторы: proxy/gcp на пин $PIN, video/media -> $_vt"
    _pf=0
    for _ in 1 2 3; do
        _d=$(pin_delay "$PIN")
        if [ -n "$_d" ] && [ "$_d" -gt 0 ] && [ "$_d" -le 2500 ]; then _pf=0; else _pf=$((_pf + 1)); fi
        sleep 2
    done
    if [ "$_pf" -ge 2 ]; then
        to_urltest
        log "ПРЕДУПРЕЖДЕНИЕ: пин $PIN не ответил — ушёл в urltest"
    else
        log "пин $PIN отвечает"
    fi
fi

# Health-check: трафик реально пошёл через новый конфиг? (socks-in 127.0.0.1:1080)
HEALTH=0; _hc=000
for _i in 1 2 3 4 5 6 7 8 9 10; do
    _hc=$(curl -s -m 6 -o /dev/null -w '%{http_code}' --socks5-hostname 127.0.0.1:1080 https://www.gstatic.com/generate_204 2>/dev/null)
    [ "$_hc" = "204" ] && { HEALTH=1; break; }
    sleep 3
done
if [ "$HEALTH" -ne 1 ]; then
    log "ОШИБКА: новый конфиг не повёз трафик (gstatic=$_hc) — откат на прежний конфиг"
    rollback_prev
    exit 1
fi
log "health-check OK: gstatic 204"
[ -n "$P_AT" ] && printf '%s
' "$P_AT" > "$APPLIED_FILE"
/etc/init.d/singbox-watchdog start >/dev/null 2>&1 || true
log "готово: конфиг с N100 применён"
exit 0
