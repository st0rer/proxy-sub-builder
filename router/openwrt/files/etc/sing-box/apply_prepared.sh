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
TARGET="/etc/sing-box/config.json"
PIN_FILE="/etc/sing-box/pinned_node"
CLASH="http://127.0.0.1:9090"
MAX_AGE_MIN=1560   # 26 часов: если N100 не отдал свежий конфиг, меряем сами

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
to_urltest() {
    put_sel proxy auto; put_sel gcp gcp-auto; put_sel video video-auto
    echo "auto" > "$PIN_FILE"
}

log "применяю конфиг с N100 ($(wc -c < "$PCFG") байт)"
/etc/init.d/singbox-watchdog stop >/dev/null 2>&1 || true
cp "$TARGET" "$TARGET.bak-apply" 2>/dev/null || true
cp "$PCFG" "$TARGET" && sync
[ -s "$PPIN" ] && cp "$PPIN" "$PIN_FILE"

/etc/init.d/sing-box restart >/dev/null 2>&1
OK=0
for _ in $(seq 1 20); do
    if curl -sf -m 2 "$CLASH/proxies" >/dev/null 2>&1; then OK=1; break; fi
    sleep 1
done
ip route replace default dev sb0 table pbr_sbtun 2>/dev/null || true

if [ "$OK" -ne 1 ]; then
    log "ОШИБКА: sing-box не поднялся — откат на прежний конфиг"
    cp "$TARGET.bak-apply" "$TARGET" 2>/dev/null && sync
    /etc/init.d/sing-box restart >/dev/null 2>&1
    /etc/init.d/singbox-watchdog start >/dev/null 2>&1 || true
    exit 1
fi

PIN=$(cat "$PIN_FILE" 2>/dev/null)
# Свои узлы приоритетнее пина: если VDS жив именно сейчас, трафик должен идти через
# него, а не через free-ноду (это же правило соблюдает update_from_github.sh).
OWN=""
for _own in my-wireguard my-hysteria2; do
    _d=$(pin_delay "$_own")
    if [ -n "$_d" ] && [ "$_d" -gt 0 ] && [ "$_d" -le 2500 ]; then
        OWN="$_own"
        break
    fi
done

if [ -n "$OWN" ]; then
    put_sel proxy "$OWN"; put_sel video "$OWN"
    # Antigravity: Google-регион своего узла проверяем через его же socks-порт
    case "$OWN" in
        my-wireguard) _sport=1081 ;;
        my-hysteria2) _sport=1082 ;;
        *) _sport=1080 ;;
    esac
    _ag=$(curl -4 -s -m 8 --socks5 "127.0.0.1:$_sport" -X POST \
          -H "Content-Type: application/json" -d '{}' -o /dev/null -w "%{http_code}" \
          https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist 2>/dev/null)
    case "$_ag" in
        400|403|000|"") put_sel gcp gcp-auto; log "свой узел ag=$_ag -> gcp остаётся на free-пуле" ;;
        *) put_sel gcp "$OWN"; log "свой узел ag=$_ag -> gcp на $OWN" ;;
    esac
    echo "$OWN" > "$PIN_FILE"
    log "свой узел жив -> селекторы на $OWN (пин из подписки не используется)"
elif [ -z "$PIN" ] || [ "$PIN" = "auto" ]; then
    to_urltest
    log "селекторы: urltest (auto/gcp-auto/video-auto)"
else
    put_sel proxy "$PIN"; put_sel gcp "$PIN"; put_sel video "$PIN"
    log "селекторы переведены на пин: $PIN"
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

/etc/init.d/singbox-watchdog start >/dev/null 2>&1 || true
log "готово: конфиг с N100 применён"
exit 0
