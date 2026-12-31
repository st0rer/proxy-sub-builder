#!/bin/sh
# update_from_github.sh — обновление ТОЛЬКО свободного пула sing-box-lx с GitHub (крон каждые 6 ч).
# Свои приватные ноды (my-*, storervpn-*) остаются только локально в lx.json:
# скрипт скачивает публичный yota-sbx.json, берёт из него free-ноды и urltest-пулы,
# мержит их в локальный lx.json (merge_lx.jq), сохраняя приватные outbounds/правила/пробы.
# Наружу ничего не выгружается.
PATH=/opt/bin:/opt/sbin:/sbin:/bin:/usr/sbin:/usr/bin
URL="https://raw.githubusercontent.com/st0rer/proxy-sub/main/yota-sbx.json"
FALLBACK="https://gist.githubusercontent.com/st0rer/52759ee3f68c3d4b2f2d53c307867471/raw/yota-sbx.json"
CONF="/opt/etc/sing-box/lx.json"
PUB="/opt/tmp/lx.pub.json"
NEW="/opt/tmp/lx.new.json"
JQ="/opt/bin/jq"
SINGBOX="/opt/bin/sing-box"
MERGE="/opt/etc/sing-box/merge_lx.jq"
INIT="/opt/etc/init.d/S99sing-box"
log() { echo "[$(date '+%F %T')] lx-refresh: $*"; }
mkdir -p /opt/etc/sing-box /opt/tmp /opt/var/log
log "старт (free-pool merge, приватные ноды не выгружаются)"
if [ ! -f "$CONF" ] || [ ! -f "$MERGE" ]; then
  log "ошибка: нет $CONF или $MERGE"; exit 1
fi
# Локальная страховка: не трогаем конфиг, если пропали приватные ноды
if ! "$JQ" -e '[.outbounds[]? | select(.tag=="my-naive" or .tag=="my-naive-play2go" or .tag=="storervpn-xhttp")] | length == 3' "$CONF" >/dev/null 2>&1; then
  log "СТОП: в локальном lx.json нет всех приватных нод — обновление отменено"; exit 1
fi
ok=0
if /opt/bin/curl -sf -m 30 "$URL" -o "$PUB"; then ok=1; fi
if [ "$ok" -eq 0 ]; then
  if /opt/bin/curl -sf -m 30 "$FALLBACK" -o "$PUB"; then ok=1; fi
fi
if [ "$ok" -eq 0 ] || [ ! -s "$PUB" ]; then log "ошибка: не скачал публичный конфиг"; rm -f "$PUB"; exit 1; fi
# Публичный конфиг не должен содержать приватных тегов; если да — сигнал в лог (не используем их)
if "$JQ" -e '[.outbounds[]? | select(.tag!=null) | select(.tag|startswith("my-") or startswith("storervpn-"))] | length > 0' "$PUB" >/dev/null 2>&1; then
  log "ВНИМАНИЕ: в публичном yota-sbx обнаружены приватные теги — фильтрую, использую только free"
fi
free_new=$("$JQ" '[.outbounds[]? | select(.server!=null) | select(.tag!=null) | select((.tag|startswith("my-") or startswith("storervpn-"))|not)] | length' "$PUB" 2>/dev/null || echo 0)
case "$free_new" in ''|*[!0-9]*) free_new=0;; esac
if [ "$free_new" -lt 3 ]; then
  log "пропуск: в публичном конфиге мало free-нод ($free_new)"; rm -f "$PUB"; exit 0
fi
if ! "$JQ" -s -f "$MERGE" "$CONF" "$PUB" > "$NEW" 2>/tmp/lx_merge.err; then
  log "ошибка merge: $(head -1 /tmp/lx_merge.err 2>/dev/null)"; rm -f "$NEW" "$PUB"; exit 1
fi
if ! "$SINGBOX" check -c "$NEW" >/dev/null 2>&1; then
  log "ошибка: merged-конфиг не прошёл sing-box check, оставляю старый"; rm -f "$NEW" "$PUB"; exit 1
fi
own_new=$("$JQ" '[.outbounds[]? | select(.tag=="my-naive" or .tag=="my-naive-play2go" or .tag=="storervpn-xhttp")] | length' "$NEW" 2>/dev/null || echo 0)
free_merged=$("$JQ" '[.outbounds[]? | select(.server!=null) | select(.tag!=null) | select((.tag|startswith("my-") or startswith("storervpn-"))|not)] | length' "$NEW" 2>/dev/null || echo 0)
if [ "$own_new" != "3" ] || [ "$free_merged" -lt 3 ]; then
  log "ошибка: merged конфиг подозрительный (own=$own_new free=$free_merged) — не применяю"; rm -f "$NEW" "$PUB"; exit 1
fi
if [ -s "$CONF" ] && cmp -s "$NEW" "$CONF"; then
  log "конфиг не изменился (own=3 free=$free_merged)"; rm -f "$NEW" "$PUB"; exit 0
fi
cp "$CONF" "$CONF.bak" 2>/dev/null
mv "$NEW" "$CONF" && sync
rm -f "$PUB"
"$INIT" restart >/tmp/lx_restart.log 2>&1
ok2=0; code=000
for i in 1 2 3 4 5 6 7 8 9 10; do
  sleep 2
  code=$(/opt/bin/curl -s -m 8 -o /dev/null -w '%{http_code}' --socks5-hostname 192.168.1.1:10808 https://www.gstatic.com/generate_204)
  if [ "$code" = "204" ]; then ok2=1; break; fi
done
if [ "$ok2" -ne 1 ]; then
  log "ОШИБКА: после рестарта прокси не отвечает (code=$code) — откат на lx.json.bak"
  cp "$CONF.bak" "$CONF" 2>/dev/null && sync
  "$INIT" restart >/tmp/lx_restart.log 2>&1
  sleep 5
  exit 1
fi
log "готово: free=$free_merged (было $free_new в публичном), own=3 сохранены; sing-box перезапущен (code=204)"
exit 0
