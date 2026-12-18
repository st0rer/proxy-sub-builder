#!/bin/sh
# update_from_github.sh — обновление конфига sing-box-lx с GitHub (крон каждые 6 ч).
# Логика-гард: не затирать живой богатый пул «тощим» публичным конфигом.
PATH=/opt/bin:/opt/sbin:/sbin:/bin:/usr/sbin:/usr/bin
URL="https://raw.githubusercontent.com/st0rer/proxy-sub/main/yota-sbx.json"
FALLBACK=""
if [ -r /opt/etc/sing-box/gist_id ]; then
  GID=$(tr -d ' \r\n' < /opt/etc/sing-box/gist_id 2>/dev/null)
  [ -n "$GID" ] && FALLBACK="https://gist.githubusercontent.com/st0rer/$GID/raw/yota-sbx.json"
fi
CONF="/opt/etc/sing-box/lx.json"
TMP="/opt/tmp/lx.new.json"
INIT="/opt/etc/init.d/S99sing-box"
mkdir -p /opt/etc/sing-box /opt/tmp /opt/var/log
echo "[$(date '+%F %T')] lx-refresh: старт"
ok=0
if /opt/bin/curl -sf -m 30 "$URL" -o "$TMP"; then ok=1; fi
if [ "$ok" -eq 0 ] && [ -n "$FALLBACK" ]; then
  if /opt/bin/curl -sf -m 30 "$FALLBACK" -o "$TMP"; then ok=1; fi
fi
if [ "$ok" -eq 0 ] || [ ! -s "$TMP" ]; then
  echo "ошибка: не скачал конфиг"; exit 1
fi
if ! /opt/bin/sing-box check -c "$TMP" >/dev/null 2>&1; then
  echo "ошибка: sing-box check не прошёл, оставляю старый конфиг"; rm -f "$TMP"; exit 1
fi
# Гард от «тощего» обновления: считаем свободные ноды (outbounds с server)
if [ -x /opt/bin/jq ]; then
  # Защита приватных naive-нод от публичной подписки (в публичном sbx их нет)
  if ! /opt/bin/jq -e '[.outbounds[]? | select(.tag == "my-naive-play2go")] | length > 0' "$TMP" >/dev/null 2>&1; then
    echo "пропуск: публичный конфиг без приватных naive-нод (my-naive-play2go), оставляю текущий"
    rm -f "$TMP"; exit 0
  fi
  new_n=$(/opt/bin/jq '[.outbounds[]? | select(.server != null)] | length' "$TMP" 2>/dev/null || echo 0)
  old_n=$(/opt/bin/jq '[.outbounds[]? | select(.server != null)] | length' "$CONF" 2>/dev/null || echo 0)
  case "$new_n" in ''|*[!0-9]*) new_n=0;; esac
  case "$old_n" in ''|*[!0-9]*) old_n=0;; esac
  if [ "$old_n" -gt 0 ] && { [ "$new_n" -lt 30 ] || [ "$new_n" -lt $((old_n / 2)) ]; }; then
    echo "пропуск: новый конфиг слишком тощий (нод $new_n против $old_n), оставляю текущий"
    rm -f "$TMP"; exit 0
  fi
fi
if [ -s "$CONF" ] && cmp -s "$TMP" "$CONF"; then
  echo "конфиг не изменился"; rm -f "$TMP"; exit 0
fi
cp "$CONF" "$CONF.bak" 2>/dev/null
mv "$TMP" "$CONF" && sync
"$INIT" restart
echo "конфиг обновлён, sing-box-lx перезапущен (нод: ${new_n:-?})"
