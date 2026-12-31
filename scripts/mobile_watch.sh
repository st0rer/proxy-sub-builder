#!/usr/bin/env bash
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/env.sh"
# mobile_watch.sh — контроль мобильной подписки между прогонами (каждые 30 мин).
#
# Зачем: 16.11 клиент показывал «ни один не работает», потому что в gist лежала
# версия двухчасовой давности из 10 мёртвых нод, а обновление происходило только
# дважды в сутки. Теперь живой монитор на малинке (sb-checker на sing-box, порт 2113) и
# проверка свежести публикации ловят это в течение получаса.
set -uo pipefail

require PI_HOST
PI="${PI_HOST#*@}"
MIN_ALIVE=${MIN_ALIVE:-4}
MIN_FRAC_PCT=${MIN_FRAC_PCT:-40}   # ниже 40% живых — тоже тревога
STATE=$VPN_CACHE/mobile_watch.json
GIST_ID=${GIST_ID:-}
[ -n "$GIST_ID" ] || { echo "GIST_ID не задан (secrets/gist_id)"; exit 1; }
LOCAL=$VPN_OUT/sub-yota/nodes-yota.txt

alert() {
  echo "ALERT: $1"
  notify "⚠️ $1" >/dev/null 2>&1 || true
}

mkdir -p "$(dirname "$STATE")"

# 1. живые ноды глазами малинки (реальное скачивание 12 КБ через каждую ноду)
metrics=$(curl -s --max-time 20 "http://$PI:2113/metrics" || true)
if [ -z "$metrics" ]; then
  # Алерт выключен 18.12.2026: недоступность малины с N100 = мёртвый ZT-путь,
  # а не сломанный монитор. За падением/подъёмом площадки следит radishchevo-watch.sh.
  echo "монитор на малине ($PI:2113) не отвечает — замер пропущен, алерт выключен"
  exit 0
fi

read -r total alive <<<"$(printf '%s\n' "$metrics" | python3 -c "
import sys
lat=[int(l.rsplit(' ',1)[1]) for l in sys.stdin if l.startswith(('sb_proxy_latency_ms{','xray_proxy_latency_ms{'))]
print(len(lat), sum(1 for v in lat if v>0))")"

# 2. свежесть публикации: клиент видит gist, а не локальный файл.
# GitHub API иногда отвечает 403/429/таймаутом — это не значит «в gist 0 нод».
# Читаем с токеном (лимит выше), 3 попытки; если все неудачны — пропускаем сравнение.
GIST_TOKEN_FILE="${VPN_SECRETS:-$HOME/.hermes/secrets}/gist_token"
gist_auth=()
if [ -r "$GIST_TOKEN_FILE" ]; then
  gist_auth=(-H "Authorization: Bearer $(tr -d '\r\n ' < "$GIST_TOKEN_FILE")")
fi
gist_json=""
for attempt in 1 2 3; do
  gist_json=$(curl -fsS --max-time 20 -H 'Accept: application/vnd.github+json' \
    -H 'User-Agent: hermes-agent' "${gist_auth[@]}" \
    "https://api.github.com/gists/$GIST_ID" 2>/dev/null) || gist_json=""
  [ -n "$gist_json" ] && break
  sleep 2
done
pub=""
if [ -n "$gist_json" ]; then
  pub=$(printf '%s' "$gist_json" | python3 -c "
import json,sys,datetime
g=json.load(sys.stdin)
c=g['files'].get('yota-nodes.txt',{}).get('content','')
age=(datetime.datetime.utcnow()-datetime.datetime.strptime(g['updated_at'],'%Y-%m-%dT%H:%M:%SZ')).total_seconds()/3600
print(c.count('://'), round(age,1))" 2>/dev/null) || pub=""
fi
pub_ok=0
if [ -n "$pub" ]; then
  read -r pub_n pub_age <<<"$pub"
  pub_ok=1
else
  pub_n=0; pub_age=999
fi
local_n=$(grep -c '://' "$LOCAL" 2>/dev/null || echo 0)

python3 - "$STATE" "$total" "$alive" "$pub_n" "$pub_age" "$local_n" "$pub_ok" <<'PY'
import json, sys
state_f, total, alive, pub_n, pub_age, local_n, pub_ok = sys.argv[1:8]
try:
    d = json.load(open(state_f))
except Exception:
    d = {}
d.update({"total": int(total), "alive": int(alive), "local_nodes": int(local_n)})
if pub_ok == "1":
    d.update({"pub_nodes": int(pub_n), "pub_age_h": float(pub_age)})
elif "pub_nodes" not in d:
    d.update({"pub_nodes": -1, "pub_age_h": -1})
json.dump(d, open(state_f, "w"), indent=1)
PY

if [ "$pub_ok" = "1" ]; then
  echo "живых $alive из $total | в gist $pub_n нод, возраст ${pub_age} ч | локально $local_n"
else
  echo "живых $alive из $total | gist: GitHub API недоступен, сравнение пропущено | локально $local_n"
fi

if [ "$total" -eq 0 ]; then
  echo "монитор на Pi собирает первый замер — алерты по живости отложены"
  exit 0
fi

frac=$(( total > 0 ? alive * 100 / total : 0 ))
if [ "$alive" -lt "$MIN_ALIVE" ] && [ "$frac" -lt "$MIN_FRAC_PCT" ]; then
  AUTO_HEAL=${AUTO_HEAL:-1}
  AUTO_HEAL_COOLDOWN_MIN=${AUTO_HEAL_COOLDOWN_MIN:-45}
  HEAL_STAMP="$VPN_CACHE/.yota_auto_heal_ts"
  now_ts=$(date +%s)
  last_heal=$(cat "$HEAL_STAMP" 2>/dev/null || echo 0)
  elapsed_min=$(( (now_ts - last_heal) / 60 ))
  if [ "$AUTO_HEAL" = "1" ] && [ "$elapsed_min" -ge "$AUTO_HEAL_COOLDOWN_MIN" ] && ! pgrep -f "refresh_yota.sh" >/dev/null 2>&1; then
    echo "$now_ts" > "$HEAL_STAMP"
    alert "Мобильная подписка: живых $alive из $total (${frac}%, порог $MIN_ALIVE). Автозапуск refresh_yota.sh"
    HEAL_UNIT="yota-autoheal-$(date +%s)"
    systemd-run --user --collect --unit="$HEAL_UNIT" \
      /bin/bash -c 'exec /bin/bash "$1" >> "$2" 2>&1' _ \
      "$BIN_DIR/refresh_yota.sh" "$VPN_CACHE/yota_auto_heal.log" >/dev/null 2>&1 \
      || alert "Не удалось запустить auto-heal refresh_yota через systemd-run"
  else
    alert "Мобильная подписка: живых $alive из $total (${frac}%, порог $MIN_ALIVE). Прогон: bash ~/bin/refresh_yota.sh"
  fi
fi
if [ "$pub_ok" = "1" ]; then
  [ "$pub_age" != "999" ] && [ "$(echo "$pub_age > 8" | bc -l 2>/dev/null || echo 0)" = "1" ] && \
    alert "Мобильная подписка не публиковалась ${pub_age} ч (в gist $pub_n нод). Проверь publish_pub.py"
  [ "$pub_n" -ne "$local_n" ] && [ "$local_n" -gt 0 ] && \
    alert "gist ($pub_n нод) расходится с локальной подпиской ($local_n) — публикация не дошла"
else
  echo "gist: GitHub API недоступен — алерты по публикации пропущены"
fi

exit 0
