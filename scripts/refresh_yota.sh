#!/bin/bash
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/env.sh"
# refresh_yota.sh — подписка для мобильного (Yota), проверка с малинки в Радищево.
#
# Отличия от домашнего прогона:
#   * ноды проверяются ИЗ СЕТИ Yota — там другой DPI, а не тот, что дома;
#   * трафик мобильный, поэтому бюджет ≈ 12–14 МБ за прогон (задержка ~6 КБ/нода,
#     скорость 1 МБ и только для SPEED_TOP лучших);
#   * вперёд ставятся vless, а не hy2: на этом пути QUIC не проходит (замер ниже).
set -uo pipefail
if [ -z "${PI_HOST:-}" ]; then
  if [ -f "$VPN_SECRETS/pi_host" ]; then
    PI_HOST=$(tr -d '\r\n ' < "$VPN_SECRETS/pi_host")
  fi
fi
if [ -z "${PI_PASS:-}" ]; then
  if [ -f "$VPN_SECRETS/pi_pass" ]; then
    PI_PASS=$(tr -d '\r\n ' < "$VPN_SECRETS/pi_pass")
  fi
fi
export PI_HOST="${PI_HOST:-}"
export PI_PASS="${PI_PASS:-}"
B="$BIN_DIR"
LOG=$VPN_OUT/refresh_yota.log
OUT=$VPN_OUT/sub-yota
HERMES=notify
LOCK=$VPN_CACHE/.yota.lock
mkdir -p "$OUT"

exec 9>"$LOCK"
if ! flock -n 9; then echo "=== $(date -Is) пропуск: идёт другой мобильный прогон ===" >> "$LOG"; exit 0; fi

# Сборка Xray- и sing-box-lx-конфигов из живых XHTTP-нод пула (all_links.json -> xhttp_scan.json).
# Без этого шага Кенетик оставался на старом yota-xray.json, даже когда пул пополнился.
build_xray() {
  echo "--- xray: xhttp-скан пула и пересборка конфигов"
  timeout 900 python3 "$B/xray_scan.py" || echo "xray_scan: ошибка/таймаут"
  python3 "$B/make_xray_sub.py" || echo "make_xray_sub: ошибка"
  python3 "$B/make_sbx_sub.py" || echo "make_sbx_sub: ошибка"
}

{
  echo "=== $(date -Is) start yota ==="
  # жива ли малинка по Zerotier; если прямой ZT пропал — прыжок через Comfast
  # (alias pi-comfast в ~/.ssh/config: ProxyJump через промежуточный узел)
  if ! timeout 12 sshpass -p "${PI_PASS:?не задан PI_PASS}" ssh -o StrictHostKeyChecking=no \
        -o PubkeyAuthentication=no -o ConnectTimeout=8 $PI_HOST true 2>/dev/null; then
    if [ "$PI_HOST" != "root@pi-comfast" ] && { timeout 25 sshpass -p "${PI_PASS:?}" ssh -o StrictHostKeyChecking=no \
          -o PubkeyAuthentication=no -o ConnectTimeout=8 root@pi-comfast true 2>/dev/null || \
        timeout 25 sshpass -p "${PI_PASS:?}" ssh -o StrictHostKeyChecking=no \
          -o PubkeyAuthentication=no -o ConnectTimeout=8 root@pi-comfast true 2>/dev/null; }; then
      echo "прямой ZT до малинки мёртв — прыгаю через Comfast"
      PI_HOST=root@pi-comfast
      export PI_HOST
    else
    # ВРЕМЕННЫЙ режим: пока малинка мертва, не оставляем клиентов со старым
    # yota.txt. Ссылка должна жить, поэтому собираем подписку из живых нод,
    # проверенных на N100 и отсеянных из домашней (потолки/дедуп/скорость).
    echo "малинка недоступна по ZT — собираю временную подписку из домашних проверенных нод"
    python3 "$B/yota_fallback.py" || { echo "fallback: нечего собрать"; exit 1; }
    SUB_FROM=$VPN_OUT/mobile_fallback.json \
    SUB_OUT="$OUT" \
    SUB_CAPS="anytls=60,tuic=35,ss=100,hy2=55,vless=120,trojan=25,vmess=50" \
    SUB_MAX_PER_PANEL=3 \
    SUB_ORDER=tcp \
    SUB_MIN_SPEED=0.03 \
    SUB_MIN_NODES=${SUB_MIN_NODES:-3} \
    SUB_ALLOW_SHRINK=1 \
    SUB_NODES=nodes-yota.txt \
    SUB_V2RAY=yota.txt \
    SUB_REQUIRE_GEMINI=1 \
    GATE_ENGINE=none \
    SINGBOX_TLS_FRAGMENT=${SINGBOX_TLS_FRAGMENT:-0} \
    python3 "$B/publish_sub.py" || { echo "fallback: публикация не собралась"; exit 1; }
    if [ "${YOTA_LIGHT:-0}" != "1" ]; then build_xray; fi
    python3 "$B/make_best_sub.py" || echo "best sub failed (не критично)"
    python3 "$B/publish_pub.py"        || echo "repo publish yota (fallback) failed"
    python3 "$B/publish_pub.py" --gist || echo "gist publish yota (fallback) failed"
    echo "=== $(date -Is) done yota (fallback) ==="
    exit 0
    fi
  fi

  # пул: добавляем и домашние списки history/alive (раньше отключены: 7% живых, но с Google-гейтом
  # на выходе это +20% кандидатов — 112 против 93)
  # Yota-light: промежуточный 4ч-прогон между полными 8ч — меньше кандидатов и мягче параллельность,
  # чтобы не мешать YouTube на общем мобильном канале; полный прогон остаётся 2/10/18:45.
  if [ "${YOTA_LIGHT:-0}" = "1" ]; then
    _def_backlog=260; _def_total=220; _def_mb=25; _def_par=20
  else
    _def_backlog=600; _def_total=600; _def_mb=55; _def_par=40
  fi
  PI_BACKLOG=${PI_BACKLOG:-$_def_backlog} \
  PI_BUDGET_TOTAL=${PI_BUDGET_TOTAL:-$_def_total} \
  PI_BUDGET_MB=${PI_BUDGET_MB:-$_def_mb} \
  PI_PROBE_PAR=${PI_PROBE_PAR:-$_def_par} \
  PI_SKIP_HOME_LISTS=${PI_SKIP_HOME_LISTS:-0} \
  PI_MIN_SPEED=${PI_MIN_SPEED:-0.15} python3 "$B/mobile_push.py"
  _mrc=$?
  if [ "$_mrc" -eq 75 ]; then
    echo "=== $(date -Is) Yota down: прогон пропущен, подписка не меняется ==="
    exit 0
  elif [ "$_mrc" -ne 0 ]; then
    echo "проверка на малинке не удалась (rc=$_mrc)"
    exit 1
  fi
  MODE_NET=$(python3 -c "import json;print(json.load(open('$VPN_CACHE/yota_mode.json')).get('mode',''))" 2>/dev/null || echo normal)
  if [ "$MODE_NET" = "whitelist" ]; then
    echo "=== $(date -Is) Yota whitelist-режим: результаты невалидны, подписку не меняю ==="
    python3 "$B/gc_engine.py" || echo "gc failed"
    exit 0
  fi

  SUB_FROM=$VPN_OUT/mobile_results.json \
  SUB_OUT="$OUT" \
  SUB_CAPS="anytls=100,tuic=35,ss=60,hy2=45,vless=180,trojan=100,vmess=50" \
  SUB_MAX_PER_PANEL=8 \
  SUB_PANEL_ADAPTIVE_MIN=25 \
  SUB_NO_SEC_NONE=1 \
  SUB_MAX_CF=24 \
  SUB_ORDER=tcp \
  SUB_MIN_SPEED=${SUB_MIN_SPEED:-0.15} \
  SUB_MIN_NODES=${SUB_MIN_NODES:-3} \
  SUB_ALLOW_SHRINK=1 \
  SUB_MERGE_HISTORY=${SUB_MERGE_HISTORY:-0} \
  SUB_MAX_AGE_H=${SUB_MAX_AGE_H:-1} \
  SUB_NODES=nodes-yota.txt \
  SUB_V2RAY=yota.txt \
  SUB_REQUIRE_GEMINI=${SUB_REQUIRE_GEMINI:-0} \
  SUB_REQUIRE_GOOGLE=${SUB_REQUIRE_GOOGLE:-1} \
  SUB_YT_MAX_MS=${SUB_YT_MAX_MS:-5000} \
  GATE_ENGINE=none \
  SINGBOX_TLS_FRAGMENT=${SINGBOX_TLS_FRAGMENT:-0} \
  python3 "$B/publish_sub.py" || echo "публикация yota не удалась"
  if [ "${YOTA_LIGHT:-0}" = "1" ]; then
    echo "--- yota-light: xhttp/sing-box пересборка пропущена (полный прогон через 4 ч)"
  else
    build_xray
  fi

  # публикация в repo и gist: без этого шага клиент продолжает тянуть старый файл,
  # а локальные 13 нод остаются на диске (так и получилось 16.11 — в gist висели
  # 10 мёртвых нод от 01:27, и «список стал коротким, ни один не работает»)
  python3 "$B/make_best_sub.py" || echo "best sub failed (не критично)"
  python3 "$B/publish_pub.py"        || echo "repo publish yota failed"
  python3 "$B/publish_pub.py" --gist || echo "gist publish yota failed"

  # Перезагрузить sb-checker на малине, чтобы он сразу проверял новый список,
  # а не ждал 15-минутный интервал (иначе mobile-watch видит старый gist).
  if timeout 20 sshpass -p "${PI_PASS:?}" ssh -o StrictHostKeyChecking=no \
       -o PubkeyAuthentication=no -o ConnectTimeout=8 "$PI_HOST" \
       "systemctl restart sb-checker" >/dev/null 2>&1; then
    echo "sb-checker reloaded on Pi"
  else
    echo "sb-checker reload failed (не критично)"
  fi

  # снимок мобильной подписки: своя история, отдельно от домашней
  SUB_DIR="$OUT" SUB_GOOD=$VPN_OUT/good-yota SUB_FILES=nodes-yota.txt,yota.txt,clash.yaml,singbox.json,index.json SUB_MIN_NODES=3 \
    python3 "$B/sub_snapshot.py" save || echo "снимок yota не снят"

  if [ -x "$B/awg_free_refresh.py" ]; then
    (timeout 420 python3 "$B/awg_free_refresh.py" --group yota) \
      >> "$VPN_OUT/router/awg_free_refresh.log" 2>&1 || echo "awg_free_refresh yota failed (не критично)"
  fi

  python3 "$B/gc_engine.py" || echo "gc failed"

  # Второй reload после доставки/снимка: Gist raw иногда отдаёт старый файл ещё
  # 30–60 секунд после PATCH, и первый restart подхватывает старый список.
  if timeout 20 sshpass -p "${PI_PASS:?}" ssh -o StrictHostKeyChecking=no \
       -o PubkeyAuthentication=no -o ConnectTimeout=8 "$PI_HOST" \
       "systemctl restart sb-checker" >/dev/null 2>&1; then
    echo "sb-checker reloaded on Pi (post-delivery)"
  fi

  # hy2-подписку для мобильного не публикуем: QUIC там не проходит
  echo "=== $(date -Is) done yota ==="
} >> "$LOG" 2>&1
