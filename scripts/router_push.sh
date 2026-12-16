#!/bin/sh
# ~/bin/router_push.sh — положить подготовленный конфиг на роутер Тургенева.
# Роутер применит его своей cron-задачей (apply_prepared.sh) и НЕ будет мерить ноды сам.
set -eu

SRC="${1:-$HOME/vpn_results/router}"
HOST=$(grep -oP '(?<=SCAN_ROUTER=).*' "$HOME/.hermes/secrets/scan.env" 2>/dev/null || true)
[ -n "$HOST" ] || HOST="root@192.168.1.1"
PASS=$(grep -oP '(?<=SCAN_ROUTER_PASS=).*' "$HOME/.hermes/secrets/scan.env")
NOW=$(date -u +%FT%TZ)

[ -s "$SRC/config.json" ] || { echo "нет $SRC/config.json"; exit 1; }
[ -s "$SRC/pinned_node" ] || echo "auto" > "$SRC/pinned_node"

echo "$NOW" > "$SRC/prepared_at"

sshpass -p "$PASS" ssh -o StrictHostKeyChecking=no "$HOST" 'mkdir -p /etc/sing-box/prepared' || {
    echo "роутер недоступен"; exit 1;
}
sshpass -p "$PASS" scp -O -o StrictHostKeyChecking=no \
    "$SRC/config.json" "$SRC/pinned_node" "$SRC/prepared_at" "$HOST:/etc/sing-box/prepared/" || {
    echo "scp не удался"; exit 1;
}
echo "положено на роутер: $(sshpass -p "$PASS" ssh -o StrictHostKeyChecking=no "$HOST" 'ls -la /etc/sing-box/prepared/ | tail -4')"
