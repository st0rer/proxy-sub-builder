#!/usr/bin/env bash
# deploy_local.sh — синхронизирует ~/bin с git-репозиторием через симлинки,
# убирая deployment drift и архивируя старые *.bak.* / легаси-обвязки.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPTS_DIR="$REPO_DIR/scripts"
BIN_DIR="${PROXY_SUB_BIN:-$HOME/bin}"
BAK_DIR="$HOME/backups/bin-archive-$(date +%Y%m%d-%H%M%S)"
SYSTEMD_USER="$HOME/.config/systemd/user"

mkdir -p "$BIN_DIR/lib" "$BAK_DIR"

for src in "$SCRIPTS_DIR"/*.py "$SCRIPTS_DIR"/*.sh "$SCRIPTS_DIR"/google-nets.txt; do
    [ -e "$src" ] || continue
    base="$(basename "$src")"
    dst="$BIN_DIR/$base"
    if [ -e "$dst" ] && [ ! -L "$dst" ]; then
        mv "$dst" "$BAK_DIR/$base"
    fi
    ln -sfn "$src" "$dst"
done

if [ -f "$SCRIPTS_DIR/lib/env.sh" ]; then
    dst_env="$BIN_DIR/lib/env.sh"
    if [ -e "$dst_env" ] && [ ! -L "$dst_env" ]; then
        mv "$dst_env" "$BAK_DIR/env.sh"
    fi
    ln -sfn "$SCRIPTS_DIR/lib/env.sh" "$dst_env"
fi

shopt -s nullglob
for junk in "$BIN_DIR"/*.bak.* "$BIN_DIR"/refresh_hy2.sh "$BIN_DIR"/refresh_multi.sh; do
    [ -e "$junk" ] || [ -L "$junk" ] || continue
    mv "$junk" "$BAK_DIR/"
done

if [ -d "$SYSTEMD_USER" ]; then
    for unit in "$REPO_DIR"/systemd/*.timer "$REPO_DIR"/systemd/*.service; do
        [ -f "$unit" ] || continue
        cp "$unit" "$SYSTEMD_USER/$(basename "$unit")"
    done
    systemctl --user daemon-reload >/dev/null 2>&1 || true
fi

rmdir "$BAK_DIR" 2>/dev/null || echo "архивированы старые копии -> $BAK_DIR"
echo "deploy_local: $BIN_DIR синхронизирован с $SCRIPTS_DIR"
