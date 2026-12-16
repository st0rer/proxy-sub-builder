#!/usr/bin/env bash
# build.sh — сборка sb-probe (amd64 + arm64) на ЯДРЕ sing-box-lx (форк Leadaxe/sing-box-lx).
# Форк даёт XHTTP-транспорт (with_xhttp) и REALITY с пост-квантовым key share — без него
# xhttp-ноды пула в пробах не работают (upstream sing-box 1.14 не умеет xhttp).
set -euo pipefail
cd "$(dirname "$0")"
GO=/usr/local/go/bin/go
FORK=sing-box-lx
if [ ! -d "$FORK" ]; then
  git clone -q --depth 1 --branch lx https://github.com/Leadaxe/sing-box-lx "$FORK"
  git -C "$FORK" submodule update --init --depth 1 \
      submodules/wireguard-go submodules/sing-tun submodules/gvisor submodules/utls
  "$GO" mod edit \
      -replace github.com/sagernet/sing-box=./$FORK \
      -replace github.com/sagernet/wireguard-go=./$FORK/submodules/wireguard-go \
      -replace github.com/sagernet/sing-tun=./$FORK/submodules/sing-tun \
      -replace github.com/sagernet/gvisor=./$FORK/submodules/gvisor \
      -replace github.com/metacubex/utls=./$FORK/submodules/utls
  "$GO" mod tidy
fi
tags="with_quic,with_utls,with_xhttp"
mkdir -p /home/claw/bin
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 "$GO" build -tags "$tags" -ldflags="-s -w" -o /home/claw/bin/sb-probe .
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 "$GO" build -tags "$tags" -ldflags="-s -w" -o sb-probe-arm64 .
ls -lh /home/claw/bin/sb-probe sb-probe-arm64
