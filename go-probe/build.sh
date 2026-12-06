#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
GO=/usr/local/go/bin/go
tags="with_quic,with_utls"
mkdir -p /home/claw/bin
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 "$GO" build -tags "$tags" -ldflags="-s -w" -o /home/claw/bin/sb-probe .
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 "$GO" build -tags "$tags" -ldflags="-s -w" -o sb-probe-arm64 .
ls -lh /home/claw/bin/sb-probe sb-probe-arm64
