# sing-box-lx: миграция всех площадок (16.12.2026)

Зачем: `sing-box-lx` (форк `Leadaxe/sing-box-lx`, drop-in для sing-box) добавляет то, чего нет
в upstream sing-box 1.13/1.14: транспорт **XHTTP** (`with_xhttp`), REALITY с пост-квантовым
key share `X25519MLKEM768` (Xray ≥ v26.9.8), AmneziaWG, MASQUE/WARP, режимы urltest
(failover/balancer), а также отдаёт Clash API как upstream.
Релиз-эталон: **v1.14.9-lx.56**; ассеты: `sing-box-1.14.9-lx.56-linux-{amd64,arm64,arm64.upx,armv7,mipsle-softfloat,mips-softfloat}[.upx].tar.gz`.

## Статус площадок

| площадка | что | статус |
|---|---|---|
| Радищево — Keenetic Giga III (mipsle, 256 МБ) | `/opt/bin/sing-box` = lx upx (18.4 МБ); `/opt/etc/sing-box/lx.json` (56 нод: xhttp/tls, xhttp/reality, ws, raw/reality, raw/tls + endpoint `my-wireguard` + urltest `auto` + selector `proxy` + inbound `wgprobe` 10809 + redirect 12345); `/opt/etc/init.d/S99sing-box` (лаунчер lx, pidfile оставлен `/opt/var/run/xray.pid` — его проверяет хук `100-singbox.sh`); `/opt/etc/init.d/S98lx-wd` + `/opt/etc/sing-box/lx_wd.sh` (watchdog через Clash API 127.0.0.1:9090, переключение WG без рестарта); `/opt/etc/sing-box/update_from_github.sh` → тянет `yota-sbx.json`, валидирует `sing-box check` | **ПЕРЕВЕДЕН 16.12** (socks 204, mem ~53 %) |
| N100 (x86_64) | `~/bin/sing-box` → lx amd64 (бэкап `sing-box.upstream-1.14.4`); `~/bin/sb-probe` пересобран на ядре lx (бэкап `sb-probe.upstream`); `go-probe/build.sh` сам тянет форк и сабмодули; `sb_verify.transport_block` умеет `xhttp`; `mobile_push.SB_SKIP_NETS` больше не режет xhttp | **ПЕРЕВЕДЕН 16.12** |
| Малина (RPi3 aarch64 DietPi) | план: `/usr/bin/sing-box` (или где лежит) → arm64-lx; `sb-probe-arm64` (lx) уже собран в `go-probe/`; `sb_checker.py` не трогать (использует тот же бинарь sing-box) | НЕ переведена (ZT down) |
| Тургенева (Redmi AX6S, OpenWrt, aarch64) | `/usr/bin/sing-box` 1.13 → arm64-lx (musl static), конфиг `/etc/sing-box/config.json` (tun sb0, gvisor, auto_route=false), watchdog.sh + clash 9090 | НЕ переведена (нет доступа) — приоритет №2 |
| Винокурова (Netis N6, OpenWrt) | уточнить `uname -m` (mt7621? — тогда mipsle-softfloat), аналогично | НЕ переведена |
| Comfast (mt7621, OpenWrt) | прокси нет, только ZT-страховка — не требуется | — |

## Откат Радищево
`/opt/tmp/{S99sing-box.xray.bak, S98xray-wd.off, S97singbox-wg.off, update_from_github.sh.xray.bak}`,
`/opt/bin/xray`, `/opt/etc/xray/config.json`, `/opt/etc/sing-box/wg.json` — на месте.

## Подводные камни

1. **Форк и сборка `sb-probe`.** Модуль форка — тот же `github.com/sagernet/sing-box`, поэтому
   в `go-probe` он подключается local-replace (`./sing-box-lx`), плюс нужны сабмодули форка
   (`submodules/{wireguard-go,sing-tun,gvisor,utls}` — иначе `undefined` методы). Всё это
   теперь делает `go-probe/build.sh`; клон форка в `.gitignore` (49 МБ).
2. **Версия — фиксированная** (`v1.14.9-lx.56`). Форк один мейнтейнер; обновлять осознанно,
   проверяя релиз-ноты, и держать бэкап предыдущего бинаря на каждом хосте.
3. **UPX-сборка** (18 МБ на флешке) при старте распаковывается в RAM (+30–60 МБ RSS).
   На 256 МБ (Giga III) ок; на 128 МБ роутерах — сначала мерить, иначе брать не-upx ассет.
   В init стоит `export GOMEMLIMIT=64MiB`.
4. **OpenWrt:** только musl static (сборки lx musl); перед заменой `uname -m` и
   `sing-box check -c <новый конфиг>`; конфиг 1.13→1.14 может требовать правок
   (route action-формат, deprecated-поля); бэкап `/usr/bin/sing-box` и конфига; помнить,
   что `watchdog.sh`/`apply_prepared.sh` могут ссылаться на путь/имя бинаря.
5. **Clash API уже занят** watchdog'ами на площадках (`127.0.0.1:9090`, selector `proxy`,
   `pinned_node`) — в конфиге площадки `experimental.clash_api.external_controller` сохранять.
6. **XHTTP в конфиге:** `"transport": {"type": "xhttp", "path": "...", "mode": "auto"}` (+ `host`);
   ALPN: HTTP/2 по умолчанию, `["h3"]` — HTTP/3, `["http/1.1"]` — 1.1; с XTLS-Vision несовместим.
7. **`sb-probe` и xhttp:** upstream sing-box xhttp не умел — поэтому раньше xhttp ноды
   отбрасывались (`SB_SKIP_NETS`). N100 `sb-probe` пересобран на ядре lx (умеет xhttp),
   но на малине до замены бинаря остаётся старый — поэтому в `mobile_push` xhttp
   включается только флагом `SB_ALLOW_XHTTP=1` ПОСЛЕ обновления малины.
   (проверено на N100: sb-probe-lx разобрал 33 xhttp-ноды, 1+ живая delay 382 мс)
8. **Порядок выкатки:** сначала N100-проба (проверить, что xhttp-ноды проходят sb-probe-lx),
   потом роутеры; после замены следить память (`free`/`show system`), логи, socks-проверку 204.
9. **Крон-обновление** на Радищево теперь тянет `yota-sbx.json` (не `yota-xray.json`) — при откатe
   на xray вернуть `update_from_github.sh.xray.bak`.
10. Роутер не хранит запасной бинарь: откат xray-ветки держится на `/opt/bin/xray` (не удалять)
    и файлах в `/opt/tmp/`.
