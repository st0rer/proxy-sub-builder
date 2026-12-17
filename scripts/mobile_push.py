#!/usr/bin/env python3
"""mobile_push.py — отбор нод, проверенных ИЗ СЕТИ YOTA (малинка за Keenetic).

Домашний скан видит один DPI, мобильный — другой: на Yota режут по отпечатку TLS
и по адресу иначе. Поэтому подписка для телефона проверяется отдельно, с малинки,
которая сидит на USB-модеме Keenetic.

Что делает:
  1. берёт пул (alive.json — ноды, у которых уже ответил порт),
  2. выбирает кандидатов: hy2 первыми, потом vless, потом ss; не больше 2 с адреса,
  3. собирает конфиг mihomo со socks-слушателями (udp: true — нужен для проверки UDP),
  4. заливает конфиг и скрипт на малинку, запускает проверку, забирает результат,
  5. кладёт $PROXY_SUB_HOME/out/mobile_results.json.

Трафик мобильный, поэтому бюджет жёсткий: задержка ~6 КБ/нода, скорость 1 МБ и
только для SPEED_TOP лучших. Типовой прогон на 60 нод ≈ 12–14 МБ.
"""
import json
import os
import socket
import subprocess
import time
import shutil
import urllib.parse
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
import paths  # noqa: E402  (локальные пути проекта)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import find_free_vpn as ffv
import scan_any as sa
import sb_verify as sbv
try:
    import cache_db as cdb
except Exception:
    cdb = None

PI = os.environ.get("PI_HOST") or paths.secret("pi_host", "")
PI_PASS = os.environ.get("PI_PASS") or paths.secret("pi_pass", "")
WORK = "/run/vpntest"          # tmpfs на малинке: SD-карту не изнашиваем
OUT = os.path.join(paths.OUT, "mobile_results.json")
CACHE = paths.CACHE
# Оптимизированные дефолтные квоты под Yota (рассчитываются адаптивно через cdb.compute_yota_budgets)
N_HY2 = int(os.environ.get("PI_N_HY2", "50"))
N_VLESS = int(os.environ.get("PI_N_VLESS", "110"))
N_SS = int(os.environ.get("PI_N_SS", "95"))
N_ANYTLS = int(os.environ.get("PI_N_ANYTLS", "50"))
N_TUIC = int(os.environ.get("PI_N_TUIC", "30"))
N_TROJAN = int(os.environ.get("PI_N_TROJAN", "25"))
N_POOL = int(os.environ.get("PI_N_POOL", "90"))   # добор из web_links
N_SIB = int(os.environ.get("PI_N_SIB", "100"))    # адреса рабочих панелей
PER_ADDR = int(os.environ.get("PI_PER_ADDR", "4"))
MH_MAX_FAILS = int(os.environ.get("PI_MH_MAX_FAILS", "9"))
PER_NET = int(os.environ.get("PI_PER_NET", "5"))  # нод с одной /24: Yota режет диапазонами целиком
API_PORT = 9099
BASE_PORT = 21000
FAST_TCP_PRECHECK = os.environ.get("FAST_TCP_PRECHECK", "1") == "1"
N100_SB_PREFILTER = os.environ.get("N100_SB_PREFILTER", "1") == "1"
N100_PREFILTER_MAX = int(os.environ.get("N100_PREFILTER_MAX", "3600"))


def _net24(host):
    """Первые три октета IPv4 — Yota блокирует подсети, а не отдельные адреса."""
    try:
        import ipaddress
        return str(ipaddress.ip_network(host + "/24", strict=False))
    except Exception:
        return host


BLOCKED_SNIS = (
    "youtube.com", "youtu.be", "googlevideo.com", "instagram.com", "facebook.com",
    "fb.com", "twitter.com", "x.com", "t.co", "rutracker.org", "pornhub.com",
    "discord.com", "telegram.org", "tiktok.com", "bbc.com", "meduza.io",
    "ntc.party", "svoboda.org", "dw.com"
)

RU_WHITELIST_SNIS = (
    ".ru", ".su", ".xn--p1ai", "vk.com", "vk.ru", "yandex.ru", "ya.ru",
    "storage.yandex.net", "dzen.ru", "mail.ru", "gosuslugi.ru", "sberbank.ru",
    "sber.ru", "tinkoff.ru", "t-bank.ru", "ozon.ru", "wildberries.ru", "avito.ru",
    "x5.ru", "ads.x5.ru", "magnit.ru", "max.ru", "selcloud.ru", "selectel.ru",
    "mts.ru", "megafon.ru", "beeline.ru", "tele2.ru", "rostelecom.ru", "rt.ru",
    "kinopoisk.ru", "rutube.ru"
)

GLOBAL_WHITELIST_SNIS = (
    "speed.cloudflare.com", "cloudflare.com", "workers.dev", "pages.dev",
    "microsoft.com", "apple.com", "icloud.com", "bing.com", "yahoo.com",
    "amazon.com", "aws.amazon.com", "samsung.com", "mozilla.org", "github.com"
)


def is_valid_vless(link):
    if "security=none" in link or "encryption=none&security=none" in link:
        return False
    if not ("pbk=" in link or "security=reality" in link or "security=tls" in link or "tls" in link):
        return False
    lower = link.lower()
    for b in BLOCKED_SNIS:
        if f"sni={b}" in lower or f"host={b}" in lower:
            return False
    return True


SS_VALID_METHODS = (
    "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
)


def is_valid_ss(link):
    lower = link.lower()
    if any(m in lower for m in SS_VALID_METHODS):
        return True
    try:
        rest = link.split("://", 1)[1].split("#")[0].split("?")[0]
        if "@" in rest:
            userinfo = rest.split("@", 1)[0]
        else:
            userinfo = rest
        import base64
        padded = userinfo + "=" * (-len(userinfo) % 4)
        dec = base64.b64decode(padded).decode("latin1", errors="ignore")
        method = dec.split(":")[0].lower()
        return method in SS_VALID_METHODS
    except Exception:
        return False


def diverse_by_net(links, per_net=None):
    """Не больше per_net нод с одной /24: иначе пул забивается одной подсетью,
    которую Yota режет целиком, и половина кандидатов мертва ещё до отправки."""
    per_net = PER_NET if per_net is None else per_net
    seen = {}
    out = []
    for l in links:
        a = sa._host_of(l)
        key = _net24(a[0]) if a else l
        if seen.get(key, 0) >= per_net:
            continue
        seen[key] = seen.get(key, 0) + 1
        out.append(l)
    return out


def filter_live_tcp(links, timeout=1.6, max_workers=48):
    """Быстрая проверка доступности TCP-порта прямо на N100 перед отправкой на малинку.
    Отсеивает ноды с закрытыми портами за 2-4 секунды, избавляя слабый CPU Raspberry Pi 3
    от сотен секунд бессмысленных проверок мертвого пула в фазе RECOVERY.
    """
    if not FAST_TCP_PRECHECK or not links:
        return list(links)
    if cdb is not None and len(links) >= 200:
        try:
            udp_pass = [l for l in links if l.split("://")[0] in ("hy2", "hysteria2", "hysteria", "tuic")]
            tcp_cands = [l for l in links if l.split("://")[0] not in ("hy2", "hysteria2", "hysteria", "tuic")]
            tcp_ok = cdb.async_tcp_tls_prefilter(
                tcp_cands, sa._host_of, check_tls=False,
                tcp_timeout=float(timeout), concurrency=256,
            )
            return udp_pass + tcp_ok
        except Exception:
            pass

    def probe_one(l):
        proto = l.split("://")[0]
        if proto in ("hy2", "hysteria2", "hysteria", "tuic"):
            return l
        a = sa._host_of(l)
        if not a:
            return None
        try:
            with socket.create_connection((a[0], int(a[1])), timeout=timeout):
                return l
        except Exception:
            return None

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        return [l for l in ex.map(probe_one, links) if l is not None]


def prefilter_live_n100(links, timeout=8, par=24):
    """Протокольная проверка сырых кандидатов на N100 (500 Мбит/с, 0 байт LTE-трафика).

    Отсеивает ~85% мёртвых аккаунтов/ключей ДО отправки на малинку, чтобы Pi тратил
    мобильный трафик только на проверку пробития DPI Yota у реально рабочих нод.
    """
    if not links:
        return []
    if not FAST_TCP_PRECHECK or not N100_SB_PREFILTER or not os.path.exists(sbv.SB_PROBE):
        return list(links)
    nodes = sbv.build_probe_nodes(
        list(dict.fromkeys(links))[:N100_PREFILTER_MAX],
        prefix="p",
        enable_fragment=False,
        filter_fn=sa._sb_supported,
        dedupe=True,
    )
    if not nodes:
        return []
    t0 = time.time()
    workers = int(os.environ.get("N100_PREFILTER_WORKERS", "2"))
    rows = sbv.run_sb_probe_sharded(
        nodes,
        workers=workers,
        probe_bin=sbv.SB_PROBE,
        mode="latency",
        par=par,
        timeout=timeout,
        tries=2,
        check_16k=False,
        ip=False,
        speed_top=0,
    )
    if rows is None:
        return list(links)
    alive_rows = [r for r in rows if r.get("alive") and r.get("link")]
    alive_rows.sort(key=lambda r: int(r.get("delay") or 9999))
    print(
        f"  N100 sb-probe предфильтр (0 МБ LTE): {len(alive_rows)}/{len(nodes)} протокольно живы за {time.time() - t0:.1f}s",
        flush=True,
    )
    return [r["link"] for r in alive_rows]


def ssh(cmd, input_bytes=None, timeout=900):
    args = ["sshpass", "-p", PI_PASS, "ssh", "-o", "StrictHostKeyChecking=no",
            "-o", "PubkeyAuthentication=no", "-o", "ConnectTimeout=10", PI, cmd]
    return subprocess.run(args, input=input_bytes, capture_output=True, timeout=timeout)


def mobile_history_path():
    return os.path.join(CACHE, "mobile_history.json")


def pick_candidates():
    # Адаптивные квоты по реальной статистике прошлых прогонов Pi (с уважением к PI_N_*)
    budgets = cdb.compute_yota_budgets(os.path.join(CACHE, "runs")) if cdb is not None else {
        "hy2": N_HY2, "vless": N_VLESS, "ss": N_SS,
        "anytls": N_ANYTLS, "tuic": N_TUIC, "trojan": N_TROJAN,
    }
    b_hy2, b_vless, b_ss = budgets["hy2"], budgets["vless"], budgets["ss"]
    b_any, b_tuic, b_tr = budgets["anytls"], budgets["tuic"], budgets["trojan"]

    # Подсети /24 с 0% проходимости на последних прогонах Pi (Yota) — пропускаем, не сжигая мобильный трафик
    yota_dead_nets = set()
    try:
        import glob as _glob
        net_tot, net_ok = {}, {}
        for _rp in sorted(_glob.glob(os.path.join(CACHE, "runs", "*", "run.json")))[-8:]:
            try:
                _rd = json.load(open(_rp, encoding="utf-8"))
            except Exception:
                continue
            for _row in _rd.get("out") or []:
                _a = sa._host_of(_row.get("link") or "")
                if not _a:
                    continue
                _n24 = _net24(_a[0])
                net_tot[_n24] = net_tot.get(_n24, 0) + 1
                if _row.get("delay"):
                    net_ok[_n24] = net_ok.get(_n24, 0) + 1
        yota_dead_nets = {n for n, t in net_tot.items() if t >= 8 and net_ok.get(n, 0) == 0}
    except Exception:
        pass

    def _host_blocked(host):
        if not host:
            return True
        if cdb is not None:
            if cdb.is_trap_host(host):
                return True
            if "." in host and host.replace(".", "").isdigit():
                g = cdb.geoip_lookup(host)
                if g.get("cc") in ("RU", "BY", "IR", "KP", "CN"):
                    return True
        return host in known_blocked_ips or _net24(host) in yota_dead_nets

    # 1. Извлекаем проверенные ноды из verified.json и исключаем RU-выходы (для Gemini они гарантированный 403)
    verif_f = os.path.join(CACHE, "verified.json")
    known_ru = set()
    known_blocked_ips = set()
    verified_non_ru = []
    if os.path.exists(verif_f):
        try:
            with open(verif_f, encoding="utf-8") as f:
                verified = json.load(f)
            for v in verified:
                cc = (v.get("cc") or "").upper()
                link = v.get("link", "")
                if cc in ("RU", "BY", "IR", "KP", "CN"):
                    if link:
                        known_ru.add(link)
                    a = sa._host_of(link)
                    if a:
                        known_blocked_ips.add(a[0])
                elif link:
                    verified_non_ru.append(v)
        except Exception:
            pass

    for hname in ("history.json", "mobile_history.json"):
        hp = os.path.join(CACHE, hname)
        if os.path.exists(hp):
            try:
                hd = json.load(open(hp, encoding="utf-8"))
                if isinstance(hd, dict):
                    for lk, hv in hd.items():
                        if isinstance(hv, dict) and str(hv.get("cc", "")).upper() in ("RU", "BY", "IR", "KP", "CN"):
                            known_ru.add(lk)
                            a = sa._host_of(lk)
                            if a:
                                known_blocked_ips.add(a[0])
            except Exception:
                pass
    try:
        geo_cache = sa._load_geo_cache() if hasattr(sa, "_load_geo_cache") else {}
        for ip_k, gv in geo_cache.items():
            if isinstance(gv, dict) and str(gv.get("cc", "")).upper() in ("RU", "BY", "IR", "KP", "CN"):
                known_blocked_ips.add(ip_k)
    except Exception:
        pass

    alive_f = os.path.join(CACHE, "alive.json")
    if os.path.exists(alive_f):
        try:
            with open(alive_f, encoding="utf-8") as f:
                alive = json.load(f)
        except Exception:
            alive = {}
    else:
        alive = {}
    is_h2 = lambda l: l.startswith(("hy2://", "hysteria2://", "hysteria://"))
    fam = lambda l: "hy2" if is_h2(l) else l.split("://")[0]
    groups = {"hy2": [], "vless": [], "ss": [], "anytls": [], "tuic": [], "trojan": []}

    # Сортируем verified_non_ru по скорости N100 и задержке, затем добавляем в группы
    verified_non_ru.sort(
        key=lambda v: (
            -(float(v.get("speed_MBps") or 0.0)),
            int(v.get("delay") or 9999),
        )
    )
    seen_verif = set()
    for v in verified_non_ru:
        l = v.get("link")
        if not l or l in known_ru or l in seen_verif:
            continue
        a = sa._host_of(l)
        if a and _host_blocked(a[0]):
            continue
        f = fam(l)
        if f in groups:
            groups[f].append((l, v.get("delay", 100), float(v.get("speed_MBps") or 0.0)))
            seen_verif.add(l)

    # Приоритетно возвращаем свежие проверенные на Yota ноды из mobile_history.json (< 48ч, <=1 сбой)
    mhist_early_f = mobile_history_path()
    now_mhist = time.time()
    if os.path.exists(mhist_early_f):
        try:
            mh = json.load(open(mhist_early_f, encoding="utf-8"))
            if isinstance(mh, dict):
                mh_rows = []
                for lk, hv in mh.items():
                    if not isinstance(hv, dict) or lk in known_ru or lk in seen_verif:
                        continue
                    ts = float(hv.get("ts") or 0.0)
                    fails = int(hv.get("consecutive_fails") or 0)
                    if now_mhist - ts > 7 * 86400 or fails > MH_MAX_FAILS:
                        continue
                    a = sa._host_of(lk)
                    if a and _host_blocked(a[0]):
                        continue
                    sp = float(hv.get("speed") or 0.0)
                    is_gem = 1 if hv.get("gemini") == "ok" else 0
                    mh_rows.append((is_gem, -fails, sp, ts, lk, int(hv.get("delay") or 200)))
                mh_rows.sort(reverse=True)
                for _g, _nf, sp, _ts, lk, dly in mh_rows:
                    f = fam(lk)
                    if f in groups:
                        groups[f].append((lk, dly, max(sp, 0.2)))
                        seen_verif.add(lk)
        except Exception:
            pass

    # Проверенные ноды (runs_ok>=3, без подряд идущих сбоев) — держим их в кандидатах первыми,
    # даже если семье досталась маленькая квота. Замер 15.12: ядро из 13 рабочих ss-нод с
    # runs_ok 8-16 не попадало в квоту ss (14 при запасе 68) и через 24ч выпадало из подписки.
    proven = set()
    try:
        _mh_proven = json.load(open(mobile_history_path(), encoding="utf-8"))
        if isinstance(_mh_proven, dict):
            for _lk, _hv in _mh_proven.items():
                if isinstance(_hv, dict) and int(_hv.get("runs_ok") or 0) >= 3 \
                        and int(_hv.get("consecutive_fails") or 0) == 0:
                    proven.add(_lk)
    except Exception:
        proven = set()

    # Добираем свежие быстрые не-RU ноды из history.json N100 (< 24ч, speed >= 0.05 МБ/с)
    hist_home_f = os.path.join(CACHE, "history.json")
    now_home = time.time()
    # Замер 15.12: history.json/alive.json с N100 дают на Yota 7% живых (4 из 59) и занимают
    # 40% слотов кандидатов, тогда как verified — 66%, mobile_history — 24-89%.
    # По умолчанию для Yota их не берём (PI_SKIP_HOME_LISTS=0 возвращает старое поведение).
    _skip_home_lists = os.environ.get("PI_SKIP_HOME_LISTS", "1") == "1"
    if os.path.exists(hist_home_f) and not _skip_home_lists:
        try:
            hh = json.load(open(hist_home_f, encoding="utf-8"))
            if isinstance(hh, dict):
                hh_rows = []
                for lk, hv in hh.items():
                    if not isinstance(hv, dict) or lk in known_ru or lk in seen_verif:
                        continue
                    sp = float(hv.get("speed") or 0.0)
                    ts = float(hv.get("ts") or 0.0)
                    cc = str(hv.get("cc") or "").upper()
                    if sp < 0.05 or now_home - ts > 86400 or cc in ("RU", "BY", "IR", "KP", "CN"):
                        continue
                    if int(hv.get("consecutive_fails") or 0) > 0:
                        continue
                    a = sa._host_of(lk)
                    if a and _host_blocked(a[0]):
                        continue
                    hh_rows.append((lk, int(hv.get("delay") or 200), sp))
                hh_rows.sort(key=lambda x: (-x[2], x[1]))
                for lk, dly, sp in hh_rows:
                    f = fam(lk)
                    if f in groups:
                        groups[f].append((lk, dly, sp))
                        seen_verif.add(lk)
        except Exception:
            pass

    # Затем добавляем ноды из alive.json (если их ещё нет в groups)
    seen_in_groups = {item[0] for g in groups.values() for item in g}
    for link, delay in ([] if _skip_home_lists else sorted(alive.items(), key=lambda kv: kv[1])):
        if link in known_ru or link in seen_in_groups:
            continue
        a = sa._host_of(link)
        if a and _host_blocked(a[0]):
            continue
        f = fam(link)
        if f in groups:
            groups[f].append((link, delay, 0.0))
            seen_in_groups.add(link)

    # Квоты по фактическому запасу (замер 15.12.2026): адаптивные квоты держали
    # anytls=100 при 17 доступных, trojan=100 при 27, hy2=50 при 7, а vless стоял на полу 45
    # при 171 доступной ноде — на Pi уходило 99 кандидатов вместо ~230. Остаток отдан семьям
    # с реальным запасом (ss не трогаем: у него отдача 3%, ему хватает пола 10).
    _supply = {f: len(groups[f]) for f in groups}
    _bud = {"hy2": b_hy2, "vless": b_vless, "ss": b_ss, "anytls": b_any, "tuic": b_tuic, "trojan": b_tr}
    _leftover = sum(max(0, _bud[f] - _supply[f]) for f in _bud if f != "ss")
    for f in ("anytls", "tuic", "hy2", "trojan", "vless"):
        room = _supply[f] - _bud[f]
        if room > 0 and _leftover > 0:
            add = min(room, _leftover)
            _bud[f] += add
            _leftover -= add
    b_hy2, b_vless, b_ss, b_any, b_tuic, b_tr = (
        _bud["hy2"], _bud["vless"], _bud["ss"], _bud["anytls"], _bud["tuic"], _bud["trojan"])
    print(f"  запас по семьям: {_supply} -> квоты {_bud}", flush=True)

    def vless_pri(item):
        link, delay, sp = item
        if not is_valid_vless(link):
            return (999, -sp, delay)
        lower = link.lower()
        is_reality = ("pbk=" in link or "security=reality" in link)
        is_ru_sni = any(dom in lower for dom in RU_WHITELIST_SNIS)
        is_global_sni = any(dom in lower for dom in GLOBAL_WHITELIST_SNIS)
        a = sa._host_of(link)
        non_std_port = (a[1] != 443) if a else False
        pri = 0
        if sp >= 1.0: pri += 20
        elif sp > 0.05: pri += 10
        if is_ru_sni: pri += 35
        elif is_global_sni: pri += 20
        if is_reality: pri += 25
        if non_std_port: pri += 10
        if link in proven: pri += 30
        return (-pri, -sp, delay)

    def hy2_pri(item):
        link, delay, sp = item
        # На Yota порт UDP 443 режется оператором: приоритет non-443 и obfs
        a = sa._host_of(link)
        port = a[1] if a else 443
        non_std_port = (port != 443)
        has_obfs = "obfs=" in link or "salamander" in link
        pri = 0
        if sp >= 1.0: pri += 6
        if non_std_port: pri += 5
        if has_obfs: pri += 4
        if not non_std_port and not has_obfs: pri -= 10
        if link in proven: pri += 10
        return (-pri, -sp, delay)

    groups["vless"].sort(key=vless_pri)
    groups["hy2"].sort(key=hy2_pri)
    for _fam in ("anytls", "tuic", "ss", "trojan"):
        groups[_fam].sort(key=lambda item: (0 if item[0] in proven else 1, -item[2], item[1]))

    picked, per_addr = [], {}
    # Первыми берём протоколы с максимальной конверсией на Yota: anytls, tuic, ss, non-443 hy2, затем vless и trojan
    for f, budget in (("anytls", b_any), ("tuic", b_tuic), ("ss", b_ss),
                      ("hy2", b_hy2), ("vless", b_vless), ("trojan", b_tr)):
        taken = 0
        for link, delay, _sp in groups[f]:
            a = sa._host_of(link)
            if not a:
                continue
            if per_addr.get(a, 0) >= PER_ADDR:
                continue
            per_addr[a] = per_addr.get(a, 0) + 1
            picked.append(link)
            taken += 1
            if taken >= budget:
                break

    # Добор VLESS и Shadowsocks из all_links.json:
    # alive.json часто содержит мало TCP-нод (большинство hy2).
    # В all_links.json лежат тысячи Reality VLESS и SS.
    # Проверяем TCP-порт на N100 и добираем до квоты!
    pool_f = os.path.join(CACHE, "all_links.json")
    if os.path.exists(pool_f):
        try:
            with open(pool_f, encoding="utf-8") as f:
                pool = json.load(f)
        except Exception:
            pool = []
    else:
        pool = []

    tested_f = os.path.join(CACHE, "mobile_tested.json")
    if os.path.exists(tested_f):
        try:
            with open(tested_f, encoding="utf-8") as f:
                mtested = json.load(f)
        except Exception:
            mtested = {}
    else:
        mtested = {}
    now_ts = int(time.time())
    # 2 часа локаута вместо 48 ч, чтобы не морить пул голодом при разовых мобильных сбоях
    mtested = {k: v for k, v in mtested.items() if now_ts - v < 7200}

    picked_set = set(picked)
    verified_picked = len(picked)
    verif_enough = int(os.environ.get("PI_VERIFIED_ENOUGH", "120"))
    raw_cap = int(os.environ.get("PI_RAW_CAP", "30"))
    skip_raw_pool = verified_picked >= verif_enough
    limit_raw_pool = verified_picked >= 25
    if verified_picked:
        print(f"  от рабочих нод N100 (verified/history/alive): {verified_picked} кандидатов", flush=True)

    def _is_cf_or_aws(link):
        low = link.lower()
        a = sa._host_of(link)
        h = a[0] if a else ""
        if h.startswith(("162.159.", "170.114.", "104.16.", "104.17.", "104.18.", "104.19.", "104.20.", "104.21.", "104.22.", "104.24.", "104.25.", "104.26.", "104.27.", "172.64.", "172.65.", "172.66.", "172.67.")):
            return True
        if "console.aws.amazon.com" in low or "bigairport.com" in low:
            return True
        return False

    def vless_cand_pri(l):
        lower = l.lower()
        is_reality = ("pbk=" in l or "security=reality" in l)
        is_grpc = ("type=grpc" in lower)
        is_ws = ("type=ws" in lower or "type=httpupgrade" in lower)
        is_ru = any(dom in lower for dom in RU_WHITELIST_SNIS)
        is_global = any(dom in lower for dom in GLOBAL_WHITELIST_SNIS)
        a = sa._host_of(l)
        is_non_443 = (a[1] != 443) if a else False
        pri = 0
        # Замер по 12 прогонам Yota: ws 13%, reality (не-RU) 14%, trojan/anytls 39%,
        # а RU-SNI reality — 0.4% (549 проверок -> 2 живых). Поэтому RU-SNI вниз, ws/reality вверх.
        if is_ws: pri += 45
        elif is_reality and not is_ru: pri += 40
        elif is_reality and is_ru: pri -= 30
        if is_grpc and is_reality: pri += 15
        if is_global: pri += 15
        if is_non_443: pri += 10
        if _is_cf_or_aws(l): pri -= 30       # CF/AWS часто режутся ТСПУ Yota в других регионах
        return -pri

    # Единый протокольный добор из all_links.json + web_links.txt через N100 sb-probe (-mode latency):
    # проверяем до N100_PREFILTER_MAX кандидатов на 500 Мбит/с дома и шлём на Pi ТОЛЬКО реально живые аккаунты!
    if not skip_raw_pool:
        combined_pool = list(pool)
        web_f = os.path.join(CACHE, "web_links.txt")
        if os.path.exists(web_f):
            try:
                with open(web_f, encoding="utf-8") as f:
                    for raw_line in reversed(f.readlines()[-8000:]):
                        wl = raw_line.strip()
                        if wl.startswith(("vless://", "trojan://", "anytls://", "hy2://", "hysteria2://", "ss://", "tuic://")):
                            combined_pool.append(wl)
            except Exception:
                pass

        # Подгружаем карту источников и Yota UCB/ROI из collector.db, чтобы лидеры Yota
        # (nomorewalls, au1rxx_hy2, barabara, igareck, radikal, nikita_1) шли первыми, а блоатеры отсекались
        link_src_map = {}
        lsm_f = os.path.join(CACHE, "link_sources.json")
        if os.path.exists(lsm_f):
            try:
                link_src_map = json.load(open(lsm_f, encoding="utf-8"))
            except Exception:
                pass
        yota_ucb, home_ucb = {}, {}
        if cdb is not None and link_src_map:
            try:
                _db = cdb.CollectorDB()
                srcs = set(link_src_map.values())
                yota_ucb = _db.get_ucb_source_weights("yota", srcs)
                home_ucb = _db.get_ucb_source_weights("home", srcs)
                _db.close()
            except Exception:
                pass

        def _yota_src_score(link):
            src = link_src_map.get(link.split("#", 1)[0]) or link_src_map.get(link) or ""
            if not src:
                return 0.25
            yi = yota_ucb.get(src) or {}
            hi = home_ucb.get(src) or {}
            if yi.get("tested", 0) >= 10:
                return float(yi.get("score", 0.25))
            return float(hi.get("score", 0.25))

        def _is_src_bloater(link):
            src = link_src_map.get(link.split("#", 1)[0]) or link_src_map.get(link) or ""
            if not src:
                return False
            yi = yota_ucb.get(src) or {}
            hi = home_ucb.get(src) or {}
            if yi.get("bloater"):
                return True
            if hi.get("bloater") and yi.get("alive", 0) == 0:
                return True
            return False

        raw_buckets = {"trojan": [], "anytls": [], "vless": [], "ss": [], "hy2": [], "tuic": []}
        seen_raw = set(picked_set)
        skipped_bloater = 0
        for l in combined_pool:
            if l in seen_raw or l in known_ru or l in mtested:
                continue
            if _is_src_bloater(l):
                skipped_bloater += 1
                continue
            f = fam(l)
            if f not in raw_buckets:
                continue
            a = sa._host_of(l)
            if not a or _host_blocked(a[0]) or per_addr.get(a, 0) >= PER_ADDR:
                continue
            if f == "vless" and not is_valid_vless(l):
                continue
            if f == "ss" and not is_valid_ss(l):
                continue
            if f == "hy2":
                port = a[1] if a else 443
                if port == 443 and "obfs=" not in l and "salamander" not in l:
                    continue
            seen_raw.add(l)
            raw_buckets[f].append(l)
        if skipped_bloater:
            print(f"  отсеяно ссылок из блоатер-источников до предфильтра: {skipped_bloater}", flush=True)

        raw_buckets["vless"].sort(key=lambda l: (-round(_yota_src_score(l), 2), vless_cand_pri(l)))
        raw_buckets["hy2"].sort(key=lambda l: (
            -round(_yota_src_score(l), 2),
            -((2 if (sa._host_of(l) or (None, 443))[1] != 443 else 0)
              + (1 if ("obfs=" in l or "salamander" in l) else 0)),
        ))
        for _pf in ("trojan", "anytls", "ss", "tuic"):
            raw_buckets[_pf].sort(key=lambda l: -round(_yota_src_score(l), 2))

        target_budgets = {
            "trojan": b_tr,
            "anytls": b_any,
            "vless": b_vless,
            "ss": b_ss,
            "hy2": b_hy2,
            "tuic": b_tuic,
        }
        batch_for_prefilter = []
        # Сначала ВСЕ приоритетные Yota-кандидаты (RU-SNI Reality, gRPC Reality, AnyTLS) — даже из недавнего mtested!
        priority_extra = []
        seen_pe = set(picked_set)
        for l in combined_pool:
            if l in seen_pe or l in known_ru or _is_src_bloater(l):
                continue
            low = l.lower()
            # 12 прогонов Yota: RU-SNI reality 0.4% живых (549 проверок -> 2), а ws / reality-не-RU /
            # trojan / anytls — 13-39%. Приоритет добора — по ним, а не по RU-SNI.
            is_any = l.startswith("anytls://")
            is_ws = l.startswith("vless://") and ("type=ws" in low or "type=httpupgrade" in low)
            is_real = l.startswith("vless://") and ("security=reality" in low or "pbk=" in low) and not any(d in low for d in RU_WHITELIST_SNIS)
            is_trojan = l.startswith("trojan://")
            if not (is_any or is_ws or is_real or is_trojan):
                continue
            a = sa._host_of(l)
            if not a or _host_blocked(a[0]) or per_addr.get(a, 0) >= PER_ADDR:
                continue
            if l.startswith("vless://") and not is_valid_vless(l):
                continue
            seen_pe.add(l)
            priority_extra.append(l)
        batch_for_prefilter.extend(priority_extra[:1500])

        # Затем массовый добор по протоколам под N100 prefilter (до N100_PREFILTER_MAX TCP-живых, 0 байт LTE)
        mult_map = {"vless": 30, "trojan": 25, "anytls": 25, "ss": 12, "hy2": 15, "tuic": 10}
        for f in ("anytls", "vless", "trojan", "hy2", "ss", "tuic"):
            cur = sum(1 for l in picked if fam(l) == f)
            need = max(0, target_budgets[f] - cur)
            if need <= 0:
                continue
            take_raw = min(len(raw_buckets[f]), max(need * mult_map[f], 250))
            for l in raw_buckets[f][:take_raw]:
                if l not in seen_pe:
                    seen_pe.add(l)
                    batch_for_prefilter.append(l)

        if batch_for_prefilter:
            tcp_ok = filter_live_tcp(batch_for_prefilter)
            proto_ok = prefilter_live_n100(tcp_ok)
            for f in ("trojan", "anytls", "vless", "ss", "hy2", "tuic"):
                cur = sum(1 for l in picked if fam(l) == f)
                cap = target_budgets[f]
                if cur >= cap:
                    continue
                for l in proto_ok:
                    if fam(l) != f or l in picked_set:
                        continue
                    a = sa._host_of(l)
                    if not a or per_addr.get(a, 0) >= PER_ADDR:
                        continue
                    per_addr[a] = per_addr.get(a, 0) + 1
                    picked.append(l)
                    picked_set.add(l)
                    cur += 1
                    if cur >= cap:
                        break

    # «Родственники» рабочей панели: тот же сильный uuid/пароль (<48ч), другой входной адрес.
    good_keys = set()
    try:
        hist_all = json.load(open(mobile_history_path()))
        for l, v in hist_all.items():
            if not isinstance(v, dict):
                continue
            if ((v.get("speed") or 0) > 0 or v.get("runs_ok", 0) > v.get("consecutive_fails", 0)) and (now_ts - float(v.get("ts") or 0) < 48 * 3600):
                pr = ffv.link_to_proxy(l, "x")
                cred = str(pr.get("uuid") or pr.get("password") or "") if pr else ""
                if len(cred) >= 10:
                    good_keys.add((pr.get("type"), cred))
    except Exception:
        pass
    for l in picked:
        pr = ffv.link_to_proxy(l, "x")
        cred = str(pr.get("uuid") or pr.get("password") or "") if pr else ""
        if len(cred) >= 10:
            good_keys.add((pr.get("type"), cred))
    if good_keys and pool and not skip_raw_pool:
        sib_cands = []
        for l in pool:
            if l in picked_set or l in known_ru:
                continue
            pr = ffv.link_to_proxy(l, "x")
            if not pr:
                continue
            cred = str(pr.get("uuid") or pr.get("password") or "")
            if len(cred) < 10 or (pr.get("type"), cred) not in good_keys:
                continue
            a = sa._host_of(l)
            if not a or _host_blocked(a[0]) or per_addr.get(a, 0) >= PER_ADDR:
                continue
            sib_cands.append(l)
            if len(sib_cands) >= N_SIB * 4:
                break
        live_sib = prefilter_live_n100(filter_live_tcp(sib_cands))
        taken_sib = 0
        for l in live_sib:
            a = sa._host_of(l)
            if not a or per_addr.get(a, 0) >= PER_ADDR:
                continue
            per_addr[a] = per_addr.get(a, 0) + 1
            picked.append(l)
            picked_set.add(l)
            taken_sib += 1
            if taken_sib >= N_SIB:
                break

    # Ноды из mobile_history.json: прогоняем через N100 sb-probe, чтобы не слать 150 мёртвых трупов на Pi!
    hist_f = os.path.join(CACHE, "mobile_history.json")
    if os.path.exists(hist_f):
        hist = json.load(open(hist_f))
        have = set(picked)
        def hist_sort_key(item):
            _, v = item
            is_gem = 1 if v.get("gemini") == "ok" else 0
            fails = v.get("consecutive_fails", 0)
            score = v.get("score", 0)
            return (-is_gem, fails, -score, -v.get("ts", 0))
        hist_cands = []
        for link, _v in sorted(hist.items(), key=hist_sort_key):
            if link in have or link in known_ru:
                continue
            a = sa._host_of(link)
            if not a or a[0] in known_blocked_ips or per_addr.get(a, 0) >= PER_ADDR:
                continue
            hist_cands.append(link)
        live_hist = filter_live_tcp(hist_cands[:260])
        for link in live_hist:
            a = sa._host_of(link)
            if not a or per_addr.get(a, 0) >= PER_ADDR:
                continue
            per_addr[a] = per_addr.get(a, 0) + 1
            picked.append(link)
            if len(picked) % 10 == 0 and len(picked) > N_HY2 + N_VLESS + N_SS + N_ANYTLS + N_TUIC + 30:
                break

    if FAST_TCP_PRECHECK:
        before_dns = len(picked)
        picked = sa.batch_dns_alive(picked)
        if len(picked) < before_dns:
            print(f"  DNS NXDOMAIN предфильтр: {before_dns} -> {len(picked)} кандидатов")

    # Разнообразие по подсетям: Yota режет диапазоны целиком, поэтому десяток
    # нод из одной /24 даёт один шанс на всех. Режем до PER_NET на подсеть.
    # Прямой канал RU-whitelist -> Pi (в обход домашнего N100 sb-probe!):
    # замер показал 6.5% живых на Yota (2/31) при 0% на домашнем провайдере N100,
    # т.к. мобильные whitelist-ноды часто доступны только из мобильных сетей РФ.
    if not skip_raw_pool and pool:
        _wl_srcs = {"igareck_wl", "igareck_wl_all", "igareck_wl_chk", "zieng2_wl_uni", "zieng2_wl_lite", "kort_runsni", "flat447_white", "wlunlocker_wl", "void_bypass", "darkroyalt_12"}
        _lsm = {}
        try:
            _lsm = json.load(open(os.path.join(CACHE, "link_sources.json"), encoding="utf-8"))
        except Exception:
            pass
        wl_direct = []
        for l in pool:
            if l in picked_set or l in known_ru or not l.startswith("vless://"):
                continue
            if not is_valid_vless(l):
                continue
            src = _lsm.get(l.split("#", 1)[0]) or _lsm.get(l) or ""
            low = l.lower()
            is_ru_real = ("security=reality" in low or "pbk=" in low) and any(d in low for d in RU_WHITELIST_SNIS)
            if src not in _wl_srcs and not is_ru_real:
                continue
            a = sa._host_of(l)
            if not a or _host_blocked(a[0]) or per_addr.get(a, 0) >= PER_ADDR:
                continue
            wl_direct.append(l)
        if wl_direct:
            # Прямой канал RU-whitelist раньше гнал 180 кандидатов, но за 12 прогонов дал 2 живых
            # из 555 проверок (0.4%) — держим только небольшой срез для разнообразия.
            wl_direct = wl_direct[:40]
            for l in wl_direct:
                a = sa._host_of(l)
                if not a or per_addr.get(a, 0) >= PER_ADDR:
                    continue
                per_addr[a] = per_addr.get(a, 0) + 1
                picked.append(l)
                picked_set.add(l)
            print(f"  прямой канал RU-whitelist -> Pi (мимо N100): +{len(wl_direct)} кандидатов", flush=True)

    # --- Расширение пула для Yota ротацией бэклога all_links (8ч-бакет).
    # Приоритет — родственные хосты/подсети уже живых на Yota (mobile_history, verified);
    # только TCP-семейства (vless/trojan/ss/anytls/vmess), без недавно проверенных (<48ч).
    # Умный отбор: пропускаем те же host:port и /24, что уже набраны (иначе половина
    # добора схлопывалась в dedupe/diverse_by_net: 300 бэклога давали лишь +17 нод).
    try:
        _bl_n = int(os.environ.get("PI_BACKLOG", "300"))
    except Exception:
        _bl_n = 300
    if _bl_n > 0:
        try:
            import hashlib
            _allp = os.path.join(CACHE, "all_links.json")
            _tested = json.load(open(os.path.join(CACHE, "mobile_tested.json"), encoding="utf-8")) if os.path.exists(os.path.join(CACHE, "mobile_tested.json")) else {}
            _good_hosts, _good_nets = set(), set()
            for _lk, _hv in (json.load(open(mobile_history_path(), encoding="utf-8")) if os.path.exists(mobile_history_path()) else {}).items():
                if isinstance(_hv, dict) and int(_hv.get("runs_ok") or 0) > 0:
                    try:
                        _h = (urllib.parse.urlsplit(_lk).hostname or "").lower()
                    except Exception:
                        _h = ""
                    if _h:
                        _good_hosts.add(_h)
                        if _h.count(".") == 3 and _h.replace(".", "").isdigit():
                            _good_nets.add(".".join(_h.split(".")[:3]))
            try:
                for _v in json.load(open(os.path.join(CACHE, "verified.json"), encoding="utf-8")):
                    if isinstance(_v, dict) and _v.get("link"):
                        _h = (urllib.parse.urlsplit(_v["link"]).hostname or "").lower()
                        if _h and (str(_v.get("gemini")) == "ok" or float(_v.get("speed_MBps") or 0) >= 0.1):
                            _good_hosts.add(_h)
            except Exception:
                pass
            # что уже набрано: аккаунты host:port и заполненность /24
            _seen_hp, _net_seen = set(), {}
            for _pl in picked:
                _a = sa._host_of(_pl)
                if not _a:
                    continue
                _seen_hp.add((fam(_pl), str(_a[0]).lower(), _a[1]))
                _nk = _net24(_a[0])
                _net_seen[_nk] = _net_seen.get(_nk, 0) + 1
            _bucket = str(int(time.time() // 28800))
            _now = time.time()
            _sib, _rot = [], []
            _have = set(picked) | set(picked_set)
            if os.path.exists(_allp):
                for _l in json.load(open(_allp, encoding="utf-8")):
                    if not isinstance(_l, str):
                        continue
                    _l = _l.strip()
                    if _l in _have or "://" not in _l:
                        continue
                    if not _l.startswith(("vless://", "trojan://", "ss://", "anytls://", "vmess://")):
                        continue
                    _ts = _tested.get(_l) or _tested.get(_l.split("#", 1)[0]) or 0
                    if _ts and _now - float(_ts) < 48 * 3600:
                        continue
                    _a = sa._host_of(_l)
                    if not _a:
                        continue
                    _h = str(_a[0]).lower()
                    if (fam(_l), _h, _a[1]) in _seen_hp:
                        continue
                    _nk = _net24(_h)
                    if _net_seen.get(_nk, 0) >= PER_NET:
                        continue
                    _key = hashlib.md5((_l + _bucket).encode("utf-8")).hexdigest()
                    _is_sib = _h in _good_hosts or (".".join(_h.split(".")[:3]) in _good_nets if (_h.count(".") == 3 and _h.replace(".", "").isdigit()) else False)
                    (_sib if _is_sib else _rot).append((_key, _nk, _l))
            _sib.sort()
            _rot.sort()
            _add, _sib_added = [], 0
            for _arr, _isf in ((_sib, True), (_rot, False)):
                for _k, _nk, _l in _arr:
                    if len(_add) >= _bl_n:
                        break
                    if _net_seen.get(_nk, 0) >= PER_NET:
                        continue
                    _net_seen[_nk] = _net_seen.get(_nk, 0) + 1
                    _add.append(_l)
                    if _isf:
                        _sib_added += 1
            if _add:
                _cnt = 0
                for _l in _add:
                    if _l not in picked_set:
                        picked.append(_l)
                        picked_set.add(_l)
                        _cnt += 1
                if _cnt:
                    print(f"  бэклог all_links -> Yota: +{_cnt} уникальных сетей (родственные {_sib_added}, ротация {_cnt - _sib_added})", flush=True)
        except Exception as _e:
            print(f"  бэклог all_links пропущен: {_e}", flush=True)

    # Отсекаем открытый vless security=none (легко режется ТСПУ) и дубликаты аккаунтов до отправки на Pi
    dedup_picked, seen_conn = [], set()
    for l in picked:
        if l.startswith("vless://") and "security=none" in l.lower():
            continue
        a = sa._host_of(l)
        pr = ffv.link_to_proxy(l, "x") or {}
        cred = str(pr.get("uuid") or pr.get("password") or pr.get("auth") or "")
        ck = (fam(l), a[0], a[1], cred) if a else (l,)
        if ck in seen_conn:
            continue
        seen_conn.add(ck)
        dedup_picked.append(l)
    if len(dedup_picked) < len(picked):
        print(f"  дедуп аккаунтов до Pi: {len(picked)} -> {len(dedup_picked)} кандидатов", flush=True)
    picked = dedup_picked

    before = len(picked)
    picked = diverse_by_net(picked)
    if len(picked) < before:
        print(f"  разнообразие по /24: {before} -> {len(picked)} кандидатов")
    return picked


def prune_invalid_sb(cfg, nodes_list, sb_bin, max_round=150):
    """Выкидывает ноды, из-за которых sing-box отказывается стартовать.

    `sing-box check` падает на одной битой ноде ('initialize outbound[61]:
    decode key: illegal base64 data'), а вместе с ней рушится весь прогон:
    в подписку не попадает ничего. Убираем такие outbounds по одному вместе
    с их inbound'ом и правилом роутинга, пока конфиг не станет валидным.
    """
    import re as _re

    if not sb_bin:
        return nodes_list, True, []

    tmp = tempfile.mkdtemp()
    p = os.path.join(tmp, "sb.json")
    dropped = []
    try:
        for _ in range(max_round):
            with open(p, "w", encoding="utf-8") as f:
                json.dump(cfg, f, ensure_ascii=False)
            try:
                r = subprocess.run([sb_bin, "check", "-c", p], capture_output=True, text=True)
            except (FileNotFoundError, OSError) as e:
                print(f"sing-box check skipped ({e}): локальный бинарник недоступен")
                return nodes_list, True, dropped
            if r.returncode == 0:
                return nodes_list, True, dropped
            err_text = r.stderr or ""
            m = _re.search(r"outbounds?\[(\d+)\]", err_text)
            idx = None
            if m and int(m.group(1)) < len(nodes_list):
                idx = int(m.group(1))
            else:
                m_tag = _re.search(r"['\"]?in?(N\d+)['\"]?", err_text)
                if m_tag:
                    target_tag = m_tag.group(1)
                    for i, node in enumerate(nodes_list):
                        if node.get("name") == target_tag:
                            idx = i
                            break
            if idx is None:
                print("sing-box check: " + err_text.strip()[-300:])
                if nodes_list and len(cfg.get("outbounds", [])) > 1:
                    idx = len(nodes_list) - 1
                else:
                    return nodes_list, False, dropped
            n = nodes_list.pop(idx)
            cfg["outbounds"].pop(idx)
            tag = "in" + n["name"]
            cfg["inbounds"] = [i for i in cfg["inbounds"] if i.get("tag") != tag]
            cfg["route"]["rules"] = [rl for rl in cfg["route"]["rules"] if rl.get("inbound") != [tag]]
            dropped.append(n)
            print(f"  выкинул ноду {n['name']} (не проходит sing-box check): {n['link'][:52]}")
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)
    return nodes_list, False, dropped


def build_config(links):
    proxies, nodes = [], []
    for i, l in enumerate(links):
        name = f"N{i}"
        p = ffv.link_to_proxy(l, name)
        p = sa.sanitize_proxy(p) if p else None
        if not p:
            continue
        p["port"] = int(p["port"])
        proxies.append(p)
        nodes.append({"name": name, "port": BASE_PORT + i, "link": l,
                      "dst": [p["server"], int(p["port"])]})

    out = ["mixed-port: 7900", "allow-lan: false", "mode: rule", "log-level: warning",
           "ipv6: false", f"external-controller: 127.0.0.1:{API_PORT}", "", "proxies:"]
    for pr in proxies:
        out.append("  - name: " + sa.yaml_str(pr["name"]))
        for k, v in pr.items():
            if k == "name":
                continue
            if isinstance(v, (dict, list)):
                out += [f"    {k}:", ffv.dump_yaml_value(v, 6)]
            elif isinstance(v, bool):
                out.append(f"    {k}: {'true' if v else 'false'}")
            else:
                out.append(f"    {k}: {sa.yaml_str(v)}")
    out += ["", "listeners:"]
    for n in nodes:
        out += [f"  - name: {n['name']}", "    type: socks", "    listen: 127.0.0.1",
                f"    port: {n['port']}", "    udp: true",
                "    proxy: " + sa.yaml_str(n["name"])]
    out += ["", "rules:", "  - MATCH,DIRECT"]
    return "\n".join(out) + "\n", nodes, list(zip(proxies, nodes))


# sing-box не умеет ssr/juicity. XHTTP есть только в sing-box-lx: N100 sb-probe уже lx,
# но на малине до замены бинаря старый sb-probe — поэтому xhttp включаем флагом
# SB_ALLOW_XHTTP=1 ТОЛЬКО после обновления малины (иначе старый пробер не распарсит транспорт).
SB_SKIP_TYPES = {"ssr", "juicity"}
SB_SKIP_NETS = {"kcp", "mkcp"} if os.environ.get("SB_ALLOW_XHTTP", "0") == "1" else {"xhttp", "splithttp", "kcp", "mkcp"}


def build_sb_config(pairs):
    inbounds, outbounds, rules, used = [], [], [], 0
    sb_nodes = []
    for p, n in pairs:
        if p.get("type") in SB_SKIP_TYPES or p.get("network") in SB_SKIP_NETS:
            continue
        # Тестируем Yota нативно (без record_fragment по умолчанию), чтобы прошедшие ноды
        # работали в Hiddify/v2rayNG из коробки в любом городе без ручной настройки фрагментации.
        pi_frag = os.environ.get("PI_TLS_FRAGMENT", "0") == "1"
        ob = sbv.to_singbox(p, n["name"], enable_fragment=pi_frag, is_mobile=True)
        if not ob:
            continue
        # Битый flow валит sing-box на малинке: поддерживается только xtls-rprx-vision
        flow = str(ob.get("flow") or "")
        if flow and flow != "xtls-rprx-vision":
            continue
        inbounds.append({"type": "socks", "tag": "in" + n["name"], "listen": "127.0.0.1",
                         "listen_port": n["port"]})
        outbounds.append(ob)
        rules.append({"inbound": ["in" + n["name"]], "outbound": n["name"]})
        used += 1
        sb_nodes.append(n)
    outbounds.append({"type": "direct", "tag": "direct"})
    cfg = {"log": {"level": "warn"}, "inbounds": inbounds, "outbounds": outbounds,
           "route": {"rules": rules, "final": "direct"}}
    return cfg, used, sb_nodes


def main():
    links = pick_candidates()
    if not links:
        print("нет кандидатов: alive.json пуст — сначала домашний прогон")
        return 1
    cfg, nodes, pairs = build_config(links)
    if not nodes:
        print("ни одна ссылка не собралась в конфиг")
        return 1
    print(f"кандидатов на мобильную проверку: {len(nodes)}")

    sb_cfg, sb_used, sb_nodes = build_sb_config(pairs)
    if not sb_used:
        print("ни одна нода не собралась в конфиг sing-box")
        return 1
    sb_nodes, sb_valid, dropped_sb = prune_invalid_sb(sb_cfg, sb_nodes, paths.binary("sing-box"))
    if not sb_valid:
        print("конфиг sing-box не проходит проверку даже после чистки")
        return 1
    sb_used = len(sb_nodes)
    if dropped_sb:
        print(f"битых для sing-box: {len(dropped_sb)}, осталось {sb_used}")
    print(f"кандидатов на мобильную проверку (sing-box): {sb_used}")

    tmp = tempfile.mkdtemp()
    sb_f = os.path.join(tmp, "sb.json")
    sb_nodes_f = os.path.join(tmp, "sb_nodes.json")
    json.dump(sb_cfg, open(sb_f, "w"), ensure_ascii=False)
    json.dump(sb_nodes, open(sb_nodes_f, "w"), ensure_ascii=False)

    r = ssh(f"mkdir -p {WORK} /opt/vpntest && rm -f {WORK}/out.json && cat > {WORK}/sb.json",
            input_bytes=json.dumps(sb_cfg).encode())
    if r.returncode:
        print("не залил конфиг sing-box:", r.stderr.decode()[:200])
        return 2
    r = ssh(f"cat > {WORK}/sb_nodes.json", input_bytes=json.dumps(sb_nodes).encode())
    if r.returncode:
        print("не залил список нод:", r.stderr.decode()[:200])
        return 2
    r = ssh("cat > /opt/vpntest/pi_sb_verify.py",
            input_bytes=open(os.path.join(paths.SCRIPT_DIR, "pi_sb_verify.py"), "rb").read())
    if r.returncode:
        print("не залил скрипт проверки:", r.stderr.decode()[:200])
        return 2

    pi_sp_bytes = int(os.environ.get("PI_SPEED_BYTES", "524288"))
    pi_sp_top = int(os.environ.get("PI_SPEED_TOP", "80"))
    pi_budget_mb = os.environ.get("PI_BUDGET_MB", "55")
    print(f"проверяю через Yota (малинка, sing-box, нод {sb_used}, speed={pi_sp_bytes // 1024}KB top={pi_sp_top} budget={pi_budget_mb}MB)…")
    r = ssh(f"BUDGET_MB={pi_budget_mb} SPEED_URL='https://speed.cloudflare.com/__down?bytes={pi_sp_bytes}' SPEED_TOP={pi_sp_top} "
            f"python3 /opt/vpntest/pi_sb_verify.py {WORK}/sb.json {WORK}/sb_nodes.json "
            f"{WORK}/out.json", timeout=int(os.environ.get("PI_TIMEOUT", "4200")))
    _pi_out = r.stdout.decode(errors="ignore") or ""
    _pi_lines = [ln for ln in _pi_out.splitlines() if not ln.strip().startswith("скорость")]
    print("\n".join(_pi_lines)[-2500:])
    if r.returncode:
        print("ошибка на малинке:", r.stderr.decode(errors="ignore")[-400:])
        return 3

    r = ssh(f"cat {WORK}/out.json")
    if r.returncode or not r.stdout.strip():
        print("не забрал результат")
        return 4
    rows = json.loads(r.stdout.decode())
    # Снимок прогона: по нему считается отдача каждого протокола (сколько
    # отправлено -> сколько прошло TCP -> сколько живых). Без этого квоты
    # настраиваются наугад. Храним последние 20 прогонов.
    try:
        runs_dir = os.path.join(CACHE, "runs")
        d = os.path.join(runs_dir, time.strftime("%Y%m%d-%H%M"))
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "run.json"), "w", encoding="utf-8") as f:
            json.dump({"ts": int(time.time()), "sent": sb_nodes, "out": rows}, f,
                      ensure_ascii=False)
        olds = sorted(x for x in os.listdir(runs_dir) if x[:8].isdigit())
        for x in olds[:-20]:
            shutil.rmtree(os.path.join(runs_dir, x), ignore_errors=True)
    except Exception as e:
        print(f"снимок прогона не сохранён: {e}")
    # 0.0 при speed_measured=True значит «мерили и не поехало» — такие ноды в
    # подписке бесполезны (именно так туда попали воркер-заглушки с 204).
    # Обогащаем страны на N100 (0 байт мобильного трафика) и отсекаем российские выходы (RU)
    geo_cache = sa._load_geo_cache() if hasattr(sa, "_load_geo_cache") else {}
    allow_ru = os.environ.get("SUB_ALLOW_RU") == "1"
    filtered_rows, dropped_ru = [], 0
    for row in rows:
        ip = (row.get("ip") or "").strip()
        cc = str(row.get("cc") or "").strip().upper()
        if (not cc or cc == "??") and ip and hasattr(sa, "_geo"):
            g = sa._geo(ip, geo_cache)
            cc = str(g.get("cc") or "").strip().upper()
        if (not cc or cc == "??") and not ip and row.get("delay") and hasattr(sa, "_resolve"):
            hp = sa._host_of(row.get("link", ""))
            if hp and hp[0]:
                ips = sa._resolve(hp[0])
                if ips:
                    g = sa._geo(ips[0], geo_cache)
                    cc = str(g.get("cc") or "").strip().upper()
        if cc and cc != "??":
            row["cc"] = cc
        if not allow_ru and cc == "RU":
            dropped_ru += 1
            continue
        filtered_rows.append(row)
    if hasattr(sa, "_save_geo_cache"):
        sa._save_geo_cache(geo_cache)
    if dropped_ru:
        print(f"отфильтровано RU-выходов (Yota): {dropped_ru}")
    rows = filtered_rows
    MIN_SPEED = float(os.environ.get("PI_MIN_SPEED", "0.03"))
    live = [x for x in rows if x.get("delay")
            and not (x.get("speed_measured") and (x.get("speed") or 0) < MIN_SPEED)]
    dead_slow = [x for x in rows if x.get("delay") and x not in live]
    if dead_slow:
        print(f"отсеяно «живых без скорости»: {len(dead_slow)}")
    hist_p = os.path.join(CACHE, "mobile_history.json")
    hist = json.load(open(hist_p)) if os.path.exists(hist_p) else {}
    now = int(time.time())
    live_set = {x["link"] for x in live}
    for x in rows:
        link = x["link"]
        is_live = link in live_set
        prev = hist.get(link, {})
        prev_ok = prev.get("runs_ok", 1 if prev.get("ts") else 0)
        prev_total = prev.get("runs_total", 1 if prev.get("ts") else 0)
        runs_ok = prev_ok + (1 if is_live else 0)
        runs_total = prev_total + 1
        fails = 0 if is_live else (prev.get("consecutive_fails", 0) + 1)
        sp = x.get("speed") if x.get("speed") is not None else (round(float(prev.get("speed") or 0) * 0.7, 2) if is_live else 0)
        gem = x.get("gemini") if is_live else prev.get("gemini")

        # Байесовский скор надёжности
        rel = (runs_ok + 1.0) / (runs_total + 2.0)
        sp_factor = min(1.0, max(0.0, float(sp) / 3.0))
        sc = rel * 0.6 + sp_factor * 0.4
        if fails > 0:
            sc *= (0.5 ** min(fails, 4))
        sc = round(sc, 4)

        if is_live:
            hist[link] = {
                "ts": now, "speed": sp, "delay": x.get("delay"),
                "gemini": gem, "ag": (x.get("ag") or prev.get("ag") or ""), "cc": x.get("cc", ""), "ip": x.get("ip", ""),
                "stage": x.get("stage") or prev.get("stage") or "",
                "runs_ok": runs_ok, "runs_total": runs_total,
                "consecutive_fails": 0, "score": sc
            }
        elif link in hist:
            hist[link]["runs_total"] = runs_total
            hist[link]["consecutive_fails"] = fails
            hist[link]["score"] = sc
    hist = {k: v for k, v in hist.items()
            if now - v.get("ts", 0) < 7 * 86400
            and v.get("consecutive_fails", 0) < 5
            and (allow_ru or str(v.get("cc", "")).upper() != "RU")}
    with open(hist_p, "w", encoding="utf-8") as hf:
        json.dump(hist, hf, ensure_ascii=False, indent=1)
    with open(OUT, "w", encoding="utf-8") as of:
        json.dump(rows, of, ensure_ascii=False, indent=1)
    tf = os.path.join(CACHE, "mobile_tested.json")
    hist_t = json.load(open(tf, encoding="utf-8")) if os.path.exists(tf) else {}
    for x in rows:
        hist_t[x["link"]] = int(time.time())
    for item in sb_nodes:
        lk = item.get("link") if isinstance(item, dict) else item
        if lk:
            hist_t.setdefault(lk, int(time.time()))
    with open(tf, "w", encoding="utf-8") as tff:
        json.dump(hist_t, tff)
    if cdb is not None:
        try:
            lsrc_p = os.path.join(CACHE, "link_sources.json")
            lsrc = json.load(open(lsrc_p, encoding="utf-8")) if os.path.exists(lsrc_p) else {}
            db = cdb.CollectorDB()
            db.sync_history("yota", hist)
            tested_y = [x["link"] for x in rows]
            db.mark_tested("yota", tested_y, ok_urls=live_set)
            db.record_source_outcomes(lsrc, tested_y, alive_urls=live_set, verified_urls=live_set, scope="yota")
            db.close()
        except Exception:
            pass
    gem_ok = [x for x in live if x.get("gemini") == "ok"]
    print(f"из Yota живых: {len(live)} из {len(rows)} -> {OUT}")
    print(f"из них проверено для Gemini/Antigravity: {len(gem_ok)} из {len(live)}")
    for x in sorted(live, key=lambda y: -hist.get(y["link"], {}).get("score", 0))[:5]:
        sc = hist.get(x["link"], {}).get("score", 0)
        print(f"   [score: {sc:.3f}] {(x.get('speed') or 0):>5.2f} МБ/с {x['delay']:>5} мс "
              f"gemini={x.get('gemini', 'skip')} {x['link'][:44]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
