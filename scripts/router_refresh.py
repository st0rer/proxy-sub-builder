#!/usr/bin/env python3
"""router_refresh.py — собрать конфиг sing-box ДЛЯ РОУТЕРА на N100.

Зачем: роутер (Keenetic AX6S, 242 МБ) не должен мерить 47 нод — замер занимает
канал на 10–15 минут и роняет скорость всему дому. N100 делает всё тяжёлое и
кладёт готовый конфиг; роутер только проверяет и применяет.

Что делает:
  1. качает nodes.txt (+ reliable.txt) из st0rer/proxy-sub;
  2. генерирует полный конфиг (sbgen, socks-режим) и достаёт из него ноды;
  3. прогоняет их через ~/bin/sb-probe (латентность, страна, Gemini, ag, TLS, 16K, 8443);
  4. собирает geo в формате роутера (ключ type|server|port);
  5. генерирует отфильтрованный конфиг (--geo --exclude RU --strict --require-gemini)
     со своими узлами из own_nodes.json;
  6. выбирает пин через pick_pin.py (балл + задержка) и пишет pinned_node;
  7. проверяет результат `sing-box check` и складывает в ~/vpn_results/router/.

Роутер забирает config.json/pinned_node и применяет сам (обновлятор на роутере).
"""
import argparse
import atexit
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse

HOME = os.path.expanduser("~")
SCRIPTS = os.path.join(HOME, "proxy-sub-builder", "scripts")
SBGEN = os.path.join(SCRIPTS, "sbgen.py")
PICK_PIN = os.path.join(SCRIPTS, "pick_pin.py")
PROBE = os.path.join(HOME, "bin", "sb-probe")
SINGBOX = os.path.join(HOME, "bin", "sing-box")
OUT_DIR = os.path.join(HOME, "vpn_results", "router")
OWN_NODES = os.path.join(HOME, ".hermes", "secrets", "own_nodes_router.json")
URL_NODES = "https://raw.githubusercontent.com/st0rer/proxy-sub/main/nodes.txt"
URL_V2RAY = "https://raw.githubusercontent.com/st0rer/proxy-sub/main/v2ray.txt"
URL_RELIABLE = "https://raw.githubusercontent.com/st0rer/proxy-sub/main/reliable.txt"

# Страны, где Gemini/Antigravity недоступны по вердикту Google (gcountry).
GCOUNTRY_BLOCKED = {
    "russia", "belarus", "iran", "north korea", "china", "hong kong", "macau",
    "cuba", "syria", "yemen", "turkmenistan", "myanmar", "burma", "sudan",
    "south sudan", "venezuela", "afghanistan", "libya", "nicaragua",
}


def log(msg):
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [router_refresh] {msg}", flush=True)


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def node_key(o):
    port = o.get("server_port") or (o.get("server_ports") or [""])[0]
    return f"{o.get('type')}|{o.get('server')}|{port}"


LOCAL_NODES = os.path.join(HOME, "vpn_results", "sub", "nodes.txt")
LOCAL_RELIABLE = os.path.join(HOME, "vpn_results", "sub", "reliable.txt")
LOCAL_VERIFIED = os.path.join(HOME, ".cache", "vpn-search", "verified.json")
LOCAL_HISTORY = os.path.join(HOME, ".cache", "vpn-search", "history.json")
LOCAL_ALIVE = os.path.join(HOME, ".cache", "vpn-search", "alive.json")


def collect_extra_candidates(
    existing_links,
    min_speed=0.2,
    max_extra=140,
    local_reliable=LOCAL_RELIABLE,
    local_verified=LOCAL_VERIFIED,
    local_history=LOCAL_HISTORY,
    local_alive=LOCAL_ALIVE,
    fetch_remote_reliable=True,
    now=None,
):
    """Расширяет пул кандидатов для роутера за счёт reliable.txt, verified.json и свежего history.json."""
    now = time.time() if now is None else float(now)
    have = {l.strip() for l in existing_links if l and "://" in l}
    extra = []

    def add_link(link):
        link = (link or "").strip()
        if "://" in link and link not in have:
            have.add(link)
            extra.append(link)

    # 1. reliable.txt (локальный или с GitHub)
    if local_reliable and os.path.exists(local_reliable) and os.path.getsize(local_reliable) > 0:
        for l in open(local_reliable, encoding="utf-8"):
            add_link(l)
    elif fetch_remote_reliable:
        rel = sh(["curl", "-sf", "-m", "20", URL_RELIABLE])
        if rel.returncode == 0 and rel.stdout.strip():
            for l in rel.stdout.splitlines():
                add_link(l)

    # 2. verified.json (<24ч, не-RU, сортировка по скорости)
    if local_verified and os.path.exists(local_verified) and now - os.path.getmtime(local_verified) < 24 * 3600:
        try:
            vlist = json.load(open(local_verified, encoding="utf-8"))
            if isinstance(vlist, list):
                cands = []
                for v in vlist:
                    if not isinstance(v, dict) or not v.get("link"):
                        continue
                    cc = str(v.get("cc") or "").upper()
                    if cc == "RU":
                        continue
                    sp = float(v.get("speed_MBps") or 0.0)
                    cands.append((sp >= min_speed, sp, -int(v.get("delay") or 9999), v["link"]))
                cands.sort(reverse=True)
                for _ok_sp, _sp, _neg_d, lk in cands:
                    if len(extra) >= max_extra:
                        break
                    add_link(lk)
        except Exception:
            pass

    # 2b. alive.json последнего latency-прохода сканера (ссылка -> задержка мс):
    # живые ссылки, которых может не быть в опубликованных nodes.txt — самый дешёвый
    # способ расширить пул для роутерного гейта (проверяет все на месте sb-probe).
    if local_alive and os.path.exists(local_alive) and len(extra) < max_extra:
        try:
            av = json.load(open(local_alive, encoding="utf-8"))
            aitems = []
            if isinstance(av, dict):
                for lk, val in av.items():
                    if "://" in str(lk):
                        d = val if isinstance(val, (int, float)) else 9999
                        aitems.append((float(d or 9999), str(lk)))
            aitems.sort()
            for _d, lk in aitems:
                if len(extra) >= max_extra:
                    break
                add_link(lk)
        except Exception:
            pass

    # 3. history.json (<7 сут, consecutive_fails==0, не-RU, сортировка по скорости и стабильности)
    if local_history and os.path.exists(local_history) and len(extra) < max_extra:
        try:
            hist = json.load(open(local_history, encoding="utf-8"))
            if isinstance(hist, dict):
                hcands = []
                for lk, info in hist.items():
                    if not isinstance(info, dict) or "://" not in str(lk):
                        continue
                    cc = str(info.get("cc") or "").upper()
                    if cc == "RU":
                        continue
                    cf = int(info.get("consecutive_fails") or 0)
                    if cf > 0:
                        continue
                    ts = float(info.get("ts") or info.get("last_ok") or 0.0)
                    if now - ts > 7 * 24 * 3600:
                        continue
                    sp = float(info.get("speed") or info.get("speed_MBps") or 0.0)
                    runs_ok = int(info.get("runs_ok") or 0)
                    hcands.append((sp >= min_speed, sp, runs_ok, ts, lk))
                hcands.sort(reverse=True)
                for _ok_sp, _sp, _rok, _ts, lk in hcands:
                    if len(extra) >= max_extra:
                        break
                    add_link(lk)
        except Exception:
            pass

    return extra[:max_extra]


def fetch_pbr_dest(dst=None):
    """Таблица PBR (policy blocked) с роутера Тургенева: `uci -q get pbr.blocked.dest_addr`.
    Кладём в файл — sbgen добавит её домены/IP-сети в gcp-правила (env SINGBOX_PBR_DEST_FILE).
    Роутер доступен по ssh root@192.168.1.1 (ключ). Не получилось — не критично."""
    dst = dst or os.path.join(OUT_DIR, "pbr_dest.txt")
    try:
        r = sh(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6",
                "root@192.168.1.1", "uci -q get pbr.blocked.dest_addr"])
    except Exception as exc:
        log(f"PBR-таблица не получена: {exc}")
        return ""
    if r.returncode != 0 or not (r.stdout or "").strip():
        log(f"PBR-таблица не получена (rc={r.returncode}) — sbgen без неё")
        return ""
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    open(dst, "w", encoding="utf-8").write(r.stdout.strip() + "\n")
    log(f"PBR-таблица с роутера: {len(r.stdout.split())} записей -> {dst}")
    return dst


def fetch_nodes(dst):
    # Сначала берём свежий локальный файл N100 (не зависим от кратковременного обрыва GitHub)
    if os.path.exists(LOCAL_NODES) and os.path.getsize(LOCAL_NODES) > 0:
        if time.time() - os.path.getmtime(LOCAL_NODES) < 24 * 3600:
            with open(LOCAL_NODES, encoding="utf-8") as src_f, open(dst, "w", encoding="utf-8") as dst_f:
                dst_f.write(src_f.read())
            return True
    for url in (URL_NODES, URL_V2RAY):
        r = sh(["curl", "-sf", "-m", "30", "-o", dst, url])
        if r.returncode == 0 and os.path.getsize(dst) > 0:
            return True
    return False



def collect_backlog_candidates(existing_links, old_geo, max_new=90,
                               all_links_path=None, verified_path=LOCAL_VERIFIED,
                               history_path=LOCAL_HISTORY):
    """Кандидаты из 35k-бэклога all_links.json для роутерного гейта Gemini:
    1) «родственники» — другие ссылки на хосты/подсети, где уже был gemini=ok
       (соседние порты/протоколы/поддомены того же провайдера) — приоритет;
    2) ротация неизвестных: детерминированный хэш(link+12ч-бакет), каждый цикл
       проверяется новый срез, со временем обходим весь склад.
    Возвращает (links, stats)."""
    if max_new <= 0:
        return [], {"siblings": 0, "rotation": 0}
    apath = all_links_path or os.path.join(HOME, ".cache", "vpn-search", "all_links.json")
    if not os.path.exists(apath):
        return [], {"siblings": 0, "rotation": 0}
    try:
        all_links = json.load(open(apath, encoding="utf-8"))
    except Exception:
        return [], {"siblings": 0, "rotation": 0}
    have = {l.strip() for l in existing_links if l and "://" in l}

    def host_of(link):
        try:
            return (urllib.parse.urlsplit(link).hostname or "").lower()
        except Exception:
            return ""

    good_hosts, good_nets = set(), set()
    for k, v in (old_geo or {}).items():
        try:
            srv = str(k.split("|")[1]).lower()
        except Exception:
            continue
        if isinstance(v, dict) and v.get("gemini") == "ok" and not v.get("google_bad"):
            good_hosts.add(srv)
            if re.match(r"^\d+\.\d+\.\d+\.\d+$", srv):
                good_nets.add(".".join(srv.split(".")[:3]))
    try:
        if os.path.exists(verified_path):
            for v in json.load(open(verified_path, encoding="utf-8")):
                if not isinstance(v, dict):
                    continue
                if v.get("gemini") == "ok" or float(v.get("speed_MBps") or 0) >= 0.5:
                    h = host_of(str(v.get("link") or ""))
                    if h:
                        good_hosts.add(h)
    except Exception:
        pass
    try:
        if os.path.exists(history_path):
            for lk, info in json.load(open(history_path, encoding="utf-8")).items():
                if isinstance(info, dict) and int(info.get("runs_ok") or 0) > 0 and int(info.get("consecutive_fails") or 0) == 0:
                    h = host_of(str(lk))
                    if h:
                        good_hosts.add(h)
    except Exception:
        pass

    bucket = str(int(time.time() // 43200))          # 12-часовые окна ротации
    sib, rot = [], []
    for l in all_links:
        if not isinstance(l, str):
            continue
        l = l.strip()
        if "://" not in l or l in have:
            continue
        h = host_of(l)
        if not h:
            continue
        key = hashlib.md5((l + bucket).encode("utf-8")).hexdigest()
        is_sib = h in good_hosts
        if not is_sib and re.match(r"^\d+\.\d+\.\d+\.\d+$", h):
            is_sib = ".".join(h.split(".")[:3]) in good_nets
        (sib if is_sib else rot).append((key, l))
    sib.sort()
    rot.sort()
    n_sib = min(len(sib), max(1, max_new * 2 // 3))
    picked = [x[1] for x in sib[:n_sib]]
    picked += [x[1] for x in rot[:max_new - len(picked)]]
    picked = picked[:max_new]
    return picked, {"siblings": n_sib if n_sib <= len(picked) else len(picked), "rotation": len(picked) - min(n_sib, len(picked))}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=0, help="ограничить число нод (для теста)")
    ap.add_argument("--par", type=int, default=24, help="параллельных проб")
    ap.add_argument("--timeout", type=int, default=8)
    ap.add_argument("--speed-top", type=int, default=160, help="мерить скорость у N лучших по задержке")
    ap.add_argument("--speed-par", type=int, default=8, help="параллельных замеров скорости (8: не душим канал N100)")
    ap.add_argument("--speed-bytes", type=int, default=1000000)
    ap.add_argument("--speed-timeout", type=int, default=12)
    ap.add_argument("--min-speed", type=float, default=0.2, help="МБ/с: ниже — нода выбрасывается из конфига")
    ap.add_argument("--max-extra", type=int, default=260, help="макс. доп. кандидатов из reliable/verified/alive(сканера)/history")
    ap.add_argument("--backlog", type=int, default=260, help="доп. кандидаты из 35k-бэклога all_links (siblings хороших хостов + ротация)")
    ap.add_argument("--fast-min-speed", type=float, default=0.5,
                    help="МБ/с: порог для auto/video-auto (медленнее не попадают в быстрые urltest-группы)")
    ap.add_argument("--publish-dir", default=OUT_DIR)
    args = ap.parse_args()

    os.makedirs(args.publish_dir, exist_ok=True)
    pbr_file = fetch_pbr_dest()
    tmp = tempfile.mkdtemp(prefix="rr_")
    atexit.register(shutil.rmtree, tmp, ignore_errors=True)
    src = os.path.join(tmp, "nodes.txt")
    full = os.path.join(tmp, "config.full.json")
    geo_p = os.path.join(tmp, "geo.json")
    filt = os.path.join(args.publish_dir, "config.json")
    prev_filt = filt + ".prev-refresh"
    if os.path.exists(filt):
        try:
            shutil.copy2(filt, prev_filt)
        except Exception:
            pass
    pin_file = os.path.join(args.publish_dir, "pinned_node")

    if not fetch_nodes(src):
        log("ОШИБКА: не скачал список нод")
        return 1
    have_src = [l.strip() for l in open(src, encoding="utf-8") if "://" in l]
    add_u = collect_extra_candidates(have_src, min_speed=args.min_speed, max_extra=args.max_extra)
    try:
        _old_geo_p = os.path.join(args.publish_dir, "geo.json")
        _old_geo = json.load(open(_old_geo_p, encoding="utf-8")) if os.path.exists(_old_geo_p) else {}
    except Exception:
        _old_geo = {}
    try:
        _src_links = list(open(src, encoding="utf-8"))
    except Exception:
        _src_links = list(have_src)
    _add_b, _bstat = collect_backlog_candidates(_src_links + add_u, _old_geo, max_new=args.backlog)
    if _add_b:
        log(f"бэклог all_links: +{len(_add_b)} кандидатов (родственные хосты/подсети {_bstat.get('siblings', 0)}, ротация {_bstat.get('rotation', 0)})")
        add_u = add_u + _add_b
    if add_u:
        with open(src, "a", encoding="utf-8") as f:
            f.write("\n" + "\n".join(add_u) + "\n")
    log(f"нод в источнике: {sum(1 for l in open(src, encoding='utf-8') if '://' in l)}")

    env = {**os.environ, "SINGBOX_SOURCE": src, "SINGBOX_CONFIG": full,
           "SINGBOX_MODE": "socks", "SINGBOX_NO_OWN": "1", "SINGBOX_BENCH": "1"}
    if pbr_file:
        env["SINGBOX_PBR_DEST_FILE"] = pbr_file
    r = sh([sys.executable, SBGEN], env=env)
    if r.returncode != 0:
        log(f"ОШИБКА: sbgen (полный конфиг): {r.stderr.strip()[:300]}")
        return 1

    cfg = json.load(open(full, encoding="utf-8"))
    nodes = [o for o in cfg.get("outbounds", []) if o.get("server")]
    if args.limit:
        nodes = nodes[: args.limit]
    log(f"нод к замеру: {len(nodes)}")
    if not nodes:
        log("ОШИБКА: нод нет")
        return 1

    payload = {"nodes": [{"tag": o["tag"], "link": "", "proto": o.get("type"),
                          "outbound": o} for o in nodes]}
    t0 = time.time()
    r = subprocess.run([PROBE, "-input", "-", "-mode", "verify", "-gemini", "-ip",
                        "-tls-check", "-speed-top", str(args.speed_top),
                        "-speed-par", str(args.speed_par),
                        "-speed-bytes", str(args.speed_bytes),
                        "-speed-timeout", str(args.speed_timeout),
                        "-par", str(args.par), "-timeout", str(args.timeout)],
                       input=json.dumps(payload), capture_output=True, text=True, timeout=1800)
    if r.returncode != 0 and not r.stdout.strip():
        log(f"ОШИБКА: sb-probe: {(r.stderr or '')[:300]}")
        return 1

    by_tag = {o["tag"]: o for o in nodes}
    geo = {}
    alive = 0
    for line in r.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            res = json.loads(line)
        except ValueError:
            continue
        ob = by_tag.get(res.get("tag"))
        if not ob:
            continue
        k = node_key(ob)
        delay = int(res.get("delay") or 0)
        geo[k] = {
            "cc": (res.get("cc") or "").upper(),
            "ip": res.get("ip") or "",
            "gemini": "ok" if res.get("gemini") == "ok" else (res.get("gemini") or ""),
            "ag": str(res.get("ag") or ""),
            "tg": "200" if res.get("tg_ok") else "000",
            "rt": "200" if res.get("rt_ok") else "000",
            "tls_ok": bool(res.get("alive") and res.get("tg_ok")),
            "ms204": delay,
            "ms204b": delay,
            "p8443": "200" if res.get("high_port") else "000",
            "speed": float(res.get("speed_MBps") or 0.0) if res.get("speed_measured", True) else None,
            "speed_measured": bool(res.get("speed_measured", False)),
            "yt_ms": int(res.get("yt_ms") or 0),
            "google_host": "",
            "gcountry": (res.get("gcountry") or "").strip(),
            "google_bad": (res.get("gemini") == "geoblock"
                           or (res.get("gcountry") or "").strip().lower() in GCOUNTRY_BLOCKED),
        }
        if res.get("alive"):
            alive += 1
    log(f"замер: живых {alive} из {len(nodes)} за {time.time() - t0:.0f} c")

    # --- Retry-проход по транзиентным: живая (tls_ok), но gemini пустой/err —
    # один быстрый повтор часто даёт вердикт (сеть/таймаут страницы Google).
    tag_by_key = {node_key(o): o["tag"] for o in nodes}
    retry_tags = []
    for k, e in geo.items():
        if e.get("tls_ok") and (e.get("gemini") not in ("ok", "sorry")) and k in tag_by_key:
            retry_tags.append(tag_by_key[k])
    if retry_tags:
        rp = {"nodes": [{"tag": t, "link": "", "proto": by_tag[t].get("type"), "outbound": by_tag[t]} for t in retry_tags]}
        try:
            rr = subprocess.run([PROBE, "-input", "-", "-mode", "verify", "-gemini", "-ip",
                                 "-tls-check", "-speed-top", "0",
                                 "-par", str(min(args.par, 16)), "-timeout", str(args.timeout)],
                                input=json.dumps(rp), capture_output=True, text=True, timeout=300)
            improved = 0
            for line in rr.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    res = json.loads(line)
                except ValueError:
                    continue
                ob = by_tag.get(res.get("tag"))
                if not ob:
                    continue
                k = node_key(ob)
                e = geo.get(k)
                if not isinstance(e, dict):
                    continue
                g2 = res.get("gemini") or ""
                if g2 in ("ok", "sorry", "err") or (g2 and e.get("gemini") not in ("ok", "sorry")):
                    e["gemini"] = "ok" if g2 == "ok" else g2
                if res.get("ag"):
                    e["ag"] = str(res.get("ag"))
                if (res.get("gcountry") or "").strip():
                    e["gcountry"] = res.get("gcountry").strip()
                    e["google_bad"] = (res.get("gemini") == "geoblock" or e["gcountry"].lower() in GCOUNTRY_BLOCKED)
                if res.get("ip") and not e.get("ip"):
                    e["ip"] = res.get("ip")
                improved += 1
            log(f"retry-проход: {len(retry_tags)} нод, получено вердиктов {improved}")
        except Exception as exc:
            log(f"retry-проход не удался: {exc}")

    # --- Кэш вердикта страны Google по IP (48ч): если у живой gemini-ok ноды
    # страница не ответила (пусто), подставляем недавний вердикт того же IP.
    ip_cache_p = os.path.join(HOME, ".cache", "vpn-search", "ip_gcountry.json")
    ip_cache = {}
    try:
        if os.path.exists(ip_cache_p):
            ip_cache = json.load(open(ip_cache_p, encoding="utf-8"))
    except Exception:
        ip_cache = {}
    _now = time.time()
    cached = 0
    for k, e in geo.items():
        ip = e.get("ip") or ""
        if e.get("gemini") == "ok" and ip and not (e.get("gcountry") or "").strip():
            c = ip_cache.get(ip)
            if isinstance(c, dict) and c.get("gcountry") and _now - float(c.get("ts") or 0) < 48 * 3600:
                e["gcountry"] = c["gcountry"]
                e["google_bad"] = bool(c.get("google_bad")) or c["gcountry"].strip().lower() in GCOUNTRY_BLOCKED
                e["gcountry_cached"] = True
                cached += 1
        if ip and (e.get("gcountry") or "").strip():
            ip_cache[ip] = {"gcountry": e["gcountry"], "google_bad": bool(e.get("google_bad")), "ts": _now}
    if cached:
        log(f"ip-кэш gcountry: подставлено {cached} вердиктов")
    try:
        ip_cache = {k: v for k, v in ip_cache.items() if _now - float((v or {}).get("ts") or 0) < 7 * 24 * 3600}
        os.makedirs(os.path.dirname(ip_cache_p), exist_ok=True)
        json.dump(ip_cache, open(ip_cache_p, "w", encoding="utf-8"))
    except Exception:
        pass

    # --- Стабильность из history.json: runs_ok (успешных проверок без серии фейлов)
    # по ключу type|server|port -> geo[key]["runs_ok"] (pick_pin даёт +1 к score).
    try:
        hp = os.path.join(HOME, ".cache", "vpn-search", "history.json")
        hist_runs = {}
        if os.path.exists(hp):
            h = json.load(open(hp, encoding="utf-8"))
            for lk, info in h.items():
                if "://" not in str(lk) or not isinstance(info, dict):
                    continue
                if int(info.get("consecutive_fails") or 0) > 0:
                    continue
                ro = int(info.get("runs_ok") or 0)
                if ro <= 0:
                    continue
                try:
                    u = urllib.parse.urlsplit(lk)
                    host = u.hostname or ""
                    port = u.port or 443
                    proto = str(lk).split("://")[0].lower()
                    proto = {"hy2": "hysteria2", "ss": "shadowsocks"}.get(proto, proto)
                    hist_runs[f"{proto}|{host}|{port}"] = max(ro, hist_runs.get(f"{proto}|{host}|{port}", 0))
                except Exception:
                    pass
        got = 0
        for k, e in geo.items():
            if k in hist_runs:
                e["runs_ok"] = hist_runs[k]
                got += 1
        if hist_runs:
            log(f"история: runs_ok проставлен для {got} нод")
    except Exception as exc:
        log(f"история runs_ok пропущена: {exc}")

    json.dump(geo, open(geo_p, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    try:
        json.dump(geo, open(os.path.join(args.publish_dir, "geo.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    except Exception:
        pass

    env2 = {**os.environ, "SINGBOX_SOURCE": src, "SINGBOX_CONFIG": filt,
            "SB_AUTO_URL": os.environ.get("SB_AUTO_URL", "https://www.gstatic.com/generate_204"),
            "SB_FAST_MIN_SPEED": str(args.fast_min_speed)}
    if pbr_file:
        env2["SINGBOX_PBR_DEST_FILE"] = pbr_file
    if os.path.exists(OWN_NODES):
        env2["SINGBOX_OWN_NODES"] = OWN_NODES

    def count_sub(path):
        try:
            c = json.load(open(path, encoding="utf-8"))
            return sum(1 for o in c.get("outbounds", [])
                       if o.get("server")
                       and o.get("tag") not in ("my-wireguard", "my-hysteria2", "cf"))
        except Exception:
            return 0

    def generate(require_gemini):
        argv = [sys.executable, SBGEN, "--geo", geo_p, "--exclude", "RU", "--strict"]
        if require_gemini:
            argv.extend(["--require-gemini", "--allow-sorry-proxy"])
        res = sh(argv, env=env2)
        if res.returncode != 0:
            log(f"ОШИБКА: sbgen (gemini={require_gemini}): {res.stderr.strip()[:300]}")
            return False
        return True

    def fix_dns():
        """DNS только через системный резолвер роутера (dnsmasq + https-dns-proxy)."""
        try:
            pub = json.load(open(filt, encoding="utf-8"))
            dns = pub.get("dns") or {}
            if not dns.get("servers"):
                return
            # dns-proxy (udp 1.1.1.1 detour proxy) добавлял 3-8 с к новому соединению:
            # youtube TTFB был 13 с, стал ~3.5 (замер 13.12 на живой ноде)
            dns["final"] = "dns-direct"
            for rule in dns.get("rules", []):
                rule["server"] = "dns-direct"
            pub["dns"] = dns
            json.dump(pub, open(filt, "w", encoding="utf-8"), ensure_ascii=False, indent=4)
            log("dns: final=dns-direct")
        except Exception as exc:
            log(f"правка dns пропущена: {exc}")

    def drop_slow(min_speed):
        """Убирает ноды без реальной полосы из outbounds и всех групп (иначе urltest
        выбирает их по пингу — vles-6: 391 мс и 2 КБ/с)."""
        dropped = []
        try:
            pub = json.load(open(filt, encoding="utf-8"))
            OWN_TAGS = ("my-wireguard", "my-hysteria2", "cf")
            slow = {ob["tag"] for ob in pub.get("outbounds", [])
                    if ob.get("server")
                    and ob.get("tag") not in OWN_TAGS
                    and geo.get(node_key(ob), {}).get("speed") is not None
                    and float(geo.get(node_key(ob), {}).get("speed") or 0) < min_speed}
            if not slow:
                return dropped
            keep = []
            for ob in pub.get("outbounds", []):
                if ob.get("tag") in slow:
                    dropped.append(ob["tag"])
                    continue
                if ob.get("type") in ("selector", "urltest"):
                    ob["outbounds"] = [m for m in (ob.get("outbounds") or []) if m not in slow]
                    if ob.get("default") in slow:
                        ob["default"] = (ob["outbounds"] or [None])[0]
                keep.append(ob)
            pub["outbounds"] = keep
            json.dump(pub, open(filt, "w", encoding="utf-8"), ensure_ascii=False, indent=4)
            log(f"выкинуто медленных (<{min_speed} МБ/с): {len(dropped)} {sorted(dropped)}")
        except Exception as exc:
            log(f"фильтр скорости пропущен: {exc}")
        return dropped

    if not generate(True):
        return 1
    if count_sub(filt) < 3:
        log(f"после строгого гейта нод мало ({count_sub(filt)}) — ослабляю до --strict")
        if not generate(False):
            return 1
    fix_dns()

    dropped = drop_slow(args.min_speed)
    # Запас важнее строгости: одна нода в конфиге = нет выхода, если она умрёт
    if count_sub(filt) < 2:
        log(f"после фильтра скорости осталось {count_sub(filt)} — собираю мягкий вариант без отсева")
        if not generate(False):
            return 1
        fix_dns()
        # в мягком режиме всё равно убираем совсем мёртвые (2 КБ/с), иначе urltest
        # выберет их по пингу при отказе пина
        drop_slow(0.05)

    # --- страховка gcp: группа не должна остаться без годных по стране нод ---
    # 14.12: из-за одного неудачного замера Gemini в gcp остались только HK и мёртвая нода,
    # и «Гемини» отдавал «страна не поддерживается», хотя в конфиге были NL/DE ноды.
    try:
        pub = json.load(open(filt, encoding="utf-8"))
        NOT_GCP_CC = {"RU", "BY", "HK", "CN", "IR", "KP"}
        gsel = next((o for o in pub.get("outbounds", [])
                     if o.get("tag") == "gcp" and o.get("type") == "selector"), None)
        if gsel is not None:
            members = list(gsel.get("outbounds") or [])
            own = {o["tag"] for o in pub.get("outbounds", [])
                   if o.get("tag", "").startswith("my-")}
            good = [m for m in members if m not in own and m not in ("auto", "gcp-auto")]
            if len(good) < 3:
                cand = []
                for ob in pub.get("outbounds", []):
                    t = ob.get("tag") or ""
                    if not ob.get("server") or t in own or t == "auto" or t in members:
                        continue
                    g = geo.get(node_key(ob), {})
                    if str(g.get("cc") or "").upper() in NOT_GCP_CC:
                        continue
                    if (g.get("gcountry") or "").strip().lower() in GCOUNTRY_BLOCKED:
                        continue
                    try:
                        sp = float(g.get("speed") or 0)
                    except (TypeError, ValueError):
                        sp = 0.0
                    if sp < args.min_speed:
                        continue
                    # gemini == "ok" + подтверждённый gcountry вперёд; "sorry"/прочие — в конце
                    ok_rank = 2 if (g.get("gemini") == "ok" and (g.get("gcountry") or "").strip()) \
                        else (1 if g.get("gemini") == "ok" else 0)
                    cand.append((ok_rank, sp, t))
                cand.sort(reverse=True)
                add = [t for _, _, t in cand[:3 - len(good)]]
                if add:
                    gsel["outbounds"] = members[:2] + add + members[2:]
                    json.dump(pub, open(filt, "w", encoding="utf-8"), ensure_ascii=False, indent=4)
                    log(f"gcp: годных нод мало ({len(good)}) — добавил по стране+скорости: {add}")
    except Exception as exc:
        log(f"страховка gcp пропущена: {exc}")

    # Защита от FATAL: если default селектора выпал из списка членов (например, ноду
    # убрали как мёртвую), sing-box не стартует: «default outbound not found: vles-0».
    try:
        cfg = json.load(open(filt, encoding="utf-8"))
        changed = False
        for o in cfg.get("outbounds", []):
            if o.get("type") == "selector":
                mem = o.get("outbounds") or []
                if o.get("default") not in mem and mem:
                    log(f"selector {o['tag']}: default {o.get('default')} не в списке -> {mem[0]}")
                    o["default"] = mem[0]
                    changed = True
        if changed:
            json.dump(cfg, open(filt, "w", encoding="utf-8"), ensure_ascii=False, indent=4)
    except Exception as exc:
        log(f"проверка default селекторов пропущена: {exc}")

    # Защита от «тощего» прогона: не заменяем живой быстрый конфиг (7+ нод в auto)
    # конфигом с 1–5 нодами / одной gcp-auto нодой только потому, что замер шумный.
    try:
        if os.path.exists(prev_filt):
            _old = json.load(open(prev_filt, encoding="utf-8"))
            _new = json.load(open(filt, encoding="utf-8"))
            def _counts(c):
                d = {}
                for o in c.get("outbounds", []):
                    if o.get("type") == "urltest" and o.get("tag") in ("auto", "video-auto", "gcp-auto"):
                        d[o["tag"]] = len(o.get("outbounds") or [])
                return d
            _oc, _nc = _counts(_old), _counts(_new)
            _too_sparse = (
                _nc.get("auto", 0) < max(4, _oc.get("auto", 0) - 1)
                or (_nc.get("gcp-auto", 0) < 2 and _oc.get("gcp-auto", 0) >= 2)
            )
            if _too_sparse and _oc.get("auto", 0) >= 4:
                shutil.copy2(prev_filt, filt)
                open(pin_file, "w", encoding="utf-8").write("auto\n")
                log(f"новый конфиг слишком тощий (auto {_nc.get('auto')}, gcp-auto {_nc.get('gcp-auto')}; "
                    f"было auto {_oc.get('auto')}, gcp-auto {_oc.get('gcp-auto')}) — оставляю прежний")
    except Exception as exc:
        log(f"проверка тощего прогона пропущена: {exc}")

    r = sh([SINGBOX, "check", "-c", filt])
    if r.returncode != 0:
        log(f"ОШИБКА: конфиг не прошёл sing-box check: {r.stderr.strip()[:300]}")
        return 1

    r = sh([sys.executable, PICK_PIN, "--geo", geo_p, "--config", filt,
            "--pin-file", pin_file], env={**os.environ, "PICK_PIN_FAST": "1"})
    log((r.stdout or r.stderr).strip()[:300])
    # Роутер OpenWrt: по умолчанию не сажаем всё на одиночный пин (он флапал на
    # еле живой ноде); auto/video-auto/gcp-auto — urltest по 8+ быстрым нодам.
    if os.environ.get("ROUTER_PIN_MODE", "auto").lower() == "auto":
        try:
            _c = json.load(open(filt, encoding="utf-8"))
            for _o in _c.get("outbounds", []):
                if _o.get("type") != "selector":
                    continue
                _mem = _o.get("outbounds") or []
                if _o.get("tag") == "proxy" and "auto" in _mem:
                    _o["default"] = "auto"
                elif _o.get("tag") == "gcp" and "gcp-auto" in _mem:
                    _o["default"] = "gcp-auto"
                elif _o.get("tag") in ("video", "media"):
                    # Сначала свои NaiveProxy (play2go/vdsina по порядку членов),
                    # затем свободный быстрый video-auto — без простоев на старте.
                    _own_naive = next((m for m in _mem if m in ("my-wireguard", "my-naive-play2go", "my-naive")), None)
                    if _own_naive in _mem:
                        _o["default"] = _own_naive
                    elif "video-auto" in _mem:
                        _o["default"] = "video-auto"
            json.dump(_c, open(filt, "w", encoding="utf-8"), ensure_ascii=False, indent=4)
            open(pin_file, "w", encoding="utf-8").write("auto\n")
            log("пин отключён (ROUTER_PIN_MODE=auto): proxy=auto, gcp=gcp-auto, video/media=свой naive/video-auto")
        except Exception as exc:
            log(f"авто-режим без пина не применён: {exc}")

    # --- отдельная Antigravity-подписка: только ноды, у которых Google-страна ок ---
    ag_script = os.path.join(SCRIPTS, "make_antigravity.py")
    ag_out = os.path.join(HOME, "vpn_results", "sub")
    if os.path.exists(ag_script):
        ra = sh([sys.executable, ag_script, "--geo", geo_p, "--source", src,
                 "--out-dir", ag_out])
        for ln in ((ra.stdout or "") + "\n" + (ra.stderr or "")).strip().splitlines()[-4:]:
            log(f"antigravity: {ln}")
    else:
        log("make_antigravity.py не найден — antigravity-файл не собран")

    pub = json.load(open(filt, encoding="utf-8"))
    groups = {o["tag"]: o.get("default") for o in pub.get("outbounds", [])
              if o.get("type") == "selector"}
    log(f"готово: {filt}")
    log(f"селекторы: {groups}")
    log(f"пин: {open(pin_file).read().strip() if os.path.exists(pin_file) else '(нет)'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
