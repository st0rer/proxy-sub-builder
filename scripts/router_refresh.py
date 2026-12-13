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
import json
import os
import subprocess
import sys
import tempfile
import time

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


def log(msg):
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [router_refresh] {msg}", flush=True)


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def node_key(o):
    port = o.get("server_port") or (o.get("server_ports") or [""])[0]
    return f"{o.get('type')}|{o.get('server')}|{port}"


def fetch_nodes(dst):
    for url in (URL_NODES, URL_V2RAY):
        r = sh(["curl", "-sf", "-m", "30", "-o", dst, url])
        if r.returncode == 0 and os.path.getsize(dst) > 0:
            return True
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=0, help="ограничить число нод (для теста)")
    ap.add_argument("--par", type=int, default=8, help="параллельных проб")
    ap.add_argument("--timeout", type=int, default=8)
    ap.add_argument("--speed-top", type=int, default=12, help="мерить скорость у N лучших по задержке")
    ap.add_argument("--speed-bytes", type=int, default=1000000)
    ap.add_argument("--speed-timeout", type=int, default=10)
    ap.add_argument("--min-speed", type=float, default=0.2, help="МБ/с: ниже — нода выбрасывается из конфига")
    ap.add_argument("--publish-dir", default=OUT_DIR)
    args = ap.parse_args()

    os.makedirs(args.publish_dir, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="rr_")
    src = os.path.join(tmp, "nodes.txt")
    full = os.path.join(tmp, "config.full.json")
    geo_p = os.path.join(tmp, "geo.json")
    filt = os.path.join(args.publish_dir, "config.json")
    pin_file = os.path.join(args.publish_dir, "pinned_node")

    if not fetch_nodes(src):
        log("ОШИБКА: не скачал список нод")
        return 1
    rel = sh(["curl", "-sf", "-m", "20", URL_RELIABLE])
    if rel.returncode == 0 and rel.stdout.strip():
        with open(src, "a", encoding="utf-8") as f:
            f.write("\n" + rel.stdout)
    log(f"нод в источнике: {sum(1 for l in open(src, encoding='utf-8') if '://' in l)}")

    env = {**os.environ, "SINGBOX_SOURCE": src, "SINGBOX_CONFIG": full,
           "SINGBOX_MODE": "socks", "SINGBOX_NO_OWN": "1", "SINGBOX_BENCH": "1"}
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
            "speed": float(res.get("speed_MBps") or 0.0),
            "yt_ms": int(res.get("yt_ms") or 0),
            "google_host": "",
            "google_bad": (res.get("gemini") == "geoblock"),
        }
        if res.get("alive"):
            alive += 1
    log(f"замер: живых {alive} из {len(nodes)} за {time.time() - t0:.0f} c")
    json.dump(geo, open(geo_p, "w", encoding="utf-8"), indent=1, ensure_ascii=False)

    env2 = {**os.environ, "SINGBOX_SOURCE": src, "SINGBOX_CONFIG": filt}
    if os.path.exists(OWN_NODES):
        env2["SINGBOX_OWN_NODES"] = OWN_NODES
    r = sh([sys.executable, SBGEN, "--geo", geo_p, "--exclude", "RU",
            "--strict", "--require-gemini"], env=env2)
    if r.returncode != 0:
        log(f"ОШИБКА: sbgen (фильтр): {r.stderr.strip()[:300]}")
        return 1

    # --- DNS: только системный резолвер роутера (dnsmasq + https-dns-proxy) ---
    # dns-proxy (udp 1.1.1.1 через proxy) добавлял 3-8 с к каждому новому соединению:
    # youtube.com отдавал TTFB 8-13 с вместо 3. Проверено 13.12 на живой ноде.
    try:
        pub = json.load(open(filt, encoding="utf-8"))
        dns = pub.get("dns") or {}
        if dns.get("servers"):
            for srv in dns["servers"]:
                if srv.get("tag") != "dns-direct":
                    continue
            dns["final"] = "dns-direct"
            for rule in dns.get("rules", []):
                rule["server"] = "dns-direct"
            pub["dns"] = dns
            json.dump(pub, open(filt, "w", encoding="utf-8"), ensure_ascii=False, indent=4)
            log("dns: final=dns-direct (через proxy-резолвер не ходим)")
    except Exception as exc:
        log(f"правка dns пропущена: {exc}")

    # --- пост-фильтр по пропускной способности ---
    dropped = []
    try:
        pub = json.load(open(filt, encoding="utf-8"))
        slow_tags = set()
        for ob in pub.get("outbounds", []):
            if not ob.get("server"):
                continue
            sp = geo.get(node_key(ob), {}).get("speed")
            if sp is not None and float(sp) < args.min_speed:
                slow_tags.add(ob["tag"])
        if slow_tags:
            keep = []
            for ob in pub.get("outbounds", []):
                if ob.get("tag") in slow_tags:
                    dropped.append(ob["tag"])
                    continue
                if ob.get("type") in ("selector", "urltest"):
                    ob["outbounds"] = [m for m in (ob.get("outbounds") or []) if m not in slow_tags]
                    if ob.get("default") in slow_tags:
                        ob["default"] = (ob["outbounds"] or [None])[0]
                keep.append(ob)
            pub["outbounds"] = keep
            json.dump(pub, open(filt, "w", encoding="utf-8"), ensure_ascii=False, indent=4)
            log(f"выкинуто медленных нод (<{args.min_speed} МБ/с): {len(dropped)} {sorted(dropped)}")
    except Exception as exc:  # фильтр не должен ломать основной путь
        log(f"пост-фильтр скорости пропущен: {exc}")

    r = sh([SINGBOX, "check", "-c", filt])
    if r.returncode != 0:
        log(f"ОШИБКА: конфиг не прошёл sing-box check: {r.stderr.strip()[:300]}")
        return 1

    r = sh([sys.executable, PICK_PIN, "--geo", geo_p, "--config", filt,
            "--pin-file", pin_file])
    log((r.stdout or r.stderr).strip()[:300])

    pub = json.load(open(filt, encoding="utf-8"))
    groups = {o["tag"]: o.get("default") for o in pub.get("outbounds", [])
              if o.get("type") == "selector"}
    log(f"готово: {filt}")
    log(f"селекторы: {groups}")
    log(f"пин: {open(pin_file).read().strip() if os.path.exists(pin_file) else '(нет)'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
