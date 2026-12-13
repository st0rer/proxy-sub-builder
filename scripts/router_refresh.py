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


LOCAL_NODES = os.path.join(HOME, "vpn_results", "sub", "nodes.txt")
LOCAL_RELIABLE = os.path.join(HOME, "vpn_results", "sub", "reliable.txt")
LOCAL_VERIFIED = os.path.join(HOME, ".cache", "vpn-search", "verified.json")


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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=0, help="ограничить число нод (для теста)")
    ap.add_argument("--par", type=int, default=24, help="параллельных проб")
    ap.add_argument("--timeout", type=int, default=8)
    ap.add_argument("--speed-top", type=int, default=50, help="мерить скорость у N лучших по задержке")
    ap.add_argument("--speed-par", type=int, default=12, help="параллельных замеров скорости")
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
    extra_lines = []
    if os.path.exists(LOCAL_RELIABLE) and os.path.getsize(LOCAL_RELIABLE) > 0:
        extra_lines.extend(l.strip() for l in open(LOCAL_RELIABLE, encoding="utf-8") if "://" in l)
    else:
        rel = sh(["curl", "-sf", "-m", "20", URL_RELIABLE])
        if rel.returncode == 0 and rel.stdout.strip():
            extra_lines.extend(l.strip() for l in rel.stdout.splitlines() if "://" in l)
    if os.path.exists(LOCAL_VERIFIED) and time.time() - os.path.getmtime(LOCAL_VERIFIED) < 12 * 3600:
        try:
            for v in json.load(open(LOCAL_VERIFIED, encoding="utf-8")):
                if isinstance(v, dict) and v.get("link") and float(v.get("speed_MBps") or 0) >= args.min_speed:
                    extra_lines.append(v["link"].strip())
        except Exception:
            pass
    if extra_lines:
        have_src = {l.strip() for l in open(src, encoding="utf-8") if "://" in l}
        add_u = [l for l in dict.fromkeys(extra_lines) if l not in have_src]
        if add_u:
            with open(src, "a", encoding="utf-8") as f:
                f.write("\n" + "\n".join(add_u) + "\n")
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
            "google_bad": (res.get("gemini") == "geoblock"),
        }
        if res.get("alive"):
            alive += 1
    log(f"замер: живых {alive} из {len(nodes)} за {time.time() - t0:.0f} c")
    json.dump(geo, open(geo_p, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    try:
        json.dump(geo, open(os.path.join(args.publish_dir, "geo.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    except Exception:
        pass

    env2 = {**os.environ, "SINGBOX_SOURCE": src, "SINGBOX_CONFIG": filt}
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
            argv.append("--require-gemini")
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
