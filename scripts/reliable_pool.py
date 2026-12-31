#!/usr/bin/env python3
"""reliable_pool.py — надёжные ноды из истории прогонов.

Зачем: свежий снимок подписки тоньше истории. Гейты (TLS/Gemini/16 КБ) и тайминги
выкидывают ноды, которые живы и работали десятки прогонов подряд; в результате пул
на роутере состоит из случайных нод, а самые стабильные в него не попадают.

Что делает:
  1) берёт историю (`history.json` + `mobile_history.json`): `runs_ok`, `runs_total`,
     `consecutive_fails`;
  2) отбирает кандидатов (`--min-runs`, `--max-fails`);
  3) перепроверяет их живьём через sing-box (16 КБ, Telegram, Gemini, локализация
     Google) — история не гарантирует, что нода жива сейчас;
  4) пишет `reliable_nodes.txt` (по одной ссылке на строку) и, с `--publish`,
     заливает его в `st0rer/proxy-sub` как `reliable.txt`: роутеры дописывают этот
     файл к списку нод перед генерацией конфига.

Примеры:
  python3 scripts/reliable_pool.py                 # отобрать + проверить + записать
  python3 scripts/reliable_pool.py --publish       # ещё и опубликовать для роутеров
  python3 scripts/reliable_pool.py --min-runs 30 --limit 5 --no-check
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import paths  # noqa: E402
import sbgen  # noqa: E402

CACHE = paths.CACHE
SB_BIN = paths.binary("sing-box")
GOOGLE_BAD = ("google.com.hk", "google.cn", "google.ru", "google.co.ir", "google.co.kp")
HIST_FILES = ("history.json", "mobile_history.json")
PARSERS = {"vless": sbgen.parse_vless, "ss": sbgen.parse_ss, "trojan": sbgen.parse_trojan,
           "anytls": sbgen.parse_anytls, "tuic": sbgen.parse_tuic, "vmess": sbgen.parse_vmess}


def load_history(extra=()):
    rows = {}
    for name in tuple(HIST_FILES) + tuple(extra):
        p = name if os.path.isabs(name) else os.path.join(CACHE, name)
        if not os.path.exists(p):
            continue
        try:
            d = json.load(open(p, encoding="utf-8"))
        except Exception:
            continue
        for link, v in d.items():
            prev = rows.get(link)
            if prev is None or (v.get("runs_ok") or 0) > (prev.get("runs_ok") or 0):
                rows[link] = v
    return rows


def candidates(rows, min_runs, max_fails, limit):
    good = [(l, v) for l, v in rows.items() if (v.get("runs_ok") or 0) >= min_runs
            and (v.get("consecutive_fails") or 0) <= max_fails]
    good.sort(key=lambda kv: (-(kv[1].get("runs_ok") or 0), -(kv[1].get("runs_total") or 0)))
    return good[:limit] if limit else good


def parse_links(links):
    out = []
    for link in links:
        scheme = link.split("://", 1)[0].lower()
        fn = PARSERS.get("hy2" if scheme in ("hy2", "hysteria2") else scheme)
        if not fn:
            continue
        try:
            ob = fn(link)
        except Exception:
            continue
        if ob and ob.get("server"):
            out.append((link, ob))
    return out


def check_live(parsed, socks_port=18181, clash_port=19191, timeout=12):
    """Возвращает {link: {'ok', 'gemini', 'bytes16', 'google_host'}} через один sing-box."""
    outbounds, tags = [], []
    for i, (link, ob) in enumerate(parsed):
        ob = dict(ob)
        ob["tag"] = f"n{i}"
        tags.append(ob["tag"])
        outbounds.append(ob)
    if not outbounds:
        return {}
    cfg = {
        "log": {"level": "error"},
        "dns": {"servers": [{"tag": "local", "type": "local"}]},
        "inbounds": [{"type": "socks", "tag": "socks-in", "listen": "127.0.0.1",
                      "listen_port": socks_port}],
        "outbounds": outbounds + [{"type": "selector", "tag": "sel", "outbounds": tags,
                                   "default": tags[0]},
                                  {"type": "direct", "tag": "direct"}],
        "route": {"final": "sel", "default_domain_resolver": "local"},
        "experimental": {"clash_api": {"external_controller": f"127.0.0.1:{clash_port}"}},
    }
    fd, path = tempfile.mkstemp(suffix=".json", prefix="relpool-")
    os.close(fd)
    with open(path, "w", encoding="utf-8") as fp:
        json.dump(cfg, fp)
    proc = subprocess.Popen([SB_BIN, "run", "-c", path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    res = {}
    try:
        for _ in range(30):
            r = subprocess.run(["curl", "-s", "-m", "1", "-o", "/dev/null",
                                f"http://127.0.0.1:{clash_port}/proxies"], capture_output=True)
            if r.returncode == 0:
                break
            time.sleep(0.5)
        for (link, _), tag in zip(parsed, tags):
            subprocess.run(["curl", "-s", "-m", "3", "-o", "/dev/null", "-X", "PUT",
                            "-H", "Content-Type: application/json",
                            "-d", json.dumps({"name": tag}),
                            f"http://127.0.0.1:{clash_port}/proxies/sel"], capture_output=True)

            def _curl(cmd):
                return subprocess.run(cmd, capture_output=True, text=True).stdout.strip()

            def _probe_cmd(url, tmo=timeout, head=False):
                return ["curl", "-s"] + (["-I"] if head else []) + [
                    "-m", str(tmo), "--socks5-hostname", f"127.0.0.1:{socks_port}",
                    "-o", "/dev/null", "-w", "%{http_code}:%{size_download}", url,
                ]

            cmds = {
                "tg": _probe_cmd("https://api.telegram.org/", 10),
                "gem": _probe_cmd("https://gemini.google.com/app", timeout, head=True),
                "k16": _probe_cmd("https://speed.cloudflare.com/__down?bytes=16384", timeout),
                "ag": ["curl", "-s", "-m", str(timeout), "--socks5-hostname", f"127.0.0.1:{socks_port}",
                       "-X", "POST", "-H", "Content-Type: application/json", "-d", "{}",
                       "-o", "/dev/null", "-w", "%{http_code}",
                       "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist"],
                "gh": ["curl", "-s", "-m", str(timeout), "-L", "--socks5-hostname", f"127.0.0.1:{socks_port}",
                       "-o", "/dev/null", "-w", "%{url_effective}", "https://www.google.com/"],
            }
            # 5 проверок одной ноды параллельно: раньше на мёртвой ноде 5 curl'ов
            # складывались по таймауту (до 5×12с), и 10 нод занимали ~1 минуту.
            with ThreadPoolExecutor(max_workers=5) as ex:
                futs = {k: ex.submit(_curl, c) for k, c in cmds.items()}
                vals = {k: f.result() for k, f in futs.items()}
            tg = vals["tg"]
            gem = vals["gem"]
            k16 = vals["k16"]
            ag_out = vals["ag"]
            gh = vals["gh"]
            host = gh.split("://", 1)[-1].split("/", 1)[0].lower()
            code16, _, size16 = k16.partition(":")
            res[link] = {
                "tg": tg.split(":")[0],
                "gemini": gem.split(":")[0],
                "ag": ag_out,
                "bytes16": int(float(size16 or 0)),
                "google_host": host,
                "google_bad": any(host.endswith(b) for b in GOOGLE_BAD) or ag_out in ("400", "403"),
            }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        try:
            os.unlink(path)
        except OSError:
            pass
    return res


def verdict(info):
    if not info:
        return False
    if info.get("google_bad"):
        return False
    if str(info.get("ag") or "") in ("400", "403"):
        return False
    if info.get("gemini") not in ("200", "204") and str(info.get("ag") or "") not in ("200", "401"):
        return False
    if int(info.get("bytes16") or 0) < 15000:
        return False
    return info.get("tg") in ("200", "301", "302")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--min-runs", type=int, default=15)
    ap.add_argument("--max-fails", type=int, default=0)
    ap.add_argument("--limit", type=int, default=12)
    ap.add_argument("--history", nargs="*", default=[], help="доп. файлы истории")
    ap.add_argument("--out", default=os.path.join(CACHE, "reliable_nodes.txt"))
    ap.add_argument("--no-check", action="store_true", help="не проверять живьём")
    ap.add_argument("--publish", action="store_true",
                    help="залить в st0rer/proxy-sub как reliable.txt")
    args = ap.parse_args()

    rows = load_history(args.history)
    if not rows:
        print("истории нет — нечего отбирать", file=sys.stderr)
        return 1
    pool = candidates(rows, args.min_runs, args.max_fails, args.limit)
    if not pool:
        print("кандидатов по порогам нет", file=sys.stderr)
        return 1

    keep = [l for l, _ in pool]
    print(f"кандидатов: {len(pool)} (история {len(rows)})")
    if not args.no_check:
        parsed = parse_links(keep)
        info = check_live(parsed)
        keep = [l for l in keep if verdict(info.get(l))]
        for link, ob in parsed:
            i = info.get(link, {})
            tag = "OK " if verdict(i) else "bad"
            print(f"  {tag} {ob['type']:<8} {ob['server']:<26} {i.get('google_host', '-'):<22} "
                  f"gem={i.get('gemini', '-')} {i.get('bytes16', 0)}b tg={i.get('tg', '-')}")
        if len(keep) < 3:
            print(f"живых после проверки {len(keep)} — публиковать столько мало, оставляю прошлый файл",
                  file=sys.stderr)
            return 1

    with open(args.out, "w", encoding="utf-8") as f:
        f.write("\n".join(keep) + "\n")
    print(f"записано {len(keep)} нод в {args.out}")

    if args.publish:
        token = open(os.path.expanduser("~/.hermes/secrets/gh_token"), encoding="utf-8").read().strip()
        import base64
        import urllib.request
        raw = "\n".join(keep) + "\n"
        api = "https://api.github.com/repos/st0rer/proxy-sub/contents/reliable.txt"
        hdr = {"Authorization": f"token {token}", "User-Agent": "reliable-pool"}
        sha = ""
        try:
            req = urllib.request.Request(api, headers=hdr)
            sha = json.load(urllib.request.urlopen(req, timeout=20)).get("sha", "")
        except Exception:
            sha = ""
        body = {"message": "reliable: надёжные ноды из истории прогонов",
                "content": base64.b64encode(raw.encode()).decode()}
        if sha:
            body["sha"] = sha
        req = urllib.request.Request(api, data=json.dumps(body).encode(), headers=hdr, method="PUT")
        try:
            urllib.request.urlopen(req, timeout=30)
            print("опубликовано: st0rer/proxy-sub/reliable.txt")
        except Exception as e:
            print(f"публикация не удалась: {e}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
