#!/usr/bin/env python3
"""sb_checker.py — лёгкий Prometheus-монитор мобильной подписки на базе sing-box.

Заменяет xray-checker на Raspberry Pi (порт 2113): проверяет реальную загрузку
16 КБ через все ноды из yota-singbox.json с использованием sing-box (включая
tls.fragment, anytls, hy2, ss-2022, vless+reality) и не держит sing-box в RAM между замерами.
"""
import concurrent.futures as cf
import http.server
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.request

SUB_URL = os.environ.get("SB_SUB_URL", "")
if not SUB_URL:
    _GID = os.environ.get("SB_GIST_ID", os.environ.get("GIST_ID", ""))
    if not _GID:
        for _gp in (os.path.expanduser("~/.hermes/secrets/gist_id"), "/etc/sb-checker-gist-id"):
            try:
                _GID = open(_gp, encoding="utf-8").read().strip()
                if _GID:
                    break
            except OSError:
                pass
    if _GID:
        _GU = os.environ.get("SB_GIST_USER", "st0rer")
        SUB_URL = f"https://gist.githubusercontent.com/{_GU}/{_GID}/raw/yota-singbox.json"
SB_BIN = os.environ.get("SB_BIN", "/opt/vpntest/sing-box")
CHECK_URL = os.environ.get("SB_CHECK_URL", "https://speed.cloudflare.com/__down?bytes=16384")
MIN_BYTES = int(os.environ.get("SB_MIN_BYTES", "12000"))
CHECK_INTERVAL = int(os.environ.get("SB_CHECK_INTERVAL", "900"))
METRICS_PORT = int(os.environ.get("SB_METRICS_PORT", "2113"))
WORKDIR = os.environ.get("SB_WATCH_DIR", "/run/sb_watch")
BASE_PORT = int(os.environ.get("SB_WATCH_PORT", "24000"))
MAX_WORKERS = int(os.environ.get("SB_WATCH_WORKERS", "4"))

SKIP_TYPES = {"direct", "block", "dns", "selector", "urltest"}

_LOCK = threading.Lock()
_METRICS_TEXT = "# HELP sb_proxy_latency_ms Latency of proxy connection in milliseconds, 0 if failed\n# TYPE sb_proxy_latency_ms gauge\n"


def _esc_label(val):
    return str(val or "").replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def build_probe_config(sub_json, base_port=BASE_PORT):
    """Собирает изолированный конфиг sing-box со socks-входами для всех прокси-outbound."""
    raw_obs = sub_json.get("outbounds") or []
    proxy_obs = [dict(o) for o in raw_obs if isinstance(o, dict) and o.get("type") not in SKIP_TYPES]
    inbounds, outbounds, rules, items = [], [], [], []
    for i, ob in enumerate(proxy_obs):
        tag = str(ob.get("tag") or f"node-{i+1}")
        port = base_port + i
        in_tag = f"in-{i}"
        inbounds.append({
            "type": "socks",
            "tag": in_tag,
            "listen": "127.0.0.1",
            "listen_port": port,
        })
        outbounds.append(ob)
        rules.append({"inbound": [in_tag], "outbound": tag})
        addr = f"{ob.get('server', '')}:{ob.get('server_port', '')}"
        items.append({"tag": tag, "proto": ob.get("type", ""), "address": addr, "port": port})
    outbounds.append({"type": "direct", "tag": "direct"})
    cfg = {
        "log": {"level": "error"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {"rules": rules, "final": "direct"},
    }
    return cfg, items


def render_metrics(rows):
    lines = [
        "# HELP sb_proxy_latency_ms Latency of proxy connection in milliseconds, 0 if failed",
        "# TYPE sb_proxy_latency_ms gauge",
    ]
    for r in rows:
        addr = _esc_label(r["address"])
        name = _esc_label(r["tag"])
        proto = _esc_label(r["proto"])
        lines.append(f'sb_proxy_latency_ms{{address="{addr}",name="{name}",protocol="{proto}"}} {int(r["latency_ms"])}')
    return "\n".join(lines) + "\n"


def _verifier_busy():
    try:
        r = subprocess.run(["pgrep", "-f", "pi_sb_verify.py"], capture_output=True)
        return r.returncode == 0
    except Exception:
        return False


def run_probe_once():
    if _verifier_busy():
        print("sb_checker: pi_sb_verify active, deferring probe", flush=True)
        return None
    req = urllib.request.Request(SUB_URL, headers={"Cache-Control": "no-cache", "User-Agent": "sb-checker/1.0"})
    sub_json = json.loads(urllib.request.urlopen(req, timeout=25).read().decode("utf-8"))
    cfg, items = build_probe_config(sub_json, BASE_PORT)
    if not items:
        return []

    os.makedirs(WORKDIR, exist_ok=True)
    cfg_path = os.path.join(WORKDIR, "config.json")
    for _ in range(min(8, len(items))):
        open(cfg_path, "w", encoding="utf-8").write(json.dumps(cfg))
        chk = subprocess.run([SB_BIN, "check", "-c", cfg_path], capture_output=True, text=True)
        if chk.returncode == 0:
            break
        m = re.search(r"outbound\[(\d+)\]", (chk.stderr or "") + (chk.stdout or ""))
        if not m:
            break
        idx = int(m.group(1))
        if idx >= len(cfg["outbounds"]) - 1:
            break
        bad_tag = cfg["outbounds"][idx].get("tag")
        cfg["outbounds"].pop(idx)
        cfg["inbounds"] = [ib for ib in cfg["inbounds"] if not any(r.get("outbound") == bad_tag and r["inbound"][0] == ib["tag"] for r in cfg["route"]["rules"])]
        cfg["route"]["rules"] = [r for r in cfg["route"]["rules"] if r.get("outbound") != bad_tag]
        items = [it for it in items if it["tag"] != bad_tag]

    if not items:
        return []
    open(cfg_path, "w", encoding="utf-8").write(json.dumps(cfg))
    log_f = open(os.path.join(WORKDIR, "sb.log"), "w", encoding="utf-8")
    proc = subprocess.Popen([SB_BIN, "run", "-c", cfg_path], stdout=log_f, stderr=subprocess.STDOUT)
    try:
        last_port = max(it["port"] for it in items)
        for _ in range(40):
            if proc.poll() is not None:
                return []
            try:
                socket.create_connection(("127.0.0.1", last_port), 0.3).close()
                break
            except OSError:
                time.sleep(0.25)

        def probe_one(it):
            r = subprocess.run(
                ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code} %{size_download} %{time_total}",
                 "--max-time", "18", "--socks5-hostname", f"127.0.0.1:{it['port']}", CHECK_URL],
                capture_output=True, text=True, timeout=22,
            )
            parts = r.stdout.split()
            code = parts[0] if parts else "000"
            sz = int(float(parts[1])) if len(parts) > 1 else 0
            ms = max(1, int(float(parts[2]) * 1000)) if len(parts) > 2 else 1
            if code in ("403", "429", "503") and "cloudflare" in CHECK_URL:
                r2 = subprocess.run(
                    ["curl", "-s", "-o", "/dev/null", "-r", "0-16383",
                     "-w", "%{http_code} %{size_download} %{time_total}",
                     "--max-time", "18", "--socks5-hostname", f"127.0.0.1:{it['port']}",
                     "http://cachefly.cachefly.net/1mb.test"],
                    capture_output=True, text=True, timeout=22,
                )
                p2 = r2.stdout.split()
                c2 = p2[0] if p2 else "000"
                sz2 = int(float(p2[1])) if len(p2) > 1 else 0
                ms2 = max(1, int(float(p2[2]) * 1000)) if len(p2) > 2 else 1
                lat = ms2 if (c2 in ("200", "206") and sz2 >= MIN_BYTES) else 0
                return {**it, "latency_ms": lat}
            lat = ms if (code == "200" and sz >= MIN_BYTES) else 0
            return {**it, "latency_ms": lat}

        with cf.ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
            rows = list(ex.map(probe_one, items))
        return rows
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        log_f.close()


def _worker_loop():
    global _METRICS_TEXT
    while True:
        try:
            rows = run_probe_once()
            if rows is not None:
                txt = render_metrics(rows)
                with _LOCK:
                    _METRICS_TEXT = txt
                alive = sum(1 for r in rows if r["latency_ms"] > 0)
                print(f"sb_checker: alive={alive}/{len(rows)}", flush=True)
        except Exception as e:
            print(f"sb_checker error: {e}", file=sys.stderr, flush=True)
            rows = []
        time.sleep(60 if rows is None else CHECK_INTERVAL)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path in ("/metrics", "/"):
            with _LOCK:
                body = _METRICS_TEXT.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/health":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok\n")
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, fmt, *args):
        pass


def main():
    if "--once" in sys.argv:
        rows = run_probe_once() or []
        print(render_metrics(rows), end="")
        return 0
    t = threading.Thread(target=_worker_loop, daemon=True)
    t.start()
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", METRICS_PORT), Handler)
    print(f"sb_checker listening on :{METRICS_PORT}", flush=True)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
