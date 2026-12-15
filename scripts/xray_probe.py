#!/usr/bin/env python3
"""xray_probe.py — проба v2ray-ссылок через Xray-core (batch: socks-inbound на каждую ноду).

Ссылки конвертируются в Xray outbounds (vless/trojan: tcp/raw, ws, grpc, httpupgrade,
xhttp/splithttp + reality/tls). Пакетный тест: один процесс Xray с N socks-инбаундами
(порт base_port+i) и routing inboundTag -> outboundTag, затем параллельные curl через socks5h.

Перед стартом конфиг валидируется `xray run -test`; ноды, которые Xray 26.x отвергает
(например vless без TLS по публичному IP), выбрасываются поштучно — иначе один битый
outbound роняет весь процесс и все 100 нод теста разом дают 000.

Xray-бинарь: $XRAY_BIN -> ~/bin/xray26 -> ~/bin/xray -> PATH.
"""
import json, os, re, socket, subprocess, sys, tempfile, time, urllib.parse, concurrent.futures as cf

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import paths  # noqa: E402
except Exception:  # pragma: no cover
    paths = None

_XRAY = None


def xray_bin():
    global _XRAY
    if _XRAY:
        return _XRAY
    cand = []
    if os.environ.get("XRAY_BIN"):
        cand.append(os.environ["XRAY_BIN"])
    hb = os.path.join(os.path.expanduser("~"), "bin")
    cand += [os.path.join(hb, "xray26"), os.path.join(hb, "xray")]
    if paths is not None:
        try:
            cand.append(paths.binary("xray26"))
        except Exception:
            pass
    for c in cand:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            _XRAY = c
            return c
    _XRAY = "xray"
    return _XRAY


def parse_link(l):
    u = urllib.parse.urlsplit(l)
    q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
    g = lambda k, d="": (q.get(k) or [d])[0]
    return {"uuid": urllib.parse.unquote(u.username or ""), "host": u.hostname, "port": u.port or 443,
            "type": (g("type") or "tcp").lower(), "sec": g("security", "none"),
            "sni": g("sni") or g("host") or u.hostname, "fp": g("fp"), "pbk": g("pbk"),
            "sid": g("sid"), "spx": g("spx", "/"), "path": g("path", "/"), "hosth": g("host"),
            "mode": g("mode"), "alpn": g("alpn"), "flow": g("flow"),
            "enc": g("encryption", "none") or "none",
            "insecure": g("insecure") or g("allowInsecure"), "extra": g("extra"),
            "serviceName": g("serviceName"), "headerType": g("headerType")}


def to_xray_out(l, tag):
    p = parse_link(l)
    schema = l.split("://", 1)[0]
    if schema == "trojan":
        out = {"tag": tag, "protocol": "trojan",
               "settings": {"servers": [{"address": p["host"], "port": p["port"], "password": p["uuid"]}]}}
        out["streamSettings"] = _stream(p, force_tls=True)
        return out
    users = {"id": p["uuid"], "encryption": p["enc"]}
    if p["flow"]:
        users["flow"] = p["flow"]
    out = {"tag": tag, "protocol": "vless",
           "settings": {"vnext": [{"address": p["host"], "port": p["port"], "users": [users]}]}}
    out["streamSettings"] = _stream(p)
    return out


def _stream(p, force_tls=False):
    net = p["type"]
    sec = p["sec"] or ("tls" if force_tls else "none")
    ss = {}
    if sec == "reality":
        ss["security"] = "reality"
        ss["realitySettings"] = {"serverName": p["sni"], "fingerprint": p["fp"] or "chrome",
                                 "publicKey": p["pbk"], "shortId": p["sid"], "spiderX": p["spx"] or "/"}
    elif sec == "tls":
        ts = {"serverName": p["sni"], "fingerprint": p["fp"] or "chrome"}
        if p["alpn"]:
            ts["alpn"] = [a for a in urllib.parse.unquote(p["alpn"]).split(",") if a]
        if p["insecure"] in ("1", "true"):
            ts["allowInsecure"] = True
        ss["security"] = "tls"
        ss["tlsSettings"] = ts
    if net in ("tcp", "raw"):
        ss["network"] = "raw"
    elif net in ("ws", "websocket"):
        ss["network"] = "ws"
        ws = {"path": urllib.parse.unquote(p["path"]) or "/"}
        if p["hosth"]:
            ws["host"] = p["hosth"]
        ss["wsSettings"] = ws
    elif net == "grpc":
        ss["network"] = "grpc"
        ss["grpcSettings"] = {"serviceName": p["serviceName"] or p["path"].strip("/")}
    elif net == "httpupgrade":
        ss["network"] = "httpupgrade"
        hu = {"path": urllib.parse.unquote(p["path"]) or "/"}
        if p["hosth"]:
            hu["host"] = p["hosth"]
        ss["httpupgradeSettings"] = hu
    else:  # xhttp / splithttp
        ss["network"] = "xhttp"
        xo = {"path": urllib.parse.unquote(p["path"]) or "/"}
        if p["hosth"]:
            xo["host"] = p["hosth"]
        if p["mode"]:
            xo["mode"] = p["mode"]
        if p["extra"]:
            try:
                xo["extra"] = json.loads(urllib.parse.unquote(p["extra"]))
            except Exception:
                pass
        ss["xhttpSettings"] = xo
    return ss


def build_cfg(links, base_port):
    inb, outb, rules = [], [], []
    for i, l in enumerate(links):
        inb.append({"tag": f"in{i}", "listen": "127.0.0.1", "port": base_port + i, "protocol": "socks",
                    "settings": {"auth": "noauth", "udp": False}, "sniffing": {"enabled": False}})
        outb.append(to_xray_out(l, f"out{i}"))
        rules.append({"type": "field", "inboundTag": [f"in{i}"], "outboundTag": f"out{i}"})
    return {"log": {"loglevel": "error"}, "inbounds": inb, "outbounds": outb,
            "routing": {"domainStrategy": "AsIs", "rules": rules}}


def _wait_ready(port, proc, timeout=20.0):
    """Xray с сотней socks-входов поднимается не мгновенно: ждём, пока порт начнёт слушаться."""
    t0 = time.time()
    while time.time() - t0 < timeout:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.15)
    return False


def _write_valid_cfg(links, base_port):
    """Пишет конфиг в /tmp, предварительно выкинув ноды, которые Xray не принимает.
    Возвращает (path, active): active[k] = индекс ноды в links для out k / порта base_port+k."""
    active = list(range(len(links)))
    while active:
        sub = [links[i] for i in active]
        cfg = build_cfg(sub, base_port)
        fn = tempfile.mktemp(suffix=".json", dir="/tmp")
        json.dump(cfg, open(fn, "w"))
        r = subprocess.run([xray_bin(), "run", "-test", "-c", fn], capture_output=True, text=True)
        if r.returncode == 0:
            return fn, active
        txt = (r.stdout or "") + (r.stderr or "")
        os.unlink(fn)
        m = re.search(r"tag out(\d+)", txt)
        if m:
            del active[int(m.group(1))]
            continue
        raise RuntimeError("xray -test failed: " + txt[-300:])
    return None, []


def test_batch(links, base_port, timeout=7, url="https://www.gstatic.com/generate_204", workers=64):
    res = [None] * len(links)
    fn, active = _write_valid_cfg(links, base_port)
    if not active:
        return res, "нет валидных outbound для Xray"
    proc = subprocess.Popen([xray_bin(), "run", "-c", fn], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    _wait_ready(base_port, proc)

    def one(k):
        orig = active[k]
        t0 = time.time()
        r = subprocess.run(["curl", "-s", "-m", str(timeout), "-x", f"socks5h://127.0.0.1:{base_port + k}",
                            "-o", "/dev/null", "-w", "%{http_code}", url], capture_output=True, text=True)
        return orig, r.stdout.strip(), int((time.time() - t0) * 1000)

    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        for orig, code, ms in ex.map(one, range(len(active))):
            res[orig] = {"code": code, "ms": ms}
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except Exception:
        proc.kill()
    err = (proc.stderr.read() if proc.stderr else b"") or b""
    os.unlink(fn)
    return res, err.decode()[:300]


def gemini_and_speed(links, base_port, timeout=12, speed_url="https://speed.cloudflare.com/__down?bytes=1500000"):
    """Для живых ссылок: gemini=ok/sorry/code, скорость МБ/с через тот же socks-вход."""
    rows = [None] * len(links)
    fn, active = _write_valid_cfg(links, base_port)
    if not active:
        return rows
    proc = subprocess.Popen([xray_bin(), "run", "-c", fn], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _wait_ready(base_port, proc)

    def one(k):
        px = f"socks5h://127.0.0.1:{base_port + k}"
        t0 = time.time()
        r = subprocess.run(["curl", "-s", "-m", str(timeout), "-x", px, "-w", "\n%{http_code}",
                            "https://gemini.google.com/app"], capture_output=True, text=True)
        parts = (r.stdout or "").rsplit("\n", 1)
        code = parts[-1].strip() if len(parts) > 1 else "000"
        body = (parts[0] or "")[:20000].lower()
        gem = "ok" if code == "200" and "sorry" not in body and "unusual traffic" not in body else (
            "sorry" if code == "200" else (code or "000"))
        gms = int((time.time() - t0) * 1000)
        r2 = subprocess.run(["curl", "-s", "-o", "/dev/null", "-m", "15", "-x", px, "-w", "%{speed_download} %{size_download}",
                             speed_url], capture_output=True, text=True)
        sp = r2.stdout.split()
        mbps = (float(sp[0]) / 1e6) if sp and sp[0] else 0.0
        return active[k], {"gemini": gem, "gem_ms": gms, "speed_MBps": round(mbps, 2)}

    with cf.ThreadPoolExecutor(max_workers=16) as ex:
        for orig, row in ex.map(one, range(len(active))):
            rows[orig] = row
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except Exception:
        proc.kill()
    os.unlink(fn)
    return rows
