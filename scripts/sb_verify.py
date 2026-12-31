#!/usr/bin/env python3
"""Проверка нод через sing-box (второй движок).

Зачем: mihomo 1.19 умеет vless/vmess/trojan/ss/ssr/hy2/tuic/anytls, но не умеет
AmneziaWG и часть новых транспортов. sing-box добавляет их и валидирует конфиг
командой `check`. Скрипт поднимает по одному socks-inbound на ноду, гоняет
HTTPS-пробу (204) и, для лучших, замер скорости.

Использование:
    sb_verify.py <файл-со-ссылками> [лимит] > results.jsonl
"""
import concurrent.futures as cf
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import paths  # noqa: E402  (локальные пути проекта)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import find_free_vpn as ffv
import scan_any as sa

SB = paths.binary("sing-box")
SB_PROBE = paths.binary("sb-probe")
# три ступени вместо одного URL: на замере 16.11 один gstatic давал 27% ложных отсевов
# среди достижимых нод (часть выходов режет gstatic, но данные при этом ходят)
TEST_URLS = (
    ("https://www.gstatic.com/generate_204", 204, "gstatic"),
    ("http://cp.cloudflare.com/generate_204", 204, "cp-cf"),
    ("https://speed.cloudflare.com/__down?bytes=16384", 200, "body16k"),
)
TEST_URL = TEST_URLS[0][0]
BASE_PORT = int(os.environ.get("SB_BASE_PORT", "31000"))
PAR = int(os.environ.get("SB_PAR", "12"))
TIMEOUT = int(os.environ.get("SB_TIMEOUT", "10"))
SPEED_TOP = int(os.environ.get("SB_SPEED_TOP", "25"))
# Гейты движка: отсекают ноды, которые формально живы, но негодны на практике.
# SB_MAX_DELAY_MS=0 — выключено; SB_REQUIRE_HIGH_PORT=1 требует -tls-check (иначе поля нет).
MAX_DELAY_MS = int(os.environ.get("SB_MAX_DELAY_MS", "0") or 0)
REQUIRE_HIGH_PORT = os.environ.get("SB_REQUIRE_HIGH_PORT", "0") == "1"
PROBE_TLS = os.environ.get("SB_PROBE_TLS", "0") == "1"
SPEED_URL = "https://speed.cloudflare.com/__down?bytes=1000000"
WORKDIR = os.path.join(paths.SCRATCH, "sb_run")

SUPPORTED = {"vless", "vmess", "trojan", "shadowsocks", "ss", "anytls", "tuic", "hysteria2"}


VALID_UTLS_FPS = {"chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized"}


def tls_block(p, quic=False, enable_fragment=True, enable_tcp_fragment=None):
    srv = p.get("server", "")
    # Тестируем соединение ТАК ЖЕ, как клиент (Hiddify/ray2sing): insecure только если
    # в ссылке стоит insecure=1/allowInsecure=1. Раньше IP-хост и QUIC безусловно шли
    # с insecure=True — пробер пропускал ноды, которые у клиента падают на сертификате.
    insecure = bool(p.get("skip-cert-verify"))
    tls = {"enabled": True,
           "server_name": p.get("sni") or p.get("servername") or srv or "",
           "insecure": insecure}
    if p.get("alpn"):
        tls["alpn"] = p["alpn"]
    ro = p.get("reality-opts") or {}
    if not quic:   # QUIC-протоколы (hy2/tuic) не умеют uTLS: "unsupported usage for uTLS"
        fp = str(p.get("client-fingerprint") or "chrome").strip().lower()
        if fp not in VALID_UTLS_FPS:
            fp = "chrome"
        # На Reality случайный отпечаток выделяется против реального донора на ТСПУ
        if ro and fp in ("random", "randomized"):
            fp = "chrome"
        tls["utls"] = {"enabled": True, "fingerprint": fp}
        if enable_fragment:
            # На Yota record_fragment даёт ту же проходимость без задержки 380-600ms от TCP fragment
            tls["record_fragment"] = True
            use_tcp = enable_tcp_fragment if enable_tcp_fragment is not None else (os.environ.get("SB_TCP_FRAGMENT", "0") == "1")
            if use_tcp:
                tls["fragment"] = True
                tls["fragment_fallback_delay"] = os.environ.get("SB_FRAGMENT_DELAY", "500ms")
    if ro:
        # Reality в sing-box требует uTLS — отпечаток обязателен, не выкидывать
        tls["reality"] = {"enabled": True,
                          "public_key": ro.get("public-key", ""),
                          "short_id": ro.get("short-id", "")}
    return tls


def _clean_ws_path(raw_path):
    clean_p, _, _ = ffv.parse_ws_path_ed(raw_path)
    return clean_p


def transport_block(p):
    net = p.get("network")
    if net == "ws":
        ws = p.get("ws-opts") or {}
        cpath, ed_val, eh_val = ffv.parse_ws_path_ed(
            ws.get("path"),
            ws.get("max-early-data"),
            ws.get("early-data-header-name"),
        )
        t = {"type": "ws", "path": cpath}
        if (ws.get("headers") or {}).get("Host"):
            t["headers"] = {"Host": ws["headers"]["Host"]}
        if ed_val > 0:
            t["max_early_data"] = ed_val
            t["early_data_header_name"] = eh_val or "Sec-WebSocket-Protocol"
        return t
    if net == "httpupgrade":
        hu = p.get("httpupgrade-opts") or {}
        t = {"type": "httpupgrade", "path": _clean_ws_path(hu.get("path"))}
        host = hu.get("host") or (hu.get("headers") or {}).get("Host")
        if host:
            t["host"] = host
        return t
    if net == "grpc":
        return {"type": "grpc", "service_name": (p.get("grpc-opts") or {}).get("grpc-service-name") or ""}
    if net == "h2":
        h2 = p.get("h2-opts") or {}
        return {"type": "http", "path": h2.get("path") or "/",
                "host": h2.get("host") or []}
    if net in ("xhttp", "splithttp"):
        # XHTTP — только в sing-box-lx (тег with_xhttp), у upstream sing-box транспорта нет
        xo = p.get("xhttp-opts") or {}
        t = {"type": "xhttp", "path": xo.get("path") or "/", "mode": xo.get("mode") or "auto"}
        if xo.get("host"):
            t["host"] = xo["host"]
        return t
    return None


def to_singbox(p, tag, enable_fragment=True, is_mobile=None):
    t = p["type"]
    mobile_mode = enable_fragment if is_mobile is None else bool(is_mobile)
    ob = {"type": t, "tag": tag, "server": p["server"], "server_port": int(p["port"])}
    if t == "vless":
        ob["uuid"] = p["uuid"]
        if p.get("flow"):
            ob["flow"] = p["flow"]
        if p.get("packet-encoding") in ("xudp", "packetaddr"):
            ob["packet_encoding"] = p["packet-encoding"]
        if p.get("tls"):
            ob["tls"] = tls_block(p, enable_fragment=enable_fragment)
        tr = transport_block(p)
        if tr:
            ob["transport"] = tr
    elif t == "vmess":
        ob["uuid"] = p["uuid"]
        ob["security"] = p.get("cipher") or "auto"
        ob["alter_id"] = int(p.get("alterId") or 0)
        if p.get("tls"):
            ob["tls"] = tls_block({**p, "sni": p.get("servername") or p.get("sni")}, enable_fragment=enable_fragment)
        tr = transport_block(p)
        if tr:
            ob["transport"] = tr
    elif t == "trojan":
        ob["password"] = p["password"]
        ob["tls"] = tls_block(p, enable_fragment=enable_fragment)
        tr = transport_block(p)
        if tr:
            ob["transport"] = tr
    elif t in ("ss", "shadowsocks"):
        ob["type"] = "shadowsocks"
        ob["method"] = p["cipher"]
        ob["password"] = p["password"]
        if p.get("plugin") == "obfs":
            ob["plugin"] = "obfs-local"
            ob["plugin_opts"] = f"obfs={p['plugin-opts'].get('mode','http')};obfs-host={p['plugin-opts'].get('host','')}"
    elif t == "anytls":
        ob["password"] = p["password"]
        ob["idle_session_check_interval"] = "30s"
        ob["idle_session_timeout"] = "30s"
        ob["min_idle_session"] = 0 if mobile_mode else int(os.environ.get("ANYTLS_MIN_IDLE", "1"))
        ob["tls"] = tls_block(p, enable_fragment=enable_fragment)
    elif t == "tuic":
        ob["uuid"] = p["uuid"]
        ob["password"] = p["password"]
        tls = tls_block(p, quic=True)
        tls["alpn"] = tls.get("alpn") or ["h3"]
        ob["tls"] = tls
        ob["congestion_control"] = p.get("congestion-controller") or "bbr"
        ob["udp_relay_mode"] = p.get("udp-relay-mode") or "native"
        ob["heartbeat"] = "10s"
        if p.get("reduce-rtt"):
            ob["zero_rtt_handshake"] = True
    elif t == "hysteria2":
        ob["password"] = p["password"]
        tls = tls_block(p, quic=True)
        # hysteria2 работает только поверх ALPN h3 — без него рукопожатие не поднимется
        tls["alpn"] = tls.get("alpn") or ["h3"]
        ob["tls"] = tls
        if p.get("ports"):
            sp = ffv.parse_mport_spec(p["ports"])
            if sp:
                ob.pop("server_port", None)
                ob["server_ports"] = sp
                ob["hop_interval"] = "30s"
                ob["hop_interval_max"] = "60s"
        if not mobile_mode and os.environ.get("SB_HY2_BBR") != "1":
            up_m = ffv.parse_mbps(p.get("up"))
            dn_m = ffv.parse_mbps(p.get("down"))
            if up_m:
                ob["up_mbps"] = up_m
            if dn_m:
                ob["down_mbps"] = dn_m
        if p.get("obfs") and p.get("obfs-password"):
            ob["obfs"] = {"type": p["obfs"], "password": p["obfs-password"]}
    else:
        return None
    return ob


def build(links):
    inbounds, outbounds, rules = [], [], []
    meta = {}
    for i, link in enumerate(links):
        p = ffv.link_to_proxy(link, f"N{i}")
        p = sa.sanitize_proxy(p) if p else None
        if not p:
            continue
        ob = to_singbox(p, f"N{i}")
        if not ob:
            continue
        # Один битый flow валит ВЕСЬ конфиг: sing-box пишет
        # «initialize outbound[45]: unsupported flow: xtls-rprx-vision-udp443»
        # и не стартует — прогон даёт 0 живых из любого числа нод.
        flow = str(ob.get("flow") or "")
        if flow and flow != "xtls-rprx-vision":
            continue
        port = BASE_PORT + i
        inbounds.append({"type": "socks", "tag": f"in{i}", "listen": "127.0.0.1",
                         "listen_port": port})
        outbounds.append(ob)
        rules.append({"inbound": [f"in{i}"], "outbound": f"N{i}"})
        meta[f"N{i}"] = {"link": link, "port": port, "proto": ob["type"]}
    outbounds.append({"type": "direct", "tag": "direct"})
    cfg = {"log": {"level": "warn"},
           "inbounds": inbounds, "outbounds": outbounds,
           "route": {"rules": rules, "final": "direct"}}
    return cfg, meta


def check_cfg(cfg, path=None):
    if path is None:
        path = os.path.join(paths.SCRATCH, "sb_check.json")
    json.dump(cfg, open(path, "w"))
    r = subprocess.run([SB, "check", "-c", path], capture_output=True, text=True)
    return r.returncode == 0, (r.stdout + r.stderr).strip()[:400]


def build_probe_nodes(links, prefix="N", enable_fragment=True, filter_fn=None, dedupe=False):
    """Готовит список нод {tag, link, proto, outbound} для нативного sb-probe."""
    nodes, seen = [], set()
    for i, link in enumerate(links):
        tag = f"{prefix}{i}"
        p = ffv.link_to_proxy(link, tag)
        p = sa.sanitize_proxy(p) if p else None
        if not p:
            continue
        if filter_fn and not filter_fn(p):
            continue
        if dedupe:
            key = (p["type"], p["server"], p["port"], p.get("uuid") or p.get("password"))
            if key in seen:
                continue
            seen.add(key)
        ob = to_singbox(p, tag, enable_fragment=enable_fragment)
        if not ob:
            continue
        flow = str(ob.get("flow") or "")
        if flow and flow != "xtls-rprx-vision":
            continue
        nodes.append({"tag": tag, "link": link, "proto": ob["type"], "outbound": ob})
    return nodes


def run_sb_probe(
    nodes,
    probe_bin=None,
    mode="verify",
    par=32,
    timeout=7,
    tries=1,
    check_16k=True,
    ip=False,
    gemini=False,
    tls_check=False,
    speed_top=0,
    speed_par=6,
    speed_bytes=1048576,
    speed_timeout=12,
    proc_timeout=None,
    node_timeout=None,
):
    """Запускает нативный Go-чекер sb-probe (stdin JSON -> stdout JSONL)."""
    exe = probe_bin or SB_PROBE
    if not nodes or not exe or not os.path.exists(exe):
        return None
    cmd = [
        exe,
        "-input", "-",
        "-mode", str(mode),
        "-par", str(par),
        "-timeout", str(timeout),
        "-tries", str(tries),
        "-check-16k=" + ("true" if check_16k else "false"),
        "-ip=" + ("true" if ip else "false"),
        "-gemini=" + ("true" if gemini else "false"),
        "-tls-check=" + ("true" if tls_check else "false"),
        "-speed-top", str(speed_top),
        "-speed-par", str(speed_par),
        "-speed-bytes", str(speed_bytes),
        "-speed-timeout", str(speed_timeout),
    ]
    if node_timeout is None:
        try:
            node_timeout = int(os.environ.get("SB_PROBE_NODE_TIMEOUT", "45"))
        except ValueError:
            node_timeout = 45
    cmd += ["-node-timeout", str(node_timeout)]
    payload = json.dumps({"nodes": nodes}, ensure_ascii=False)
    if proc_timeout is None:
        try:
            proc_timeout = float(os.environ.get("SB_PROBE_PROC_TIMEOUT", "300"))
        except ValueError:
            proc_timeout = 300.0
    try:
        r = subprocess.run(cmd, input=payload, capture_output=True, text=True, timeout=proc_timeout)
        stdout = r.stdout or ""
        rc = r.returncode
    except subprocess.TimeoutExpired as e:
        stdout = e.stdout.decode(errors="ignore") if isinstance(e.stdout, bytes) else (e.stdout or "")
        print(f"sb-probe: таймаут {proc_timeout:.0f}с (par={par}, нод={len(nodes)}), частичный вывод {len(stdout)} байт", flush=True)
        rc = 124
    rows = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    if rc != 0 and not rows:
        return None
    return rows


def run_sb_probe_sharded(nodes, workers=1, **kwargs):
    """Запускает sb-probe несколькими параллельными воркерами по шардам."""
    workers = max(1, int(workers or 1))
    if not nodes or workers <= 1 or len(nodes) < workers * 20:
        return run_sb_probe(nodes, **kwargs)
    import concurrent.futures as cf
    shards = [nodes[i::workers] for i in range(workers) if nodes[i::workers]]
    merged = []
    failed = 0
    with cf.ThreadPoolExecutor(max_workers=len(shards)) as ex:
        futs = [ex.submit(run_sb_probe, sh, **kwargs) for sh in shards]
        for fut in futs:
            res = fut.result()
            if res is None:
                failed += 1
                continue
            merged.extend(res)
    if failed:
        if not merged:
            return None
        print(f"sb-probe: {failed}/{len(shards)} шард(ов) не дали результата — оставляю частичные {len(merged)}", flush=True)
    return merged


def apply_gates(row):
    """Гейты движка: медленная нода или нода без высоких портов не идёт дальше.

    Живость по одному 204 ничего не значит: нода на 2.5 с отдаёт страницу, но видео
    не тянет, а нода без нестандартных портов бесполезна для HA-extern на 8443.
    Помечаем такие строки alive=false с причиной, чтобы подписка и пул их не брали.
    """
    if not row.get("alive"):
        return row
    delay = int(row.get("delay") or 0)
    if MAX_DELAY_MS and delay > MAX_DELAY_MS:
        row["alive"] = False
        row["reason"] = f"gate:slow-{delay}ms"
    elif REQUIRE_HIGH_PORT and row.get("high_port") is not True:
        row["alive"] = False
        row["reason"] = "gate:no-high-port"
    return row


def main():
    args = sys.argv[1:]
    if not args:
        print("usage: sb_verify.py <links.txt> [limit]", file=sys.stderr)
        return 2
    limit = int(args[1]) if len(args) > 1 else 200
    links = [l.strip() for l in open(args[0]) if l.strip().startswith(("vless://", "vmess://", "trojan://",
                                                                     "ss://", "anytls://", "tuic://",
                                                                     "hy2://", "hysteria2://"))][:limit]
    if os.environ.get("USE_SB_PROBE", "1") == "1" and os.path.exists(SB_PROBE):
        nodes = build_probe_nodes(links)
        if not nodes:
            print("нечего проверять", file=sys.stderr)
            return 1
        t0 = time.time()
        tries = 1 if os.environ.get("NO_RECOVERY") == "1" else 2
        rows = run_sb_probe(
            nodes,
            mode="verify",
            par=max(PAR, 32),
            timeout=TIMEOUT,
            tries=tries,
            check_16k=True,
            ip=False,
            tls_check=PROBE_TLS,
            gemini=os.environ.get("SB_PROBE_GEMINI", "0") == "1",
            speed_top=SPEED_TOP,
        )
        if rows is not None:
            alive = [r for r in rows if r.get("alive")]
            for r in rows:
                out = {
                    "link": r.get("link", ""),
                    "proto": r.get("proto", ""),
                    "alive": bool(r.get("alive")),
                    "delay": int(r.get("delay", 0) or 0),
                    "speed_MBps": float(r.get("speed_MBps", 0.0) or 0.0),
                    "stage": r.get("stage", ""),
                }
                # вердикты пробы раньше терялись здесь: дальше шли только жив/задержка,
                # и страна/Gemini/ag/порты до подписки и пула не доезжали
                for src in ("cc", "ip", "gemini", "ag"):
                    val = r.get(src)
                    if val not in (None, ""):
                        out[src] = val
                for src in ("tg_ok", "rt_ok", "high_port"):
                    if src in r:
                        out[src] = bool(r.get(src))
                apply_gates(out)
                if not out["alive"] and r.get("reason") and "reason" not in out:
                    out["reason"] = r["reason"]
                print(json.dumps(out, ensure_ascii=False))
            print(f"# sb-probe: {len(alive)} живых из {len(nodes)}, {time.time()-t0:.1f} c", file=sys.stderr)
            return 0
        print("sb-probe не дал ответа, откат на sing-box+curl", file=sys.stderr)

    cfg, meta = build(links)
    if not meta:
        print("нечего проверять", file=sys.stderr)
        return 1
    ok, err = check_cfg(cfg)
    if not ok:
        # бисекция: выкидываем ноды, на которых конфиг не проходит
        keep = []
        for tag in list(meta):
            sub_cfg, sub_meta = build([meta[tag]["link"]])
            good, _ = check_cfg(sub_cfg)
            if good:
                keep.append(meta[tag]["link"])
            else:
                print(json.dumps({"link": meta[tag]["link"], "alive": False, "reason": "config-invalid"},
                                 ensure_ascii=False))
        cfg, meta = build(keep)
        ok, err = check_cfg(cfg)
        if not ok:
            print("конфиг всё ещё битый:", err, file=sys.stderr)
            return 1

    os.makedirs(WORKDIR, exist_ok=True)
    cpath = os.path.join(WORKDIR, "config.json")
    json.dump(cfg, open(cpath, "w"))
    log_file = open(os.path.join(WORKDIR, "sb.log"), "w")
    proc = subprocess.Popen([SB, "run", "-c", cpath],
                            stdout=subprocess.DEVNULL, stderr=log_file)
    try:
        time.sleep(2.5)

        def probe(tag):
            info = meta[tag]
            port = info["port"]
            last = "000"
            for url, want, label in list(TEST_URLS) + [TEST_URLS[0]]:   # последняя — повтор flap-ноды
                r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code} %{size_download} %{time_total}",
                                    "--max-time", str(TIMEOUT), "--socks5-hostname", f"127.0.0.1:{port}", url],
                                   capture_output=True, text=True)
                out = r.stdout.split()
                code = out[0] if out else "000"
                # заглушка отвечает 200 страницей и проходит по коду, не везя трафик:
                # тело короче 15 КБ на запросе в 16 КБ — не CDN
                if code == "200" and "bytes=" in url and len(out) > 2 and float(out[1]) < 15000:
                    code = "short"
                last = code
                if code in ("204", "200"):
                    t = float(out[2]) if len(out) > 2 else 0.0
                    return {"link": info["link"], "proto": info["proto"], "alive": True,
                            "delay": int(t * 1000), "speed_MBps": 0.0, "stage": label}
            return {"link": info["link"], "proto": info["proto"], "alive": False, "reason": f"http-{last}"}

        t0 = time.time()
        with cf.ThreadPoolExecutor(max_workers=PAR) as ex:
            rows = list(ex.map(probe, list(meta)))
        # Второй проход по мёртвым с длинными таймаутами: замер на малинке (101 нода)
        # дал 10 живых в быстром режиме против 14 с повтором — 28 % рабочих терялись
        # на flap'ах. Дома то же самое, только дешевле по времени.
        dead = [r for r in rows if not r["alive"]]
        if dead and os.environ.get("NO_RECOVERY") != "1":
            RETRY = [("http://cp.cloudflare.com/generate_204", 204, "cp-cf-r", 15),
                     ("https://speed.cloudflare.com/__down?bytes=16384", 200, "body16k-r", 18),
                     ("https://www.gstatic.com/generate_204", 204, "gstatic-r", 12)]
            def redo(r):
                tag = next(t for t, m in meta.items() if m["link"] == r["link"])
                for url, want, label, tmo in RETRY:
                    rr = subprocess.run(["curl", "-s", "-o", "/dev/null",
                                         "-w", "%{http_code} %{size_download} %{time_total}",
                                         "--max-time", str(tmo), "--socks5-hostname",
                                         f"127.0.0.1:{meta[tag]['port']}", url],
                                        capture_output=True, text=True)
                    o = rr.stdout.split()
                    code = o[0] if o else "000"
                    size = float(o[1]) if len(o) > 2 else 0.0
                    if code == "200" and "bytes=" in url and size < 15000:
                        continue
                    if code in ("204", "200"):
                        return {"link": r["link"], "proto": r["proto"], "alive": True,
                                "delay": int(float(o[2]) * 1000) if len(o) > 2 else 1,
                                "speed_MBps": 0.0, "stage": label}
                return r
            with cf.ThreadPoolExecutor(max_workers=PAR) as ex:
                rows = list(ex.map(redo, rows))
        alive = [r for r in rows if r["alive"]]
        # Параллельный замер реальной скорости (Speed Gate) для лучших кандидатов
        speed_candidates = sorted(alive, key=lambda x: x["delay"])[:SPEED_TOP]

        def measure_speed(r):
            tag = next(t for t, m in meta.items() if m["link"] == r["link"])
            rr = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{speed_download}",
                                 "--max-time", "12", "--socks5-hostname", f"127.0.0.1:{meta[tag]['port']}", SPEED_URL],
                                capture_output=True, text=True)
            try:
                r["speed_MBps"] = round(float(rr.stdout.strip() or 0) / 1048576, 2)
            except ValueError:
                r["speed_MBps"] = 0.0
            return r

        if speed_candidates:
            with cf.ThreadPoolExecutor(max_workers=min(6, len(speed_candidates))) as ex:
                list(ex.map(measure_speed, speed_candidates))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        log_file.close()
    for r in rows:
        print(json.dumps(r, ensure_ascii=False))
    print(f"# sing-box: {len(alive)} живых из {len(meta)}, {time.time()-t0:.1f} c", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
