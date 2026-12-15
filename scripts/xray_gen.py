#!/usr/bin/env python3
"""xray_gen.py — собрать конфиг Xray (клиент, socks 10808) из v2ray-ссылок (vless/trojan/vmess/ss).

Использование: xray_gen.py <nodes.txt|sub-yota/nodes-yota.txt> <out.json>
Только протоколы, которые умеет Xray: vless, trojan, vmess, ss (anytls/hysteria2/tuic пропускаются).
"""
import json, sys, urllib.parse


def g(q, k, d=""):
    return (q.get(k) or [d])[0]


def vless_out(link, tag):
    u = urllib.parse.urlsplit(link)
    q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
    users = {"id": urllib.parse.unquote(u.username or ""), "encryption": g(q, "encryption", "none") or "none"}
    if g(q, "flow"):
        users["flow"] = g(q, "flow")
    out = {"tag": tag, "protocol": "vless",
           "settings": {"vnext": [{"address": u.hostname, "port": u.port or 443, "users": [users]}]}}
    out["streamSettings"] = stream(u, q)
    return out


def trojan_out(link, tag):
    u = urllib.parse.urlsplit(link)
    q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
    out = {"tag": tag, "protocol": "trojan",
           "settings": {"servers": [{"address": u.hostname, "port": u.port or 443,
                                     "password": urllib.parse.unquote(u.username or "")}]}}
    ss = stream(u, q, force_tls=True)
    out["streamSettings"] = ss
    return out


def stream(u, q, force_tls=False):
    net = (g(q, "type") or "tcp").lower()
    sec = g(q, "security") or ("tls" if force_tls else "none")
    ss = {}
    if sec == "reality":
        ss["security"] = "reality"
        ss["realitySettings"] = {"serverName": g(q, "sni") or g(q, "host") or u.hostname,
                                 "fingerprint": g(q, "fp") or "chrome",
                                 "publicKey": g(q, "pbk"), "shortId": g(q, "sid"),
                                 "spiderX": g(q, "spx", "/")}
    elif sec == "tls":
        tls = {"serverName": g(q, "sni") or g(q, "host") or u.hostname}
        fp = g(q, "fp")
        if fp:
            tls["fingerprint"] = fp
        alpn = g(q, "alpn")
        if alpn:
            tls["alpn"] = [a for a in urllib.parse.unquote(alpn).split(",") if a]
        if g(q, "insecure") in ("1", "true"):
            tls["allowInsecure"] = True
        ss["security"] = "tls"
        ss["tlsSettings"] = tls
    if net in ("tcp", "raw"):
        ss["network"] = "raw"
    elif net in ("ws", "websocket"):
        ss["network"] = "ws"
        ws = {"path": urllib.parse.unquote(g(q, "path", "/")) or "/"}
        if g(q, "host"):
            ws["host"] = g(q, "host")
        ss["wsSettings"] = ws
    elif net == "grpc":
        ss["network"] = "grpc"
        ss["grpcSettings"] = {"serviceName": g(q, "serviceName") or g(q, "path").strip("/")}
    elif net == "httpupgrade":
        ss["network"] = "httpupgrade"
        hu = {"path": urllib.parse.unquote(g(q, "path", "/")) or "/"}
        if g(q, "host"):
            hu["host"] = g(q, "host")
        ss["httpupgradeSettings"] = hu
    else:  # xhttp / splithttp
        ss["network"] = "xhttp"
        xo = {"path": urllib.parse.unquote(g(q, "path", "/")) or "/"}
        if g(q, "host"):
            xo["host"] = g(q, "host")
        if g(q, "mode"):
            xo["mode"] = g(q, "mode")
        if g(q, "extra"):
            try:
                xo["extra"] = json.loads(urllib.parse.unquote(g(q, "extra")))
            except Exception:
                pass
        ss["xhttpSettings"] = xo
    return ss


def build(links, listen="192.168.1.1", port=10808, use_balancing=True, redirect_port=None):
    outbounds = []
    tags = []
    skipped = 0
    for i, l in enumerate(links):
        schema = l.split("://", 1)[0]
        tag = f"node-{i + 1}"
        try:
            if schema == "vless":
                ob = vless_out(l, tag)
            elif schema == "trojan":
                ob = trojan_out(l, tag)
            else:
                skipped += 1
                continue
        except Exception:
            skipped += 1
            continue
        outbounds.append(ob)
        tags.append(tag)
    inbounds = [{"tag": "socks-in", "listen": listen, "port": port, "protocol": "socks",
                 "settings": {"auth": "noauth", "udp": True}}]
    if redirect_port:
        inbounds.append({"tag": "redirect-in", "listen": "0.0.0.0", "port": int(redirect_port),
                         "protocol": "dokodemo-door",
                         "settings": {"network": "tcp", "followRedirect": True}})
    cfg = {"log": {"loglevel": "warning"}, "inbounds": inbounds, "outbounds": [], "routing": {"rules": []}}
    if not outbounds:
        raise SystemExit("нет совместимых нод (vless/trojan)")
    if use_balancing and len(tags) > 0:
        cfg["outbounds"].append({"tag": "proxy", "protocol": "balancing",
                                 "settings": {"selector": tags, "strategy": {"type": "leastPing"}}})
        cfg["observatory"] = {"subjectSelector": ["node-"], "probeURL": "https://www.gstatic.com/generate_204",
                              "probeInterval": "300s", "enableConcurrency": True}
    cfg["outbounds"] += outbounds
    cfg["outbounds"].append({"tag": "direct", "protocol": "freedom"})
    pick = "proxy" if use_balancing else tags[0]
    in_tags = ["socks-in"] + (["redirect-in"] if redirect_port else [])
    cfg["routing"]["rules"].append({"type": "field", "inboundTag": in_tags, "outboundTag": pick})
    return cfg, len(outbounds), skipped


if __name__ == "__main__":
    src, dst = sys.argv[1], sys.argv[2]
    listen = sys.argv[3] if len(sys.argv) > 3 else "192.168.1.1"
    port = int(sys.argv[4]) if len(sys.argv) > 4 else 10808
    links = [l.strip() for l in open(src) if l.strip()]
    cfg, n, skipped = build(links, listen=listen, port=port)
    json.dump(cfg, open(dst, "w"), indent=1, ensure_ascii=False)
    print(f"xray config: {n} нод, пропущено {skipped} -> {dst}")
