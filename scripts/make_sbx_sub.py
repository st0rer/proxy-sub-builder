#!/usr/bin/env python3
"""make_sbx_sub.py — собрать sub-yota/sbx.json для sing-box-lx (XHTTP-ноды + my-wireguard endpoint).

Отличия от xray-конфига:
  * transport xhttp ("type": "xhttp") — поддержка в sing-box-lx (тег with_xhttp);
  * my-wireguard — endpoint (wireguard) из SECRETS/singbox_wg_endpoint.json, а не socks-обёртка;
  * пул нод через urltest "auto", выбор — selector "proxy" (default auto, переключается watchdog
    через Clash API PUT /proxies/proxy без перезапуска ядра);
  * inbound wgprobe (socks 127.0.0.1:10809) -> my-wireguard для health-check WG.

Запуск: python3 make_sbx_sub.py
"""
import json, os, sys, urllib.parse as up
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import paths  # noqa: E402
import sbgen  # noqa: E402

OUT = paths.OUT
SUB = os.path.join(OUT, "sub-yota")
SEC = os.environ.get("VPN_SECRETS", os.path.expanduser("~/.hermes/secrets"))


def load_meta():
    meta = {}
    for fn in ("mobile_history.json", "mobile_results.json"):
        p = os.path.join(OUT, fn)
        if not os.path.exists(p):
            continue
        try:
            for r in json.load(open(p)):
                if isinstance(r, dict) and r.get("link"):
                    cur = meta.get(r["link"], {})
                    cur.update({k: v for k, v in r.items() if v is not None})
                    meta[r["link"]] = cur
        except Exception:
            pass
    return meta


def conv(link, tag):
    """vless/trojan/anytls-ссылка -> sing-box outbound (с xhttp-транспортом)."""
    low = link.lower()
    if low.startswith("vless://"):
        ob = sbgen.parse_vless(link)
    elif low.startswith("trojan://"):
        ob = sbgen.parse_trojan(link)
    elif low.startswith("anytls://"):
        ob = sbgen.parse_anytls(link)
    else:
        return None
    if not ob or not ob.get("server"):
        return None
    q = dict(up.parse_qsl(up.urlparse(link).query))
    t = (q.get("type") or "tcp").lower()
    if t in ("xhttp", "splithttp"):
        tr = {"type": "xhttp",
              "path": up.unquote(q.get("path", "/")) or "/",
              "mode": (q.get("mode") or "auto")}
        if q.get("host"):
            tr["host"] = q["host"]
        ob["transport"] = tr
        ob.pop("flow", None)  # XTLS-Vision несовместим с xhttp
    ob["tag"] = tag
    return ob


def main():
    meta = load_meta()
    entries = {}
    ny = os.path.join(SUB, "nodes-yota.txt")
    if os.path.exists(ny):
        for l in (x.strip() for x in open(ny) if x.strip()):
            m = meta.get(l, {})
            entries[l] = {"link": l, "gem": m.get("gemini"), "speed": m.get("speed") or 0.0, "src": "yota"}
    # XHTTP-скан идёт с домашнего N100, а не из сети Yota. Не подмешиваем его
    # в yota-sbx, когда есть Yota-проверенные ноды: иначе пул раздувают мёртвые
    # на Yota/быстро умирающие xhttp-ноды. Только аварийный фолбэк при пустом списке.
    xf = os.path.join(OUT, "xhttp_scan.json")
    if os.path.exists(xf) and (not entries or os.environ.get("SBX_ADD_XHTTP_SCAN") == "1"):
        for x in json.load(open(xf)):
            if x.get("code") in ("204", "200") and x.get("link") not in entries:
                entries[x["link"]] = {"link": x["link"], "gem": x.get("gemini"),
                                      "speed": x.get("speed_MBps") or 0.0, "src": "xhttp"}
    if not entries:
        raise SystemExit("нет нод: пусто nodes-yota.txt и xhttp_scan.json")
    # --- страна: Google AI («страна не поддерживается») ---
    BAD = {"russia", "belarus", "iran", "north korea", "china", "hong kong", "macau",
           "cuba", "syria", "yemen", "turkmenistan", "myanmar", "burma", "sudan",
           "south sudan", "venezuela", "afghanistan", "libya", "nicaragua",
           "ru", "by", "ir", "kp", "cn", "hk", "mo", "cu", "sy", "ye", "tm", "mm", "sd", "ss", "ve", "af", "ly", "ni"}
    bad_ip = {}
    geo_path = os.path.join(os.path.dirname(SUB.rstrip("/")), "router", "geo.json")
    try:
        for _k, _v in json.load(open(geo_path)).items():
            _ip = _v.get("ip") or (_k.split("|")[1] if _k.count("|") >= 2 else "")
            if not _ip:
                continue
            _gc = str(_v.get("gcountry") or "").strip().lower()
            _cc = str(_v.get("cc") or "").strip().lower()
            if _v.get("google_bad") or _gc in BAD or _cc in BAD:
                bad_ip[_ip] = True
    except Exception:
        pass
    for e in entries.values():
        e["country_bad"] = bool(
            bad_ip.get(str(e.get("ip") or "")) or
            str(meta.get(e["link"], {}).get("cc") or "").strip().lower() in BAD
        )
    ordered = sorted(entries.values(),
                     key=lambda e: (0 if e["gem"] == "ok" else 1, 0 if e["src"] == "yota" else 1, -float(e["speed"] or 0)))

    out, tags, tags_ok, spd, cnt, skipped = [], [], [], [], Counter(), 0
    for i, e in enumerate(ordered):
        tag = f"node-{i + 1}"
        ob = conv(e["link"], tag)
        if not ob:
            skipped += 1
            continue
        out.append(ob)
        tags.append(tag)
        spd.append(float(e.get("speed") or 0.0))
        if e["gem"] == "ok" and not e.get("country_bad"):
            tags_ok.append(tag)
        if e["gem"] == "ok" and e.get("country_bad"):
            print("geo-bad исключён из auto:", tag, e.get("ip"), (meta.get(e["link"], {}) or {}).get("cc"))
        cnt[(ob.get("transport") or {}).get("type", "raw") + "/" + ("reality" if (ob.get("tls") or {}).get("reality") else ("tls" if (ob.get("tls") or {}).get("enabled") else "none"))] += 1

    # Переключение нод: у urltest нет понятия «качество для Gemini» — он выберет
    # самую быструю по gstatic, а это может оказаться нода с геоблоком Gemini
    # (в пуле ~половина не проверена/не ок). Поэтому основной urltest "auto"
    # собираем только из gemini-ok нод, а все ноды — во второй "auto-all"
    # (резерв, включается watchdog'ом, если все gem-ok легли).
    use_ok = len(tags_ok) >= 5
    # Скорость важнее задержки: urltest выбирает по пингу на gstatic (крошечный
    # запрос), а медленная нода с низкой задержкой даст 100 КБ/с. Поэтому если
    # есть gemini-ok ноды с замеренной скоростью >= 0.8 МБ/с — берём только их.
    spd_ok = {}
    for t, s in zip(tags, spd):
        spd_ok[t] = s
    tags_fast = [t for t in tags_ok if (spd_ok.get(t) or 0) >= 0.8]
    if len(tags_fast) >= 4:
        auto_nodes = tags_fast
    elif use_ok:
        auto_nodes = tags_ok
    else:
        auto_nodes = tags
    has_all = len(auto_nodes) < len(tags)

    # Медиа-группа (YouTube/Instagram/WhatsApp/Meta): гео-ограничения Gemini не
    # важны, поэтому берём самые быстрые по замеру ноды независимо от gem-флага
    # (скорость >= 1.0 МБ/с, иначе >= 0.8, иначе все). Отдельный urltest "fast"
    # + selector "media"; резерв — auto-all.
    media_nodes = [t for t, s in zip(tags, spd) if s >= 1.0]
    if len(media_nodes) < 4:
        media_nodes = [t for t, s in zip(tags, spd) if s >= 0.8]
    if len(media_nodes) < 4:
        media_nodes = tags
    has_media = len(media_nodes) < len(tags)
    # watchdog и клиенты всегда переключаются через auto/auto-all/fast,
    # поэтому эти группы должны существовать даже при маленьком пуле нод.
    has_all = True
    has_media = True

    wg_path = os.path.join(SEC, "singbox_wg_endpoint.json")
    endpoints = []
    if os.path.exists(wg_path):
        endpoints = [json.load(open(wg_path))]

    cfg = {
        "log": {"level": "warn", "timestamp": True},
        "dns": {
            "servers": [
                {"tag": "dns-direct", "type": "local"},
                {"tag": "dns-proxy", "type": "udp", "server": "1.1.1.1", "detour": "proxy"},
            ],
            "rules": [{"domain_suffix": [".ru", ".su", ".xn--p1ai"], "server": "dns-direct"}],
            "final": "dns-proxy",
        },
        "inbounds": [
            {"type": "redirect", "tag": "redirect-in", "listen": "0.0.0.0", "listen_port": 12345},
            {"type": "socks", "tag": "socks-in", "listen": "192.168.1.1", "listen_port": 10808},
            *([{"type": "socks", "tag": "wgprobe", "listen": "127.0.0.1", "listen_port": 10809}] if endpoints else []),
        ],
        "endpoints": endpoints,
        "outbounds": out + [
            {"type": "urltest", "tag": "auto", "outbounds": auto_nodes or tags or ["direct"],
             "url": "https://www.gstatic.com/generate_204",
             "interval": "2m", "tolerance": 50, "idle_timeout": "30m",
             "interrupt_exist_connections": False},
            *([{"type": "urltest", "tag": "auto-all", "outbounds": tags,
                "url": "https://www.gstatic.com/generate_204",
                "interval": "3m", "tolerance": 60, "idle_timeout": "30m",
                "interrupt_exist_connections": False}] if has_all else []),
            *([{"type": "urltest", "tag": "fast", "outbounds": media_nodes,
                "url": "https://www.gstatic.com/generate_204",
                "interval": "2m", "tolerance": 50, "idle_timeout": "30m",
                "interrupt_exist_connections": False}] if has_media else []),
            {"type": "selector", "tag": "proxy",
             "outbounds": (["my-wireguard"] if endpoints else []) + ["auto"] + (["auto-all"] if has_all else []),
             "default": "auto"},
            *([{"type": "selector", "tag": "media",
                "outbounds": (["my-wireguard"] if endpoints else []) + ["fast"] + (["auto-all"] if has_all else []),
                "default": "fast"}] if has_media else []),
            {"type": "direct", "tag": "direct"},
        ],
        "route": {
            "rules": [
                *([{"inbound": ["wgprobe"], "outbound": "my-wireguard"}] if endpoints else []),
                {"inbound": ["socks-in", "redirect-in"], "action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                {"network": "udp", "port": 443, "action": "reject", "method": "default"},
                {"ip_is_private": True, "outbound": "direct"},
                {"domain_suffix": [".ru", ".su", ".xn--p1ai", ".local"], "outbound": "direct"},
                # Gemini / Antigravity -> "proxy" (gemini-ok urltest auto)
                {"domain_suffix": ["gemini.google.com", "gemini.google", "aistudio.google.com", "ai.google.dev",
                                   "ai.google", "generativelanguage.googleapis.com", "cloudcode-pa.googleapis.com",
                                   "daily-cloudcode-pa.googleapis.com", "alkalimakersuite-pa.clients6.google.com",
                                   "cloudaicompanion.googleapis.com", "codeassist.googleapis.com",
                                   "antigravity.google", "antigravity-pa.googleapis.com", "antigravity.googleapis.com",
                                   "deepmind.google", "deepmind.com", "labs.google", "notebooklm.google",
                                   "jules.google", "gemini.googleapis.com", "aicode.googleapis.com",
                                   "geller-pa.googleapis.com", "makersuite.google.com", "generativeai.google"],
                 "outbound": "proxy"},
                # YouTube / Instagram / WhatsApp / Meta -> "media" (быстрые ноды fast, без gem-фильтра)
                {"domain_suffix": ["youtube.com", "youtu.be", "yt.be", "youtube-nocookie.com", "youtubekids.com",
                                   "youtube.tv", "youtubegaming.com", "youtubego.com", "youtubefanfest.com",
                                   "youtube-ui.l.google.com", "wide-youtube.l.google.com", "yt-video-upload.l.google.com",
                                   "googlevideo.com", "ytimg.com", "ggpht.com", "yt3.googleusercontent.com",
                                   "youtubei.googleapis.com", "youtube.googleapis.com", "gvt1.com", "gvt2.com",
                                   "instagram.com", "instagram.net", "cdninstagram.com", "cdn-instagram.com", "igcdn.com", "ig.me",
                                   "facebook.com", "fbcdn.net", "fb.com", "fb.me", "fb.gg", "fb.watch", "fburl.com",
                                   "facebookmail.com", "fbsbx.com", "messenger.com", "m.me",
                                   "threads.net", "threads.com", "whatsapp.com", "whatsapp.net", "whatsappcdn.net",
                                   "cdn.whatsapp.net", "wa.me", "meta.com", "meta.ai"],
                 "outbound": "media"},
            ],
            "final": "proxy",
            "default_domain_resolver": "dns-direct",
            "auto_detect_interface": True,
        },
        "experimental": {"clash_api": {"external_controller": "127.0.0.1:9090"}},
    }
    outp = os.path.join(SUB, "sbx.json")
    json.dump(cfg, open(outp, "w"), indent=1, ensure_ascii=False)
    # отдельный конфиг для второго Keenetic-клиента: приватная «пробивная» xhttp-нода,
    # WireGuard/enpoint my-wireguard и wgprobe полностью убраны (удалён 18.12.2026).
    cfg2 = dict(cfg)
    cfg2["endpoints"] = []
    cfg2["inbounds"] = list(cfg.get("inbounds", []))
    cfg2["route"] = dict(cfg.get("route", {}))
    cfg2["route"]["rules"] = list((cfg.get("route") or {}).get("rules", []))
    xtag = None
    xnode = None
    sec_p = os.path.join(SEC, "extra_node.json")
    if os.path.exists(sec_p):
        try:
            xnode = json.load(open(sec_p))
            xtag = xnode.get("tag")
        except Exception as e:
            print("extra_node.json не прочитан:", e)
    if xtag:
        cfg2["inbounds"].append({"type": "socks", "tag": "xprobe", "listen": "127.0.0.1", "listen_port": 10810})
        cfg2["route"]["rules"] = [{"inbound": ["xprobe"], "outbound": xtag}] + cfg2["route"]["rules"]
    # NaiveProxy (my-naive) первым приоритетом на Кинетик-клиенте:
    # IPv4 VDS из домашних сетей недоступен, а IPv6 работает — конфиг идёт на
    # IPv6-литерал VDS с SNI=домен; локальный пробный inbound 127.0.0.1:10811.
    ntag = None
    ntag2 = None
    nout = None
    nout2 = None
    naive_p = os.path.join(SEC, "storervpn_naive.json")
    if os.path.exists(naive_p):
        try:
            nd = json.load(open(naive_p))
            ntag = "my-naive"
            nserver = os.environ.get("NAIVE_SERVER") or nd.get("domain") or nd.get("ipv6")
            if not nserver:
                raise RuntimeError("в storervpn_naive.json нет ipv6 (или NAIVE_SERVER)")
            ndomain = nd.get("domain")
            if not ndomain:
                raise RuntimeError("в storervpn_naive.json нет domain")
            nport = int(nd.get("port", 8444))
            nout = {
                "type": "naive", "tag": ntag,
                "server": nserver, "server_port": nport,
                "username": nd["username"], "password": nd["password"],
                "tls": {"enabled": True, "server_name": ndomain},
            }
            cfg2["inbounds"].append({"type": "socks", "tag": "naiveprobe", "listen": "127.0.0.1", "listen_port": 10811})
            cfg2["route"]["rules"] = [{"inbound": ["naiveprobe"], "outbound": ntag}] + cfg2["route"]["rules"]
        except Exception as e:
            print("storervpn_naive.json не прочитан:", e)
            ntag = None; nout = None
    # Второй NaiveProxy (IPv4 443): порядок задаётся KEENETIC_NAIVE_FIRST.
    naive2_p = os.path.join(SEC, "storervpn_naive_play2go.json")
    if os.path.exists(naive2_p):
        try:
            nd2 = json.load(open(naive2_p))
            ntag2 = "my-naive-play2go"
            p2g_domain = nd2.get("domain")
            if not p2g_domain:
                raise RuntimeError("в storervpn_naive_play2go.json нет domain")
            p2g_port = int(nd2.get("port", 443))
            p2g_server = os.environ.get("PLAY2GO_NAIVE_SERVER") or p2g_domain
            nout2 = {
                "type": "naive", "tag": ntag2,
                "server": p2g_server, "server_port": p2g_port,
                "username": nd2["username"], "password": nd2["password"],
                "tls": {"enabled": True, "server_name": p2g_domain},
            }
            cfg2["inbounds"].append({"type": "socks", "tag": "naiveprobe2", "listen": "127.0.0.1", "listen_port": 10812})
            cfg2["route"]["rules"] = [{"inbound": ["naiveprobe2"], "outbound": ntag2}] + cfg2["route"]["rules"]
        except Exception as e:
            print("storervpn_naive_play2go.json не прочитан:", e)
            ntag2 = None; nout2 = None
    _naive_first = (os.environ.get("KEENETIC_NAIVE_FIRST") or "vdsina").strip().lower()
    _naive_order = []
    if _naive_first in ("play2go", "p2g", "my-naive-play2go"):
        if ntag2:
            _naive_order.append(ntag2)
        if ntag:
            _naive_order.append(ntag)
    else:
        if ntag:
            _naive_order.append(ntag)
        if ntag2:
            _naive_order.append(ntag2)
    _outs2 = []
    _src = ([nout] if nout else []) + ([nout2] if nout2 else []) + list(cfg2.get("outbounds", [])) + ([xnode] if xtag else [])
    for _o in _src:
        _o = dict(_o)
        if _o.get("tag") in ("proxy", "media") and _o.get("type") == "selector":
            _m = list(_o.get("outbounds") or [])
            if _o["tag"] == "media":
                # media: сначала свои naive (play2go/vdsina), затем свободный fast/auto-all;
                # xhttp в медиа не ставим — это резерв для proxy/gcp.
                _pre = list(_naive_order)
            else:
                _pre = list(_naive_order) + ([xtag] if xtag else [])
            _m = _pre + [x for x in _m if x not in _pre]
            _o["outbounds"] = _m
            if _naive_order:
                _o["default"] = _naive_order[0]
            elif _o["tag"] == "media" and "fast" in _m:
                _o["default"] = "fast"
        _outs2.append(_o)
    cfg2["outbounds"] = _outs2
    json.dump(cfg2, open(os.path.join(SUB, "keenetic-sbx.json"), "w"), indent=1, ensure_ascii=False)
    print("keenetic-sbx.json: без WG, порядок naive:", _naive_first, "->", _naive_order,
          "server:", (nout or {}).get("server"), (nout2 or {}).get("server"), "xhttp:", xtag)
    print(f"sbx.json: {len(out)} нод (пропущено {skipped}) -> {outp}")
    print(f"urltest auto: {len(auto_nodes)} нод (gemini-ok {len(tags_ok)} из {len(tags)}), auto-all: {'да' if has_all else 'нет'}, fast(media): {len(media_nodes) if has_media else 'нет'}")
    print("по транспорту:", dict(cnt))


if __name__ == "__main__":
    main()
