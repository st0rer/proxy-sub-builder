#!/usr/bin/env python3
"""Генератор sing-box конфига из подписки st0rer/proxy-sub (v2ray.txt base64 или nodes.txt).

Использование:
    sbgen.py                          # все ноды
    sbgen.py --geo /tmp/sb-geo.json   # фильтр по стране выхода (исключить RU)
    sbgen.py --exclude RU,BY --strict  # строгий режим: выкинуть и непроверенные ноды
"""
import base64, json, os, re, sys, urllib.parse as up

# РФ исключаем всегда: для обхода бесполезно, а Google/Gemini отдают геоблок
DEFAULT_EXCLUDE = {"RU"}


_KNOWN_FP = {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"}


def sanitize_fp(fp, default="chrome"):
    """uTLS-отпечаток: неизвестные значения (напр. fp=unsafe из чужих ссылок) валят
    sing-box при старте (unknown uTLS fingerprint) — заменяем на chrome."""
    fp = (fp or "").strip().lower()
    return fp if fp in _KNOWN_FP else default


def pbr_dest_entries():
    """Домены и IP-сети из таблицы PBR (policy blocked: pbr.blocked.dest_addr) —
    то, что ведётся/подтягивается в PBR для заворота трафика в tun.
    Источник: env SINGBOX_PBR_DEST_FILE (файл со списком, кладёт router_refresh с роутера),
    иначе локально на роутере `uci -q get pbr.blocked.dest_addr`. На N100 без файла — пусто.
    Возвращает (domains, cidrs)."""
    raw = ""
    fp = os.environ.get("SINGBOX_PBR_DEST_FILE", "")
    if fp and os.path.exists(fp):
        try:
            raw = open(fp, encoding="utf-8", errors="ignore").read()
        except Exception:
            raw = ""
    if not raw.strip():
        try:
            import subprocess
            r = subprocess.run(["sh", "-c", "uci -q get pbr.blocked.dest_addr 2>/dev/null || true"],
                               capture_output=True, text=True, timeout=5)
            raw = r.stdout or ""
        except Exception:
            raw = ""
    doms, cidrs = [], []
    for tok in raw.split():
        t = tok.strip().lower()
        if not t:
            continue
        if "/" in t or re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", t):
            cidrs.append(t)
        elif "." in t and re.match(r"^[a-z0-9_.*-]+$", t):
            doms.append(t)
    return doms, cidrs


def supports_record_fragment():
    if os.environ.get("SINGBOX_NO_FRAGMENT") == "1":
        return False
    if os.environ.get("SINGBOX_RECORD_FRAGMENT") == "1":
        return True
    try:
        import subprocess
        for p in ("/opt/bin/sing-box", "/usr/bin/sing-box", "sing-box"):
            if os.path.exists(p) and os.access(p, os.X_OK):
                res = subprocess.run([p, "version"], capture_output=True, text=True, timeout=2)
                m = re.search(r"version\s+(\d+)\.(\d+)", res.stdout or "")
                if m:
                    major, minor = int(m.group(1)), int(m.group(2))
                    return (major > 1) or (major == 1 and minor >= 12)
                break
    except Exception:
        pass
    return True


USE_RECORD_FRAGMENT = supports_record_fragment()


def _parse_ws_path_ed(raw_path, explicit_ed="", explicit_eh=""):
    path = (raw_path or "/").strip()
    ed_val = 0
    if explicit_ed and str(explicit_ed).strip().isdigit():
        ed_val = int(str(explicit_ed).strip())
    if "?" in path:
        base, qs = path.split("?", 1)
        kept = []
        for k, v in up.parse_qsl(qs, keep_blank_values=True):
            if k.lower() == "ed" and v.isdigit():
                if ed_val <= 0:
                    ed_val = int(v)
            else:
                kept.append(f"{k}={v}" if v != "" else k)
        base = base or "/"
        path = f"{base}?{'&'.join(kept)}" if kept else base
    path = re.sub(r"%(?![0-9a-fA-F]{2})", "%25", path)
    if not path.startswith("/"):
        path = "/" + path
    eh_val = (explicit_eh or "").strip() or ("Sec-WebSocket-Protocol" if ed_val > 0 else "")
    return path, ed_val, eh_val


def _parse_mport_spec(mport_str):
    if not mport_str:
        return []
    out = []
    for raw_part in str(mport_str).split(","):
        part = raw_part.strip()
        if not part:
            continue
        sep = ":" if ":" in part else ("-" if "-" in part else "")
        if sep:
            a, b = part.split(sep, 1)
            a, b = a.strip(), b.strip()
            if a.isdigit() and b.isdigit() and 1 <= int(a) <= int(b) <= 65535:
                out.append(f"{int(a)}:{int(b)}")
        elif part.isdigit() and 1 <= int(part) <= 65535:
            out.append(f"{int(part)}:{int(part)}")
    return out


def _query_transport(q):
    t = q.get("type", "tcp")
    if t == "grpc":
        return {"type": "grpc", "service_name": q.get("serviceName", "")}
    if t == "ws":
        wpath, ed_val, eh_val = _parse_ws_path_ed(q.get("path", "/"), q.get("ed", ""), q.get("eh", ""))
        tr = {"type": "ws", "path": wpath}
        if q.get("host"):
            tr["headers"] = {"Host": q["host"]}
        if ed_val > 0:
            tr["max_early_data"] = ed_val
            tr["early_data_header_name"] = eh_val
        return tr
    if t == "httpupgrade":
        tr = {"type": "httpupgrade", "path": q.get("path", "/")}
        if q.get("host"):
            tr["host"] = q["host"]
        return tr
    if t == "http":
        return {"type": "http", "path": q.get("path", "/")}
    return None


def parse_vless(u):
    p = up.urlparse(u)
    q = dict(up.parse_qsl(p.query))
    ob = {"type": "vless", "server": p.hostname, "server_port": p.port, "uuid": up.unquote(p.username or "")}
    if q.get("flow"):
        ob["flow"] = q["flow"]
    pe = q.get("packetEncoding") or q.get("packet_encoding")
    if pe in ("xudp", "packetaddr"):
        ob["packet_encoding"] = pe
    sec = q.get("security", "none")
    if sec in ("tls", "reality"):
        tls = {"enabled": True}
        if q.get("sni"):
            tls["server_name"] = q["sni"]
        if q.get("alpn"):
            tls["alpn"] = q["alpn"].split(",")
        fp = (q.get("fp") or "").strip().lower()
        if fp and fp not in _KNOWN_FP:
            fp = "chrome"
        if sec == "reality" and fp in ("", "random", "randomized"):
            fp = "chrome"
        if fp:
            tls["utls"] = {"enabled": True, "fingerprint": fp}
        if q.get("allowInsecure") in ("1", "true") or q.get("insecure") in ("1", "true"):
            tls["insecure"] = True
        if sec == "reality":
            tls["reality"] = {"enabled": True, "public_key": q.get("pbk", ""),
                              "short_id": q.get("sid", "")}
            if "utls" not in tls:  # reality требует uTLS, иначе "uTLS is required by reality client"
                tls["utls"] = {"enabled": True, "fingerprint": "chrome"}
        # Защита от блокировки ТСПУ/DPI на сотовых и стационарных сетях (sing-box >= 1.12)
        if USE_RECORD_FRAGMENT:
            tls["record_fragment"] = True
        if os.environ.get("SINGBOX_TLS_FRAGMENT") == "1":
            tls["fragment"] = True
            tls["fragment_fallback_delay"] = os.environ.get("SB_FRAGMENT_DELAY", "150ms")
        ob["tls"] = tls
    tr = _query_transport(q)
    if tr:
        ob["transport"] = tr
    return ob


def parse_hy2(u):
    p = up.urlparse(u)
    q = dict(up.parse_qsl(p.query))
    srv = p.hostname or ""
    is_ip = bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", srv))
    insecure = (q.get("insecure") in ("1", "true") or q.get("allowInsecure") in ("1", "true")) or is_ip
    tls = {"enabled": True, "insecure": insecure, "alpn": ["h3"]}
    if q.get("sni"):
        tls["server_name"] = q["sni"]
    if q.get("alpn"):
        tls["alpn"] = [a for a in q["alpn"].split(",") if a] or ["h3"]
    ob = {"type": "hysteria2", "server": srv, "server_port": p.port,
          "password": up.unquote(p.username or ""), "tls": tls}
    sp = _parse_mport_spec(q.get("mport") or q.get("ports") or "")
    if sp:
        ob.pop("server_port", None)
        ob["server_ports"] = sp
        ob["hop_interval"] = "30s"
        ob["hop_interval_max"] = "60s"
    if q.get("obfs") and q.get("obfs-password"):
        ob["obfs"] = {"type": q["obfs"], "password": q["obfs-password"]}
    return ob


def parse_ss(u):
    raw = u[5:].split("#", 1)[0]
    query_str = ""
    if "?" in raw:
        raw, query_str = raw.split("?", 1)
    # SIP002 / Outline: вся связка (method:password@host:port) может быть закодирована в base64
    if "@" not in raw:
        try:
            dec = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "ignore")
            if "@" in dec:
                raw = dec
            else:
                return None
        except Exception:
            return None
    userinfo, hostpart = raw.rsplit("@", 1)
    dec = up.unquote(userinfo)
    if ":" not in dec:
        try:
            dec = base64.b64decode(userinfo + "=" * (-len(userinfo) % 4)).decode("utf-8", "ignore")
        except Exception:
            return None
    if ":" not in dec:
        return None
    method, password = dec.split(":", 1)
    hp = hostpart.split("/")[0].split("?")[0]
    if hp.startswith("["):
        host, _, port = hp.partition("]:")
        host = host.lstrip("[")
    else:
        host, _, port = hp.rpartition(":")
    if not host or not port.isdigit():
        return None
    ob = {"type": "shadowsocks", "server": host, "server_port": int(port),
          "method": method, "password": password}
    if query_str:
        q = dict(up.parse_qsl(query_str))
        if q.get("plugin"):
            pl_name, _, pl_opts = q["plugin"].partition(";")
            if pl_name in ("obfs-local", "simple-obfs"):
                ob["plugin"] = "obfs-local"
                if pl_opts:
                    ob["plugin_opts"] = pl_opts
    return ob


def parse_trojan(u):
    p = up.urlparse(u)
    q = dict(up.parse_qsl(p.query))
    ob = {"type": "trojan", "server": p.hostname, "server_port": p.port,
          "password": up.unquote(p.username or "")}
    tls = {"enabled": True,
           "utls": {"enabled": True, "fingerprint": sanitize_fp(q.get("fp"))}}
    if q.get("sni"):
        tls["server_name"] = q["sni"]
    if q.get("allowInsecure") in ("1", "true") or q.get("insecure") in ("1", "true"):
        tls["insecure"] = True
    if q.get("alpn"):
        tls["alpn"] = q["alpn"].split(",")
    if USE_RECORD_FRAGMENT:
        tls["record_fragment"] = True
    if os.environ.get("SINGBOX_TLS_FRAGMENT") == "1":
        tls["fragment"] = True
        tls["fragment_fallback_delay"] = os.environ.get("SB_FRAGMENT_DELAY", "150ms")
    ob["tls"] = tls
    tr = _query_transport(q)
    if tr:
        ob["transport"] = tr
    return ob


def parse_anytls(u):
    p = up.urlparse(u)
    q = dict(up.parse_qsl(p.query))
    ob = {"type": "anytls", "server": p.hostname, "server_port": p.port,
          "password": up.unquote(p.username or ""),
          "idle_session_check_interval": "30s",
          "idle_session_timeout": "30s",
          "min_idle_session": 0 if os.environ.get("SINGBOX_MOBILE") == "1" else int(os.environ.get("ANYTLS_MIN_IDLE", "1"))}
    tls = {"enabled": True,
           "utls": {"enabled": True, "fingerprint": sanitize_fp(q.get("fp"))}}
    if q.get("sni"):
        tls["server_name"] = q["sni"]
    if q.get("allowInsecure") in ("1", "true") or q.get("insecure") in ("1", "true"):
        tls["insecure"] = True
    if USE_RECORD_FRAGMENT:
        tls["record_fragment"] = True
    if os.environ.get("SINGBOX_TLS_FRAGMENT") == "1":
        tls["fragment"] = True
        tls["fragment_fallback_delay"] = os.environ.get("SB_FRAGMENT_DELAY", "150ms")
    ob["tls"] = tls
    return ob


def parse_tuic(u):
    p = up.urlparse(u)
    q = dict(up.parse_qsl(p.query))
    pwd = p.password or ""
    uuid = p.username or ""
    if not uuid and pwd:
        uuid, pwd = pwd, ""
    ob = {"type": "tuic", "server": p.hostname, "server_port": p.port,
          "uuid": uuid, "password": pwd, "heartbeat": "10s"}
    tls = {"enabled": True, "alpn": ["h3"]}
    if q.get("sni"):
        tls["server_name"] = q["sni"]
    if q.get("alpn"):
        tls["alpn"] = [a for a in q["alpn"].split(",") if a] or ["h3"]
    if q.get("allowInsecure") in ("1", "true") or q.get("insecure") in ("1", "true") or q.get("allow_insecure") in ("1", "true"):
        tls["insecure"] = True
    ob["tls"] = tls
    ob["congestion_control"] = q.get("congestion_control") or q.get("congestion") or "bbr"
    ob["udp_relay_mode"] = q.get("udp_relay_mode") or "native"
    if q.get("reduce_rtt") in ("1", "true") or q.get("zero_rtt_handshake") in ("1", "true"):
        ob["zero_rtt_handshake"] = True
    return ob


def parse_vmess(u):
    raw = u[8:].split("#", 1)[0]
    try:
        dec = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "ignore")
        data = json.loads(dec)
    except Exception:
        return None
    server = data.get("add") or data.get("host")
    port = int(data.get("port") or 0)
    uuid = data.get("id")
    if not server or not port or not uuid:
        return None
    ob = {"type": "vmess", "server": server, "server_port": port, "uuid": uuid,
          "security": data.get("scy") or "auto", "alter_id": int(data.get("aid") or 0)}
    net = data.get("net", "tcp")
    tls_str = str(data.get("tls", "")).lower()
    if tls_str in ("tls", "1", "true"):
        tls = {"enabled": True}
        sni = data.get("sni") or data.get("host") or ""
        if sni:
            tls["server_name"] = sni
        ob["tls"] = tls
    if net == "ws":
        tr = {"type": "ws", "path": data.get("path") or "/"}
        if data.get("host"):
            tr["headers"] = {"Host": data["host"]}
        ob["transport"] = tr
    elif net == "grpc":
        ob["transport"] = {"type": "grpc", "service_name": data.get("path") or ""}
    return ob


def load_lines(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8", errors="ignore") as f:
        raw = f.read()
    if "://" not in raw.strip()[:200]:
        try:
            raw = base64.b64decode(raw + "=" * (-len(raw.strip()) % 4)).decode("utf-8", "ignore")
        except Exception:
            # Не base64 (например HTML-страница ошибки, капча, текст)
            pass
    return [l.strip() for l in raw.splitlines() if l.strip()]


GOOGLE_BAD_SUFFIX = ("google.com.hk", "google.cn", "google.ru", "google.co.ir", "google.co.kp")


def google_bad(entry):
    """True, если Google своим вердиктом сажает выход в страну без Gemini/Antigravity."""
    if not isinstance(entry, dict):
        return False
    if entry.get("google_bad") is True:
        return True
    if str(entry.get("ag") or "") in ("400", "403", "geoblock"):
        return True
    if gcountry_bad(entry):
        return True
    host = (entry.get("google_host") or "").strip().lower().rstrip("/")
    return any(host.endswith(b) for b in GOOGLE_BAD_SUFFIX)


# Страны, где Gemini/Antigravity недоступны. Вердикт берём у самого Google
# (gcountry = «Country version» с policies.google.com/terms через выход ноды),
# а не у ip-api: hyst-12 по ip-api был DE, а Google считал его Iran и отдавал
# «User location is not supported for the API use».
GCOUNTRY_BLOCKED = {
    "russia", "belarus", "iran", "north korea", "china", "hong kong", "macau",
    "cuba", "syria", "yemen", "turkmenistan", "myanmar", "burma", "sudan",
    "south sudan", "venezuela", "afghanistan", "libya", "nicaragua",
}


def gcountry_bad(entry):
    """True, если Google считает страну выхода ноды неподдерживаемой."""
    if not isinstance(entry, dict):
        return False
    gc = (entry.get("gcountry") or "").strip().lower()
    return bool(gc) and gc in GCOUNTRY_BLOCKED


def pick_pin(pin_path, tags):
    """Тег из файла пин-ноды, если он есть в конфиге; иначе пустая строка."""
    try:
        with open(pin_path, encoding="utf-8") as f:
            cand = f.read().strip()
    except Exception:
        return ""
    return cand if cand in tags else ""


def key_of(ob):
    port = ob.get("server_port") or (ob.get("server_ports") or [""])[0]
    return f"{ob['type']}|{ob['server']}|{port}"


def sni_score(ob):
    """Пустой / 127.0.0.1 / голый IP хуже осмысленного домена — при дедупе берём лучший вариант."""
    sni = (ob.get("tls") or {}).get("server_name") or ""
    if not sni:
        return 0
    if sni in ("127.0.0.1", "localhost"):
        return 1
    if sni.replace(".", "").isdigit():
        return 1
    return 2


def main():
    src_path = os.environ.get("SINGBOX_SOURCE", "/tmp/ps_nodes.txt")
    out_path = os.environ.get("SINGBOX_CONFIG", "/tmp/sb-config.json")
    args = sys.argv[1:]
    geo_path, strict, exclude, req_gemini, allow_sorry_proxy = None, False, set(DEFAULT_EXCLUDE), False, False
    for i, a in enumerate(args):
        if a == "--geo" and i + 1 < len(args):
            geo_path = args[i + 1]
        elif a == "--exclude" and i + 1 < len(args):
            exclude = {c.strip().upper() for c in args[i + 1].split(",") if c.strip()}
        elif a == "--strict":
            strict = True
        elif a == "--require-gemini":
            req_gemini = True
        elif a == "--allow-sorry-proxy":
            allow_sorry_proxy = True

    geo = {}
    if geo_path and os.path.exists(geo_path):
        with open(geo_path, encoding="utf-8") as f:
            geo = json.load(f)

    out, tags, by_key = [], [], {}
    dropped = {"dup": 0, "geo": 0, "dead": 0, "parse": 0, "gemini": 0, "tls": 0, "google": 0}
    for line in load_lines(src_path):
        scheme = line.split("://", 1)[0].lower()
        try:
            if scheme == "vless":
                ob = parse_vless(line)
            elif scheme in ("hy2", "hysteria2"):
                ob = parse_hy2(line)
            elif scheme == "ss":
                ob = parse_ss(line)
            elif scheme == "trojan":
                ob = parse_trojan(line)
            elif scheme == "anytls":
                ob = parse_anytls(line)
            elif scheme == "tuic":
                ob = parse_tuic(line)
            elif scheme == "vmess":
                ob = parse_vmess(line)
            else:
                continue
        except Exception:
            dropped["parse"] += 1
            continue
        if not ob or not ob.get("server"):
            dropped["parse"] += 1
            continue

        k = key_of(ob)
        if k in by_key:
            prev = by_key[k]
            if sni_score(ob) > sni_score(prev):
                t = prev.get("tag")
                prev.clear()
                prev.update(ob)
                prev["tag"] = t  # тег сохраняем, иначе рвутся member-ы urltest/selector
            dropped["dup"] += 1
            continue

        if geo_path:
            g = geo.get(k) or {}
            cc = (g.get("cc") or "").upper()
            if cc and cc in exclude:
                dropped["geo"] += 1
                continue
            if not cc and strict:
                dropped["dead"] += 1
                continue
            # ноды, которые Google/Gemini реально не отдают (403 = страна не поддерживается,
            # sorry = анти-бот по датацентровому IP), в пул не берём
            if strict and g.get("tls_ok") is False:
                dropped["tls"] = dropped.get("tls", 0) + 1
                continue
            if req_gemini and g.get("gemini") != "ok":
                # При --allow-sorry-proxy пускаем быстрые «полугрязные» ноды (gem=sorry, но tg=200,
                # tls_ok=True, speed>=0.25) в общий пул proxy/video; gcp_pool ниже всё равно строго
                # принимает ТОЛЬКО gemini == "ok" + ag == 401.
                sp_val = float(g.get("speed") or g.get("speed_mbps") or 0)
                sorry_ok = (
                    allow_sorry_proxy
                    and g.get("gemini") == "sorry"
                    and str(g.get("tg") or "") == "200"
                    and g.get("tls_ok") is True
                    and not google_bad(g)
                    and sp_val >= 0.25
                )
                if not sorry_ok:
                    dropped["gemini"] = dropped.get("gemini", 0) + 1
                    continue

        ob["tag"] = f"{ob['type'][:4]}-{len(out)}"
        tags.append(ob["tag"])
        out.append(ob)
        by_key[k] = ob

    # --- своя Cloudflare-нода (VLESS+WS+TLS через Workers) ---
    # Держим отдельно от подписки: её не фильтруем и ставим первой, потому что Google
    # принимает выход Cloudflare (доверенный CDN), а датацентровые IP free-нод часто
    # помечает как VPN/не ту страну. Если файла нет — просто пропускаем.
    # 3-Tier Failover: Tier 1 — свой WireGuard endpoint, Tier 2 — свой Hysteria2, Tier 3 — ноды подписки.
    # ⚠️ Секреты в код не кладём: свои узлы читаются из JSON вне репозитория (chmod 600).
    # Формат: {"endpoints": [<sing-box endpoint>, ...], "outbounds": [<sing-box outbound>, ...]}
    # Порядок важен: первый тег — приоритетный выход для gcp/proxy/video.
    endpoints = []
    own = []
    own_tags = []
    own_path = os.environ.get(
        "SINGBOX_OWN_NODES",
        os.path.join(os.environ.get("VPN_SECRETS", os.path.expanduser("~/.hermes/secrets")), "own_nodes.json"))
    if os.path.exists(own_path):
        try:
            own_cfg = json.load(open(own_path))
            endpoints = own_cfg.get("endpoints") or []
            own = own_cfg.get("outbounds") or []
            own_tags = [e["tag"] for e in endpoints] + [o["tag"] for o in own]
            print(f"own nodes: {own_tags}")
        except Exception as e:
            print(f"own nodes skipped: {e}")
            endpoints, own, own_tags = [], [], []
    else:
        print(f"own nodes: файла {own_path} нет — только подписка")

    cfp = os.environ.get("SINGBOX_CF_NODE",
                         os.path.join(os.environ.get("VPN_SECRETS", os.path.expanduser("~/.hermes/secrets")),
                                      "cf_node.json"))
    if os.path.exists(cfp):
        try:
            c = json.load(open(cfp))
            own.append({"type": "vless", "tag": "cf",
                        "server": c.get("fast_ip", "8.47.69.7"), "server_port": 443,
                        "uuid": c["uuid"],
                        "tls": {"enabled": True, "server_name": c["host"],
                                "utls": {"enabled": True, "fingerprint": "chrome"}},
                        "transport": {"type": "ws", "path": c["ws_path"],
                                      "headers": {"Host": c["host"]}}})
        except Exception as e:
            print(f"cf node skipped: {e}")

    # домены, которым нужен чистый Google-выход (ноды вне Cloudflare, прошедшие проверку Gemini/IDE),
    # и которые при этом не тянут за собой видео-трафик YouTube
    GCP_DOMAINS = [
        "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
        "google.dev", "antigravity.google", "recaptcha.net",
        "gemini.google.com", "ai.google.dev", "generativelanguage.googleapis.com",
        "alkalimakersuite-pa.googleapis.com", "maker-suite.google.com",
        "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com",
        "aicode.googleapis.com", "deepmind.google", "deepmind.com",
        "labs.google", "gemini.google", "ai.google", "aistudio.google", "generativeai.google",
    ]
    # видео-стриминг YouTube + Instagram/Meta (быстрый пул): выделенный скоростной
    # пул европейских кэшей GGC с принудительным сбросом QUIC (UDP 443) на TCP
    VIDEO_DOMAINS = [
        "googlevideo.com", "youtube.com", "ytimg.com", "youtubei.googleapis.com",
        "yt.be", "gvt1.com", "youtu.be", "yt3.ggpht.com", "redirector.googlevideo.com",
        "wide-youtube.l.google.com", "jnn-pa.googleapis.com",
        "youtube-nocookie.com", "youtubekids.com", "youtube.tv", "youtubegaming.com",
        "youtubego.com", "youtubefanfest.com", "youtube-ui.l.google.com",
        "yt-video-upload.l.google.com", "youtube.googleapis.com", "gvt2.com", "gvt3.com",
        "ggpht.com", "yt3.googleusercontent.com",
        "instagram.com", "instagram.net", "cdninstagram.com", "cdn-instagram.com", "igcdn.com", "ig.me",
        "facebook.com", "facebook.net", "facebook.co", "fbcdn.net", "fb.com", "fb.me", "fb.gg",
        "fb.watch", "fburl.com", "facebookmail.com", "fbsbx.com", "messenger.com", "m.me",
        "threads.net", "threads.com", "whatsapp.com", "whatsapp.net", "whatsappcdn.net",
        "cdn.whatsapp.net", "wa.me", "meta.com", "meta.ai", "metanetwork.com",
    ]
    EU_GEO = {"FI", "SE", "EE", "LV", "LT", "DE", "NL", "PL", "FR", "GB", "CZ", "AT"}
    # фоновые опросы устройств и Chrome: через воркер им не нужно, Gemini они не обслуживают,
    # а квоту жгут постоянно (пуш, проверка связи, автофилл, апдейтер, Play)
    GCP_BYPASS = [
        "mtalk.google.com", "connectivitycheck.gstatic.com",
        "content-autofill.googleapis.com", "optimizationguide-pa.googleapis.com",
        "update.googleapis.com", "playstoregatewayadapter-pa.googleapis.com",
        "ssl.gstatic.com",
    ]
    # Таблица PBR (policy blocked) как живой источник: домены и IP-сети, которые
    # пользователь/крон подтягивает в PBR, добавляем в gcp-правило (домены) и
    # отдельным ip_cidr-правилом (сети Google Cloud и пр., ходящие без SNI) —
    # иначе они падают в final=proxy (свой VDS, который Google режет «страна не
    # поддерживается»), хотя PBR их уже завернул в tun.
    pbr_domains, pbr_cidrs = pbr_dest_entries()
    _gcp_have = set(GCP_DOMAINS)
    for _d in pbr_domains:
        if _d not in _gcp_have and _d not in VIDEO_DOMAINS:
            GCP_DOMAINS.append(_d)
            _gcp_have.add(_d)
    print(f"PBR-таблица: доменов {len(pbr_domains)}, IP-сетей {len(pbr_cidrs)} -> gcp")

    tun_dev = os.environ.get("SINGBOX_TUN_DEV", "sb0")
    tun_addr = os.environ.get("SINGBOX_TUN_ADDR", "172.19.0.1/30")
    tun_mtu = int(os.environ.get("SINGBOX_TUN_MTU", "1200"))
    mode = os.environ.get("SINGBOX_MODE", "tun").lower()

    socks_port = int(os.environ.get("SINGBOX_SOCKS_PORT", "1080"))
    clash_port = int(os.environ.get("SINGBOX_CLASH_PORT", "9090"))
    is_bench = os.environ.get("SINGBOX_BENCH") == "1"
    inbounds = [
        {"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": socks_port},
    ]
    # отдельные socks-входы для проверки каждого своего узла по отдельности (в bench-режиме не биндим 1081/1082)
    if not is_bench:
        for i, tag in enumerate(own_tags[:2]):
            inbounds.append({"type": "socks", "tag": f"socks-own{i+1}",
                             "listen": "127.0.0.1", "listen_port": 1081 + i})
    if mode in ("tun", "mixed"):
        inbounds.append({
            "type": "tun", "tag": "tun-in", "interface_name": tun_dev,
            "address": [tun_addr], "mtu": tun_mtu,
            "auto_route": False, "strict_route": False, "stack": "gvisor"
        })
    if mode in ("tproxy", "mixed"):
        inbounds.append({
            "type": "tproxy", "tag": "tproxy-in", "listen": "::",
            "listen_port": int(os.environ.get("SINGBOX_TPROXY_PORT", "12345")),
            "sniff": True
        })

    sniff_inbounds = [i["tag"] for i in inbounds if i["type"] in ("tun", "tproxy", "socks") and not str(i["tag"]).startswith("socks-own")]

    # Пул для Google-сервисов (gcp): ноды вне Cloudflare, подтверждённые Gemini/CloudCode.
    # Приоритет: Hysteria2 (быстрый UDP/BBR без потерь), затем VLESS/Trojan/SS.
    gcp_pool = []
    if geo_path:
        # Google-гео расходится с ip-api: M247 (vcerx-ru-*.my-fade.cloud) числится
        # как NO, а Google считает его РФ — такие ноды отдают 400 FAILED_PRECONDITION
        # «User location is not supported for the API use». Поэтому мало проверить
        # gemini=ok: страну и хостера фильтруем отдельно.
        NOT_GCP_CC = {"RU", "BY", "HK", "CN", "IR", "KP"}
        NOT_GCP_HOST = ("m247", "my-fade")
        _geo_has_gc = any(isinstance(v, dict) and "gcountry" in v for v in geo.values())
        gcp_ag_ok, gcp_fallback, gcp_soft = [], [], []
        for ob in out:
            g = geo.get(key_of(ob), {})
            # Hysteria2 ротирует egress-IP между сессиями (страна «плавает»: FR/DE/IR)
            # → Gemini/Antigravity получают «User location is not supported». В gcp/auto не берём.
            if ob.get("type") == "hysteria2":
                continue
            if g.get("gemini") != "ok":
                continue
            if (g.get("cc") or "").upper() in NOT_GCP_CC:
                continue
            isp = (g.get("isp") or "").lower()
            sni = ((ob.get("tls") or {}).get("server_name") or "").lower()
            srv = (ob.get("server") or "").lower()
            if any(h in isp or h in sni or h in srv for h in NOT_GCP_HOST):
                continue
            if google_bad(g):
                dropped["google"] = dropped.get("google", 0) + 1
                continue
            if _geo_has_gc and not (g.get("gcountry") or "").strip():
                # страна Google не подтверждена (таймаут страницы), но gemini=ok и cc безопасный:
                # только в мягкий резерв — чтобы auto не оставался с одной нодой
                gcp_soft.append(ob["tag"])
                continue
            if str(g.get("ag") or "") in ("200", "401", "ok"):
                gcp_ag_ok.append(ob["tag"])
            else:
                gcp_fallback.append(ob["tag"])
        # Пул: строгие (страна+Antigravity подтверждены) → резерв (ag не 200/401) → мягкие.
        # Если строгих < 6, добираем до 6: одна нода в auto = единственная точка отказа
        # (17.12: apply_prepared применил конфиг с пулом из 1 мёртвой ноды → таймауты).
        gcp_pool = list(gcp_ag_ok)
        if len(gcp_pool) < 6:
            for t in gcp_fallback + gcp_soft:
                if t not in gcp_pool:
                    gcp_pool.append(t)
                if len(gcp_pool) >= 6:
                    break
        if not gcp_pool:
            gcp_pool = gcp_ag_ok or gcp_fallback or gcp_soft
    if not gcp_pool:
        gcp_pool = [t for t in tags if t != "cf"]

    # Пригодные (Gemini+Antigravity-гейт) — по скорости; свои VDS-ноды в конец:
    # Google AI на IP VDS отвечает «страна не поддерживается».
    _gcp_key = {ob["tag"]: key_of(ob) for ob in out}
    _gcp_type = {ob["tag"]: ob.get("type") for ob in out}

    def _gcp_speed(t):
        try:
            return float((geo.get(_gcp_key.get(t, ""), {}) or {}).get("speed") or 0)
        except (TypeError, ValueError):
            return 0.0

    # Hysteria2-ноды ротируют egress-IP между сессиями: Google-страна у них плавает
    # (hyst-12: DE/FR/Iran), поэтому в gcp они после стабильных vless/anytls.
    free_sorted = sorted(
        [t for t in gcp_pool if t not in own_tags],
        key=lambda t: (1 if _gcp_type.get(t) == "hysteria2" else 0, -_gcp_speed(t)),
    )
    # Свой VDS (own_tags) — ПЕРВЫЙ приоритет для Gemini/Antigravity и всего остального:
    # быстрый и, как проверено 16.12.2026, Google AI его принимает (страна NL).
    # Дальше — свободные, прошедшие гейт (стабильные протоколы впереди hysteria2).
    gcp_sorted = [t for t in own_tags] + free_sorted
    gcp_candidates = gcp_sorted[:12]
    if not gcp_candidates:
        gcp_candidates = ["direct"]
    elif "auto" not in gcp_candidates:
        gcp_candidates.append("auto")
    pin_path = os.environ.get("SINGBOX_PIN", "/etc/sing-box/pinned_node")
    pinned = pick_pin(pin_path, own_tags + tags)
    gcp_safe = [t for t in gcp_candidates if t not in own_tags and t != "auto"]
    # Дефолты селекторов не должны указывать на свой VDS/пин: при рестарте
    # sing-box (OOM/procd respawn) селекторы сбрасываются на default из конфига,
    # и если VDS в этот момент недоступен — Gemini/Antigravity/YouTube уходят
    # в мёртвый туннель до ручного вмешательства. Дефолт "auto" (free_sorted,
    # т.е. только gemini-ok + gcountry-годные) работает всегда; когда туннель
    # жив, watchdog поднимет my-wireguard на все селекторы за ~30-40 с.
    if "auto" in gcp_candidates:
        default_gcp = "auto"
    elif gcp_safe:
        default_gcp = gcp_safe[0]
    else:
        default_gcp = gcp_candidates[0]

    # Пул для YouTube / видео-стриминга (video):
    # Приоритет: 1) замер скорости (speed_mbps), 2) близость к кэшам Google Video в Европе (EU_GEO),
    # 3) протоколы VLESS / Hysteria2.
    def video_rank(ob):
        k = key_of(ob)
        g = geo.get(k, {})
        speed = float(g.get("speed") or g.get("speed_mbps") or 0)
        cc = (g.get("cc") or "").upper()
        is_eu = 1 if cc in EU_GEO else 0
        is_fast_proto = 1 if ob["type"] in ("vless", "hysteria2") else 0
        return (speed, is_eu, is_fast_proto)

    # Для видео — ТОЛЬКО ноды, прошедшие гейт страны/gemini (тот же gcp_pool):
    # раньше в video-auto попадали RU/HK/google_bad, и YouTube шёл через
    # российский выход (Google видел страну Russia).
    _vp = set(gcp_pool)
    _vpool = [ob for ob in out if ob["tag"] in _vp and ob["tag"] not in ["cf"] + own_tags] \
             or [ob for ob in out if ob["tag"] not in ["cf"] + own_tags]
    video_sorted = sorted(_vpool, key=video_rank, reverse=True)
    video_candidates = [ob["tag"] for ob in video_sorted[:8] if ob["tag"] not in ["cf"] + own_tags]
    if not video_candidates:
        video_candidates = [t for t in tags[:8] if t not in ["cf"] + own_tags]
    if not video_candidates:
        video_candidates = ["direct"]

    # auto (urltest) = только ноды, прошедшие гейт Gemini+Antigravity (gcountry):
    # gcp в Tier3/авторежиме уходит в auto — там не должно быть нод с «не той» страной
    # Google (Iran/Russia), иначе снова «страна не поддерживается». Нет гейта — все tags.
    auto_outbounds = free_sorted if free_sorted else (tags if tags else ["direct"])
    proxy_outbounds = own_tags + ["auto"] + [t for t in tags if t not in own_tags]

    cfg = {
        "log": {"level": "warn", "timestamp": True},
        "dns": {
            "servers": [
                {"tag": "dns-direct", "type": "local"},
                {"tag": "dns-proxy", "type": "udp", "server": "1.1.1.1", "detour": "proxy"}
            ],
            "rules": [
                {"domain_suffix": [".ru", ".su", ".xn--p1ai"], "server": "dns-direct"}
            ],
            "final": "dns-proxy"
        },
        "inbounds": inbounds,
        "endpoints": endpoints,
        "outbounds": own + out + [
            {"type": "urltest", "tag": "auto", "outbounds": auto_outbounds,
             "url": os.environ.get("SB_AUTO_URL", "https://api.telegram.org/"),
             "interval": "3m", "tolerance": 60, "idle_timeout": "30m",
             "interrupt_exist_connections": False},
            {"type": "urltest", "tag": "video-auto", "outbounds": video_candidates,
             "url": "https://www.gstatic.com/generate_204",
             "interval": "3m", "tolerance": 50, "idle_timeout": "30m",
             "interrupt_exist_connections": False},
            {"type": "selector", "tag": "video",
             "outbounds": own_tags + ["video-auto", "auto"] + video_candidates,
             "default": "video-auto"},
            {"type": "selector", "tag": "media",
             "outbounds": own_tags + ["video-auto", "auto"] + video_candidates,
             "default": "video-auto"},
            {"type": "selector", "tag": "gcp",
             "outbounds": gcp_candidates,
             "default": default_gcp},
            {"type": "selector", "tag": "proxy", "outbounds": proxy_outbounds,
             "default": "auto"},
            {"type": "direct", "tag": "direct"},
        ],
        "route": {
            "rules": [
                *[{"inbound": [f"socks-own{i+1}"], "outbound": tag}
                  for i, tag in enumerate(own_tags[:2])],
                {"inbound": sniff_inbounds, "action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                # Universal QUIC reject (UDP 443): prevents stalls across all services
                {
                    "network": "udp",
                    "port": 443,
                    "action": "reject",
                    "method": "default",
                },
                {"ip_is_private": True, "outbound": "direct"},
                {"domain_suffix": [".ru", ".su", ".xn--p1ai", ".local"], "outbound": "direct"},
                *([] if os.environ.get("SINGBOX_BENCH") == "1" else [
                    {"domain_suffix": VIDEO_DOMAINS, "outbound": "media"},
                    {"domain_suffix": GCP_BYPASS, "outbound": "proxy"},
                    {"domain_suffix": GCP_DOMAINS, "outbound": "gcp"},
                    *([{"ip_cidr": pbr_cidrs, "outbound": "gcp"}] if pbr_cidrs else []),
                ]),
            ],
            "final": "proxy",
            "default_domain_resolver": "dns-direct",
            "auto_detect_interface": True,
        },
        # unified_delay знает только sing-box >= 1.14; на 1.13.x роутерный check падает
        # с "experimental.unified_delay: unknown field". Включается ENV на новых сборках.
        "experimental": {
            "clash_api": {"external_controller": f"127.0.0.1:{clash_port}"},
            **({"unified_delay": {"enabled": True}}
               if os.environ.get("SINGBOX_UNIFIED_DELAY") == "1" else {}),
        },
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    print(f"nodes: {len(out)} ({', '.join(sorted({o['type'] for o in out}))})"
          f"{' + own: ' + ','.join(o['tag'] for o in own) if own else ''} -> {out_path}")
    print(f"video-set -> video ({len(VIDEO_DOMAINS)} доменов), "
          f"google-set -> gcp ({len(GCP_DOMAINS)} доменов), "
          f"фон Google минус воркер ({len(GCP_BYPASS)}), остальное -> proxy(auto)")
    print(f"dropped: dup={dropped['dup']} geo={dropped['geo']} dead={dropped['dead']} "
          f"tls={dropped.get('tls', 0)} google={dropped.get('google', 0)} "
          f"gemini={dropped['gemini']} parse={dropped['parse']}")


if __name__ == "__main__":
    main()
