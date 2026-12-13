#!/bin/sh
# /etc/sing-box/update_from_github.sh
# Автономное обновление нод из GitHub (st0rer/proxy-sub) и генерация конфига sing-box.
# Замер выполняется в изолированном временном инстансе (socks 1090 / clash 9091) без tun/sb0,
# чтобы не сливать рабочий трафик LAN через RU/битые ноды и не конфликтовать с watchdog.sh.
set -u

URL="https://raw.githubusercontent.com/st0rer/proxy-sub/main/nodes.txt"
URL2="https://raw.githubusercontent.com/st0rer/proxy-sub/main/v2ray.txt"
URL_REL="https://raw.githubusercontent.com/st0rer/proxy-sub/main/reliable.txt"
SCRATCH="/tmp/singbox_update"
TARGET="/etc/sing-box/config.json"
PREV="$SCRATCH/config.prev.json"
FULL="$SCRATCH/config.full.json"
FILT="$SCRATCH/config.filtered.json"
GEO="$SCRATCH/sb-geo.json"
SRC="$SCRATCH/nodes.txt"
SBGEN="/etc/sing-box/sbgen.py"
CF_NODE="/etc/sing-box/cf_node.json"
BENCH_SOCKS_PORT=1090
BENCH_CLASH_PORT=9091
BENCH_PID=""
export SINGBOX_OWN_NODES="/etc/sing-box/own_nodes.json"

mkdir -p "$SCRATCH"
log() { echo "[$(date -u +%F' '%T)UTC] [update] $*"; }

cleanup() {
    if [ -n "$BENCH_PID" ] && kill -0 "$BENCH_PID" 2>/dev/null; then
        kill "$BENCH_PID" 2>/dev/null || true
        wait "$BENCH_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

restore_prev() {
    if [ -s "$PREV" ]; then
        cp "$PREV" "$TARGET" && sync
        /etc/init.d/sing-box restart >/dev/null 2>&1
        sleep 5
        ip route replace default dev sb0 table pbr_sbtun 2>/dev/null || true
        log "восстановил предыдущий конфиг"
    fi
}

# --- 1. список нод (прямо, с фолбэком через socks 1080) ---
fetch_nodes() {
    for u in "$URL" "$URL2"; do
        if curl -sf -m 30 -o "$SRC" "$u"; then return 0; fi
    done
    for u in "$URL" "$URL2"; do
        if curl -sf -m 30 --socks5-hostname 127.0.0.1:1080 -o "$SRC" "$u"; then return 0; fi
    done
    return 1
}

if ! fetch_nodes; then
    log "ОШИБКА: не скачал список нод, конфиг не трогаю"
    exit 1
fi
[ -s "$SRC" ] || { log "ОШИБКА: скачанный список пуст"; exit 1; }
log "нод в источнике: $(grep -c '://' "$SRC" 2>/dev/null || echo 0)"

# Надёжные ноды из истории прогонов: файл живёт на устройстве, чтобы гейты
# и тайминги свежего снимка не выкидывали стабильные ноды из пула.
REL_LOCAL="/etc/sing-box/reliable_nodes.txt"
if [ -s "$REL_LOCAL" ]; then
    echo "" >> "$SRC"
    cat "$REL_LOCAL" >> "$SRC"
    log "добавлены надёжные ноды (локальный файл): $(grep -c '://' "$REL_LOCAL" 2>/dev/null || echo 0)"
elif curl -sf -m 20 -o "$SCRATCH/reliable.txt" "$URL_REL"; then
    echo "" >> "$SRC"
    cat "$SCRATCH/reliable.txt" >> "$SRC"
    log "добавлены надёжные ноды (reliable.txt): $(grep -c '://' "$SCRATCH/reliable.txt" 2>/dev/null || echo 0)"
fi

cp "$TARGET" "$PREV" 2>/dev/null || true

# --- 2. изолированный полный конфиг (только socks, без tun) ---
if ! SINGBOX_SOURCE="$SRC" \
     SINGBOX_CONFIG="$FULL" \
     SINGBOX_CF_NODE="$CF_NODE" \
     SINGBOX_MODE=socks \
     SINGBOX_NO_OWN=1 \
     SINGBOX_BENCH=1 \
     SINGBOX_SOCKS_PORT="$BENCH_SOCKS_PORT" \
     SINGBOX_CLASH_PORT="$BENCH_CLASH_PORT" \
     python3 "$SBGEN" >/dev/null; then
    log "ОШИБКА: sbgen упал на полном конфиге"
    exit 1
fi
if ! sing-box check -c "$FULL" >/dev/null 2>&1; then
    log "ОШИБКА: полный конфиг не прошёл sing-box check — остаюсь на текущем"
    exit 1
fi

# --- 3. изолированный стенд для замера ---
GOMEMLIMIT=48MiB GOGC=75 sing-box run -c "$FULL" -D /usr/share/sing-box >/dev/null 2>&1 &
BENCH_PID=$!
READY=0
for _ in $(seq 1 15); do
    if ! kill -0 "$BENCH_PID" 2>/dev/null; then
        break
    fi
    if curl -sf -m 2 "http://127.0.0.1:${BENCH_CLASH_PORT}/proxies" >/dev/null 2>&1; then
        READY=1
        break
    fi
    sleep 1
done
if [ "$READY" -ne 1 ]; then
    log "ОШИБКА: изолированный стенд не поднялся"
    exit 1
fi

# --- 4. замер страны выхода и вердикта Gemini по каждой ноде ---
log "замер выхода и Gemini по нодам (изолированный стенд)…"
python3 - "$FULL" "$GEO" "$BENCH_CLASH_PORT" "$BENCH_SOCKS_PORT" <<'PY'
import json, subprocess, sys

full_path, geo_path, clash_port, socks_port = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
cfg = json.load(open(full_path))
# Гарантия чистого замера каждой ноды: google/video не должны уходить в gcp/video поверх proxy
if cfg.get("route", {}).get("rules"):
    cfg["route"] = {"final": "proxy", "auto_detect_interface": True}
    open(full_path, "w").write(json.dumps(cfg))
nodes = [o for o in cfg.get("outbounds", []) if o.get("server")]
geo = {}
for n in nodes:
    tag = n["tag"]
    key = f"{n['type']}|{n['server']}|{n['server_port']}"
    sw = ""
    for _ in range(3):
        sw = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "5", "-X", "PUT",
                             "-H", "Content-Type: application/json", "-d", json.dumps({"name": tag}),
                             f"http://127.0.0.1:{clash_port}/proxies/proxy"],
                            capture_output=True, text=True).stdout.strip()
        if sw == "204":
            break
    if sw != "204":
        geo[key] = {"cc": "", "err": "switch_failed"}
        continue
    body = subprocess.run(["curl", "-4", "-s", "-m", "10", "--socks5-hostname", f"127.0.0.1:{socks_port}",
                           "http://ip-api.com/json/?fields=status,countryCode,isp,query"],
                          capture_output=True, text=True).stdout
    try:
        d = json.loads(body)
        geo[key] = {"cc": (d.get("countryCode") or "").upper(),
                    "isp": d.get("isp") or "", "ip": d.get("query") or ""}
    except Exception:
        geo[key] = {"cc": "", "err": "no_answer"}
        continue
    hdr = subprocess.run(["curl", "-4", "-s", "-I", "-m", "10", "--socks5-hostname", f"127.0.0.1:{socks_port}",
                          "-D", "-", "-o", "/dev/null", "https://gemini.google.com/app"],
                         capture_output=True, text=True).stdout
    code, loc = "", ""
    for line in hdr.splitlines():
        if line.startswith("HTTP/"):
            p = line.split()
            if len(p) > 1:
                code = p[1]
        elif line.lower().startswith("location:"):
            loc = line.split(":", 1)[1].strip()
    # HEAD на gemini.google.com/app Google отдаёт то 200, то 204 — оба варианта «отдаёт»,
    # иначе живые ноды вылетают из пула как gemini=204 (проверено 11.12.2026)
    geo[key]["gemini"] = "ok" if code in ("200", "204") else ("sorry" if "sorry" in loc else (code or "no_resp"))
    r_tg = subprocess.run(["curl", "-4", "-s", "-m", "10", "--socks5-hostname", f"127.0.0.1:{socks_port}", "-o", "/dev/null", "-w", "%{http_code}", "https://web.telegram.org/"], capture_output=True, text=True)
    r_tga = subprocess.run(["curl", "-4", "-s", "-m", "10", "--socks5-hostname", f"127.0.0.1:{socks_port}", "-o", "/dev/null", "-w", "%{http_code}", "https://api.telegram.org/"], capture_output=True, text=True)
    r_rt = subprocess.run(["curl", "-s", "-m", "12", "--socks5-hostname", f"127.0.0.1:{socks_port}", "-o", "/dev/null", "-w", "%{http_code}", "https://rutracker.org/forum/index.php"], capture_output=True, text=True)
    r_16k = subprocess.run(["curl", "-4", "-s", "-m", "10", "--socks5-hostname", f"127.0.0.1:{socks_port}", "-o", "/dev/null", "-w", "%{http_code}:%{size_download}", "https://speed.cloudflare.com/__down?bytes=16384"], capture_output=True, text=True)
    c16, _, sz16 = r_16k.stdout.strip().partition(":")
    # два замера задержки generate_204 (стабильность) + пригодность высоких портов (8443)
    def _probe(url, extra=()):
        r = subprocess.run(["curl", "-4", "-s", "-o", "/dev/null", "-m", "8", "--socks5-hostname",
                            f"127.0.0.1:{socks_port}", "-w", "%{http_code}:%{time_total}"]
                           + list(extra) + [url], capture_output=True, text=True)
        code, _, tt = r.stdout.strip().partition(":")
        try:
            return code, int(float(tt) * 1000)
        except Exception:
            return (code or ("rc%d" % r.returncode)), 0
    _c1, _ms1 = _probe("https://www.gstatic.com/generate_204")
    _c2, _ms2 = _probe("https://www.gstatic.com/generate_204")
    geo[key]["ms204"] = _ms1 if _c1 == "204" else 0
    geo[key]["ms204b"] = _ms2 if _c2 == "204" else 0
    _cp, _ = _probe("http://portquiz.net:8443/")
    geo[key]["p8443"] = _cp
    geo[key]["tg"] = r_tg.stdout.strip() or f"rc{r_tg.returncode}"
    geo[key]["tg_api"] = r_tga.stdout.strip() or f"rc{r_tga.returncode}"
    geo[key]["rt"] = r_rt.stdout.strip() or f"rc{r_rt.returncode}"
    geo[key]["b16k"] = r_16k.stdout.strip() or f"rc{r_16k.returncode}"
    r_ag = subprocess.run(["curl", "-4", "-s", "-m", "10", "--socks5-hostname", f"127.0.0.1:{socks_port}",
                           "-X", "POST", "-H", "Content-Type: application/json", "-d", "{}",
                           "-o", "/dev/null", "-w", "%{http_code}",
                           "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist"],
                          capture_output=True, text=True)
    ag_code = r_ag.stdout.strip() or f"rc{r_ag.returncode}"
    geo[key]["ag"] = ag_code
    r_g = subprocess.run(["curl", "-4", "-s", "-L", "-m", "10", "--socks5-hostname", f"127.0.0.1:{socks_port}",
                          "-o", "/dev/null", "-w", "%{url_effective}", "https://www.google.com/"],
                         capture_output=True, text=True)
    g_host = (r_g.stdout.strip().split("://", 1)[-1].split("/", 1)[0] or "").lower()
    geo[key]["google_host"] = g_host
    geo[key]["google_bad"] = (ag_code in ("400", "403") or any(g_host.endswith(b) for b in
                              ("google.com.hk", "google.cn", "google.ru", "google.co.ir", "google.co.kp")))
    # Гейт MITM и залипаний: оба телеграм-хоста + 16KB body (отсекает Tempest 163.123.193.* и др. >1KB-обрывы)
    tg_ok = r_tg.returncode == 0 and r_tg.stdout.strip() in ("200", "301", "302")
    tga_ok = r_tga.returncode == 0 and r_tga.stdout.strip() in ("200", "301", "302")
    b16k_ok = r_16k.returncode == 0 and c16 == "200" and int(float(sz16 or 0)) >= 15000
    geo[key]["tls_ok"] = bool(tg_ok and tga_ok and b16k_ok)

json.dump(geo, open(geo_path, "w"), indent=1, ensure_ascii=False)
ccs = {}
for v in geo.values():
    ccs[v["cc"] or "нет"] = ccs.get(v["cc"] or "нет", 0) + 1
gm = {}
for v in geo.values():
    k = v.get("gemini") or "нет"
    gm[k] = gm.get(k, 0) + 1
print("  страны:", dict(sorted(ccs.items(), key=lambda x: -x[1])))
print("  gemini:", dict(sorted(gm.items(), key=lambda x: -x[1])))
print("  tls_ok:", sum(1 for v in geo.values() if v.get("tls_ok") is True), "failed:", sum(1 for v in geo.values() if v.get("tls_ok") is False))
print("  google_bad:", sum(1 for v in geo.values() if v.get("google_bad") is True))
sw = sum(1 for v in geo.values() if v.get("err") == "switch_failed")
if sw > max(2, len(nodes) // 3):
    print(f"  ABORT: не переключилось {sw} из {len(nodes)}")
    sys.exit(3)
PY
RC=$?
cleanup
BENCH_PID=""
if [ "$RC" -ne 0 ]; then
    log "ОШИБКА: замер прерван — остаюсь на текущем конфиге"
    exit 1
fi

# --- 5. отфильтрованный боевой конфиг ---
if ! SINGBOX_SOURCE="$SRC" \
     SINGBOX_CONFIG="$FILT" \
     SINGBOX_CF_NODE="$CF_NODE" \
     python3 "$SBGEN" --geo "$GEO" --exclude RU --strict --require-gemini >/dev/null; then
    log "ОШИБКА: sbgen упал на фильтрации"
    exit 1
fi
SUB_COUNT=$(python3 -c "import json;c=json.load(open('$FILT'));print(sum(1 for o in c.get('outbounds',[]) if o.get('server') and o.get('tag') not in ('my-hysteria2','cf')))" 2>/dev/null || echo 0)
COUNT=$(python3 -c "import json;c=json.load(open('$FILT'));print(sum(1 for o in c.get('outbounds',[]) if o.get('server')))" 2>/dev/null || echo 0)
log "нод после фильтра (--require-gemini): всего=$COUNT подписки=$SUB_COUNT"
if [ "$SUB_COUNT" -lt 2 ]; then
    FILT_STRICT="$SCRATCH/config.strict_noreq.json"
    if SINGBOX_SOURCE="$SRC" SINGBOX_CONFIG="$FILT_STRICT" SINGBOX_CF_NODE="$CF_NODE" \
       python3 "$SBGEN" --geo "$GEO" --exclude RU --strict >/dev/null 2>&1; then
        SUB2=$(python3 -c "import json;c=json.load(open('$FILT_STRICT'));print(sum(1 for o in c.get('outbounds',[]) if o.get('server') and o.get('tag') not in ('my-hysteria2','cf')))" 2>/dev/null || echo 0)
        if [ "$SUB2" -gt "$SUB_COUNT" ]; then
            mv "$FILT_STRICT" "$FILT"
            SUB_COUNT="$SUB2"
            COUNT=$(python3 -c "import json;c=json.load(open('$FILT'));print(sum(1 for o in c.get('outbounds',[]) if o.get('server')))" 2>/dev/null || echo 0)
            log "смягчён до --strict (без --require-gemini, gcp остаётся строгим): всего=$COUNT подписки=$SUB_COUNT"
        else
            rm -f "$FILT_STRICT"
        fi
    fi
fi
if [ "$SUB_COUNT" -lt 1 ]; then
    log "ОШИБКА: после фильтра осталось $SUB_COUNT нод подписки — оставляю прежний конфиг"
    exit 1
fi
if ! sing-box check -c "$FILT" >/dev/null 2>&1; then
    log "ОШИБКА: отфильтрованный конфиг не валиден"
    exit 1
fi

# --- 5b. закреплённая нода: дефолт proxy/gcp/video на живую ноду, а не на свой VDS ---
# Свои узлы (my-wireguard/my-hysteria2 -> endpоint из own_nodes.json) у оператора бывают
# недоступны (IP режется по адресу),
# и тогда дефолт own_tags[0] после рестарта уводит весь трафик в мёртвый туннель.
# Свои узлы приоритетнее пина из подписки: если VDS жив именно сейчас, дефолт
# остаётся на своём туннеле и после ежедневного refresh, а не уезжает на free-ноду
# сборщика. Порты socks-own* прибиты к своим outbound'ам в route.rules, поэтому
# проба не зависит от того, что выбрано в селекторах в этот момент.
probe_own() {
    for pair in 1081:my-wireguard 1082:my-hysteria2; do
        port=${pair%%:*}; tag=${pair##*:}
        code=$(curl -4 -s -o /dev/null -w "%{http_code}" -m 6 --socks5 127.0.0.1:$port \
               https://www.gstatic.com/generate_204 2>/dev/null)
        [ "$code" = "204" ] || continue
        # 401 = Google-регион принят, 400/403/000 = гео-гейт/блок для Antigravity
        ag=$(curl -4 -s -m 6 --socks5 127.0.0.1:$port -X POST -H "Content-Type: application/json" \
             -d '{}' -o /dev/null -w "%{http_code}" \
             https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist 2>/dev/null)
        echo "$tag ${ag:-000}"
        return 0
    done
    return 1
}
OWN_PROBE=$(probe_own || true)
OWN_ALIVE=${OWN_PROBE%% *}
OWN_AG=${OWN_PROBE##* }
export OWN_ALIVE OWN_AG
log "свои узлы: жив=${OWN_ALIVE:-нет} ag=${OWN_AG:-n/a}"

python3 - "$FILT" "$GEO" <<'PY2'
import json, os, sys
tgt, geo_path = sys.argv[1], sys.argv[2]
cfg = json.load(open(tgt))
try:
    geo = json.load(open(geo_path))
except Exception:
    geo = {}
GOOGLE_BAD = ("google.com.hk", "google.cn", "google.ru", "google.co.ir", "google.co.kp")
NOT_GCP_CC = {"RU", "BY", "HK", "CN", "IR", "KP"}
NOT_GCP_HOST = ("m247", "my-fade")
def gkey(o):
    port = o.get("server_port") or (o.get("server_ports") or [""])[0]
    return f"{o['type']}|{o['server']}|{port}"
tags = [o["tag"] for o in cfg.get("outbounds", []) if o.get("server")]
score = {}
for o in cfg.get("outbounds", []):
    if not o.get("server"):
        continue
    g = geo.get(gkey(o)) or {}
    ghost = (g.get("google_host") or "").strip().lower().rstrip("/")
    isp = (g.get("isp") or "").lower()
    sni = ((o.get("tls") or {}).get("server_name") or "").lower()
    srv = (o.get("server") or "").lower()
    if (g.get("google_bad") or str(g.get("ag") or "") in ("400", "403")
            or any(ghost.endswith(b) for b in GOOGLE_BAD)
            or (g.get("cc") or "").upper() in NOT_GCP_CC
            or any(h in isp or h in sni or h in srv for h in NOT_GCP_HOST)):
        score[o["tag"]] = -1
        continue
    s = 0
    if g.get("tls_ok"):
        s += 4
    if (g.get("gemini") or "") == "ok":
        s += 2
    if str(g.get("ag") or "") in ("200", "401"):
        s += 2
    if str(g.get("rt")) in ("200", "301", "302"):
        s += 1
    # задержка: худший из двух замеров; 0 = оба 204 провалились (нестабильна)
    _ms = max(int(g.get("ms204") or 0), int(g.get("ms204b") or 0))
    if _ms == 0 or _ms > 2500:
        score[o["tag"]] = -1
        continue
    # умеет высокие порты (нужно для HA-extern 8443)
    if str(g.get("p8443")) == "200":
        s += 1
    if _ms > 900:
        s -= 1
    score[o["tag"]] = s
tags_sub = [o["tag"] for o in cfg.get("outbounds", []) if o.get("server") and o.get("tag") not in ("my-hysteria2", "cf")]
by_tag = {o["tag"]: o for o in cfg.get("outbounds", []) if o.get("server")}
try:
    prev_pin = open("/etc/sing-box/pinned_node").read().strip()
except OSError:
    prev_pin = ""
eligible = [t for t in tags_sub if score.get(t, -1) >= 4]
ag_eligible = [
    t for t in eligible
    if str((geo.get(gkey(by_tag[t])) or {}).get("ag") or "") in ("200", "401", "ok")
]
pool = ag_eligible or eligible
best = ""
own_alive = (os.environ.get("OWN_ALIVE") or "").strip()
own_ag = (os.environ.get("OWN_AG") or "").strip()
if own_alive and own_alive in [o.get("tag") for o in cfg.get("outbounds", [])] + [e.get("tag") for e in cfg.get("endpoints", [])]:
    # свой VDS жив прямо сейчас — он и есть постоянка, free-пул только резерв
    best = own_alive
elif pool:
    def _msof(t):
        _g = geo.get(gkey(by_tag[t])) or {}
        return max(int(_g.get("ms204") or 0), int(_g.get("ms204b") or 0))
    _best = sorted(pool, key=lambda t: (-score[t], _msof(t), tags.index(t)))[0]
    # прежний пин сохраняем, только если он не хуже лучшего более чем на балл и не тормоз
    if prev_pin in pool and score[prev_pin] >= score[_best] - 1 and _msof(prev_pin) <= 1500:
        best = prev_pin
    else:
        best = _best
else:
    any_score = {}
    for o in cfg.get("outbounds", []):
        t = o.get("tag")
        if t not in tags_sub:
            continue
        g = geo.get(gkey(o)) or {}
        if (g.get("cc") or "").upper() in {"RU", "BY", "IR", "KP"}:
            continue
        s = 0
        if g.get("tls_ok"): s += 4
        if (g.get("gemini") or "") == "ok": s += 2
        if str(g.get("ag") or "") in ("200", "401"): s += 2
        if str(g.get("rt")) in ("200", "301", "302"): s += 1
        if s >= 4:
            any_score[t] = s
    if any_score:
        best = sorted(any_score, key=lambda t: (-any_score[t], tags.index(t)))[0]
        score[best] = any_score[best]
if best:
    open("/etc/sing-box/pinned_node", "w").write(best + "\n")
    own_gcp_bad = best == own_alive and own_ag in ("400", "403", "000", "")
    for sel in cfg.get("outbounds", []):
        if sel.get("type") == "selector":
            outs = sel.get("outbounds") or []
            if best in outs:
                # Google-трафик остаётся на free-пуле, если у своего VDS нет
                # принятого Google-региона (AG 400/403/000)
                if sel.get("tag") == "gcp" and own_gcp_bad and "gcp-auto" in outs:
                    sel["default"] = "gcp-auto"
                else:
                    sel["default"] = best
            elif sel.get("tag") == "gcp" and "gcp-auto" in outs:
                sel["default"] = "gcp-auto"
            elif sel.get("tag") == "video" and "video-auto" in outs:
                sel["default"] = "video-auto"
    json.dump(cfg, open(tgt, "w"), ensure_ascii=False, indent=4)
    print(f"  pinned: {best} (score {score.get(best, 'own')})")
else:
    print("  pinned: нет ноды, прошедшей TLS-гейт — дефолты не меняю")
PY2

if [ -s "$TARGET" ] && cmp -s "$FILT" "$TARGET"; then
    log "конфиг не изменился, рестарт не нужен"
    rm -f "$FULL" 2>/dev/null || true
    exit 0
fi

# --- 6. атомарная замена (с паузой watchdog) ---
/etc/init.d/singbox-watchdog stop >/dev/null 2>&1 || true
cp "$TARGET" "$TARGET.bak" 2>/dev/null || true
cp "$FILT" "$TARGET" && sync
/etc/init.d/sing-box restart >/dev/null 2>&1

OK=0
for _ in $(seq 1 20); do
    if curl -sf -m 2 http://127.0.0.1:9090/proxies >/dev/null 2>&1; then
        OK=1
        break
    fi
    sleep 1
done

ip route replace default dev sb0 table pbr_sbtun 2>/dev/null || true

# Все селекторы — на пин-ноду: живой селектор мог остаться на другой ноде (дрейф),
# и тогда рабочий выход теряется, хотя пин-файл верный.
PIN=$(cat /etc/sing-box/pinned_node 2>/dev/null)
put_sel() {
    curl -s -m 3 -o /dev/null -X PUT -H "Content-Type: application/json" \
        -d "{\"name\":\"$2\"}" "http://127.0.0.1:9090/proxies/$1" 2>/dev/null || true
}
pin_delay() {
    curl -s -m 10 "http://127.0.0.1:9090/proxies/$1/delay?url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=8000" 2>/dev/null \
        | sed -n 's/.*"delay":\([0-9]*\).*/\1/p'
}
to_urltest() {
    put_sel proxy auto; put_sel gcp gcp-auto; put_sel video video-auto
    echo "auto" > /etc/sing-box/pinned_node
}
if [ "$OK" -eq 1 ] && [ -n "$PIN" ]; then
    case "$PIN" in
        auto)
            to_urltest
            log "режим urltest: селекторы на auto/gcp-auto/video-auto" ;;
        *)
            put_sel proxy "$PIN"; put_sel gcp "$PIN"; put_sel video "$PIN"
            # своя нода без Google-региона (AG 400/403/000) — Google снова на free-пул
            case "$PIN" in
                my-*)
                    case "${OWN_AG:-000}" in
                        400|403|000|"")
                            put_sel gcp gcp-auto ;;
                    esac ;;
            esac
            log "селекторы переведены на пин: $PIN"
            # --- проверка пина на живом инстансе: 3 пробы, 2 неудачи = уходим в urltest ---
            _pf=0
            for _ in 1 2 3; do
                _d=$(pin_delay "$PIN")
                if [ -n "$_d" ] && [ "$_d" -gt 0 ] && [ "$_d" -le 2500 ]; then
                    _pf=0
                else
                    _pf=$((_pf + 1))
                fi
                sleep 2
            done
            if [ "$_pf" -ge 2 ]; then
                to_urltest
                log "ПРЕДУПРЕЖДЕНИЕ: пин $PIN не прошёл проверку после рестарта -> режим urltest"
            else
                log "пин $PIN проверен: отвечает"
            fi ;;
    esac
fi

if [ "$OK" -eq 1 ]; then
    /etc/init.d/singbox-watchdog start >/dev/null 2>&1 || true
    log "готово: конфиг обновлён, сервис отвечает"
else
    log "ОШИБКА: сервис не отвечает после замены — откат"
    restore_prev
    /etc/init.d/singbox-watchdog start >/dev/null 2>&1 || true
    exit 1
fi
rm -f "$FULL" 2>/dev/null || true
exit 0
