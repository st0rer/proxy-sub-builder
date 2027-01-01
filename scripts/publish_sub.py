#!/usr/bin/env python3
"""publish_sub.py — превратить проверенный список нод в файлы подписки.

Вход:  $PROXY_SUB_HOME/cache/final.json (или clean_*.txt)
Выход: $PROXY_SUB_HOME/out/sub/nodes.txt   — plain, по одной ссылке в строке
       $PROXY_SUB_HOME/out/sub/v2ray.txt   — base64 (v2rayNG / Hiddify / NekoBox)
       $PROXY_SUB_HOME/out/sub/clash.yaml  — mihomo/clash с группой select
       $PROXY_SUB_HOME/out/sub/index.json  — метаданные (когда обновлено, сколько нод)
"""
import base64, json, os, re, sys, time
import paths  # noqa: E402  (локальные пути проекта)

HOME = os.path.expanduser("~")
CACHE = paths.CACHE
OUT = os.environ.get("SUB_OUT") or os.path.join(paths.OUT, "sub")
SCRIPTS = paths.SCRIPT_DIR
sys.path.insert(0, SCRIPTS)
import find_free_vpn as ffv
import scan_any as sa          # sanitize_proxy/filter_valid: тот же отбор, что в скане
try:
    import sb_verify as sbv
except Exception:
    sbv = None
try:
    import cache_db as cdb
except Exception:
    cdb = None
try:
    import collector_policy as cpolicy
except Exception:
    cpolicy = None


def awrite(path, text):
    """Атомарная запись: tmp + fsync + rename. При обрыве питания старый файл цел."""
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    try:
        dfd = os.open(os.path.dirname(path) or ".", os.O_DIRECTORY)
        os.fsync(dfd)
        os.close(dfd)
    except Exception:
        pass


def conn_id(link):
    """Идентичность подключения — единый умный ключ из scan_any."""
    try:
        ck = sa.connection_key(link, resolve=False)
        if ck is not None:
            return ck
    except Exception:
        pass
    return link


def yaml_str(s):
    s = re.sub(r"[^\x20-\x7e]", "", str(s).split("#")[0])
    return ffv.yaml_str(s)


def yaml_proxy(p):
    lines = [f"  - name: {yaml_str(p['name'])}"]
    for k, v in p.items():
        if k == "name":
            continue
        if isinstance(v, (dict, list)):
            lines.append(f"    {k}:")
            lines.append(ffv.dump_yaml_value(v, 6))
        elif isinstance(v, bool):
            lines.append(f"    {k}: {'true' if v else 'false'}")
        else:
            lines.append(f"    {k}: {yaml_str(v)}")
    return lines


OWNED = os.path.join(paths.SECRETS, "owned_nodes.txt")
_LAST_EXTRA_AGED = 0


SKIP_HOSTS = [h.strip() for h in os.environ.get("SUB_SKIP_HOSTS", "").split(",") if h.strip()]


def owned_links():
    """Свои узлы (CF Worker и т.п.) — они не зависят от скана и должны быть в подписке всегда."""
    if not os.path.exists(OWNED):
        return []
    out = []
    for l in (x.strip() for x in open(OWNED)):
        if not l or l.startswith("#"):
            continue
        # наш собственный воркер-раздатчик подписки прокси не является: он отдаёт
        # страницу на любой запрос, поэтому проверка «204/200» его пропускает
        # Домены, которые не являются прокси (например, свой воркер-раздатчик
        # подписки: он отвечает 200 на любой запрос и проходит первую ступень).
        if any(h and h in l for h in SKIP_HOSTS):
            print("owned: пропускаю ссылку из SUB_SKIP_HOSTS")
            continue
        out.append(l)
    return out


def is_hy2(l):
    """Определяет, относится ли ссылка к семейству Hysteria 2."""
    return l.startswith(("hy2://", "hysteria2://", "hysteria://"))


def cc_to_flag(cc):
    """Преобразует двухбуквенный ISO-код страны в эмодзи-флаг."""
    if cc and len(cc) == 2 and cc.isalpha():
        return chr(0x1F1E6 + ord(cc[0].upper()) - ord('A')) + chr(0x1F1E6 + ord(cc[1].upper()) - ord('A'))
    return ""


def calc_node_score(hist_entry, speed=None, gemini=None, ag=None, yt_ms=None, high_port=None, delay=None):
    """Вычисляет оценку надёжности (Reliability Score).

    Использует байесовское сглаживание по истории проверок (runs_ok / runs_total),
    скорость и гейты движка (Gemini, Antigravity ag, YouTube TTFB, порт 8443, delay).
    """
    h = hist_entry if isinstance(hist_entry, dict) else {}
    sp = float(speed if speed is not None else (h.get("speed") or 0) or 0.0)
    sp_factor = min(1.0, max(0.0, sp / 3.0))
    is_gem = (gemini == "ok") or (h.get("gemini") == "ok")
    ag_val = str(ag if ag is not None else (h.get("ag") or ""))
    yt_val = int(yt_ms if yt_ms is not None else (h.get("yt_ms") or 0))
    hp_val = high_port if high_port is not None else h.get("high_port")
    dly_val = int(delay if delay is not None else (h.get("delay") or 0))

    if not h:
        score = 0.5 * 0.6 + sp_factor * 0.4
    else:
        runs_ok = h.get("runs_ok", 1 if h.get("ts") else 0)
        runs_total = h.get("runs_total", 1 if h.get("ts") else 0)
        fails = h.get("consecutive_fails", 0)
        rel = (runs_ok + 1.0) / (runs_total + 2.0)
        score = rel * 0.6 + sp_factor * 0.4
        if fails > 0:
            score *= (0.5 ** min(fails, 4))

    if is_gem:
        score += 0.25
    if ag_val in ("200", "401", "ok"):
        score += 0.15
    elif ag_val in ("400", "403", "geoblock"):
        score -= 0.40
    if hp_val is True:
        score += 0.08
    if 0 < yt_val <= 2000 and sp >= 0.5:
        score += 0.10
    elif yt_val > 5000:
        score *= 0.5
    if dly_val > 2500:
        score *= 0.5

    return round(score, 4)


def extra_links():
    global _LAST_EXTRA_AGED
    _LAST_EXTRA_AGED = 0
    """EXTRA_LINKS=<file> — добавить ноды из другого набора (например, прошлые
    проверенные vless, когда текущий прогон собран только по hy2).

    Без явного EXTRA_LINKS берём прошлую подписку: прогон проверяет ~80 нод, и без
    слияния каждый раз публиковались бы только они, а остальные 60 живых нод
    вылетали просто потому, что до них не дошла очередь. Убираем только те, что
    в этом прогоне реально тестировались и умерли.
    """
    f = os.environ.get("EXTRA_LINKS")
    if f and os.path.exists(f):
        return [l.strip() for l in open(f) if l.strip() and not l.startswith("#")]
    if os.environ.get("NO_MERGE") == "1":
        return []
    out_dir = os.environ.get("SUB_OUT") or OUT
    prev = os.path.join(out_dir, "nodes.txt")
    prev_ru = os.path.join(out_dir, "countries", "RU.txt")
    is_mobile = ("yota" in out_dir.lower() or "mobile" in out_dir.lower()
                 or "mobile" in os.path.basename(os.environ.get("SUB_FROM", "")).lower())
    include_prev_ru = (
        os.environ.get("SUB_COUNTRIES", "1") == "1"
        and os.environ.get("SUB_COUNTRIES_ALLOW_RU", "1") == "1"
        and not os.environ.get("SUB_FROM")
        and os.path.exists(prev_ru)
    )
    if not os.path.exists(prev) and not include_prev_ru:
        return []
    tested_p, alive_p = os.path.join(CACHE, "tested.json"), os.path.join(CACHE, "alive.json")
    tested, alive = set(), set()
    try:
        tested = set(json.load(open(tested_p)))
        alive = set(json.load(open(alive_p)))
    except Exception:
        pass
    # возраст: нода, которую не подтверждали дольше MAX_AGE_H часов, уходит из
    # подписки — иначе мёртвые накапливаются и клиент перебирает трупы
    try:
        hist_name = "mobile_history.json" if is_mobile else "history.json"
        hist = json.load(open(os.path.join(CACHE, hist_name)))
    except Exception:
        hist = {}
    max_age = float(os.environ.get("SUB_MAX_AGE_H", "24")) * 3600
    now = time.time()
    keep, aged = [], 0
    seen_keep = set()
    allow_ru = os.environ.get("SUB_ALLOW_RU") == "1"

    def _collect_prev(path, allow_ru_here):
        nonlocal aged
        if not os.path.exists(path):
            return
        for l in (x.strip() for x in open(path) if x.strip()):
            if l in seen_keep or (l in tested and l not in alive):
                continue          # проверяли в этом прогоне и не ожила
            entry = hist.get(l)
            if isinstance(entry, dict):
                ts = float(entry.get("ts") or 0)
                if not allow_ru_here and str(entry.get("cc", "")).upper() == "RU":
                    continue
            else:
                ts = float(entry or 0)
            if not ts:
                # Нет отметки последней успешной проверки — это старый хвост
                # прошлой подписки, а не подтверждённая живая нода.
                aged += 1
                continue
            if now - ts > max_age:
                aged += 1
                continue          # давно не подтверждалась
            seen_keep.add(l)
            keep.append(l)

    _collect_prev(prev, allow_ru)
    if include_prev_ru:
        _collect_prev(prev_ru, True)
    _LAST_EXTRA_AGED = aged
    if aged:
        print(f"убрано по возрасту (> {max_age/3600:.0f} ч без проверки): {aged}")
    return keep


def load_links():
    # 1) самый свежий clean_*.txt (уже проверен на «идёт напрямую»)
    import glob
    files = sorted(glob.glob(os.path.join(HOME, "vpn_results", "clean_*.txt")))
    if files:
        links = [l.strip() for l in open(files[-1]) if l.strip()]
        if links:
            return links
    for f in ("verified.json", "final.json"):
        p = os.path.join(CACHE, f)
        if os.path.exists(p):
            data = json.load(open(p))
            if isinstance(data, list):
                return [x["link"] if isinstance(x, dict) else x for x in data]
    return []


MIN_NODES = int(os.environ.get("SUB_MIN_NODES", "10"))


def prev_count(out_dir=None):
    """Сколько было нод в прошлой подписке — по уникальным подключениям.

    Сравнивать сырые строки нельзя: после включения дедупа по подключению
    подписка законно сжимается втрое, и гвард деградации заблокировал бы публикацию.
    """
    target_out = out_dir or os.environ.get("SUB_OUT") or OUT
    sub_nodes_name = os.environ.get("SUB_NODES", "nodes.txt")
    for f in (sub_nodes_name, "nodes.txt"):
        p = os.path.join(target_out, f)
        if os.path.exists(p):
            with open(p, encoding="utf-8", errors="ignore") as fp:
                links = [l.strip() for l in fp if l.strip()]
            if links:
                return len({conn_id(l) for l in links})
    try:
        with open(os.path.join(target_out, "index.json"), encoding="utf-8") as fp:
            return int(json.load(fp)["count"])
    except Exception:
        return 0


def main():
    owned = owned_links()
    pol = cpolicy.active() if cpolicy is not None else {}
    row_by_link = {}
    req_gemini = os.environ.get("SUB_REQUIRE_GEMINI") == "1" or "--require-gemini" in sys.argv
    # Профиль mobile: источник — результат проверки с малинки (сеть Yota), а не
    # домашний clean_*.txt. Поэтому и квоты, и порог скорости задаются отдельно.
    src = os.environ.get("SUB_FROM")
    if src:
        with open(src, encoding="utf-8") as fp:
            rows = json.load(fp)
        if req_gemini:
            total_live_rows = [r for r in rows if r.get("delay")]
            total_live = len(total_live_rows)
            gemini_rows = [r for r in total_live_rows if r.get("gemini") == "ok"]
            print(f"фильтр Gemini/Antigravity: {total_live} -> {len(gemini_rows)} нод")
            min_nodes_req = int(os.environ.get("SUB_MIN_NODES", "10"))
            rows = gemini_rows
            # Защита от ложного отсева при джиттере мобильного канала: если в текущем
            # прогоне прошло меньше min_nodes, добираем подтверждённые Gemini-ноды из недавней истории (до 24 ч)
            if len(rows) < min_nodes_req:
                hist_p = os.path.join(CACHE, "mobile_history.json")
                if os.path.exists(hist_p):
                    try:
                        with open(hist_p, encoding="utf-8") as fp:
                            mhist = json.load(fp)
                        now_ts = time.time()
                        curr_links = {r["link"] for r in rows}
                        added_hist = 0
                        # Добираем проверенные Gemini-ноды: первыми идут ноды с наивысшим score и свежим ts
                        def repl_key(item):
                            _, info = item
                            sc = info.get("score") if info.get("score") is not None else calc_node_score(info)
                            return (-sc, -info.get("ts", 0))
                        for l, info in sorted(mhist.items(), key=repl_key):
                            if l in curr_links:
                                continue
                            if info.get("consecutive_fails", 0) >= 2:
                                continue  # Защита от голодания: отсекаем стойко мёртвые (2+ сбоя подряд), но разрешаем разовый флап со сниженным score
                            if info.get("gemini") == "ok" and (now_ts - info.get("ts", 0) < 86400):
                                rows.append({
                                    "link": l,
                                    "delay": info.get("delay") or 100,
                                    "speed": info.get("speed"),
                                    "speed_measured": True,
                                    "gemini": "ok"
                                })
                                curr_links.add(l)
                                added_hist += 1
                                if len(rows) >= min_nodes_req * 2:
                                    break
                        if added_hist:
                            print(f"добор из mobile_history (Gemini ok, < 24ч): +{added_hist} нод -> всего {len(rows)}")
                    except Exception:
                        pass
            # Если даже после истории проверенных Gemini-нод меньше min_nodes_req,
            # добираем из живых рабочих нод текущего прогона, чтобы не оставлять клиентов с пустой подпиской!
            if len(rows) < min_nodes_req:
                curr_links = {r["link"] for r in rows}
                needed = min_nodes_req - len(rows)
                other_live = [r for r in total_live_rows if r["link"] not in curr_links]
                other_live.sort(key=lambda r: (-(float(r.get("speed") or 0.0)), r.get("delay", 9999)))
                added_other = 0
                for r in other_live[:needed]:
                    rows.append(r)
                    curr_links.add(r["link"])
                    added_other += 1
                if added_other:
                    print(f"добор живых быстрых нод для квоты {min_nodes_req}: +{added_other} нод -> всего {len(rows)}")
        # Слияние с недавно живыми нодами из mobile_history (fails==0): подписка = живые
        # этого прогона + живые за последние SUB_MERGE_AGE_H часов. Для Yota слияние раньше
        # не работало (extra_links искал nodes.txt, а файл — nodes-yota.txt), поэтому
        # каждый флап/прогон сжимал подписку до горстки нод (27 -> 24 при 30 живых).
        if os.environ.get("SUB_MERGE_HISTORY", "1") == "1" and os.environ.get("NO_MERGE") != "1":
            mh_path = os.path.join(CACHE, "mobile_history.json")
            if os.path.exists(mh_path):
                try:
                    with open(mh_path, encoding="utf-8") as fp:
                        mh_all = json.load(fp)
                    have = {r.get("link") for r in rows}
                    age_h = float(os.environ.get("SUB_MERGE_AGE_H", "48")) * 3600
                    max_fails = int(os.environ.get("SUB_MERGE_MAX_FAILS", "1"))
                    now_m = time.time()
                    added_m = 0
                    for l, info in mh_all.items():
                        if l in have or not isinstance(info, dict):
                            continue
                        if int(info.get("consecutive_fails") or 0) > max_fails:
                            continue
                        if now_m - float(info.get("ts") or 0) > age_h:
                            continue
                        if str(info.get("cc") or "").upper() == "RU":
                            continue
                        if req_gemini and info.get("gemini") != "ok":
                            continue
                        rows.append({
                            "link": l,
                            "delay": info.get("delay") or 100,
                            "speed": info.get("speed"),
                            "speed_measured": True,
                            "gemini": info.get("gemini"),
                            "ag": info.get("ag"),
                            "stage": info.get("stage") or "",
                            "udp": info.get("udp"),
                            "yt_ms": info.get("yt_ms") or 0,
                            "yt_media_ok": info.get("yt_media_ok"),
                            "gcountry": info.get("gcountry") or "",
                            "high_port": info.get("high_port"),
                        })
                        have.add(l)
                        added_m += 1
                    if added_m:
                        print(f"слияние с mobile_history (живые <{age_h/3600:.0f}ч): +{added_m} -> всего {len(rows)}")
                except Exception:
                    pass
        row_by_link = {r.get("link"): r for r in rows if isinstance(r, dict) and r.get("link")}
        links = [r["link"] for r in rows if r.get("delay")]
        links = [l for l in links if re.match(r"^(vless|vmess|hy2|hysteria2|hysteria|trojan|ss|ssr|tuic|anytls|juicity)://", l)]
        # Google-гейт (замер 15.12: клиент Hiddify на МТС показывает «работает 3», потому что
        # часть живых нод достукивается только до cp.cloudflare, а до gstatic/Google — нет).
        # Оставляем ноды, у которых stage=gstatic (Google 204) или gemini=ok.
        if os.environ.get("SUB_REQUIRE_GOOGLE") == "1":
            before_g = len(links)
            _stg = {r["link"]: r.get("stage") for r in rows if isinstance(r, dict) and r.get("link")}
            _gem = {r["link"]: r.get("gemini") for r in rows if isinstance(r, dict) and r.get("link")}
            # AG/loadCodeAssist=401 приходит у всех живых нод, включая плохие страны/Google-блок;
            # это НЕ доказательство YouTube/Google. Оставляем строгий гейт: gstatic, gemini=ok
            # или подтверждённый googlevideo (yt_media_ok=True).
            links = [l for l in links if cpolicy.google_gate_ok(row_by_link.get(l, {}))]
            print(f"фильтр Google (gstatic/gemini): {before_g} -> {len(links)} нод")
        # UDP-relay (DNS через outbound) — опциональный строгий гейт: TCP-живая нода
        # может не пропускать UDP (Telegram-звонки, QUIC). None = старые данные, не режем.
        if os.environ.get("SUB_REQUIRE_UDP") == "1":
            _udp = {r["link"]: r.get("udp") for r in rows if isinstance(r, dict) and r.get("link")}
            before_u = len(links)
            links = [l for l in links if _udp.get(l) is not False]
            print(f"фильтр UDP relay: {before_u} -> {len(links)} нод")
        # gcountry — вердикт Google о стране (policies.google.com/terms); для AI/Google
        # блокируем известные страны, но для обычного YouTube он информационный.
        if os.environ.get("SUB_GCOUNTRY_BLOCK") == "1":
            _gc = {str(r.get("gcountry") or "").strip().lower() for r in rows if isinstance(r, dict)}
            blocked_gc = {"russia", "belarus", "iran", "north korea", "china", "hong kong", "macau",
                          "cuba", "syria", "yemen", "turkmenistan", "myanmar", "burma",
                          "sudan", "south sudan", "venezuela", "afghanistan", "libya", "nicaragua"}
            _gcm = {r["link"]: str(r.get("gcountry") or "").strip().lower() for r in rows if isinstance(r, dict) and r.get("link")}
            before_gc = len(links)
            links = [l for l in links if _gcm.get(l, "") not in blocked_gc]
            print(f"фильтр gcountry: {before_gc} -> {len(links)} нод")
        # YouTube-качество: TTFB главной >5с или медиа-CDN googlevideo не отвечает —
        # для «хорошей быстрой» ноды это хуже, чем формальный gstatic 204.
        yt_max = int(os.environ.get("SUB_YT_MAX_MS", "5000") or 0)
        if yt_max > 0:
            _yt = {r["link"]: int(r.get("yt_ms") or 0) for r in rows if isinstance(r, dict) and r.get("link")}
            _yt_med = {r["link"]: r.get("yt_media_ok") for r in rows if isinstance(r, dict) and r.get("link")}
            before_yt = len(links)
            _yt_rescue = (cpolicy is not None and cpolicy.env_bool(
                "SUB_YT_RESCUE_FAST", "gates.yt_rescue_fast", True, policy=pol))
            _yt_rescue_min = (cpolicy.env_float(
                "SUB_YT_RESCUE_MIN_SPEED", "gates.yt_rescue_min_speed", 0.15, policy=pol)
                if cpolicy is not None else 0.15)
            if _yt_rescue:
                links = [l for l in links if cpolicy.youtube_gate_ok(
                    row_by_link.get(l, {}), yt_max, _yt_rescue_min)]
            else:
                links = [l for l in links if not (_yt.get(l, 0) > yt_max)]
            if os.environ.get("SUB_REQUIRE_YT_MEDIA") == "1":
                links = [l for l in links if _yt_med.get(l) is not False]
            if len(links) != before_yt:
                print(f"фильтр YouTube (yt_ms>{yt_max}мс/медиа): {before_yt} -> {len(links)} нод")
        # скорость 0.0 = «не мерили»: ключ None, иначе MIN_SPEED выбросит живую ноду
        # 0.0 при speed_measured=True — «мерили и не поехало»: такую ноду выбрасываем.
        # Раньше 0.0 превращался в None («не мерили») и мёртвая нода попадала в подписку.
        speeds = {}
        for r in rows:
            if r.get("speed_measured"):
                speeds[r["link"]] = float(r.get("speed") or 0.0)
            elif r.get("speed") is not None:
                speeds[r["link"]] = float(r["speed"])
            else:
                speeds[r["link"]] = None
        print(f"источник: {os.path.basename(src)} ({len(links)} живых из {len(rows)})")
    else:
        links = load_links() + extra_links()
        if req_gemini:
            geo_f = os.environ.get("GEO_PATH") or os.path.join(CACHE, "geo.json")
            if os.path.exists(geo_f):
                try:
                    geo = json.load(open(geo_f))
                    def is_geo_gemini_ok(l):
                        pr = ffv.link_to_proxy(l, "x")
                        if not pr:
                            return False
                        k = f"{pr.get('type')}|{pr.get('server')}|{pr.get('port')}"
                        return geo.get(k, {}).get("gemini") == "ok"
                    before = len(links)
                    links = [l for l in links if is_geo_gemini_ok(l)]
                    print(f"фильтр Gemini/Antigravity (geo.json): {before} -> {len(links)} нод")
                except Exception as e:
                    print(f"ошибка чтения geo.json для Gemini фильтра: {e}")
    links = [l for l in links if re.match(r"^(vless|vmess|hy2|hysteria2|hysteria|trojan|ss|ssr|tuic|anytls|juicity)://", l)]
    # порядок в подписке = порядок в клиенте: быстрые вперёд (скорость из verified.json)
    speeds = speeds if src else {}
    verif_meta = {}
    vf = os.path.join(CACHE, "verified.json")
    if not src and os.path.exists(vf):
        try:
            for v in json.load(open(vf)):
                if isinstance(v, dict) and v.get("link"):
                    verif_meta[v["link"]] = v
                    if v.get("speed_measured", True):
                        speeds[v["link"]] = float(v.get("speed_MBps") or 0)
        except Exception:
            pass
    # hy2 первыми: на мобильных операторах (Yota/МегаФон) VLESS режут по отпечатку,
    # а QUIC живёт — клиенту нужен рабочий узел в начале списка, не самый быстрый vless.
    # ноды, которые отдали выходной IP, но нулевую скорость (0.0 МБ/с), — мусор:
    # соединение есть, трафика нет. Из проверенных такие выбрасываем, а незнакомые
    # (пришедшие через EXTRA_LINKS) оставляем — у них замера просто нет.
    if not row_by_link and verif_meta:
        # домашний путь: strong-проба из verified.json должна уметь спасать
        # живую ноду с нулевой скоростью Cloudflare (иначе row_by_link пуст).
        row_by_link = verif_meta
    min_speed_env = os.environ.get("SUB_MIN_SPEED")
    min_speed = float(min_speed_env) if min_speed_env is not None else 0.0
    if min_speed > 0:
        _speed_rescue = (cpolicy is not None and cpolicy.env_bool(
            "SUB_SPEED_RESCUE_ZERO", "gates.speed_gate_rescue_zero", True, policy=pol))
        if _speed_rescue:
            links = [l for l in links if speeds.get(l, None) is None
                     or speeds.get(l, 0) >= min_speed
                     or (float(speeds.get(l, 0) or 0) <= 0.0
                         and cpolicy.strong_probe_ok(row_by_link.get(l, {})))]
        else:
            links = [l for l in links if speeds.get(l, None) is None or speeds.get(l, 0) >= min_speed]

    # Расчёт Reliability Score (байесовская надёжность + затухание истории + скорость + Gemini)
    is_mobile_src = bool(src) and ("mobile" in os.path.basename(src).lower() or "yota" in (os.environ.get("SUB_OUT") or "").lower())
    row_gemini = {r["link"]: r.get("gemini") for r in rows if isinstance(r, dict) and r.get("link")} if src else {}
    row_stage = {r["link"]: r.get("stage") for r in rows if isinstance(r, dict) and r.get("link")} if src else {}
    row_tgrt = {r["link"]: bool(r.get("tg_ok") and r.get("rt_ok")) for r in rows if isinstance(r, dict) and r.get("link")} if src else {}
    hist_f = os.path.join(CACHE, "mobile_history.json" if is_mobile_src else "history.json")
    hist_data = {}
    if os.path.exists(hist_f):
        try:
            with open(hist_f, encoding="utf-8") as fp:
                hd = json.load(fp)
                if isinstance(hd, dict):
                    hist_data = hd
        except Exception:
            pass
    scores = {
        l: calc_node_score(
            hist_data.get(l),
            speeds.get(l),
            gemini=row_gemini.get(l) or verif_meta.get(l, {}).get("gemini"),
            ag=verif_meta.get(l, {}).get("ag"),
            yt_ms=verif_meta.get(l, {}).get("yt_ms"),
            high_port=verif_meta.get(l, {}).get("high_port"),
            delay=verif_meta.get(l, {}).get("delay"),
        )
        for l in links
    }

    # Порядок в списке = приоритет в клиенте. Дома hy2/tuic впереди (TCP там режут),
    # на Yota наоборот: QUIC не проходит, а vless с рабочим SNI живёт.
    # Внутри протокола первыми идут ноды с наивысшей надёжностью (Score)
    if os.environ.get("SUB_ORDER") == "tcp":
        def tcp_rank(l):
            has_sp = 0 if (speeds.get(l) or 0.0) >= 0.03 else 1
            has_tgrt = 0 if row_tgrt.get(l) else 1
            has_gem = 0 if row_gemini.get(l) == "ok" else 1
            pr_r = 0 if l.startswith("vless") else 1 if l.startswith(("anytls", "trojan")) else 2 if l.startswith("ss") else 3
            return (has_sp, has_tgrt, has_gem, pr_r, -scores.get(l, 0.0), -(speeds.get(l) or 0))
        links.sort(key=tcp_rank)
    else:
        def proto_priority(l):
            if is_hy2(l) or l.startswith(("tuic://", "anytls://")):
                return 2
            elif l.startswith("vless://"):
                return 1
            return 0

        def quality_tier(l):
            sp = speeds.get(l)
            vm = verif_meta.get(l) or {}
            dly = int(vm.get("delay") or 0)
            yt = int(vm.get("yt_ms") or 0)
            # Ноды с реальной полосой (>=0.2 МБ/с) и нормальной задержкой всегда выше тормозов
            if sp is not None and sp >= 0.2 and (dly == 0 or dly <= 2500) and (yt == 0 or yt <= 5000):
                return 1
            return 0

        links.sort(key=lambda l: (quality_tier(l), scores.get(l, 0.0), proto_priority(l), speeds.get(l) or 0), reverse=True)

    seen, uniq = set(), []
    for l in links:
        cid = conn_id(l)
        if cid in seen:
            continue
        seen.add(cid)
        uniq.append(l)
    if len(uniq) != len(links):
        print(f"дедуп по подключению: {len(links)} -> {len(uniq)}")
    links = uniq
    if os.environ.get("SUB_NO_SEC_NONE") == "1":
        before_sn = len(links)
        links = [l for l in links if not (l.startswith("vless://") and "security=none" in l.lower())]
        if len(links) < before_sn:
            print(f"отсеяно vless security=none: {before_sn - len(links)}")
    # Потолок на протокол: расширены квоты для устойчивых современных протоколов (hy2, vless, tuic)
    CAPS = {"hy2": 60, "vless": 80, "ss": 60, "trojan": 25, "vmess": 20,
            "ssr": 15, "tuic": 30, "anytls": 15, "hysteria": 10}
    if os.environ.get("SUB_CAPS"):
        CAPS.update({k: int(v) for k, v in (x.split("=") for x in os.environ["SUB_CAPS"].split(","))})
    # Потолок на панель: одинаковый ключ = один сервер с разными входными IP.
    # Подписка, собранная из одной панели, умирает целиком вместе с ней.
    MAX_PER_PANEL = int(os.environ.get("SUB_MAX_PER_PANEL", "3"))
    max_cf = int(os.environ.get("SUB_MAX_CF", "0"))
    cf_prefixes = ("162.159.", "170.114.", "104.16.", "104.17.", "104.18.", "104.19.", "104.20.", "104.21.", "104.22.", "104.24.", "104.25.", "104.26.", "104.27.", "172.64.", "172.65.", "172.66.", "172.67.")
    panel_seen = {}

    def _panel_domain(pr):
        """CF-панель/аккаунт: worker-аккаунт для *.workers.dev/pages.dev,
        иначе registrable-домен SNI/Host. Разные UUID на одном CF-аккаунте
        умирают вместе, поэтому считаем их одной панелью."""
        host = str(pr.get("sni") or pr.get("servername") or pr.get("host") or "")
        if not host:
            for k in ("ws-opts", "httpupgrade-opts", "xhttp-opts"):
                o = pr.get(k) or {}
                if isinstance(o, dict):
                    host = str(o.get("host") or (o.get("headers") or {}).get("Host") or "")
                    if host:
                        break
        host = host.strip().lower().split(":")[0].strip("[]")
        if not host or "." not in host:
            return ""
        labels = host.split(".")
        if len(labels) >= 3 and labels[-2:] in (["workers", "dev"], ["pages", "dev"]):
            return labels[-3] + "." + ".".join(labels[-2:])
        return ".".join(labels[-2:])

    fam = lambda l: "hy2" if is_hy2(l) else l.split("://")[0]
    kept, cf_kept, cnt = [], [], {}
    for l in links:
        f = fam(l)
        if cnt.get(f, 0) >= CAPS.get(f, 30):
            continue
        pr = ffv.link_to_proxy(l, "x") or {}
        srv = str(pr.get("server") or "")
        is_cf = srv.startswith(cf_prefixes)
        if max_cf > 0 and is_cf and len(cf_kept) >= max_cf:
            continue
        pwd = str(pr.get("uuid") or pr.get("password") or pr.get("auth") or "")
        # Для Shadowsocks короткие/шаблонные пароли (password, 123456 и т.п.)
        # не должны склеивать независимые серверы в одну «панель»
        cf_scope = _panel_domain(pr) if is_cf else ""
        if f == "ss" and len(pwd) <= 8:
            pk = (f, f"{srv}:{pwd}", cf_scope)
        else:
            pk = (f, pwd, cf_scope)
        adapt_min = int(os.environ.get("SUB_PANEL_ADAPTIVE_MIN", "0"))
        if pk[1] and (adapt_min <= 0 or len(links) > adapt_min) and panel_seen.get(pk, 0) >= MAX_PER_PANEL:
            continue
        panel_seen[pk] = panel_seen.get(pk, 0) + 1
        cnt[f] = cnt.get(f, 0) + 1
        if max_cf > 0 and is_cf:
            cf_kept.append(l)
        else:
            kept.append(l)
    if cf_kept:
        kept.extend(cf_kept)
    if len(kept) < len(links):
        print(f"потолок по протоколу: {len(links)} -> {len(kept)} {dict(cnt)}")
    links = kept


    # Фильтр перед публикацией: по умолчанию sing-box (единое ядро проекта).
    # Ноды, проверенные sing-box в текущем/свежем прогоне (< 2ч), не перепроверяем;
    # проверяем только старые ссылки из extra_links(), чтобы мёртвые не зависали в подписке.
    gate_engine = os.environ.get("GATE_ENGINE", "singbox").lower()
    if os.environ.get("SKIP_XRAY_GATE") != "1" and gate_engine != "none":
        if gate_engine == "singbox" and sbv is not None and os.path.exists(sbv.SB):
            fresh_ok = set()
            if src:
                fresh_ok = {r["link"] for r in rows if r.get("delay") and r.get("link")}
            else:
                vf_p = os.path.join(CACHE, "verified.json")
                if os.path.exists(vf_p) and time.time() - os.path.getmtime(vf_p) < 7200:
                    try:
                        fresh_ok = {v["link"] for v in json.load(open(vf_p, encoding="utf-8"))
                                    if isinstance(v, dict) and v.get("link")}
                    except Exception:
                        pass
            stale_cands = [l for l in links if l not in fresh_ok]
            stale_gate_pruned = 0
            if stale_cands:
                import subprocess, tempfile
                tmp_gate = None
                try:
                    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as tf:
                        tf.write("\n".join(stale_cands) + "\n")
                        tmp_gate = tf.name
                    env_sb = dict(os.environ, NO_RECOVERY="0", SB_SPEED_TOP="0", SB_TIMEOUT="8", SB_PAR="32")
                    rr = subprocess.run([sys.executable, os.path.join(SCRIPTS, "sb_verify.py"),
                                         tmp_gate, str(len(stale_cands))],
                                        capture_output=True, text=True, env=env_sb, timeout=300)
                    if rr.returncode != 0:
                        raise RuntimeError(f"sb_verify rc={rr.returncode}: {(rr.stderr or '')[-120:]}")
                    rows_gate = []
                    for ln in (rr.stdout or "").splitlines():
                        ln = ln.strip()
                        if not ln.startswith("{"):
                            continue
                        try:
                            rows_gate.append(json.loads(ln))
                        except json.JSONDecodeError:
                            continue
                    if not rows_gate:
                        raise RuntimeError("sb_verify не вернул JSON-строк")
                    row_alive = {r.get("link"): bool(r.get("alive")) for r in rows_gate if r.get("link")}
                    # Гейт имеет право выкинуть только явно проверенные мёртвые ноды.
                    # Строки без ответа (неподдерживаемый формат/частичный сбой) оставляем:
                    # иначе один упавший гейт вырезает всю старую половину подписки.
                    explicit_dead = {l for l in stale_cands if row_alive.get(l) is False}
                    missing_gate = [l for l in stale_cands if l not in row_alive]
                    if missing_gate:
                        print(f"sing-box гейт: {len(missing_gate)} нод без ответа оставлены")
                    dropped_stale = len(explicit_dead)
                    stale_gate_pruned = dropped_stale
                    if dropped_stale:
                        print(f"sing-box гейт отбросил {dropped_stale} устаревших нод из {len(stale_cands)}")
                        if hist_data and os.path.exists(hist_f):
                            changed_hist = False
                            for dl in explicit_dead:
                                ent = hist_data.get(dl)
                                if isinstance(ent, dict):
                                    fails = int(ent.get("consecutive_fails", 0)) + 1
                                    if fails >= 2:
                                        hist_data.pop(dl, None)
                                    else:
                                        ent["consecutive_fails"] = fails
                                    changed_hist = True
                            if changed_hist:
                                try:
                                    with open(hist_f + ".tmp", "w", encoding="utf-8") as hf:
                                        json.dump(hist_data, hf, ensure_ascii=False)
                                    os.replace(hist_f + ".tmp", hist_f)
                                except Exception:
                                    pass
                    links = [l for l in links if l not in explicit_dead]
                except Exception as e:
                    print(f"sing-box гейт пропущен ({type(e).__name__})")
                finally:
                    if tmp_gate:
                        try:
                            os.unlink(tmp_gate)
                        except OSError:
                            pass
        else:
            stale_gate_pruned = 0
    else:
        stale_gate_pruned = 0

    out_dir = os.environ.get("SUB_OUT") or OUT
    min_nodes = int(os.environ.get("SUB_MIN_NODES", "10"))
    links = owned + [l for l in links if l not in owned]
    os.makedirs(out_dir, exist_ok=True)

    # Добор до min_nodes для мобильного профиля:
    # если мобильный прогон дал меньше min_nodes нод, добираем надежные ноды
    # из mobile_history (с подтвержденной историей работы на Yota) и mobile_fallback
    if len(links) < min_nodes and (src or "yota" in out_dir.lower()):
        cands_backfill = []
        # 1) mobile_history.json
        if os.path.exists(hist_f):
            try:
                with open(hist_f, encoding="utf-8") as fp:
                    mhist = json.load(fp)
                for k, v in sorted(mhist.items(), key=lambda x: (x[1].get("speed") or 0.0, x[1].get("runs_ok", 0) / max(1, x[1].get("runs_total", 1))), reverse=True):
                    if k not in links and v.get("runs_ok", 0) > 0:
                        sp = v.get("speed") or 0.0
                        if sp >= min_speed:
                            cands_backfill.append((k, sp))
            except Exception:
                pass
        # 2) mobile_fallback.json
        for candidate_dir in [os.environ.get("VPN_OUT", ""), os.path.dirname(out_dir), CACHE]:
            if not candidate_dir:
                continue
            fb_f = os.path.join(candidate_dir, "mobile_fallback.json")
            if os.path.exists(fb_f):
                try:
                    with open(fb_f, encoding="utf-8") as fp:
                        mfb = json.load(fp)
                    for item in mfb:
                        k = item.get("link") if isinstance(item, dict) else item
                        if k and k not in links and k not in [cb[0] for cb in cands_backfill]:
                            sp = float(item.get("speed") or 0.1) if isinstance(item, dict) else 0.1
                            if sp >= min_speed:
                                cands_backfill.append((k, sp))
                    break
                except Exception:
                    pass

        for k, sp in cands_backfill:
            links.append(k)
            speeds[k] = sp
            if len(links) >= min_nodes:
                break
        print(f"добор до {min_nodes} нод: теперь {len(links)} нод в подписке")

    if not links:
        print("нет нод — нечего публиковать, старый список не трогаю")
        return 2
    # Защита от деградации: не перезаписывать рабочий список пустым/огрызком.
    # Иначе упавший скан (или блокировка всех источников) тихо портит подписку.
    prev = prev_count(out_dir)
    if len(links) < min_nodes:
        if prev == 0 and links:
            print(f"первая публикация: {len(links)} нод (< {min_nodes}) — разрешаю публикацию")
        elif os.environ.get("SUB_ALLOW_BELOW_MIN") == "1" and links:
            print(f"сжатие до {len(links)} нод (< {min_nodes}) разрешено через SUB_ALLOW_BELOW_MIN")
        else:
            print(f"только {len(links)} нод (< {min_nodes}) — публикацию пропускаю, оставляю прошлый список ({prev})")
            return 3
    elif prev and len(links) < prev * 0.5:
        # Истинный возраст берём из index.json["published_ts"], а не только mtime
        # (который сбрасывается при restore/сторонних проверках и вешает rc=3 навсегда).
        prev_age_h = 0.0
        idx_p = os.path.join(out_dir, "index.json")
        if os.path.exists(idx_p):
            try:
                pts = float(json.load(open(idx_p, encoding="utf-8")).get("published_ts") or 0)
                if pts > 0:
                    prev_age_h = (time.time() - pts) / 3600.0
            except Exception:
                pass
        if prev_age_h == 0.0:
            prev_nodes_p = os.path.join(out_dir, os.environ.get("SUB_NODES", "nodes.txt"))
            prev_age_h = (time.time() - os.path.getmtime(prev_nodes_p)) / 3600.0 if os.path.exists(prev_nodes_p) else 0.0
        if os.environ.get("SUB_ALLOW_SHRINK") == "1":
            print(f"сжатие {prev} -> {len(links)} разрешено: старые ноды проверены и мертвы")
        elif stale_gate_pruned > 0 and len(links) >= min_nodes:
            print(f"сжатие {prev} -> {len(links)} разрешено: гейт отсеял {stale_gate_pruned} мёртвых нод")
        elif globals().get("_LAST_EXTRA_AGED", 0) > 0 and len(links) >= min_nodes:
            print(f"сжатие {prev} -> {len(links)} разрешено: старые неподтверждённые ноды удалены по возрасту ({_LAST_EXTRA_AGED})")
        elif prev_age_h >= 18.0 and len(links) >= min_nodes:
            print(f"сжатие {prev} -> {len(links)} разрешено: прошлый список устарел ({prev_age_h:.1f} ч)")
        else:
            print(f"деградация: {len(links)} против {prev} в прошлый раз — пропускаю публикацию")
            return 3

    cc_map = {}
    geo_ip_map = {}
    try:
        gf = os.path.join(CACHE, "ip_geo.json")
        if os.path.exists(gf):
            for ip_k, gv in json.load(open(gf, encoding="utf-8")).items():
                if isinstance(gv, dict) and gv.get("cc") and gv["cc"] != "??":
                    geo_ip_map[ip_k] = str(gv["cc"]).strip().upper()
    except Exception:
        pass
    # 1) history.json (чтобы ноды из extra_links сохраняли страну между прогонами)
    for lk, hv in hist_data.items():
        if isinstance(hv, dict):
            c = str(hv.get("cc") or "").strip().upper()
            if c and c != "??":
                cc_map[lk] = c
            elif hv.get("ip") and hv["ip"] in geo_ip_map:
                cc_map[lk] = geo_ip_map[hv["ip"]]
            if not src and speeds.get(lk) is None and hv.get("speed") is not None:
                speeds[lk] = float(hv.get("speed") or 0.0)
    # 2) verified.json (свежий домашний прогон перекрывает кэш)
    try:
        vf_file = os.path.join(CACHE, "verified.json")
        if os.path.exists(vf_file):
            with open(vf_file, encoding="utf-8") as fp:
                for v in json.load(fp):
                    if isinstance(v, dict) and v.get("link"):
                        c = str(v.get("cc") or "").strip().upper()
                        if c and c != "??":
                            cc_map[v["link"]] = c
                        elif v.get("ip") and v["ip"] in geo_ip_map:
                            cc_map[v["link"]] = geo_ip_map[v["ip"]]
    except Exception:
        pass
    # 3) входной файл src (например, mobile_results.json с обогащённым cc/ip)
    if src:
        try:
            for v in rows:
                if isinstance(v, dict) and v.get("link"):
                    c = str(v.get("cc") or "").strip().upper()
                    if c and c != "??":
                        cc_map[v["link"]] = c
                    elif v.get("ip") and v["ip"] in geo_ip_map:
                        cc_map[v["link"]] = geo_ip_map[v["ip"]]
                    elif v.get("ip") and cdb is not None:
                        g = cdb.geoip_lookup(v["ip"])
                        if g.get("cc"):
                            cc_map[v["link"]] = g["cc"]
        except Exception:
            pass
    # 4) локальный GeoIP MMDB для любых ссылок без cc
    if cdb is not None:
        for l in links:
            if l not in cc_map:
                hp = sa._host_of(l) if hasattr(sa, "_host_of") else None
                if hp and hp[0] and re.match(r"^\d+\.\d+\.\d+\.\d+$", hp[0]):
                    g = cdb.geoip_lookup(hp[0])
                    if g.get("cc"):
                        cc_map[l] = g["cc"]

    country_links = list(links)
    if os.environ.get("SUB_ALLOW_RU") != "1":
        before_ru = len(links)
        links = [l for l in links if cc_map.get(l, "") != "RU"]
        if len(links) != before_ru:
            print(f"отфильтровано RU-выходов: {before_ru - len(links)}")

    if not links:
        print('после фильтра RU нод не осталось — старый список не трогаю')
        return 2
    awrite(os.path.join(out_dir, os.environ.get("SUB_NODES", "nodes.txt")), "\n".join(links) + "\n")
    awrite(os.path.join(out_dir, os.environ.get("SUB_V2RAY", "v2ray.txt")),
           base64.b64encode("\n".join(links).encode()).decode())

    # отдельная hy2-only подписка: клиенту на мобильном операторе не нужно
    # перебирать vless, который там всё равно мёртв
    hy2_only = [l for l in links if is_hy2(l)]
    # в мобильном профиле hy2 не публикуем вовсе (QUIC на Yota не проходит) —
    # пустые файлы в каталоге только путают клиент
    if not hy2_only and os.environ.get("SUB_CAPS"):
        hy2_only = []
    if hy2_only or not os.environ.get("SUB_CAPS"):
        awrite(os.path.join(out_dir, "hy2_nodes.txt"), "\n".join(hy2_only) + "\n")
        awrite(os.path.join(out_dir, "hy2.txt"), base64.b64encode("\n".join(hy2_only).encode()).decode())

    # протокольные разделы: VLESS, Reality, Shadowsocks
    vless_only = [l for l in links if l.startswith("vless://")]
    if vless_only:
        awrite(os.path.join(out_dir, "vless_nodes.txt"), "\n".join(vless_only) + "\n")
        awrite(os.path.join(out_dir, "vless.txt"), base64.b64encode("\n".join(vless_only).encode()).decode())

    reality_only = [l for l in vless_only if "pbk=" in l or "security=reality" in l]
    if reality_only:
        awrite(os.path.join(out_dir, "reality_nodes.txt"), "\n".join(reality_only) + "\n")
        awrite(os.path.join(out_dir, "reality.txt"), base64.b64encode("\n".join(reality_only).encode()).decode())

    ss_only = [l for l in links if l.startswith("ss://")]
    if ss_only:
        awrite(os.path.join(out_dir, "ss_nodes.txt"), "\n".join(ss_only) + "\n")
        awrite(os.path.join(out_dir, "ss.txt"), base64.b64encode("\n".join(ss_only).encode()).decode())

    proxies = []
    for i, l in enumerate(links):
        proto = l.split("://")[0]
        cc = cc_map.get(l, "")
        flag = cc_to_flag(cc)
        name = f"{flag} {cc} {i + 1:02d} [{proto}]" if flag else f"node-{i + 1:02d}-{proto}"
        p = ffv.link_to_proxy(l, name)
        p = sa.sanitize_proxy(p) if p else None   # иначе одна битая нода ломает clash.yaml целиком
        if p:
            p["port"] = int(p["port"])
            proxies.append(p)
    proxies = sa.filter_valid(proxies) if proxies else []
    body = ["mixed-port: 7890", "allow-lan: false", "mode: rule", "log-level: info",
            "ipv6: false", "", "proxies:"]
    for p in proxies:
        body += yaml_proxy(p)
    # AUTO — самый быстрый по замеру; FALLBACK — страховка: если выбранная
    # нода умерла между проверками, клиент падает на следующую, а не в таймаут.
    TEST_URL = "'https://www.gstatic.com/generate_204'"
    body += ["", "proxy-groups:",
             "  - name: AUTO", "    type: url-test",
             f"    url: {TEST_URL}",
             "    interval: 120", "    tolerance: 80", "    lazy: false", "    proxies:"]
    body += ["      - " + yaml_str(p["name"]) for p in proxies]
    body += ["  - name: FALLBACK", "    type: fallback",
             f"    url: {TEST_URL}",
             "    interval: 120", "    proxies:",
             "      - AUTO"]
    body += ["      - " + yaml_str(p["name"]) for p in proxies]
    body += ["", "rules:",
             "  - DOMAIN-SUFFIX,local,DIRECT",
             "  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
             "  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
             "  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
             "  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
             # российские сайты — напрямую: через CF они медленнее, а банки/госуслуги вообще режут
             "  - GEOIP,RU,DIRECT",
             "  - GEOSITE,category-ru,DIRECT",
             "  - MATCH,FALLBACK"]
    awrite(os.path.join(out_dir, "clash.yaml"), "\n".join(body) + "\n")

    pub_files = ["nodes.txt", "v2ray.txt", "clash.yaml", "hy2_nodes.txt", "hy2.txt"]
    if vless_only: pub_files += ["vless_nodes.txt", "vless.txt"]
    if reality_only: pub_files += ["reality_nodes.txt", "reality.txt"]
    if ss_only: pub_files += ["ss_nodes.txt", "ss.txt"]

    # Генерация готового singbox.json для роутеров (OpenWrt, Keenetic)
    if sbv is not None:
        sb_outbounds, sb_tags = [], []
        for idx, l in enumerate(links):
            name = f"node-{idx+1}"
            pr = ffv.link_to_proxy(l, name)
            pr = sa.sanitize_proxy(pr) if pr else None
            if not pr:
                continue
            ob = sbv.to_singbox(pr, name, enable_fragment=(is_mobile_src and os.environ.get("SINGBOX_TLS_FRAGMENT", "0") == "1"), is_mobile=is_mobile_src)
            if not ob:
                continue
            flow = str(ob.get("flow") or "")
            if flow and flow != "xtls-rprx-vision":
                continue
            sb_outbounds.append(ob)
            sb_tags.append(name)

        if sb_outbounds:
            sb_cfg = {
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
                "inbounds": [
                    {"type": "redirect", "tag": "redirect-in", "listen": "0.0.0.0", "listen_port": 12345},
                    {"type": "socks", "tag": "socks-in", "listen": "0.0.0.0", "listen_port": 10808}
                ],
                "outbounds": sb_outbounds + [
                    {"type": "urltest", "tag": "auto", "outbounds": sb_tags,
                     "url": os.environ.get("SB_AUTO_URL", "https://api.telegram.org/"),
                     "interval": "8m" if is_mobile_src else "3m",
                     "tolerance": 120 if is_mobile_src else 80,
                     "idle_timeout": "20m" if is_mobile_src else "30m",
                     "interrupt_exist_connections": False},
                    {"type": "selector", "tag": "proxy", "outbounds": ["auto"] + sb_tags, "default": "auto"},
                    {"type": "direct", "tag": "direct"}
                ],
                "route": {
                    "rules": [
                        {"inbound": ["redirect-in", "socks-in"], "action": "sniff"},
                        {"protocol": "dns", "action": "hijack-dns"},
                        {"network": "udp", "port": 443, "action": "reject"},
                        {"ip_is_private": True, "outbound": "direct"},
                        {"domain_suffix": [".ru", ".su", ".xn--p1ai", ".local"], "outbound": "direct"}
                    ],
                    "final": "proxy",
                    "default_domain_resolver": "dns-direct",
                    "auto_detect_interface": True
                },
                "experimental": {"clash_api": {"external_controller": "127.0.0.1:9090"}}
            }
            sb_path = os.path.join(out_dir, "singbox.json")
            sb_ok = True
            sb_bin = paths.binary("sing-box")
            if sb_bin and os.path.exists(sb_bin):
                try:
                    ok_chk, err_chk = sbv.check_cfg(sb_cfg, sb_path + ".chk.tmp")
                    if not ok_chk:
                        sb_ok = False
                        print(f"singbox.json пропущен (sing-box check failed): {err_chk[:120]}")
                except Exception:
                    pass
                finally:
                    try:
                        os.remove(sb_path + ".chk.tmp")
                    except OSError:
                        pass
            if sb_ok:
                awrite(sb_path, json.dumps(sb_cfg, indent=2, ensure_ascii=False))
                pub_files.append("singbox.json")

    # Разбивка рабочих нод по странам: countries/<CC>.txt, countries/<CC>-b64.txt, countries/index.json
    pub_countries = os.environ.get("SUB_COUNTRIES")
    if pub_countries is None:
        pub_countries = "0" if src else "1"
    countries_summary = {}
    if pub_countries == "1":
        c_dir = os.path.join(out_dir, "countries")
        os.makedirs(c_dir, exist_ok=True)
        allow_ru_countries = os.environ.get("SUB_COUNTRIES_ALLOW_RU", "1") == "1" or os.environ.get("SUB_ALLOW_RU") == "1"
        by_cc = {}
        for l in (country_links if allow_ru_countries else links):
            cc = cc_map.get(l, "")
            if not (cc and len(cc) == 2 and cc.isalpha()) or cc in ("XX", "??"):
                continue
            if cc == "RU" and not allow_ru_countries:
                continue
            by_cc.setdefault(cc, []).append(l)

        # Чистим устаревшие файлы стран, которых больше нет среди живых
        keep_files = {"index.json"}
        for cc, c_links in sorted(by_cc.items()):
            plain_name = f"{cc}.txt"
            b64_name = f"{cc}-b64.txt"
            keep_files.update((plain_name, b64_name))
            awrite(os.path.join(c_dir, plain_name), chr(10).join(c_links) + chr(10))
            awrite(os.path.join(c_dir, b64_name), base64.b64encode(chr(10).join(c_links).encode()).decode())
            top_sp = max((speeds.get(l) or 0.0) for l in c_links)
            countries_summary[cc] = {
                "flag": cc_to_flag(cc),
                "count": len(c_links),
                "top_speed_MBps": round(top_sp, 2),
                "files": [plain_name, b64_name],
            }
        for existing in os.listdir(c_dir):
            if existing not in keep_files and existing.endswith(".txt"):
                try:
                    os.remove(os.path.join(c_dir, existing))
                except OSError:
                    pass
        awrite(os.path.join(c_dir, "index.json"), json.dumps({
            "updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "total_countries": len(countries_summary),
            "total_nodes": sum(v["count"] for v in countries_summary.values()),
            "countries": countries_summary,
        }, indent=1, ensure_ascii=False))
        if countries_summary:
            print(f"по странам: {len(countries_summary)} стран -> " + ", ".join(f"{k}:{v['count']}" for k, v in countries_summary.items()))

    awrite(os.path.join(out_dir, "index.json"), json.dumps(
        {"updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
         "published_ts": int(time.time()),
         "count": len(links),
         "unique_connections": len({conn_id(l) for l in links}),
         "gemini_only": req_gemini,
         "files": pub_files,
         "vless_count": len(vless_only),
         "reality_count": len(reality_only),
         "ss_count": len(ss_only),
         "hy2_count": len(hy2_only),
         "countries": {k: v["count"] for k, v in countries_summary.items()}}, indent=1))
    print(f"опубликовано {len(links)} нод -> {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
