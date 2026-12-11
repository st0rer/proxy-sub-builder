#!/usr/bin/env python3
"""Сбор конфигов из публичных телеграм-каналов через веб-превью t.me/s/.

Проверено замерами 16.11.2026:
  * пагинация работает (?before=<min_id>, 20 постов/страница, ~200 ссылок);
  * но глубина почти бесполезна: 30 страниц одного канала дали 5 990 ссылок и
    **0 живых** из 15 проверенных трафиком (TCP при этом открывался у 8 — «порт
    открыт» ничего не значит). Живое живёт в первых страницах, глубина 2;
  * поиск внутри канала (?q=vless) не помогает: те же последние посты, только
    отфильтрованные — 76 ссылок против 200 на обычной странице;
  * в списке TGParse 188 каналов, раньше опрашивали 120;
  * упоминания в постах (t.me/<name>, @name) — рабочий источник роста, 5–11 на
    страницу: кандидат проверяется одной страницей и попадает в tg_discovered.json.

Использование: tg_scrape.py [каналов=188] [глубина=2]
Пишет: web_links.txt, tg_state.json, tg_discovered.json, tg_stats.json.
"""
import base64
import concurrent.futures as cf
import json
import os
import random
import re
import sys
import threading
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import paths

subs_lock = threading.Lock()

CACHE_DIR = paths.CACHE
OUT = os.path.join(CACHE_DIR, "web_links.txt")
STATE = os.path.join(CACHE_DIR, "tg_state.json")
DISCOVERED = os.path.join(CACHE_DIR, "tg_discovered.json")
STATS = os.path.join(CACHE_DIR, "tg_stats.json")
REJECTED = os.path.join(CACHE_DIR, "tg_rejected.json")   # общий с discover_channels.py
FETCHED_SUBS = os.path.join(CACHE_DIR, "tg_fetched_subs.json")
LIST_URL = "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/HEAD/telegramchannels.json"
LIST_URLS = [
    LIST_URL,
    "https://raw.githubusercontent.com/tahmaseb73/configs-collector-v2ray/HEAD/data/telegram_channels.json",
    "https://raw.githubusercontent.com/mohamadfg-dev/telegram-v2ray-configs-collector/HEAD/telegram_channels.json",
    "https://raw.githubusercontent.com/therealaleph/Shin-TG-V2ray-Collector/HEAD/telegram_channels.json",
    "https://raw.githubusercontent.com/Argh73/V2Ray-Vault/HEAD/data/Extract/telegram_channels.json",
    "https://raw.githubusercontent.com/V2RayRoot/V2RayConfig/HEAD/telegram_channels.json",
]
UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"}
UAS = [
    {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"},
    {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"},
    {"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/130.0 Safari/537.36"},
]
LINK_RE = re.compile(r"(?:vless|vmess|trojan|ssr|ss|hy2|hysteria2|hysteria|tuic|anytls|juicity)://[^\s\"'<>\\]{10,}")
B64_RE = re.compile(r"[A-Za-z0-9+/=\r\n]{36,}")
POST_ID_RE = re.compile(r'data-post="[^/]+/(\d+)"')
MENTION_RE = re.compile(r'(?:https?://)?t\.me/(?:s/)?([A-Za-z0-9_]{4,32})')
SUB_URL_RE = re.compile(r'https?://[A-Za-z0-9.\-]+(?::\d+)?/[A-Za-z0-9_\-./?=&%#@+;]+', re.IGNORECASE)
SUB_IGNORE_DOMAINS = (
    "t.me", "telegram.me", "telegram.org", "telegra.ph", "telesco.pe", "tg.me",
    "youtube.com", "youtu.be", "twitter.com", "x.com", "instagram.com", "facebook.com",
    "vk.com", "tiktok.com", "play.google.com", "apps.apple.com", "google.com", "yandex.ru"
)
MEDIA_EXTS = (
    ".mp4", ".mp3", ".ogg", ".wav", ".m4a", ".webm", ".avi", ".mkv", ".mov",
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico",
    ".apk", ".exe", ".dmg", ".iso", ".zip", ".rar", ".7z", ".tar", ".gz",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx"
)
SUB_KEYWORDS = (
    "/sub", "subscribe", "token=", "workers.dev", "pages.dev", "raw.githubusercontent.com",
    "/api/v1/client/subscribe", "gist.githubusercontent.com", "pastebin.com/raw", "rentry.co",
    "sub.xeton.dev", "api.v1.mk", "url.v1.mk", "sub.ts-sf", "vercel.app", "railway.app",
    "onrender.com", "netlify.app", "ghproxy", "fastgit", "cdn.jsdelivr.net", "/api/v1/client/",
    "export=sub", "format=clash", "format=v2ray", "clash=1"
)
SUB_EXTS = (".txt", ".yaml", ".yml", ".json")
RARE = ("anytls://", "tuic://", "hysteria://", "juicity://")
THREADS = int(os.environ.get("TG_THREADS", "16"))
RETRIES = 3
FIRST_DEPTH = int(os.environ.get("TG_FIRST_DEPTH", "6"))
MENTION_PROBE = int(os.environ.get("TG_MENTION_PROBE", "60"))
DEAD_AFTER = int(os.environ.get("TG_DEAD_AFTER", "6"))     # столько пустых прогонов — и канал не опрашиваем
REJECT_TTL = 3 * 86400                                     # пустые каналы-кандидаты перепроверяем раз в 3 дня


def _setup_scrapling():
    try:
        from scrapling.fetchers import Fetcher
        return True
    except ImportError:
        for vpath in ("/home/claw/.hermes/venvs/scrapling/lib/python3.11/site-packages",
                      os.path.expanduser("~/.hermes/venvs/scrapling/lib/python3.11/site-packages")):
            if os.path.exists(vpath) and vpath not in sys.path:
                sys.path.insert(0, vpath)
                try:
                    from scrapling.fetchers import Fetcher
                    return True
                except ImportError:
                    pass
    return False


_HAS_SCRAPLING = _setup_scrapling()


def load(path, default):
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return default
    return default


def save(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    os.replace(tmp, path)


def channels(limit, stats):
    names = []
    for u in LIST_URLS:
        try:
            req = urllib.request.Request(u, headers=UA)
            with urllib.request.urlopen(req, timeout=15) as resp:
                raw = resp.read()
            data = json.loads(raw.decode("utf-8", "ignore"))
            items = data if isinstance(data, list) else data.get("channels", [])
            for item in items:
                name = item if isinstance(item, str) else (item.get("username") or item.get("name") or "")
                name = str(name).strip().lstrip("@").split("/")[-1]
                if re.fullmatch(r"[A-Za-z0-9_]{4,32}", name):
                    names.append(name)
        except Exception:
            continue
    extra = list(load(DISCOVERED, {}).keys())
    names = sorted(set(names) | set(extra))
    now = int(time.time())

    # Доказанные каналы терпимее; мёртвые уходят в 14-дневный карантин (cooldown_until), не занимая лимит опроса
    def _alive_chan(n):
        st = stats.get(n, {})
        if st.get("cooldown_until", 0) > now:
            return False
        cap = DEAD_AFTER * 2 if st.get("verified_alive", 0) > 0 else DEAD_AFTER
        return st.get("zero_runs", 0) < cap

    alive_names = [n for n in names if _alive_chan(n)]

    def priority(n):
        st = stats.get(n)
        if not st:
            return 60.0 + random.random()  # новый канал — исследовательский бонус
        verified = float(st.get("verified_alive", 0))
        rare = float(st.get("rare_links", 0))
        runs = max(float(st.get("runs", 1)), 1.0)
        hit_rate = (verified + 0.5) / (runs + 2.0)
        last_l = min(float(st.get("last_links", 0)), 30.0)
        zeros = float(st.get("zero_runs", 0))
        return (hit_rate * 250.0) + (verified * 25.0) + min(rare * 4.0, 40.0) + (last_l * 0.6) - (zeros * 6.0) + random.random()

    alive_names.sort(key=priority, reverse=True)
    return alive_names[:limit]


def fetch(url):
    last = 0
    for attempt in range(RETRIES):
        try:
            headers = UAS[attempt % len(UAS)]
            r = urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=25)
            return r.read().decode("utf-8", "ignore"), r.status
        except Exception as e:
            last = getattr(e, "code", 0)
            if last in (429, 500, 502, 503):
                time.sleep(3 * (attempt + 1) + random.random() * 2)
                continue
            if last == 403 and _HAS_SCRAPLING:
                try:
                    from scrapling.fetchers import Fetcher
                    page = Fetcher.get(url, impersonate="chrome", stealthy_headers=True, timeout=20)
                    return page.body.decode("utf-8", "ignore"), page.status
                except Exception:
                    pass
            return "", last
    return "", last


SUB_IGNORE_PATHS = ("/api/qrcode", "cht=qr", "qrcode", "/avatar", "/share?", "/donate")


def is_candidate_sub(url):
    u = url.lower()
    if any(d in u for d in SUB_IGNORE_DOMAINS):
        return False
    if any(p in u for p in SUB_IGNORE_PATHS):
        return False
    path = u.split("?")[0].split("#")[0]
    if any(path.endswith(ext) for ext in MEDIA_EXTS):
        return False
    if any(k in u for k in SUB_KEYWORDS):
        return True
    if any(path.endswith(ext) for ext in SUB_EXTS):
        return True
    return False


def extract(html):
    import find_free_vpn as _ffv
    links = LINK_RE.findall(html)
    for blob in B64_RE.findall(html):
        s = re.sub(r"\s+", "", blob)
        if len(s) % 4 != 0:
            s += "=" * (-len(s) % 4)
        try:
            txt = base64.b64decode(s).decode("utf-8", "replace")
            links += LINK_RE.findall(txt)
            if "proxies:" in txt or "proxy-groups:" in txt:
                try:
                    links += _ffv.clash_to_links(txt)
                except Exception:
                    pass
            if '"outbounds"' in txt:
                try:
                    links += _ffv.singbox_to_links(txt)
                except Exception:
                    pass
        except Exception:
            pass
    if "proxies:" in html or "proxy-groups:" in html:
        try:
            links += _ffv.clash_to_links(html)
        except Exception:
            pass
    if '"outbounds"' in html:
        try:
            links += _ffv.singbox_to_links(html)
        except Exception:
            pass
    return [_ffv.safe_url_unescape(l).rstrip(".,;)'\"<>") for l in links]


def fetch_sub_links(url, timeout=8):
    low_u = url.lower()
    if any(b in low_u for b in ("changelog", "chnroutes", "placeholder=", "github.com/")):
        if "raw.githubusercontent.com" not in low_u:
            return []
    text = ""
    got_http_deny = False
    # 1. Scrapling с impersonate="chrome" (обход Cloudflare / WAF на workers.dev, rentry и т.д.)
    if _HAS_SCRAPLING:
        try:
            from scrapling.fetchers import Fetcher
            page = Fetcher.get(url, impersonate="chrome", stealthy_headers=True, timeout=timeout)
            if page.status == 200:
                text = page.body.decode("utf-8", "ignore")
            elif page.status in (400, 401, 403, 404, 410, 451):
                got_http_deny = True
        except Exception:
            pass
    if got_http_deny:
        return []

    # 2. Локальный микросервис Scrapling Fastfetch (:11236)
    if not text:
        try:
            req_payload = json.dumps({"url": url, "f": "raw", "mode": "static", "timeout": timeout}).encode()
            req = urllib.request.Request("http://127.0.0.1:11236/md", data=req_payload, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=timeout + 2) as resp:
                data = json.loads(resp.read().decode())
                if data.get("success") and data.get("markdown"):
                    text = data["markdown"]
        except Exception:
            pass

    # 3. Нативный urllib
    if not text:
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read(512 * 1024)
            text = raw.decode("utf-8", "ignore")
        except Exception:
            return []

    return extract(text)


def scan_channel(name, cursor, depth, fetched_subs=None, deadline=None):
    """Возвращает (ссылки, новый курсор, страниц, упомянутые каналы)."""
    links, seen_ids, pages, mentions = [], [], 0, set()
    before = None
    first_status = None
    if fetched_subs is None:
        fetched_subs = {}
    while pages < depth:
        if deadline and time.time() > deadline:
            break
        url = f"https://t.me/s/{name}" + (f"?before={before}" if before else "")
        html, _status = fetch(url)
        if first_status is None:
            first_status = _status
        pages += 1
        if not html:
            break
        ids = [int(i) for i in POST_ID_RE.findall(html)]
        if not ids:
            break
        new_ids = [i for i in ids if cursor is None or i > cursor]
        if cursor is not None and not new_ids:
            break
        links += extract(html)

        # Вытаскиваем и скачиваем внешние подписки (workers.dev, raw.github, /sub)
        import html as _html
        sub_cand = []
        for m in SUB_URL_RE.finditer(html):
            clean_su = _html.unescape(m.group(0)).rstrip(".,;)'\"<>")
            if clean_su and not clean_su.endswith("&amp"):
                sub_cand.append(clean_su)
        to_fetch = []
        for su in dict.fromkeys(sub_cand):
            if is_candidate_sub(su):
                with subs_lock:
                    if su not in fetched_subs:
                        fetched_subs[su] = int(time.time())
                        to_fetch.append(su)
        for su in to_fetch[:4]:
            if deadline and time.time() > deadline:
                break
            sub_links = fetch_sub_links(su)
            if sub_links:
                links += sub_links

        mentions |= {m.lower() for m in MENTION_RE.findall(html)}
        seen_ids += new_ids
        before = min(ids) - 1
        time.sleep(random.uniform(0.05, 0.2))
    if first_status == 404:
        mentions.add("__404__")
    new_cursor = max(seen_ids) if seen_ids else cursor
    return links, new_cursor, pages, mentions


def main():
    limit = int(sys.argv[1]) if len(sys.argv) > 1 else 400
    depth = int(sys.argv[2]) if len(sys.argv) > 2 else 2
    state = load(STATE, {})
    stats = load(STATS, {})
    discovered = load(DISCOVERED, {})
    now = int(time.time())
    rejected = load(REJECTED, {})
    rejected = {k: v for k, v in rejected.items() if now - v < REJECT_TTL}
    fetched_subs = load(FETCHED_SUBS, {})
    fetched_subs = {k: v for k, v in fetched_subs.items()
                    if (now - v < 12 * 3600) and not str(k).endswith("&amp")}
    try:
        names = channels(limit, stats)
    except Exception as e:
        print("не получил список каналов:", e, file=sys.stderr)
        return 1
    print(f"каналов к опросу: {len(names)} (найдено ранее: {len(discovered)})", file=sys.stderr)

    deadline = time.time() + int(os.environ.get("TG_MAX_SEC", "200"))

    def work(name):
        if time.time() > deadline:
            return (name, [], None, 0, set())
        cursor = state.get(name)
        d = FIRST_DEPTH if cursor is None else depth
        return (name, *scan_channel(name, cursor, d, fetched_subs, deadline=deadline))

    all_links, rare, mentions_all, empty = [], [], set(), []
    t0 = time.time()
    ex = cf.ThreadPoolExecutor(max_workers=THREADS)
    try:
        futs = [ex.submit(work, n) for n in names]
        try:
            for fut in cf.as_completed(futs, timeout=max(5, int(deadline - time.time()))):
                name, links, new_cursor, _pages, mentions = fut.result()
                if new_cursor is not None:
                    state[name] = new_cursor
                st = stats.get(name, {"runs": 0, "links": 0, "zero_runs": 0})
                st["runs"] += 1
                st["links"] += len(links)
                st["last_links"] = len(links)          # урожай последнего прогона
                st["zero_runs"] = st["zero_runs"] + 1 if not links else 0
                if links:
                    st.pop("cooldown_until", None)
                    n_rare = sum(1 for l in links if l.startswith(RARE))
                    if n_rare:
                        st["rare_links"] = int(st.get("rare_links", 0)) + n_rare
                else:
                    cap = DEAD_AFTER * 2 if st.get("verified_alive", 0) > 0 else DEAD_AFTER
                    if st["zero_runs"] >= cap:
                        st["cooldown_until"] = now + 14 * 86400
                if "__404__" in mentions:
                    mentions.discard("__404__")
                    rejected[name] = now + 30 * 86400  # удаленный канал отсекаем на месяц
                    st["zero_runs"] = 999
                    st["cooldown_until"] = now + 30 * 86400
                stats[name] = st
                if links:
                    all_links += links
                    rare += [l for l in links if l.startswith(RARE)]
                else:
                    empty.append(name)
                mentions_all |= (mentions - {name.lower()})

        except cf.TimeoutError:
            pass
    finally:
        ex.shutdown(wait=False, cancel_futures=True)

    # рост охвата: каналы, упомянутые в постах, проверяем одной страницей
    known = {n.lower() for n in names}
    fresh = [m for m in sorted(mentions_all - known - set(rejected))
             if re.fullmatch(r"[A-Za-z0-9_]{4,32}", m)][:MENTION_PROBE]

    def probe_mention(name):
        if time.time() > deadline:
            return name, 0
        links, _c, _p, _m = scan_channel(name, None, 1, deadline=deadline)
        return name, len(links)

    added, added_links = 0, []
    if fresh and time.time() < deadline:
        ex2 = cf.ThreadPoolExecutor(max_workers=THREADS)
        try:
            futs2 = [ex2.submit(probe_mention, fn) for fn in fresh]
            try:
                for fut in cf.as_completed(futs2, timeout=max(3, int(deadline - time.time()) + 15)):
                    name, n = fut.result()
                    if n:
                        discovered[name] = {"links": n, "seen": int(time.time())}
                        added += 1
                    else:
                        rejected[name] = now
            except cf.TimeoutError:
                pass
        finally:
            ex2.shutdown(wait=False, cancel_futures=True)

    prev_list = [l.strip() for l in open(OUT) if l.strip()] if os.path.exists(OUT) else []
    have = set(prev_list)
    new = [l for l in dict.fromkeys(all_links) if l not in have]
    os.makedirs(CACHE_DIR, exist_ok=True)
    # Храним скользящее окно свежих уникальных ссылок, чтобы не копить месячный мусор
    max_web = int(os.environ.get("WEB_LINKS_MAX", "6000"))
    merged_web = (prev_list + new)[-max_web:]
    tmp_out = OUT + ".tmp"
    with open(tmp_out, "w", encoding="utf-8") as f:
        f.write("\n".join(merged_web) + ("\n" if merged_web else ""))
    os.replace(tmp_out, OUT)
    save(STATE, state)
    save(STATS, stats)
    save(DISCOVERED, discovered)
    save(REJECTED, rejected)
    save(FETCHED_SUBS, fetched_subs)
    print(f"каналов: {len(names)} | с новым: {len(names)-len(empty)} | без нового: {len(empty)} | "
          f"новых каналов: {added} | {time.time()-t0:.1f} c", file=sys.stderr)
    print(f"ссылок: {len(all_links)}, новых: {len(new)}, редких: {len(rare)}")
    for l in list(dict.fromkeys(rare))[:10]:
        print("  ", l[:110])
    return 0


if __name__ == "__main__":
    rc = main()
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(rc)
