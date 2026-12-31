#!/usr/bin/env python3
"""cache_db.py — Единое SQLite-хранилище (WAL), локальный GeoIP MMDB и UCB1-ранжирование.

Решает проблемы разрозненных 28 МБ JSON-кэшей и внешних rate-limit'ов:
  1. SQLite WAL (`collector.db`) для links / link_sources / tested / history / source_roi / kv.
  2. Локальный GeoIP lookup через `maxminddb` по `geoip.metadb` / `Country.mmdb` (0 мс, без HTTP).
  3. UCB1-скоринг источников и карантин хронических 404/шумовых фидов.
  4. Адаптивный расчёт квот для Yota (Pi) по реальным `runs/*/run.json`.
  5. Асинхронный `asyncio` TCP+TLS предфильтр со строгим Semaphore и очисткой сокетов.
"""
import asyncio
import functools
import glob
import ipaddress
import json
import math
import os
import re
import sqlite3
import ssl
import threading
import time
import urllib.parse

import paths

try:
    import collector_policy as cpolicy
except Exception:  # старые/урезанные установки без политики — работаем как раньше
    cpolicy = None
try:
    import fast_dns
except Exception:
    fast_dns = None

try:
    import maxminddb
except ImportError:
    maxminddb = None

DB_PATH = os.path.join(paths.CACHE, "collector.db")

QUIC_SCHEMES = ("hy2://", "hysteria2://", "hysteria://", "tuic://")
DEAD_SOURCE_TTL = int(os.environ.get("DEAD_SOURCE_TTL", str(7 * 86400)))

TRAP_HOSTS = {
    "www.speedtest.net", "speedtest.net", "fast.com",
    "localhost", "127.0.0.1", "0.0.0.0", "::1",
}


def net24_of(host: str) -> str:
    """Первые три октета IPv4 (или сам домен в нижнем регистре) для /24-квотирования."""
    h = (host or "").strip().lower()
    if not h:
        return ""
    try:
        ip = ipaddress.ip_address(h)
        if ip.version == 4:
            return str(ipaddress.ip_network(f"{h}/24", strict=False).network_address).rsplit(".", 1)[0]
        return str(ipaddress.ip_network(f"{h}/48", strict=False))
    except ValueError:
        return h


def is_trap_host(host: str) -> bool:
    h = (host or "").strip().lower()
    if not h:
        return True
    if h in TRAP_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast
    except ValueError:
        return False


def _find_mmdb():
    candidates = [
        os.environ.get("GEOIP_MMDB", ""),
        os.path.join(paths.SCRATCH, "geoip.metadb"),
        os.path.join(paths.CACHE, "geoip.metadb"),
        os.path.join(paths.SCRATCH, "Country.mmdb"),
        os.path.join(paths.CACHE, "Country.mmdb"),
        os.path.expanduser("~/.proxy-sub/scratch/geoip.metadb"),
    ]
    for p in candidates:
        if p and os.path.isfile(p):
            return p
    return None


_MMDB_LOCK = threading.Lock()
_MMDB_READER = None
_MMDB_PATH = None


def _get_mmdb_reader():
    global _MMDB_READER, _MMDB_PATH
    if maxminddb is None:
        return None
    p = _find_mmdb()
    if not p:
        return None
    with _MMDB_LOCK:
        if _MMDB_READER is None or _MMDB_PATH != p:
            try:
                _MMDB_READER = maxminddb.open_database(p)
                _MMDB_PATH = p
            except Exception:
                _MMDB_READER = None
        return _MMDB_READER


@functools.lru_cache(maxsize=16384)
def geoip_lookup(ip: str) -> dict:
    """Локальный GeoIP lookup через MMDB. Возвращает {'cc', 'isp', 'city', 'source'}."""
    ip = (ip or "").strip()
    if not ip:
        return {}
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return {}
    reader = _get_mmdb_reader()
    if reader is None:
        return {}
    try:
        rec = reader.get(ip)
    except Exception:
        return {}
    if not rec:
        return {}
    cc = ""
    isp = ""
    if isinstance(rec, list) and rec:
        cc = str(rec[0] or "").strip().upper()
        if len(rec) > 1 and rec[1]:
            isp = str(rec[1]).strip()
    elif isinstance(rec, dict):
        country = rec.get("country") or rec.get("registered_country") or {}
        if isinstance(country, dict):
            cc = str(country.get("iso_code") or "").strip().upper()
        elif isinstance(rec.get("countryCode"), str):
            cc = rec["countryCode"].strip().upper()
        isp = str(rec.get("isp") or rec.get("org") or "").strip()
    if len(cc) == 2 and cc.isalpha():
        return {"cc": cc, "city": "", "isp": isp, "source": "mmdb"}
    return {}


def normalize_history_entry(entry) -> dict:
    """Приводит старые (float timestamp) и новые (dict) записи history к единой схеме."""
    if isinstance(entry, dict):
        ts = float(entry.get("ts") or 0.0)
        runs_ok = int(entry.get("runs_ok", 1 if ts else 0))
        runs_total = int(entry.get("runs_total", 1 if ts else 0))
        return {
            "ts": ts,
            "cc": str(entry.get("cc") or "??").upper(),
            "city": str(entry.get("city") or ""),
            "isp": str(entry.get("isp") or ""),
            "ip": str(entry.get("ip") or ""),
            "speed": float(entry.get("speed") or 0.0),
            "delay": int(entry.get("delay") or 0),
            "gemini": str(entry.get("gemini") or ""),
            "runs_ok": runs_ok,
            "runs_total": runs_total,
            "consecutive_fails": int(entry.get("consecutive_fails") or 0),
            "score": float(entry.get("score") or 0.0),
        }
    try:
        ts = float(entry or 0.0)
    except (TypeError, ValueError):
        ts = 0.0
    return {
        "ts": ts, "cc": "??", "city": "", "isp": "", "ip": "",
        "speed": 0.0, "delay": 0, "gemini": "",
        "runs_ok": 1 if ts else 0, "runs_total": 1 if ts else 0,
        "consecutive_fails": 0, "score": 0.0,
    }


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS links (
    url TEXT PRIMARY KEY,
    proto TEXT NOT NULL,
    host TEXT,
    port INTEGER,
    net24 TEXT,
    source TEXT,
    tier1 INTEGER DEFAULT 0,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_links_source ON links(source);
CREATE INDEX IF NOT EXISTS idx_links_net24 ON links(net24);

CREATE TABLE IF NOT EXISTS tested (
    scope TEXT NOT NULL,
    url TEXT NOT NULL,
    ts REAL NOT NULL,
    ok INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(scope, url)
);
CREATE INDEX IF NOT EXISTS idx_tested_ts ON tested(scope, ts);

CREATE TABLE IF NOT EXISTS history (
    scope TEXT NOT NULL,
    url TEXT NOT NULL,
    ts REAL NOT NULL,
    cc TEXT DEFAULT '??',
    city TEXT DEFAULT '',
    isp TEXT DEFAULT '',
    ip TEXT DEFAULT '',
    speed REAL DEFAULT 0.0,
    delay INTEGER DEFAULT 0,
    gemini TEXT DEFAULT '',
    runs_ok INTEGER DEFAULT 1,
    runs_total INTEGER DEFAULT 1,
    consecutive_fails INTEGER DEFAULT 0,
    score REAL DEFAULT 0.0,
    source TEXT DEFAULT '',
    PRIMARY KEY(scope, url)
);
CREATE INDEX IF NOT EXISTS idx_history_ts ON history(scope, ts);

CREATE TABLE IF NOT EXISTS source_roi (
    source TEXT NOT NULL,
    scope TEXT NOT NULL,
    tested INTEGER DEFAULT 0,
    alive INTEGER DEFAULT 0,
    verified INTEGER DEFAULT 0,
    updated REAL NOT NULL,
    PRIMARY KEY(source, scope)
);

CREATE TABLE IF NOT EXISTS source_roi_recent (
    source TEXT NOT NULL,
    scope TEXT NOT NULL,
    tested REAL DEFAULT 0,
    alive REAL DEFAULT 0,
    verified REAL DEFAULT 0,
    updated REAL NOT NULL,
    PRIMARY KEY(source, scope)
);

CREATE TABLE IF NOT EXISTS ip_geo (
    ip TEXT PRIMARY KEY,
    cc TEXT NOT NULL,
    city TEXT DEFAULT '',
    isp TEXT DEFAULT '',
    ts REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS kv (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL,
    updated REAL NOT NULL
);
"""


class CollectorDB:
    """Потокобезопасный SQLite WAL-интерфейс для состояния сборщика."""

    def __init__(self, db_path: str = None):
        self.db_path = db_path or os.path.join(paths.CACHE, "collector.db")
        os.makedirs(os.path.dirname(self.db_path) or ".", exist_ok=True)
        self._local = threading.local()
        with self.conn() as c:
            c.executescript(SCHEMA_SQL)

    def _get_conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.db_path, timeout=30.0, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA temp_store=MEMORY;")
            self._local.conn = conn
        return conn

    def conn(self) -> sqlite3.Connection:
        return self._get_conn()

    def close(self):
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
            self._local.conn = None

    def get_kv(self, key: str, default=None):
        row = self.conn().execute("SELECT v FROM kv WHERE k=?", (key,)).fetchone()
        if not row:
            return default
        try:
            return json.loads(row["v"])
        except Exception:
            return row["v"]

    def set_kv(self, key: str, val):
        now = time.time()
        with self.conn() as c:
            c.execute(
                "INSERT INTO kv(k, v, updated) VALUES(?,?,?) "
                "ON CONFLICT(k) DO UPDATE SET v=excluded.v, updated=excluded.updated",
                (key, json.dumps(val, ensure_ascii=False), now),
            )

    def is_dead_source(self, source_key: str, ttl: int = DEAD_SOURCE_TTL) -> bool:
        data = self.get_kv(f"dead_src:{source_key}")
        if isinstance(data, dict):
            return (time.time() - float(data.get("ts", 0))) < ttl and int(data.get("fails", 0)) >= 2
        return False

    def mark_source_status(self, source_key: str, ok: bool, err: str = ""):
        k = f"dead_src:{source_key}"
        if ok:
            with self.conn() as c:
                c.execute("DELETE FROM kv WHERE k=?", (k,))
            return
        prev = self.get_kv(k) or {"fails": 0}
        fails = int(prev.get("fails", 0)) + 1
        self.set_kv(k, {"ts": int(time.time()), "fails": fails, "err": str(err)[:120]})

    def upsert_links(self, rows: list):
        """rows: [(url, proto, host, port, net24, source, tier1)]"""
        if not rows:
            return
        now = time.time()
        with self.conn() as c:
            c.executemany(
                "INSERT INTO links(url, proto, host, port, net24, source, tier1, first_seen, last_seen) "
                "VALUES(?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(url) DO UPDATE SET "
                "source=COALESCE(NULLIF(links.source,''), excluded.source), "
                "tier1=MAX(links.tier1, excluded.tier1), "
                "last_seen=excluded.last_seen",
                [(u, pr, h, pt, n24, src, int(bool(t1)), now, now) for u, pr, h, pt, n24, src, t1 in rows],
            )

    def source_of(self, url: str) -> str:
        base = url.split("#", 1)[0]
        row = self.conn().execute("SELECT source FROM links WHERE url IN (?, ?) LIMIT 1", (url, base)).fetchone()
        return row["source"] if row and row["source"] else ""

    def record_source_outcomes(self, source_map: dict, tested_urls, alive_urls=(), verified_urls=(), scope: str = "home"):
        if not tested_urls:
            return
        alive_set = set(alive_urls)
        ver_set = set(verified_urls)
        agg = {}
        now = time.time()
        for u in tested_urls:
            base = u.split("#", 1)[0]
            src = source_map.get(u) or source_map.get(base) or self.source_of(u)
            if not src:
                continue
            d = agg.setdefault(src, [0, 0, 0])
            d[0] += 1
            if u in alive_set or base in alive_set:
                d[1] += 1
            if u in ver_set or base in ver_set:
                d[2] += 1
        if not agg:
            return
        with self.conn() as c:
            _recent = True
            _half = 24.0
            if cpolicy is not None:
                _recent = cpolicy.env_bool("SOURCE_RECENT", "sources.recent", True)
                _half = cpolicy.env_float("SOURCE_RECENT_HALF_LIFE_H", "sources.half_life_h", 24.0)
            for src, (t, a, v) in agg.items():
                c.execute(
                    "INSERT INTO source_roi(source, scope, tested, alive, verified, updated) VALUES(?,?,?,?,?,?) "
                    "ON CONFLICT(source, scope) DO UPDATE SET "
                    "tested=source_roi.tested+excluded.tested, "
                    "alive=source_roi.alive+excluded.alive, "
                    "verified=source_roi.verified+excluded.verified, "
                    "updated=excluded.updated",
                    (src, scope, t, a, v, now),
                )
                if _recent:
                    old = c.execute(
                        "SELECT tested, alive, verified, updated FROM source_roi_recent "
                        "WHERE source=? AND scope=?", (src, scope)
                    ).fetchone()
                    if old:
                        dt = max(0.0, now - float(old["updated"] or now))
                        decay = (0.5 ** (dt / (_half * 3600.0))) if _half > 0 else 1.0
                        rt = float(old["tested"] or 0) * decay + t
                        ra = float(old["alive"] or 0) * decay + a
                        rv = float(old["verified"] or 0) * decay + v
                    else:
                        rt, ra, rv = float(t), float(a), float(v)
                    c.execute(
                        "INSERT INTO source_roi_recent(source, scope, tested, alive, verified, updated) "
                        "VALUES(?,?,?,?,?,?) ON CONFLICT(source, scope) DO UPDATE SET "
                        "tested=excluded.tested, alive=excluded.alive, "
                        "verified=excluded.verified, updated=excluded.updated",
                        (src, scope, round(rt, 4), round(ra, 4), round(rv, 4), now),
                    )

    def get_ucb_source_weights(self, scope: str = "home", known_sources=()) -> dict:
        """UCB1 приоритеты по источникам без завышения 0/1-фидов и с отсечкой мегасвалок."""
        rows = self.conn().execute(
            "SELECT source, tested, alive, verified FROM source_roi WHERE scope=?", (scope,)
        ).fetchall()
        stats = {r["source"]: (int(r["tested"]), int(r["alive"]), int(r["verified"])) for r in rows}
        recent = {}
        _use_recent = True
        if cpolicy is not None:
            try:
                _use_recent = cpolicy.env_bool("SOURCE_RECENT", "sources.recent", True)
            except Exception:
                _use_recent = True
        if _use_recent:
            try:
                for r in self.conn().execute(
                        "SELECT source, tested, alive, verified FROM source_roi_recent WHERE scope=?", (scope,)
                ).fetchall():
                    recent[r["source"]] = (float(r["tested"] or 0), float(r["alive"] or 0), float(r["verified"] or 0))
            except Exception:
                recent = {}
        # Если включено recency-взвешивание, оценка идёт по свежему окну, а bloater — по всей истории.
        total_t = max(sum((recent.get(s, stats.get(s, (0, 0, 0)))[0] for s in set(stats) | set(recent)), 1), 1)
        out = {}
        for src in set(stats) | set(known_sources):
            t_cum, a_cum, v_cum = stats.get(src, (0, 0, 0))
            t, a, v = recent.get(src, stats.get(src, (0, 0, 0)))
            eff_ok = v * 2.0 + a
            mean = (eff_ok + 0.5) / (t + 20.0)
            bonus = 0.08 * math.sqrt(math.log(total_t + 2.0) / (t + 10.0))
            bloater = ((t_cum >= 150 and v_cum == 0 and a_cum <= 1)
                       or (t_cum >= 500 and (v_cum * 2.0 + a_cum * 0.5) / t_cum < 0.01))
            out[src] = {
                "tested": round(t, 2), "alive": round(a, 2), "verified": round(v, 2),
                "tested_total": t_cum,
                "score": round(0.01 if bloater else (mean + bonus), 4),
                "bloater": bloater,
            }
        return out

    def mark_tested(self, scope: str, urls, ok_urls=()):
        if not urls:
            return
        now = time.time()
        ok_set = set(ok_urls)
        with self.conn() as c:
            c.executemany(
                "INSERT INTO tested(scope, url, ts, ok) VALUES(?,?,?,?) "
                "ON CONFLICT(scope, url) DO UPDATE SET ts=excluded.ts, ok=excluded.ok",
                [(scope, u, now, 1 if u in ok_set else 0) for u in urls],
            )

    def recent_tested(self, scope: str, ttl_sec: int = 7 * 86400) -> set:
        cut = time.time() - ttl_sec
        rows = self.conn().execute("SELECT url FROM tested WHERE scope=? AND ts>=?", (scope, cut)).fetchall()
        return {r["url"] for r in rows}

    def sync_history(self, scope: str, hist_dict: dict):
        if not isinstance(hist_dict, dict):
            return
        with self.conn() as c:
            c.execute("DELETE FROM history WHERE scope=?", (scope,))
            rows = []
            for url, raw in hist_dict.items():
                n = normalize_history_entry(raw)
                rows.append((
                    scope, url, n["ts"], n["cc"], n["city"], n["isp"], n["ip"],
                    n["speed"], n["delay"], n["gemini"], n["runs_ok"], n["runs_total"],
                    n["consecutive_fails"], n["score"], self.source_of(url),
                ))
            if rows:
                c.executemany(
                    "INSERT INTO history(scope,url,ts,cc,city,isp,ip,speed,delay,gemini,"
                    "runs_ok,runs_total,consecutive_fails,score,source) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    rows,
                )

    def import_json_if_empty(self, cache_dir: str = None):
        cache_dir = cache_dir or paths.CACHE
        cnt = self.conn().execute("SELECT COUNT(*) FROM links").fetchone()[0]
        if cnt == 0:
            ls_p = os.path.join(cache_dir, "link_sources.json")
            al_p = os.path.join(cache_dir, "all_links.json")
            t1_p = os.path.join(cache_dir, "tier1_links.json")
            try:
                ls = json.load(open(ls_p, encoding="utf-8")) if os.path.exists(ls_p) else {}
                al = json.load(open(al_p, encoding="utf-8")) if os.path.exists(al_p) else []
                t1 = set(json.load(open(t1_p, encoding="utf-8"))) if os.path.exists(t1_p) else set()
                rows = []
                for u in al:
                    proto = u.split("://", 1)[0] if "://" in u else ""
                    src = ls.get(u, "")
                    if isinstance(src, list):
                        src = src[0] if src else ""
                    rows.append((u, proto, "", 0, "", src, u in t1))
                if rows:
                    self.upsert_links(rows)
            except Exception:
                pass
        if self.conn().execute("SELECT COUNT(*) FROM history").fetchone()[0] == 0:
            for scope, fn in (("home", "history.json"), ("yota", "mobile_history.json")):
                hp = os.path.join(cache_dir, fn)
                if os.path.exists(hp):
                    try:
                        hd = json.load(open(hp, encoding="utf-8"))
                        if isinstance(hd, dict):
                            self.sync_history(scope, hd)
                    except Exception:
                        pass

    def compact(self, history_days: int = 30, tested_days: int = 7, links_days: int = 7):
        now = time.time()
        with self.conn() as c:
            r1 = c.execute("DELETE FROM history WHERE ts < ?", (now - history_days * 86400,)).rowcount
            r2 = c.execute("DELETE FROM tested WHERE ts < ?", (now - tested_days * 86400,)).rowcount
            r3 = c.execute("DELETE FROM links WHERE last_seen < ?", (now - links_days * 86400,)).rowcount
            c.execute("PRAGMA optimize;")
        if (r1 + r2 + r3) > 0:
            # Удалённые строки не возвращают место файлу без VACUUM; temp_store=FILE,
            # чтобы не раздувать RSS при обслуживании большого collector.db.
            try:
                c = self.conn()
                c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                c.execute("PRAGMA temp_store=FILE")
                c.execute("VACUUM")
                c.execute("PRAGMA temp_store=MEMORY")
            except Exception:
                pass
        return {"history": r1, "tested": r2, "links": r3}


def _fam_proto(link: str) -> str:
    p = link.split("://", 1)[0].lower()
    return "hy2" if p in ("hy2", "hysteria2", "hysteria") else p


def compute_yota_budgets(runs_dir: str = None, total_budget: int = None, policy: dict = None) -> dict:
    """Адаптивные квоты для Yota (Pi) по конверсии последних прогонов `runs/*/run.json`.

    В отличие от захардкоженного `vless=250` (7.9% живых), защищает высококонверсионные
    `anytls` (83%), `tuic` (100%), `ss` (37%), `hy2` non-443 (32%) и ограничивает
    малоэффективный `vless+reality` бюджетно. Любой `PI_N_*` env имеет абсолютный приоритет.
    Пороги/полы/потолки берутся из профиля `collector_policy` (balanced/explore/strict).
    """
    runs_dir = runs_dir or os.path.join(paths.CACHE, "runs")
    pol = policy
    if pol is None and cpolicy is not None:
        try:
            pol = cpolicy.active()
        except Exception:
            pol = None
    bcfg = (cpolicy.get(pol, "budgets", {}) if cpolicy is not None and pol else {}) or {}
    if total_budget is None:
        total_budget = 360
        try:
            if cpolicy is not None:
                total_budget = cpolicy.env_int("PI_BUDGET_TOTAL", "budgets.total", 360, policy=pol)
            elif os.environ.get("PI_BUDGET_TOTAL"):
                total_budget = int(os.environ["PI_BUDGET_TOTAL"])
        except Exception:
            total_budget = 360

    defaults = dict(bcfg.get("defaults") or {"anytls": 50, "tuic": 30, "ss": 95, "hy2": 50, "vless": 110, "trojan": 25})
    floors = dict(bcfg.get("floors") or {"anytls": 25, "tuic": 5, "ss": 10, "hy2": 10, "vless": 45, "trojan": 25})
    caps = dict(bcfg.get("caps") or {"anytls": 100, "tuic": 40, "ss": 110, "hy2": 50, "vless": 180, "trojan": 100})
    bonuses = dict(bcfg.get("bonuses") or {"anytls": 1.25, "trojan": 1.25})
    history_runs = int(bcfg.get("history_runs", 12))
    min_samples = int(bcfg.get("min_samples", 50))
    dead_min_checks = int(bcfg.get("dead_min_checks", 15))

    checked, alive = {k: 0 for k in defaults}, {k: 0 for k in defaults}
    files = sorted(glob.glob(os.path.join(runs_dir, "*", "run.json")))[-max(1, history_runs):]
    for fp in files:
        try:
            data = json.load(open(fp, encoding="utf-8"))
        except Exception:
            continue
        for row in data.get("out") or []:
            f = _fam_proto(row.get("link") or "")
            if f in checked:
                checked[f] += 1
                if row.get("delay"):
                    alive[f] += 1

    # Байесовский расчёт отдачи с низкими полами для мёртвых протоколов и высокими потолками для лидеров
    total_chk = sum(checked.values())
    budgets = dict(defaults)
    if total_chk >= min_samples:
        weights = {}
        for f in defaults:
            c, a = checked[f], alive[f]
            if c >= dead_min_checks and a == 0:
                weights[f] = 0.0
                continue
            rate = (a + 0.5) / (c + 6.0)
            bonus = float(bonuses.get(f, 1.0))
            weights[f] = rate * bonus
        wsum = sum(weights.values()) or 1.0
        for f in defaults:
            if weights[f] <= 0.0:
                budgets[f] = floors[f]
            else:
                raw = int(round(total_budget * (weights[f] / wsum)))
                budgets[f] = max(floors[f], min(caps[f], raw))

    env_map = {"hy2": "PI_N_HY2", "vless": "PI_N_VLESS", "ss": "PI_N_SS",
               "anytls": "PI_N_ANYTLS", "tuic": "PI_N_TUIC", "trojan": "PI_N_TROJAN"}
    for f, ek in env_map.items():
        if os.environ.get(ek):
            try:
                budgets[f] = int(os.environ[ek])
            except ValueError:
                pass
    return budgets


async def _async_probe_batch(items, check_tls: bool, tcp_timeout: float, tls_timeout: float, concurrency: int):
    sem = asyncio.Semaphore(concurrency)
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE

    async def probe_one(item):
        link, host, port, needs_tls, sni = item
        if not host or not port:
            return None
        async with sem:
            writer = None
            try:
                if check_tls and needs_tls:
                    coro = asyncio.open_connection(host, int(port), ssl=ssl_ctx, server_hostname=sni or host)
                    _, writer = await asyncio.wait_for(coro, timeout=tls_timeout)
                else:
                    coro = asyncio.open_connection(host, int(port))
                    _, writer = await asyncio.wait_for(coro, timeout=tcp_timeout)
                return link
            except Exception:
                return None
            finally:
                if writer is not None:
                    try:
                        writer.close()
                        await asyncio.wait_for(writer.wait_closed(), timeout=0.3)
                    except Exception:
                        pass

    results = await asyncio.gather(*(probe_one(it) for it in items), return_exceptions=False)
    return [r for r in results if r is not None]


def async_tcp_tls_prefilter(links, host_of_fn, sni_of_fn=None, check_tls: bool = False,
                            tcp_timeout: float = 1.2, tls_timeout: float = 1.6,
                            concurrency: int = 256):
    """Быстрый asyncio предфильтр TCP + опционального TLS handshake на тысячи нод.

    Пропускает QUIC-протоколы без TCP-проверки. Закрывает все транспорты без утечки FD.
    """
    if not links:
        return []
    passthrough = []
    items = []
    # Резолвим домены пачкой через fast_dns и подключаемся уже к IP.
    # Иначе asyncio.open_connection(host) на каждый домен дергает системный
    # getaddrinfo в default executor (8 потоков на N100) и тысячи фейковых
    # доменов растягивают предфильтр на минуты.
    domains = set()
    for l in links:
        if l.startswith(QUIC_SCHEMES):
            continue
        hp = host_of_fn(l)
        if hp and hp[0] and not fast_dns.re_is_ip(str(hp[0])) and ":" not in str(hp[0]):
            domains.add(str(hp[0]))
    ipmap = {}
    if fast_dns is not None and domains:
        ipmap = fast_dns.resolve_many(domains)
    skipped_dns = 0
    for l in links:
        if l.startswith(QUIC_SCHEMES):
            passthrough.append(l)
            continue
        hp = host_of_fn(l)
        if not hp or not hp[0] or not hp[1]:
            continue
        low = l.lower()
        needs_tls = False
        sni = hp[0]
        if check_tls and l.startswith(("trojan://", "anytls://", "vless://")):
            if l.startswith("vless://") and ("security=reality" in low or "pbk=" in low or "security=tls" not in low):
                needs_tls = False
            else:
                needs_tls = True
                if sni_of_fn:
                    sni = sni_of_fn(l) or hp[0]
        connect_host = str(hp[0])
        if fast_dns is not None and not fast_dns.re_is_ip(connect_host) and ":" not in connect_host:
            ip = ipmap.get(connect_host)
            if ip == "":
                # подтверждённый NXDOMAIN — точно не жилец
                skipped_dns += 1
                continue
            if isinstance(ip, str) and ip:
                connect_host = ip
            # None (таймаут/ошибка DNS) оставляем как hostname: пусть пробует
            # системный resolver, чтобы не терять живые домены на медленном DNS.
        items.append((l, connect_host, int(hp[1]), needs_tls, sni))
    if skipped_dns:
        print(f"предфильтр: NXDOMAIN пропущено до TCP: {skipped_dns}", flush=True)

    if not items:
        return passthrough

    loop = asyncio.new_event_loop()
    try:
        kept = loop.run_until_complete(_async_probe_batch(items, check_tls, tcp_timeout, tls_timeout, concurrency))
    finally:
        loop.close()
    kept_set = set(kept)
    ordered = []
    for l in links:
        if l.startswith(QUIC_SCHEMES) or l in kept_set:
            ordered.append(l)
    return ordered
