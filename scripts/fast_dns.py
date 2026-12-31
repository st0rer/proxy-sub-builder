"""Быстрый пакетный DNS для дедупа соединений и DNS-предфильтра.

Системный getaddrinfo на десятках тысяч доменов с медленным/битым resolver'ом
может висеть десятки минут (наблюдали 18 тысяч хостов > 15 минут в collect).
Здесь: один UDP-запрос на хост, asyncio + uvloop, строгий таймаут, высокий
параллелизм и дисковый кэш с TTL для положительных/отрицательных ответов.

resolve_many(hosts) -> {host: ip | "" | None}
  ip   — успешно разрешённый IPv4
  ""   — подтверждённый NXDOMAIN/пустой ответ (точно мёртвый домен)
  None — временная ошибка/таймаут/нет DNS (не считать домен мёртвым)
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import time

try:
    import collector_policy as _cp
except Exception:
    _cp = None

try:
    import uvloop as _uvloop
except Exception:
    _uvloop = None

try:
    import dns.flags
    import dns.message
    import dns.rdatatype
    import dns.rcode
except Exception:
    dns = None


def _cfg_float(env: str, path: str, default: float) -> float:
    if _cp is not None:
        try:
            return _cp.env_float(env, path, default)
        except Exception:
            pass
    try:
        return float(os.environ.get(env, default))
    except Exception:
        return default


def _cfg_int(env: str, path: str, default: int) -> int:
    if _cp is not None:
        try:
            return _cp.env_int(env, path, default)
        except Exception:
            pass
    try:
        return int(os.environ.get(env, default))
    except Exception:
        return default


def _cache_path() -> str:
    p = os.environ.get("FAST_DNS_CACHE")
    if p:
        return p
    try:
        import paths
        return os.path.join(paths.CACHE, "dns_ip_cache.json")
    except Exception:
        return os.path.expanduser("~/.cache/vpn-search/dns_ip_cache.json")


def _parse_nameservers() -> list[str]:
    override = os.environ.get("FAST_DNS_SERVERS", "").strip()
    if override:
        return [x.strip() for x in override.replace(";", ",").split(",") if x.strip()]
    out = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if line.startswith("nameserver"):
                    parts = line.split()
                    if len(parts) >= 2:
                        out.append(parts[1])
    except Exception:
        pass
    # IPv4-only UDP-клиент; IPv6 nameserver пропускаем.
    return [x for x in out if ":" not in x] or ["127.0.0.53"]


def _load_cache(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            obj = json.load(f)
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _save_cache(path: str, cache: dict) -> None:
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        # Не даём файлу расти бесконечно: держим 120k свежих записей.
        if len(cache) > 120000:
            items = sorted(cache.items(), key=lambda kv: float((kv[1] or {}).get("ts", 0)), reverse=True)
            cache = dict(items[:120000])
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cache, f, separators=(",", ":"))
        os.replace(tmp, path)
    except Exception:
        pass


async def _query_one(host: str, servers: list[str], timeout: float, sem: asyncio.Semaphore):
    async with sem:
        if dns is None:
            return None
        loop = asyncio.get_running_loop()

        async def _ask(name, depth=0):
            qq = dns.message.make_query(name, dns.rdatatype.A, use_edns=False)
            ww = qq.to_wire()
            for ns in servers:
                sock = None
                try:
                    import socket
                    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    sock.setblocking(False)
                    await loop.sock_sendto(sock, ww, (ns, 53))
                    data, _ = await asyncio.wait_for(loop.sock_recvfrom(sock, 4096), timeout=timeout)
                except Exception:
                    if sock is not None:
                        try:
                            sock.close()
                        except Exception:
                            pass
                    sock = None
                    continue
                finally:
                    if sock is not None:
                        try:
                            sock.close()
                        except Exception:
                            pass
                try:
                    resp = dns.message.from_wire(data)
                except Exception:
                    continue
                if resp.id != qq.id:
                    continue
                if resp.rcode() == dns.rcode.NXDOMAIN:
                    return ""
                if resp.rcode() != dns.rcode.NOERROR:
                    continue
                ips = []
                cnames = []
                for rrset in resp.answer:
                    if rrset.rdtype == dns.rdatatype.A:
                        for rr in rrset:
                            ips.append(rr.address)
                    elif rrset.rdtype == dns.rdatatype.CNAME:
                        for rr in rrset:
                            cnames.append(rr.target.to_text())
                if ips:
                    try:
                        # Стабильный первый IPv4.
                        return sorted(set(ips))[0]
                    except Exception:
                        return ips[0]
                if cnames and depth < 2:
                    r = await _ask(cnames[-1].rstrip("."), depth + 1)
                    if r is not None:
                        return r
                # NOERROR без A — не считаем домен точно мёртвым (может быть AAAA-only).
                return None
            return None

        return await _ask(host)


async def _resolve_gather(hosts: list[str], servers: list[str], timeout: float, concurrency: int) -> dict:
    sem = asyncio.Semaphore(max(1, concurrency))

    async def one(h):
        try:
            return h, await _query_one(h, servers, timeout, sem)
        except Exception:
            return h, None

    res = await asyncio.gather(*[one(h) for h in hosts])
    return dict(res)


def resolve_many(hosts, timeout: float | None = None, concurrency: int | None = None,
                 cache: bool = True, write_cache: bool = True) -> dict:
    """Разрешить hosts; см. формат ответа в docstring модуля."""
    hosts = [str(h) for h in hosts if h]
    if not hosts:
        return {}
    timeout = timeout if timeout is not None else _cfg_float("FAST_DNS_TIMEOUT", "dns.timeout_s", 0.5)
    concurrency = concurrency if concurrency is not None else _cfg_int("FAST_DNS_CONCURRENCY", "dns.concurrency", 128)
    pos_ttl = _cfg_float("FAST_DNS_CACHE_TTL_H", "dns.cache_ttl_h", 6.0) * 3600.0
    neg_ttl = _cfg_float("FAST_DNS_NEG_TTL_H", "dns.negative_ttl_h", 1.0) * 3600.0
    err_ttl = _cfg_float("FAST_DNS_ERR_TTL_MIN", "dns.error_ttl_min", 10.0) * 60.0
    now = time.time()
    cache_p = _cache_path()
    old = _load_cache(cache_p) if cache else {}
    out, todo = {}, []
    for h in hosts:
        if re_is_ip(h):
            out[h] = h
            continue
        if dns is None:
            out[h] = None
            continue
        key = h.lower().rstrip(".")
        ent = old.get(key) if cache else None
        if isinstance(ent, dict):
            status = ent.get("status")
            ts = float(ent.get("ts", 0))
            ttl = pos_ttl if status == "ok" else (neg_ttl if status == "nx" else err_ttl)
            if now - ts < ttl:
                if status == "ok":
                    out[h] = ent.get("ip") or ""
                elif status == "nx":
                    out[h] = ""
                else:
                    out[h] = None
                continue
        todo.append(h)
    if todo:
        # уникальные ключи; сохраняем исходные написания для out
        uniq = {}
        for h in todo:
            uniq.setdefault(h.lower().rstrip("."), h)
        names = list(uniq)
        servers = _parse_nameservers()
        try:
            loop = _uvloop.new_event_loop() if _uvloop is not None else asyncio.new_event_loop()
            try:
                asyncio.set_event_loop(loop)
                res = loop.run_until_complete(_resolve_gather(names, servers, timeout, concurrency))
            finally:
                loop.close()
                asyncio.set_event_loop(None)
        except Exception:
            res = {n: None for n in names}
        for low, orig in uniq.items():
            r = res.get(low)
            if isinstance(r, str) and r:
                out[orig] = r
                old[low] = {"status": "ok", "ip": r, "ts": now}
            elif r == "":
                out[orig] = ""
                old[low] = {"status": "nx", "ip": "", "ts": now}
            else:
                out[orig] = None
                old[low] = {"status": "err", "ip": "", "ts": now}
    if cache and write_cache and (todo or not os.path.exists(cache_p)):
        _save_cache(cache_p, old)
    return out


def re_is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except Exception:
        return False


def resolve_hosts(hosts) -> dict:
    """Для дедупа: host -> IPv4 или исходный host (если не разрешился/ошибка)."""
    hosts = [h for h in hosts if h]
    res = resolve_many(hosts)
    return {h: (res.get(h) or h) for h in hosts}
