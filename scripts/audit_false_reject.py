#!/usr/bin/env python3
"""audit_false_reject.py — проверка ложных отбраковок на этапах пайплайна.

Берёт известные живые ноды (подписки, alive.json, verified.json, mobile_history)
и прогоняет их через чистые фильтры: parse/sanitize, trap/useless, dedupe,
diverse_cap, gstatic/Gemini/YouTube/speed gates. С --network дополнительно
проверяет домашний DNS/TCP/TLS-предфильтр (он зависит от сети, не от движка).
"""
import argparse
import collections
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import paths  # noqa: E402
import scan_any as sa  # noqa: E402
import find_free_vpn as ffv  # noqa: E402
import collector_policy as cp  # noqa: E402
import cache_db as cdb  # noqa: E402
import mobile_push as mp  # noqa: E402
try:
    import sb_verify as sbv
except Exception:
    sbv = None


def read_links(path):
    if not os.path.exists(path):
        return []
    return [x.strip() for x in open(path, encoding="utf-8", errors="ignore") if x.strip()]


def load_sets():
    C = paths.CACHE
    sets = {
        "sub_home": read_links(os.path.join(paths.OUT, "sub", "nodes.txt")),
        "sub_yota": read_links(os.path.join(paths.OUT, "sub-yota", "nodes-yota.txt")),
    }
    af = os.path.join(C, "alive.json")
    if os.path.exists(af):
        try:
            sets["alive"] = list(json.load(open(af, encoding="utf-8")).keys())
        except Exception:
            pass
    vf = os.path.join(C, "verified.json")
    if os.path.exists(vf):
        try:
            sets["verified"] = [r["link"] for r in json.load(open(vf, encoding="utf-8"))
                                if isinstance(r, dict) and r.get("link")]
        except Exception:
            pass
    mf = os.path.join(C, "mobile_history.json")
    if os.path.exists(mf):
        try:
            sets["mobile_history"] = list(json.load(open(mf, encoding="utf-8")).keys())
        except Exception:
            pass
    return {k: v for k, v in sets.items() if v}


def gate_rows(name):
    C = paths.CACHE
    if name == "verified" and os.path.exists(os.path.join(C, "verified.json")):
        rows = []
        for r in json.load(open(os.path.join(C, "verified.json"), encoding="utf-8")):
            if not isinstance(r, dict) or not r.get("link"):
                continue
            r = dict(r)
            if "speed" not in r:
                r["speed"] = r.get("speed_MBps")
            if "speed_measured" not in r and r.get("speed_MBps") is not None:
                r["speed_measured"] = True
            rows.append(r)
        return rows
    if name == "mobile_history" and os.path.exists(os.path.join(C, "mobile_history.json")):
        mh = json.load(open(os.path.join(C, "mobile_history.json"), encoding="utf-8"))
        return [dict(v, link=k) for k, v in mh.items() if isinstance(v, dict)]
    return []


def audit_set(name, links, network=False):
    res = {"total": len(links), "errors": 0, "reject": collections.Counter(),
           "samples": {}, "dedupe": {}, "gates": {}}
    def note(stage, l, reason=""):
        res["reject"][stage] += 1
        res["samples"].setdefault(stage, [])
        if len(res["samples"][stage]) < 3:
            res["samples"][stage].append(l[:110])
    for l in links:
        try:
            p = ffv.link_to_proxy(sa._norm_link_scheme(l), "x")
            if not p:
                note("parse", l); continue
            if sa.sanitize_proxy(dict(p)) is None:
                note("sanitize", l); continue
            if sa.is_useless_candidate(l, for_singbox=True):
                note("useless_candidate", l); continue
            if sbv is not None:
                try:
                    obs = sbv.build_probe_nodes([l], prefix="x", enable_fragment=False,
                                                filter_fn=sa._sb_supported, dedupe=False)
                    if not obs:
                        note("singbox_supported", l)
                except Exception:
                    res["errors"] += 1; note("singbox_build_error", l)
        except Exception as e:
            res["errors"] += 1; note("exception:" + type(e).__name__, l)
    try:
        out = sa.dedupe_connections(links, drop_unparseable=True)
        res["dedupe"] = {"in": len(links), "out": len(out),
                         "merged": max(0, len(links) - len(out))}
    except Exception as e:
        res["errors"] += 1; res["dedupe"] = {"error": str(e)[:120]}
    try:
        dc = sa.diverse_cap(links, per_addr=2, per_net=6)
        res["reject"]["diverse_cap_quota"] = max(0, len(links) - len(dc))
        if len(dc) < len(links):
            res["samples"]["diverse_cap_quota"] = [x[:110] for x in links if x not in set(dc)][:3]
    except Exception as e:
        res["errors"] += 1
    rows = gate_rows(name)
    if rows:
        g = collections.Counter()
        for r in rows:
            if not cp.google_gate_ok(r):
                g["google_gate"] += 1
                res["samples"].setdefault("google_gate", [])
                if len(res["samples"]["google_gate"]) < 3:
                    res["samples"]["google_gate"].append(
                        f"stage={r.get('stage')} gem={r.get('gemini')} yt_media={r.get('yt_media_ok')} "
                        + str(r.get("link", ""))[:80])
            if not cp.youtube_gate_ok(r, 5000, 0.15):
                g["youtube_gate"] += 1
            if not cp.speed_gate_ok(r, 0.15):
                g["speed_gate"] += 1
        res["gates"] = dict(g)
    if network:
        hosts = {}
        for l in links:
            hp = sa._host_of(l)
            if hp and hp[0] and ":" not in hp[0] and not sa._canon_host(hp[0]).replace(".", "").isdigit():
                hosts[sa._canon_host(hp[0])] = hp[0]
        try:
            m = sa.fast_dns.resolve_many(sorted(hosts), cache=True) if sa.fast_dns else {}
            unresolved = [h for h in hosts if not (m.get(h) or "").strip()]
            res["dns_unresolved"] = len(unresolved)
            if unresolved:
                res["samples"]["dns_unresolved"] = unresolved[:3]
        except Exception:
            res["errors"] += 1
        def sni_of(l):
            p = ffv.link_to_proxy(sa._norm_link_scheme(l), "x") or {}
            return p.get("servername") or p.get("sni") or ""
        try:
            t0 = time.time()
            kept = cdb.async_tcp_tls_prefilter(links, lambda l: sa._host_of(l), sni_of_fn=sni_of,
                                               check_tls=False, tcp_timeout=2.1, concurrency=64)
            res["home_tcp_lost"] = len(links) - len(kept)
            res["home_tcp_sec"] = round(time.time() - t0, 1)
            if len(kept) < len(links):
                res["samples"]["home_tcp_network"] = [x[:110] for x in links if x not in set(kept)][:3]
        except Exception as e:
            res["errors"] += 1; res["home_tcp_error"] = str(e)[:100]
        try:
            t0 = time.time()
            kept = cdb.async_tcp_tls_prefilter(links, lambda l: sa._host_of(l), sni_of_fn=sni_of,
                                               check_tls=True, tcp_timeout=2.1, tls_timeout=2.8, concurrency=64)
            res["home_tls_lost"] = len(links) - len(kept)
            res["home_tls_sec"] = round(time.time() - t0, 1)
        except Exception as e:
            res["errors"] += 1; res["home_tls_error"] = str(e)[:100]
        # теперь N100-предфильтр выключен по умолчанию — проверяем, что не режет
        try:
            kept = mp.prefilter_live_n100(links)
            res["n100_prefilter_lost"] = len(links) - len(kept)
        except Exception as e:
            res["errors"] += 1; res["n100_error"] = str(e)[:100]
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--network", action="store_true", help="проверить DNS/TCP/TLS с N100")
    ap.add_argument("--links", help="доп. файл со ссылками")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    sets = load_sets()
    if args.links:
        sets["custom"] = read_links(args.links)
    report = {}
    for name, links in sets.items():
        try:
            r = audit_set(name, links, network=args.network)
        except Exception as e:
            r = {"errors": 1, "exception": f"{type(e).__name__}: {e}"}
        report[name] = r
        if not args.json:
            print(f"\n=== {name}: {len(links)}")
            print("  reject:", dict(r.get("reject", {})), "errors:", r.get("errors", 0))
            if r.get("dedupe"):
                print("  dedupe:", r["dedupe"])
            if r.get("gates"):
                print("  gates dropped:", r["gates"])
            for k, v in (r.get("samples") or {}).items():
                print(f"  {k}: {v[0] if v else ''}")
            for k in ("dns_unresolved", "home_tcp_lost", "home_tls_lost",
                      "n100_prefilter_lost", "home_tcp_sec", "home_tls_sec"):
                if k in r:
                    print(f"  {k}: {r[k]}")
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=1))
    return 0 if all(r.get("errors", 0) == 0 for r in report.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
