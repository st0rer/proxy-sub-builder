#!/usr/bin/env python3
"""scale_bench.py — масштабный прогон дедупа/отсева и GC с проверкой ошибок и скорости.

Запуск:
  python3 scripts/scale_bench.py --n 120000 --gc-n 100000
"""
import argparse
import base64
import json
import os
import random
import resource
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import scan_any as sa  # noqa: E402
import find_free_vpn as ffv  # noqa: E402
import gc_engine as gc  # noqa: E402


def build_links(n):
    links = []
    rng = random.Random(42)
    for i in range(n):
        uid = f"{i:08x}-2222-3333-4444-{i:012x}"
        ip = f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}"
        name = f"N{i}"
        kind = i % 4
        if kind == 0:
            # VLESS WS: разные порядок query, регистр схемы/хоста, %2F, имя
            links.append(
                f"vless://{uid}@{ip}:443?security=tls&sni=S{i}.Example.com"
                f"&type=ws&path=/ws{i}&host=CDN.Example.com#{name}A"
            )
            links.append(
                f"VLESS://{uid.upper()}@{ip}:443?host=cdn.example.com&path=%2Fws{i}"
                f"&type=ws&sni=s{i}.example.com&security=tls#{name}B"
            )
        elif kind == 1:
            links.append(f"hy2://pass{i}@{ip}:8443?sni=h{i}.example.com#{name}A")
            links.append(f"hysteria2://pass{i}@{ip}:8443?sni=H{i}.EXAMPLE.COM#{name}B")
        elif kind == 2:
            a = base64.b64encode(f"aes-128-gcm:pass{i}".encode()).decode()
            legacy = base64.b64encode(f"aes-128-gcm:pass{i}@{ip}:8388".encode()).decode()
            links.append(f"ss://{a}@{ip}:8388#{name}A")
            links.append(f"ss://{legacy}#{name}B")
        else:
            body = {
                "v": "2", "ps": name + "A", "add": ip, "port": "443", "id": uid,
                "aid": "0", "net": "ws", "type": "none", "host": "cdn.example.com",
                "path": f"/v{i}", "tls": "tls", "sni": f"v{i}.example.com",
            }
            body2 = dict(body, ps=name + "B", port=443, aid=0, id=uid.upper())
            links.append("vmess://" + base64.b64encode(json.dumps(body).encode()).decode())
            links.append("vmess://" + base64.b64encode(json.dumps(body2).encode()).decode())
        # мусор и намеренно битые строки — не должен ронять отсев
        if i % 1000 == 0:
            links.extend([
                "vless://broken@:99999",
                "not-a-proxy",
                "<html>cloudflare</html>",
                "hy2://::::",
                "vmess://notbase64",
                "ss://badbase64",
            ])
    # немного точных дублей и мусора в хвосте
    links.extend(links[:min(500, len(links))])
    return links


def bench_dedupe(n):
    t0 = time.time()
    links = build_links(n)
    t_gen = time.time() - t0
    t0 = time.time()
    errors = 0
    try:
        out = sa.dedupe_connections(links, drop_unparseable=True)
    except Exception as e:
        errors += 1
        print("DEDUPE_EXCEPTION", type(e).__name__, str(e)[:160], flush=True)
        out = []
    t_dedupe = time.time() - t0
    # фильтрация ошибок: каждый оставшийся элемент должен парситься
    bad_out = 0
    for l in out[:5000]:
        try:
            if not ffv.link_to_proxy(sa._norm_link_scheme(l), "x"):
                bad_out += 1
        except Exception:
            bad_out += 1
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0
    print(f"dedupe input={len(links)} unique={len(out)} expected={n} "
          f"gen={t_gen:.1f}s time={t_dedupe:.1f}s bad_out={bad_out} errors={errors} "
          f"peak_rss={rss:.0f}MB", flush=True)
    return {"input": len(links), "unique": len(out), "expected": n,
            "time_s": round(t_dedupe, 1), "bad_out": bad_out, "errors": errors,
            "peak_rss_mb": round(rss, 0)}


def bench_gc(gc_n):
    tmp = tempfile.mkdtemp(prefix="scale-gc-")
    scr = os.path.join(tmp, "scratch")
    cache = os.path.join(tmp, "cache")
    res = os.path.join(tmp, "out")
    os.makedirs(scr); os.makedirs(cache); os.makedirs(res)
    now = time.time()
    try:
        old = now - 5 * 3600
        # старые/новые файлы scratch + защищённые geo
        for name, ts in (("scan_old.json", old), ("geoip.metadb", old), ("scan_new.json", now)):
            p = os.path.join(scr, name)
            open(p, "w").write("{}")
            os.utime(p, (ts, ts))
        old_tmp = os.path.join(scr, "tmp_old"); os.makedirs(old_tmp)
        open(os.path.join(old_tmp, "x"), "w").write("data")
        os.utime(old_tmp, (old, old))
        tdir = os.path.join(scr, "tmp_new"); os.makedirs(tdir)
        os.utime(tdir, (now, now))
        # clean файлы: 12 -> должно остаться KEEP_CLEAN=8
        for i in range(12):
            p = os.path.join(res, f"clean_{i:02d}.txt")
            open(p, "w").write("x\n")
            os.utime(p, (now - (12 - i) * 100, now - (12 - i) * 100))
        # history.json: 100k, половина старее 30 дней
        hist = {}
        for i in range(gc_n):
            hist[f"link-{i}"] = (now if i % 2 else now - 40 * 86400) - (i % 17)
        with open(os.path.join(cache, "history.json"), "w", encoding="utf-8") as f:
            json.dump(hist, f)
        with open(os.path.join(cache, "mobile_history.json"), "w", encoding="utf-8") as f:
            json.dump({f"m-{i}": {"ts": now if i % 2 else now - 40 * 86400, "runs_ok": 1}
                       for i in range(gc_n // 2)}, f)
        with open(os.path.join(cache, "mobile_tested.json"), "w", encoding="utf-8") as f:
            json.dump({f"t-{i}": now if i % 2 else now - 40 * 86400 for i in range(gc_n // 2)}, f)
        active = [f"link-{i}" for i in range(0, gc_n, 2)]
        with open(os.path.join(cache, "all_links.json"), "w", encoding="utf-8") as f:
            json.dump(active, f)
        with open(os.path.join(cache, "link_sources.json"), "w", encoding="utf-8") as f:
            json.dump({f"link-{i}": f"s{i % 20}" for i in range(gc_n)}, f)
        # web_links: 30k валидных + дубли/старые
        with open(os.path.join(cache, "web_links.txt"), "w", encoding="utf-8") as f:
            for i in range(gc_n // 2):
                f.write(f"vless://u{i}@10.0.0.{i % 255}:443?security=tls#w{i}\n")
            for i in range(gc_n // 2):
                f.write(f"vless://u{i % 500}@10.0.0.1:443?security=tls#dup{i}\n")
        # лог > LOG_MAX
        logp = os.path.join(res, "refresh.log")
        with open(logp, "wb") as f:
            f.truncate(gc.LOG_MAX + 1024)
        t0 = time.time()
        freed = {"scratch": 0, "clean": 0, "history": 0, "web_dedup": 0, "log": 0}
        old_globals = (gc.SCRATCH, gc.CACHE, gc.RES, gc.cdb)
        errors = 0
        try:
            gc.SCRATCH, gc.CACHE, gc.RES, gc.cdb = scr, cache, res, None
            try:
                gc.gc_scratch(freed)
            except Exception as e:
                errors += 1; print("GC scratch", e, flush=True)
            try:
                gc.gc_clean(freed)
            except Exception as e:
                errors += 1; print("GC clean", e, flush=True)
            try:
                gc.gc_history(freed)
            except Exception as e:
                errors += 1; print("GC history", e, flush=True)
            try:
                gc.gc_web(freed)
            except Exception as e:
                errors += 1; print("GC web", e, flush=True)
            try:
                gc.gc_logs(freed)
            except Exception as e:
                errors += 1; print("GC logs", e, flush=True)
        finally:
            gc.SCRATCH, gc.CACHE, gc.RES, gc.cdb = old_globals
        t_gc = time.time() - t0
        checks = {
            "scan_old_removed": not os.path.exists(os.path.join(scr, "scan_old.json")),
            "geo_kept": os.path.exists(os.path.join(scr, "geoip.metadb")),
            "scan_new_kept": os.path.exists(os.path.join(scr, "scan_new.json")),
            "tmp_old_removed": not os.path.exists(old_tmp),
            "tmp_new_kept": os.path.exists(tdir),
            "clean_kept_le_8": len([x for x in os.listdir(res) if x.startswith("clean_")]) <= 8,
            "log_rotated": os.path.exists(logp + ".1") or not os.path.exists(logp),
            "history_pruned": len(json.load(open(os.path.join(cache, "history.json")))) < gc_n,
            "web_capped": len(open(os.path.join(cache, "web_links.txt")).readlines()) <= gc.WEB_MAX,
        }
        bad = [k for k, v in checks.items() if not v]
        if bad:
            errors += len(bad)
            print("GC checks failed:", bad, flush=True)
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0
        print(f"gc entries={gc_n} time={t_gc:.1f}s freed={freed} checks_bad={bad} errors={errors} peak_rss={rss:.0f}MB", flush=True)
        return {"time_s": round(t_gc, 1), "errors": errors, "checks_bad": bad,
                "peak_rss_mb": round(rss, 0), "freed": freed}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=120000)
    ap.add_argument("--gc-n", type=int, default=100000)
    args = ap.parse_args()
    t0 = time.time()
    d = bench_dedupe(args.n)
    g = bench_gc(args.gc_n)
    total = time.time() - t0
    errors = d["errors"] + g["errors"]
    print(f"SUMMARY total={total:.1f}s dedupe_errors={d['errors']} gc_errors={g['errors']} "
          f"bad_out={d['bad_out']} checks_bad={g['checks_bad']}", flush=True)
    return 1 if errors or d["bad_out"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
