#!/usr/bin/env python3
"""xray_scan.py — сбор XHTTP-нод из пула all_links.json через Xray-core.

Пайплайн: xhttp-ссылки (type=xhttp|splithttp) -> TCP+TLS предфильтр -> батчи по
Xray (socks на каждую ноду, gstatic 204) -> для живых gemini + скорость.
Результат: $PROXY_SUB_OUT/xhttp_scan.json ([{link, ms, gemini, speed_MBps, ts}]) и
$PROXY_SUB_OUT/xhttp_alive.txt (ссылки, лучшие сверху).

Запуск: python3 xray_scan.py [--no-prefilter]
"""
import json, os, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import paths  # noqa: E402

LINKS_F = os.path.join(paths.CACHE, "all_links.json")
OUT_JSON = os.path.join(paths.OUT, "xhttp_scan.json")
OUT_TXT = os.path.join(paths.OUT, "xhttp_alive.txt")


def load_xhttp():
    data = json.load(open(LINKS_F))
    links = [l.strip() for l in data if isinstance(l, str)]
    xs = [l for l in links if "xhttp" in l.lower() or "splithttp" in l.lower()]
    return list(dict.fromkeys(xs))


def prefilter(links):
    import scan_any as sa, cache_db as cdb

    def sni_of(l):
        p = sa.ffv.link_to_proxy(l, "x") or {}
        return p.get("servername") or p.get("sni") or ""

    return cdb.async_tcp_tls_prefilter(links, sa._host_of, sni_of_fn=sni_of, check_tls=True,
                                       tcp_timeout=2.1, tls_timeout=2.8, concurrency=176)


def main():
    import xray_probe as xp

    t0 = time.time()
    xs = load_xhttp()
    print(f"xhttp-ссылок в пуле: {len(xs)}")
    if "--no-prefilter" not in sys.argv:
        kept = prefilter(xs)
        print(f"TCP+TLS предфильтр: {len(kept)}/{len(xs)} за {time.time() - t0:.1f}s")
    else:
        kept = xs

    out = []
    B = 100
    t1 = time.time()
    for s in range(0, len(kept), B):
        ch = kept[s:s + B]
        res, err = xp.test_batch(ch, 23000, timeout=6)
        for i, l in enumerate(ch):
            r = res[i] or {}
            out.append({"link": l, "code": r.get("code"), "ms": r.get("ms")})
        alive = sum(1 for x in out[-len(ch):] if x["code"] in ("204", "200"))
        print(f"  батч {s}-{s + len(ch)}: живых {alive}/{len(ch)} (всего {sum(1 for x in out if x['code'] in ('204', '200'))}), {time.time() - t1:.0f}s")
        if err:
            print("  xray err:", err[:150])

    alive = [x for x in out if x["code"] in ("204", "200")]
    print(f"живых XHTTP: {len(alive)} из {len(kept)}")

    if alive:
        rows = xp.gemini_and_speed([x["link"] for x in alive], 23200)
        for x, r in zip(alive, rows):
            x.update(r)
    ts = int(time.time())
    for x in out:
        x["ts"] = ts

    # Слияние с прошлым xhttp_scan.json: предохранитель от «плохого» прогона
    # (предфильтр на нестабильной сети может отсечь 75-90% — так 06:10 дал 3 живых
    #  против 24 в 02:45 и затёр список). Ранее живые ноды (<24ч) доливаем с пометкой stale.
    if os.path.exists(OUT_JSON):
        try:
            prev = json.load(open(OUT_JSON))
            new_links = {x["link"] for x in out}
            fresh_alive = sum(1 for x in out if x.get("code") in ("204", "200"))
            prev_alive = [x for x in prev if x.get("link") not in new_links
                          and x.get("code") in ("204", "200")
                          and ts - int(x.get("ts") or 0) < 24 * 3600]
            if prev_alive:
                for x in prev_alive:
                    x["stale"] = True
                out.extend(prev_alive)
                print(f"merge: +{len(prev_alive)} живых из прошлого прогона (<24ч; свежих {fresh_alive})")
        except Exception as e:
            print("merge prev failed:", e)

    # сохраняем: лучшие сверху (gemini=ok, потом скорость, потом ms)
    out.sort(key=lambda x: (x.get("stale", False), x.get("gemini") != "ok", -(x.get("speed_MBps") or 0), x.get("ms") or 99999))
    json.dump(out, open(OUT_JSON, "w"), indent=1, ensure_ascii=False)
    with open(OUT_TXT, "w") as f:
        for x in out:
            if x["code"] in ("204", "200"):
                f.write(x["link"] + "\n")
    ok = [x for x in alive if x.get("gemini") == "ok"]
    print(f"gemini=ok: {len(ok)}; сохранено в {OUT_JSON} / {OUT_TXT} ({time.time() - t0:.0f}s)")
    for x in out[:15]:
        if x["code"] in ("204", "200"):
            print(f"  gem={x.get('gemini'):5} sp={x.get('speed_MBps'):5} ms={x.get('ms'):5} {x['link'][:100]}")


if __name__ == "__main__":
    main()
