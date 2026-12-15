#!/usr/bin/env python3
"""make_xray_sub.py — собрать sub-yota/xray.json (клиент Xray для Keenetic) и sub-yota/xhttp.txt.

Источники нод:
  * sub-yota/nodes-yota.txt — текущая мобильная подписка (vless/trojan -> в Xray, anytls/hy2 пропускаются)
  * $PROXY_SUB_OUT/xhttp_scan.json — живые XHTTP-ноды после xray_scan.py
Метаданные (gemini/speed) — из mobile_results.json/mobile_history.json (сеть Yota) и xhttp_scan.json (N100).
Порядок: gemini=ok (Yota) -> gemini=ok (xhttp) -> скорость. Первая нода = pin (routing outboundTag).

Запуск: python3 make_xray_sub.py [listen] [port]
"""
import json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import paths  # noqa: E402
import xray_gen as xg  # noqa: E402

OUT = paths.OUT
SUB = os.path.join(OUT, "sub-yota")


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


def main():
    listen = sys.argv[1] if len(sys.argv) > 1 else "192.168.1.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 10808
    meta = load_meta()
    entries = {}
    ny = os.path.join(SUB, "nodes-yota.txt")
    if os.path.exists(ny):
        for l in (x.strip() for x in open(ny) if x.strip()):
            m = meta.get(l, {})
            entries[l] = {"link": l, "gem": m.get("gemini"), "speed": m.get("speed") or 0.0, "src": "yota"}
    xf = os.path.join(OUT, "xhttp_scan.json")
    if os.path.exists(xf):
        for x in json.load(open(xf)):
            if x.get("code") in ("204", "200") and x.get("link") not in entries:
                entries[x["link"]] = {"link": x["link"], "gem": x.get("gemini"),
                                      "speed": x.get("speed_MBps") or 0.0, "src": "xhttp"}
    if not entries:
        raise SystemExit("нет нод: пусто nodes-yota.txt и xhttp_scan.json")

    ordered = sorted(entries.values(),
                     key=lambda e: (0 if e["gem"] == "ok" else 1, 0 if e["src"] == "yota" else 1, -float(e["speed"] or 0)))
    links = [e["link"] for e in ordered]
    cfg, n, skipped = xg.build(links, listen=listen, port=port, use_balancing=False, redirect_port=12345)
    if os.environ.get("XRAY_MAX_NODES"):
        cfg["outbounds"] = cfg["outbounds"][: int(os.environ["XRAY_MAX_NODES"])] + [{"tag": "direct", "protocol": "freedom"}]
    pin_link = ordered[0]["link"]
    pin_tag = f"node-{links.index(pin_link) + 1}"
    # если pin не поддержан xray_gen (anytls/hy2) — берём первую поддержанную ноду
    tags = {o["tag"] for o in cfg["outbounds"]}
    if pin_tag in tags:
        cfg["routing"]["rules"][0]["outboundTag"] = pin_tag
    else:
        # ищем первую поддержанную в порядке ordered
        for i, l in enumerate(links):
            if f"node-{i + 1}" in tags:
                cfg["routing"]["rules"][0]["outboundTag"] = f"node-{i + 1}"
                pin_link = l
                break
    # ручной пин: XRAY_PIN=<подстрока link> — поставить эту ноду в routing outboundTag
    pin_sub = os.environ.get("XRAY_PIN", "").strip()
    if pin_sub:
        for i, l in enumerate(links):
            if pin_sub in l and f"node-{i + 1}" in tags:
                cfg["routing"]["rules"][0]["outboundTag"] = f"node-{i + 1}"
                pin_link = l
                break
    # приоритетный WireGuard outbound (my-wireguard) + пробный inbound wgprobe (socks 127.0.0.1:10809)
    # параметры берутся из SECRETS/wg_outbound.json (XRAY_WG_OUTBOUND может переопределить)
    wg_path = os.environ.get("XRAY_WG_OUTBOUND") or os.path.join(paths.SECRETS, "wg_outbound.json")
    if os.path.exists(wg_path):
        try:
            wg = json.load(open(wg_path))
            wg_tag = wg.get("tag", "my-wireguard")
            cfg["outbounds"].insert(0, wg)
            cfg["inbounds"].append({"tag": "wgprobe", "listen": "127.0.0.1", "port": 10809,
                                    "protocol": "socks", "settings": {"udp": False}})
            cfg["routing"]["rules"].insert(0, {"type": "field", "inboundTag": ["wgprobe"],
                                               "outboundTag": wg_tag})
        except Exception as e:
            print("wg outbound skipped:", e)
    json.dump(cfg, open(os.path.join(SUB, "xray.json"), "w"), indent=1, ensure_ascii=False)
    xh = [l for l in links if "xhttp" in l.lower() or "splithttp" in l.lower()]
    with open(os.path.join(SUB, "xhttp.txt"), "w") as f:
        for l in xh:
            f.write(l + "\n")
    print(f"xray.json: {n} нод (пропущено {skipped}), pin={cfg['routing']['rules'][0]['outboundTag']}, xhttp.txt: {len(xh)}")
    for i, e in enumerate(ordered[:8]):
        print(f"  {i + 1:2}. {e['src']:5} gem={e['gem']} sp={e['speed']} {e['link'][:90]}")


if __name__ == "__main__":
    main()
