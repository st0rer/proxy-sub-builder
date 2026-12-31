#!/usr/bin/env python3
"""make_antigravity.py — отдельная подписка «только Antigravity/Gemini-годные ноды».

Зачем: Gemini/Antigravity отвергают ноду не по задержке и не по ip-api, а по
вердикту самого Google (policies.google.com/terms → «Country version: <страна>»,
поле gcountry в гео-замере). Слабые пробы (loadCodeAssist=401, gemini=200)
страну не различают: hyst-12 по ip-api был DE, а Google считал его Iran.

Вход:
  --geo     geo.json роутерного замера (с gcountry; от sb-probe -gemini)
  --source  файл со ссылками-кандидатами (nodes.txt / v2ray.txt / reliable.txt)
Выход (в --out-dir, по умолчанию ~/vpn_results/sub):
  antigravity.txt        — ссылки отобранных нод (по скорости)
  antigravity-sbx.json   — sing-box конфиг только из этих нод (проверен sing-box check)

Публикуется publish_pub.py как antigravity.txt / antigravity-sbx.json в
st0rer/proxy-sub (raw.githubusercontent.com/st0rer/proxy-sub/main/antigravity.txt).
"""
import argparse
import atexit
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import paths  # noqa: E402
import sbgen  # noqa: E402

PARSERS = {
    "vless": sbgen.parse_vless,
    "hy2": sbgen.parse_hy2,
    "hysteria2": sbgen.parse_hy2,
    "ss": sbgen.parse_ss,
    "trojan": sbgen.parse_trojan,
    "anytls": sbgen.parse_anytls,
    "tuic": sbgen.parse_tuic,
    "vmess": sbgen.parse_vmess,
}
NOT_GCP_CC = {"RU", "BY", "HK", "CN", "IR", "KP"}
PRIVATE_HOST_PARTS = ("antonstorer",)
MIN_SPEED = 0.2


def eligible(g):
    """Нода годится для Gemini/Antigravity: все гейты + вердикт страны Google."""
    if not isinstance(g, dict):
        return False
    if g.get("gemini") != "ok":
        return False
    if str(g.get("ag") or "") not in ("200", "401", "ok"):
        return False
    if sbgen.google_bad(g):
        return False
    if (g.get("cc") or "").upper() in NOT_GCP_CC:
        return False
    if (g.get("gcountry") or "").strip().lower() in sbgen.GCOUNTRY_BLOCKED:
        return False
    try:
        sp = float(g.get("speed") or 0)
    except (TypeError, ValueError):
        sp = 0.0
    # скорость неизвестна (не измерялась) — не отсекаем; измерена и мизерная — отсекаем
    if g.get("speed") is not None and sp < MIN_SPEED:
        return False
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--geo", required=True)
    ap.add_argument("--source", action="append", default=[],
                    help="файл со ссылками (можно несколько раз)")
    ap.add_argument("--out-dir", default=os.path.join(paths.OUT, "sub"))
    ap.add_argument("--min-speed", type=float, default=MIN_SPEED)
    args = ap.parse_args()

    geo = json.load(open(args.geo, encoding="utf-8"))
    os.makedirs(args.out_dir, exist_ok=True)

    picks = {}  # key -> (speed, link)
    for src in args.source:
        if not src or not os.path.exists(src):
            continue
        for line in open(src, encoding="utf-8", errors="ignore"):
            line = line.strip()
            if "://" not in line:
                continue
            # личные домены (собственный CF-воркер) не публикуем в подписках
            if any(h in line.lower() for h in PRIVATE_HOST_PARTS):
                continue
            scheme = line.split("://", 1)[0].lower()
            fn = PARSERS.get(scheme)
            if fn is None:
                continue
            try:
                ob = fn(line)
            except Exception:
                continue
            if not ob or not ob.get("server"):
                continue
            # hysteria2 ротирует egress-IP между сессиями -> Google-страна плавает
            # (hyst-12: DE/FR/Iran). Для Antigravity-подписки только стабильные протоколы.
            if ob.get("type") == "hysteria2":
                continue
            k = sbgen.key_of(ob)
            g = geo.get(k)
            if not eligible(g):
                continue
            try:
                sp = float(g.get("speed") or 0)
            except (TypeError, ValueError):
                sp = 0.0
            if k not in picks or sp > picks[k][0]:
                picks[k] = (sp, line)

    ordered = sorted(picks.values(), key=lambda x: -x[0])
    links = [l for _, l in ordered]
    txt_path = os.path.join(args.out_dir, "antigravity.txt")
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("\n".join(links) + ("\n" if links else ""))
    print(f"antigravity.txt: {len(links)} нод -> {txt_path}")
    if not links:
        print("ОШИБКА: ни одна нода не прошла Antigravity-гейт (gcountry/gemini/ag)")
        return 1

    # --- sing-box конфиг только из этих нод (sbgen из отфильтрованных ссылок)
    sbx_path = os.path.join(args.out_dir, "antigravity-sbx.json")
    tmp = tempfile.mkdtemp(prefix="ag_")
    atexit.register(shutil.rmtree, tmp, ignore_errors=True)
    src = os.path.join(tmp, "links.txt")
    open(src, "w", encoding="utf-8").write("\n".join(links) + "\n")
    env = {**os.environ, "SINGBOX_SOURCE": src, "SINGBOX_CONFIG": sbx_path,
           "SINGBOX_MODE": "socks", "SINGBOX_NO_OWN": "1",
           # без собственного CF-воркера: его домен личный и в публичную подписку не идёт
           "SINGBOX_CF_NODE": "/nonexistent/cf_node.json"}
    r = subprocess.run([sys.executable, sbgen.__file__, "--geo", args.geo,
                        "--strict", "--require-gemini"], env=env,
                       capture_output=True, text=True)
    if r.returncode != 0 or not os.path.exists(sbx_path):
        print("ОШИБКА sbgen:", (r.stderr or r.stdout)[-300:])
        return 1
    singbox = os.path.join(paths.BIN, "sing-box")
    chk = subprocess.run([singbox, "check", "-c", sbx_path], capture_output=True, text=True)
    if chk.returncode != 0:
        print("ОШИБКА: antigravity-sbx.json не прошёл sing-box check:", chk.stderr[-300:])
        return 1
    print(f"antigravity-sbx.json: OK -> {sbx_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
