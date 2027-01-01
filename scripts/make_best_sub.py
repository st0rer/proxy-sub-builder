#!/usr/bin/env python3
"""make_best_sub.py — объединённая «best-of» подписка для телефона.

Собирает в один список:
  1) Yota-проверенные ноды (sub-yota/nodes-yota.txt, приоритет — они первыми);
  2) лучшие общие ноды (sub/nodes.txt, отбор с N100 домашний профиль).
Дубликаты (по нормализованной ссылке без #fragment) убираются.
Пишет в sub/:
  * best-nodes.txt — plain-список, по ссылке в строке;
  * best.txt       — base64-подписка (v2rayNG / Hiddify / NekoBox / Streisand).

Запускается перед publish_pub.py из refresh_subs.sh и refresh_yota.sh.
"""
import base64
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import paths  # noqa: E402
import scan_any as sa  # noqa: E402

OUT = paths.OUT
SUB = os.path.join(OUT, "sub")
YOTA = os.path.join(OUT, "sub-yota")
ALLOWED = ("vless://", "vmess://", "trojan://", "ss://", "ssr://",
           "hysteria2://", "hy2://", "hysteria://", "anytls://", "tuic://")


def _parse_lines(text):
    links = []
    for line in text.splitlines():
        l = line.strip()
        if l and l.startswith(ALLOWED):
            links.append(l)
    return links


def _load(plain_path, b64_path=None):
    links = []
    if os.path.exists(plain_path):
        try:
            links = _parse_lines(open(plain_path, encoding="utf-8", errors="ignore").read())
        except OSError:
            links = []
    if not links and b64_path and os.path.exists(b64_path):
        try:
            raw = open(b64_path, encoding="utf-8", errors="ignore").read().strip()
            dec = base64.b64decode(raw).decode("utf-8", errors="ignore")
            links = _parse_lines(dec)
        except Exception:
            links = []
    return links


def _verified_map():
    """Свежий verified-пул N100: только он считается подтверждённым."""
    try:
        fn = os.path.join(paths.CACHE, "verified.json")
        data = json.load(open(fn, encoding="utf-8"))
        d = {}
        for row in data if isinstance(data, list) else []:
            if isinstance(row, dict) and row.get("link"):
                d[row["link"].split("#", 1)[0].strip()] = row
        return d
    except Exception:
        return {}


def _canonical(link):
    try:
        return sa.connection_key(link) or link.split("#", 1)[0].strip()
    except Exception:
        return link.split("#", 1)[0].strip()


def main():
    yota = _load(os.path.join(YOTA, "nodes-yota.txt"), os.path.join(YOTA, "yota.txt"))
    raw_home = _load(os.path.join(SUB, "nodes.txt"), os.path.join(SUB, "v2ray.txt"))
    vmap = _verified_map()
    # В best не тащим старые хвосты sub/nodes.txt (extra_links до 24ч): только
    # свежий verified-пул N100. Если verified ещё не сформирован — не ломаем
    # запуск и берём home как есть.
    if vmap:
        home = [l for l in raw_home if l.split("#", 1)[0].strip() in vmap]
        home.sort(key=lambda l: (
            -float((vmap.get(l.split("#", 1)[0].strip()) or {}).get("speed_MBps") or 0.0),
            int((vmap.get(l.split("#", 1)[0].strip()) or {}).get("delay") or 9999),
        ))
    else:
        home = raw_home
    seen = set()
    out = []
    for l in yota + home:
        key = _canonical(l)
        if not key or key in seen:
            continue
        seen.add(key)
        out.append(l.strip())
    if not out:
        print("best: нет ссылок — файлы не трогаю")
        return 1
    content = "\n".join(out) + "\n"
    os.makedirs(SUB, exist_ok=True)
    with open(os.path.join(SUB, "best-nodes.txt"), "w", encoding="utf-8") as f:
        f.write(content)
    with open(os.path.join(SUB, "best.txt"), "w", encoding="utf-8") as f:
        f.write(base64.b64encode(content.encode("utf-8")).decode("ascii") + "\n")
    print(f"best: {len(out)} нод (yota {len(yota)} + home {len(home)}"
          f" из {len(raw_home)} verified; дублей убрано {len(yota) + len(home) - len(out)})"
          f" -> sub/best.txt, sub/best-nodes.txt")
    return 0


if __name__ == "__main__":
    sys.exit(main())
