#!/usr/bin/env python3
"""pick_pin.py — выбрать «пин-ноду» и прописать её дефолтом в конфиг.

Зачем: дефолт `own_tags[0]` (свой VDS) опасен — когда он недоступен у оператора,
каждый рестарт уводит proxy/gcp/video в мёртвый туннель. Пин-нода выбирается по
результатам замера (`geo`): живой TLS-гейт, вердикт Gemini и чистая локализация Google.

Использование (на роутере, после генерации отфильтрованного конфига):
  python3 pick_pin.py --geo /tmp/singbox_update/sb-geo.json --config /etc/sing-box/config.json

Пишет тег в --pin-file (по умолчанию `/etc/sing-box/pinned_node`) и правит
`default` у селекторов proxy/gcp/video, если тег состоит в группе.
"""
import argparse
import json
import os
import sys

DEFAULT_PIN = "/etc/sing-box/pinned_node"
GOOGLE_BAD = ("google.com.hk", "google.cn", "google.ru", "google.co.ir", "google.co.kp")
NOT_GCP_CC = {"RU", "BY", "HK", "CN", "IR", "KP"}
NOT_GCP_HOST = ("m247", "my-fade")
# Вердикт Google о стране (gcountry с policies.google.com/terms): страны без Gemini/Antigravity.
GCOUNTRY_BLOCKED = {
    "russia", "belarus", "iran", "north korea", "china", "hong kong", "macau",
    "cuba", "syria", "yemen", "turkmenistan", "myanmar", "burma", "sudan",
    "south sudan", "venezuela", "afghanistan", "libya", "nicaragua",
}


def node_key(ob):
    port = ob.get("server_port") or (ob.get("server_ports") or [""])[0]
    return f"{ob.get('type')}|{ob.get('server')}|{port}"


def is_gcp_safe(ob, entry):
    if not isinstance(entry, dict):
        return False
    if entry.get("google_bad") is True:
        return False
    ghost = (entry.get("google_host") or "").strip().lower().rstrip("/")
    if any(ghost.endswith(b) for b in GOOGLE_BAD):
        return False
    if str(entry.get("ag") or "") in ("400", "403", "geoblock"):
        return False
    if (entry.get("gcountry") or "").strip().lower() in GCOUNTRY_BLOCKED:
        return False
    if (entry.get("cc") or "").upper() in NOT_GCP_CC:
        return False
    isp = (entry.get("isp") or "").lower()
    sni = ((ob.get("tls") or {}).get("server_name") or "").lower()
    srv = (ob.get("server") or "").lower()
    if any(h in isp or h in sni or h in srv for h in NOT_GCP_HOST):
        return False
    return True


def _ms(entry):
    """Худшая из двух замеренных задержек; 0 = задержка не измерялась (старый geo).

    Скрипт должен одинаково работать и со свежим geo (ms204/ms204b/p8443), и со
    старым, где этих полей нет — иначе на первом же прогоне после обновления
    все ноды выглядят «неизмеренными» и пин не выбирается.
    """
    if not isinstance(entry, dict):
        return 0
    vals = [entry.get("ms204"), entry.get("ms204b")]
    try:
        return max(int(v or 0) for v in vals)
    except (TypeError, ValueError):
        return 0


def _speed(entry):
    """Пропускная способность в МБ/с из замера; None = не измерялась."""
    if not isinstance(entry, dict):
        return None
    val = entry.get("speed")
    if val is None:
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def score(entry, ob=None):
    """4 — прошёл TLS-гейт, 2 — Gemini ok, 2 — Antigravity loadCodeAssist ok, 1 — RuTracker; -1 — геоблок.

    Дополнительно: +1 — нода выпускает высокие порты (p8443=200, нужно для HA-extern
    8443), -1 — задержка выше 900 мс. Нода без успешного 204 или медленнее 2500 мс
    отсекается: по одному коду ответа такие проходят гейт, но для браузера мертвы.
    """
    if not isinstance(entry, dict) or entry.get("google_bad") is True:
        return -1
    if str(entry.get("ag") or "") in ("400", "403", "geoblock"):
        return -1
    ghost = (entry.get("google_host") or "").strip().lower().rstrip("/")
    if any(ghost.endswith(b) for b in GOOGLE_BAD):
        return -1
    if ob is not None and not is_gcp_safe(ob, entry):
        return -1
    ms = _ms(entry)
    if entry.get("ms204") is not None or entry.get("ms204b") is not None:
        if ms == 0 or ms > 2500:
            return -1
    s = 0
    if entry.get("tls_ok"):
        s += 4
    if (entry.get("gemini") or "") == "ok":
        s += 2
    if str(entry.get("ag") or "") in ("200", "401", "ok"):
        s += 2
    if str(entry.get("rt")) in ("200", "301", "302"):
        s += 1
    if str(entry.get("p8443")) == "200":
        s += 1
    # Стабильность: нода уже несколько раз проходила проверки (runs_ok из history.json)
    try:
        if int(entry.get("runs_ok") or 0) >= 3:
            s += 1
    except (TypeError, ValueError):
        pass
    if ms > 900:
        s -= 1
    # Пропускная способность: нода с пингом 300 мс и 2 КБ/с мертва для видео.
    # Для пина не берём «еле живые»: скорость должна быть измерена и >= 0.3 МБ/с;
    # отсутствие замера/скорости — тоже отказ (пин не должен флапать на угаданной ноде).
    sp = _speed(entry)
    if os.environ.get("PICK_PIN_FAST") == "1":
        # Строгий режим для роутеров (router_refresh): не берём «еле живые» и
        # ноды с неизвестной скоростью — пин не должен флапать на угаданной ноде.
        if sp is None or not entry.get("speed_measured", True) or sp < 0.3:
            return -1
    else:
        # Совместимое поведение для старых вызовов/тестов: неизвестная скорость допустима.
        if sp is not None and sp < 0.2:
            return -1
    # Страница YouTube с TTFB >5 с — «грузит, но не грузит»; такие IP душит Google
    yt = entry.get("yt_ms")
    try:
        yt = int(yt) if yt else None
    except (TypeError, ValueError):
        yt = None
    if yt is not None and yt > 5000:
        return -1
    if sp is not None and sp >= 0.5:
        s += 1
    return s


def pick(geo, cfg, min_score=4, prev=""):
    """Возвращает (tag, score) лучшей безопасной для Antigravity и обхода ноды или ('', -1).

    prev — прежняя пин-нода: если она всё ещё проходит гейт, оставляем её. Стабильность
    важнее перестановки при равных счётах — смена пина на «равную» ноду уже ломала
    рабочий Antigravity (13.12: пин anyt-0, а gcp уехал на anyt-1 с вердиктом CN).
    """
    tags, scores = [], {}
    for ob in cfg.get("outbounds", []):
        if not ob.get("server"):
            continue
        tag = ob.get("tag")
        tags.append(tag)
        scores[tag] = score(geo.get(node_key(ob)), ob=ob)
    by_tag = {ob.get("tag"): ob for ob in cfg.get("outbounds", []) if ob.get("server")}
    eligible = [t for t in tags if scores.get(t, -1) >= min_score]
    if not eligible:
        return "", -1
    ag_eligible = [
        t for t in eligible
        if str((geo.get(node_key(by_tag[t])) or {}).get("ag") or "") in ("200", "401", "ok")
    ]
    pool = ag_eligible or eligible

    def _msof(t):
        return _ms(geo.get(node_key(by_tag[t])))

    def _sortkey(t):
        # Сначала «полный гейт» (>=8: tls+gemini+ag — нода годится и для обхода, и для
        # Antigravity), внутри группы решает ПРОПУСКНАЯ СПОСОБНОСТЬ, потом балл и задержка.
        # Пинг обманывает: vles-6 давал 391 мс и 2 КБ/с, vles-0 — 731 КБ/с при том же гейте.
        entry = geo.get(node_key(by_tag[t])) or {}
        sp = _speed(entry)
        yt_raw = entry.get("yt_ms") or 0
        try:
            yt = int(yt_raw)
        except (TypeError, ValueError):
            yt = 0
        # Корзины YouTube TTFB: <=2с (отлично), <=5с (терпимо), 0/>5с (неизмерено/тормоз).
        # Внутри одной корзины решает пропускная способность, а не случайный джиттер 100 мс.
        yt_tier = 0 if (0 < yt <= 2000) else (1 if (0 < yt <= 5000) else 2)
        gate = 1 if scores[t] >= 8 else 0
        # hysteria2 ротирует egress-IP: Google-страна плавает (hyst-12: DE/FR/Iran),
        # поэтому для Antigravity-пина стабильные протоколы впереди.
        hy = 1 if (by_tag[t].get("type") == "hysteria2") else 0
        return (-gate, hy, yt_tier, -(sp if sp is not None else -1), -scores[t], yt or 9999, _msof(t), tags.index(t))

    best = sorted(pool, key=_sortkey)[0]
    # Прежний пин держим, только если он не хуже лучшего более чем на балл и не тормоз
    # (>1500 мс): иначе «липкость» цементирует севшую ноду, как это случилось 13.12
    # с vles-10 — 216 мс на пробе, но отказы на реальных коннектах.
    if prev and prev in pool:
        prev_ms = _msof(prev)
        prev_entry = geo.get(node_key(by_tag[prev])) or {}
        prev_sp = _speed(prev_entry)
        try:
            prev_yt = int(prev_entry.get("yt_ms") or 0)
        except (TypeError, ValueError):
            prev_yt = 0
        # Строгий режим (PICK_PIN_FAST=1): липкость только для реально быстрой ноды
        # (>=0.5 МБ/с, отклик <=1.5с, YouTube TTFB <=5с), иначе деградировавшая
        # vles-1 цементировалась. Без флага — прежнее поведение для тестов.
        sticky_ok = True
        if os.environ.get("PICK_PIN_FAST") == "1":
            sticky_ok = (
                prev_sp is not None and prev_sp >= 0.5
                and 0 < prev_ms <= 1500
                and (prev_yt == 0 or prev_yt <= 5000)
            )
        if (sticky_ok and scores[prev] >= scores[best] - 1
                and (prev_ms == 0 or prev_ms <= 1500)):
            return prev, scores[prev]
    return best, scores[best]


def apply(cfg, tag):
    """Прописывает tag дефолтом во все селекторы, где он есть в группе.

    Исключение — `gcp`: если в группе есть свой VDS (`my-*`), он приоритетнее
    пина (16.12.2026: Google AI принимает свой VDS, он быстрее free-нод).
    """
    changed = []
    for ob in cfg.get("outbounds", []):
        if ob.get("type") != "selector":
            continue
        members = ob.get("outbounds") or []
        if tag not in members:
            continue
        sel = ob.get("tag")
        # Видео/медиа: свои NaiveProxy (play2go/vdsina) приоритетнее свободных;
        # если их нет — оставляем video-auto, чтобы выбирался быстрый живой пул.
        if sel in ("video", "media"):
            own_naive = next((m for m in members if m in ("my-naive-play2go", "my-naive")), None)
            if own_naive:
                ob["default"] = own_naive
                changed.append(sel)
                continue
            if "video-auto" in members:
                continue
        if sel == "gcp" and "gcp-auto" in members:
            continue
        if sel == "gcp" and any(str(m).startswith("my-") for m in members):
            continue
        ob["default"] = tag
        changed.append(sel)
    return changed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--geo", required=True)
    ap.add_argument("--config", required=True)
    ap.add_argument("--pin-file", default=DEFAULT_PIN)
    ap.add_argument("--min-score", type=int, default=4)
    args = ap.parse_args()

    try:
        geo = json.load(open(args.geo, encoding="utf-8"))
    except Exception as e:
        print(f"geo не прочитан: {e}", file=sys.stderr)
        return 1
    cfg = json.load(open(args.config, encoding="utf-8"))
    try:
        with open(args.pin_file, encoding="utf-8") as f:
            prev = f.read().strip()
    except OSError:
        prev = ""
    tag, sc = pick(geo, cfg, args.min_score, prev=prev)
    if not tag:
        print("пин не выбран: ни одна нода не прошла гейт", file=sys.stderr)
        return 1
    changed = apply(cfg, tag)
    with open(args.config, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=4)
    try:
        with open(args.pin_file, "w", encoding="utf-8") as f:
            f.write(tag + "\n")
    except OSError as e:
        print(f"пин-файл не записан: {e}", file=sys.stderr)
    print(f"pinned: {tag} (score {sc}, селекторы: {','.join(changed) or 'нет'})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
