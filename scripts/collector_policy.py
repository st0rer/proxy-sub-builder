#!/usr/bin/env python3
"""Единая политика сборщика нод (Yota / mobile_push / cache_db).

Зачем: десятки порогов и весов были размазаны по env-переменным и константам.
Теперь поведение задаётся профилем (`balanced`, `explore`, `strict`) и может
точечно переопределяться JSON-файлом/строкой, а существующие `PI_*` env
по-прежнему имеют абсолютный приоритет над профилем.

Приоритеты:
  BUILTIN profile < COLLECTOR_PROFILE < COLLECTOR_POLICY_FILE < COLLECTOR_POLICY_JSON < PI_* env

Пример:
  COLLECTOR_PROFILE=explore python3 mobile_push.py
  COLLECTOR_POLICY_FILE=/path/to/policy.json python3 mobile_push.py
  COLLECTOR_POLICY_JSON='{"speed":{"min_speed":0.25}}' python3 mobile_push.py
  mobile_push.py --show-policy

Никаких секретов/адресов в этом модуле нет: только числа, пороги и стратегия.
"""
from __future__ import annotations

import copy
import json
import os
import sys

DEFAULT_PROFILE = "balanced"

_BASE = {
    "backlog": {
        "budget": 600,
        "mode": "auto",              # auto|ucb|static
        "proto": "",                 # статическая строка: vless=...,vmess=...
        "history_runs": 10,
        "ucb_beta": 0.35,
        "floors": {"vless": 80, "vmess": 40, "hy2": 25, "anytls": 20, "ss": 20, "trojan": 10},
        "caps_ratio": {"vless": 0.60, "vmess": 0.40, "hy2": 0.15, "anytls": 0.15, "ss": 0.20},
        "caps_fixed": {"trojan": 20},
        "family_weights": {"vless": 1.0, "vmess": 1.0, "hy2": 1.0, "anytls": 1.0, "ss": 1.0, "trojan": 1.0},
        "verified_enough": 500,
        "raw_cap": 30,
        "raw_pool_with_backlog": True,
        "skip_home_lists": True,
        "use_home_snapshots": "auto",  # auto|1|0
        "src_recent": True,
        "src_history_runs": 8,
        "per_src_divisor": 10,
        "per_src_min": 40,
        "only_sources": [],
    },
    "history": {
        "mh_max_age_h": 12.0,
        "mh_max_fails": 2,
        "proven_runs": 3,
        "keep_days": 7,
        "keep_max_fails": 5,
        "tested_ttl_s": 7200,
    },
    "selection": {
        "pool": 90,
        "sib": 100,
        "per_addr": 4,
        "per_net": 5,
        "explore_share": 0.60,
        "speed_high": 1.0,
        "speed_mid": 0.05,
        "vless_weights": {
            "ws": 45,
            "reality_non_ru": 40,
            "reality_ru": -30,
            "grpc_reality": 15,
            "global_sni": 15,
            "non_443": 10,
            "cf_aws": -30,
        },
        "vless_rank": {
            "speed_high_bonus": 20,
            "speed_mid_bonus": 10,
            "ru_sni": 35,
            "global_sni": 20,
            "reality": 25,
            "non_443": 10,
        },
        "hy2_weights": {
            "speed_high": 6,
            "non_443": 5,
            "obfs": 4,
            "plain_443": -10,
        },
        "proven_bonus": {"vless": 30, "hy2": 10},
    },
    "dns": {
        "timeout_s": 0.5,
        "concurrency": 128,
        "cache_ttl_h": 6.0,
        "negative_ttl_h": 1.0,
        "error_ttl_min": 10.0,
    },
    "sources": {
        "workers": 32,
        "timeout_s": 20.0,
        "big_timeout_s": 60.0,
        "cache_max_age_h": 24.0,
        "recent": True,
        "half_life_h": 24.0,
    },
    "speed": {"min_speed": 0.15},
    "gates": {
        "speed_gate_rescue_zero": True,
        "yt_rescue_fast": True,
        "yt_rescue_min_speed": 0.15,
    },
    "budgets": {
        "total": 360,
        "defaults": {"anytls": 50, "tuic": 30, "ss": 95, "hy2": 50, "vless": 110, "trojan": 25},
        "floors": {"anytls": 25, "tuic": 5, "ss": 10, "hy2": 10, "vless": 45, "trojan": 25},
        "caps": {"anytls": 100, "tuic": 40, "ss": 110, "hy2": 50, "vless": 180, "trojan": 100},
        "bonuses": {"anytls": 1.25, "trojan": 1.25},
        "history_runs": 12,
        "min_samples": 50,
        "dead_min_checks": 15,
        "vmess": 100,
    },
}


def _merge(base, override):
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _load_json_obj(text, where):
    try:
        data = json.loads(text)
    except Exception as e:
        raise ValueError(f"{where}: invalid JSON: {e}") from e
    if not isinstance(data, dict):
        raise ValueError(f"{where}: policy must be a JSON object")
    return data


def _file_obj(path):
    with open(path, encoding="utf-8") as f:
        return _load_json_obj(f.read(), path)


def _base_from_profile(name):
    name = (name or DEFAULT_PROFILE).strip()
    if name in BUILTIN_PROFILES:
        return copy.deepcopy(BUILTIN_PROFILES[name]), name
    if os.path.isfile(name):
        data = _file_obj(name)
        base_name = str(data.pop("extends", DEFAULT_PROFILE) or DEFAULT_PROFILE)
        if base_name not in BUILTIN_PROFILES:
            raise ValueError(f"unknown base profile in {name}: {base_name}")
        return _merge(BUILTIN_PROFILES[base_name], data), os.path.basename(name)
    raise ValueError(f"unknown collector profile: {name}")


def _apply_obj(policy, data, where):
    data = copy.deepcopy(data)
    if "extends" in data:
        base_name = str(data.pop("extends") or DEFAULT_PROFILE)
        if base_name not in BUILTIN_PROFILES:
            raise ValueError(f"{where}: unknown extends profile: {base_name}")
        policy = copy.deepcopy(BUILTIN_PROFILES[base_name])
    return _merge(policy, data)


def load_policy(profile=None, file_path=None, inline=None, env=None):
    """Собирает эффективную политику из профиля, файла, JSON-строки и env."""
    env = os.environ if env is None else env
    prof = profile if profile is not None else (
        env.get("COLLECTOR_PROFILE") or env.get("PI_PROFILE") or DEFAULT_PROFILE
    )
    policy, _ = _base_from_profile(prof)

    fp = file_path if file_path is not None else env.get("COLLECTOR_POLICY_FILE", "")
    if fp:
        policy = _apply_obj(policy, _file_obj(fp), fp)

    raw = inline if inline is not None else env.get("COLLECTOR_POLICY_JSON", "")
    if raw:
        policy = _apply_obj(policy, _load_json_obj(raw, "COLLECTOR_POLICY_JSON"), "COLLECTOR_POLICY_JSON")

    policy.setdefault("meta", {})["profile"] = prof
    return policy


def active(env=None):
    """Эффективная политика; при ошибке конфигурации — безопасный balanced."""
    try:
        return load_policy(env=env)
    except Exception as e:
        print(f"collector_policy: {e}; fallback={DEFAULT_PROFILE}", file=sys.stderr)
        return copy.deepcopy(BUILTIN_PROFILES[DEFAULT_PROFILE])


def get(policy, path, default=None):
    node = policy
    for part in str(path).split("."):
        if not isinstance(node, dict) or part not in node:
            return default
        node = node[part]
    return node


def _cast_bool(value, default=False):
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on", "y"):
        return True
    if text in ("0", "false", "no", "off", "n", ""):
        return False
    return default


def _cast_int(value, default):
    try:
        return int(float(str(value).strip()))
    except Exception:
        return default


def _cast_float(value, default):
    try:
        return float(str(value).strip())
    except Exception:
        return default


def _pick(env, env_name, policy, path, default, cast, policy_arg=None):
    env = os.environ if env is None else env
    if env.get(env_name) not in (None, ""):
        return cast(env.get(env_name), default)
    pol = policy_arg if policy_arg is not None else active(env)
    return cast(get(pol, path, default), default)


def env_int(env_name, path, default, env=None, policy=None):
    return _pick(env, env_name, None, path, default, _cast_int, policy_arg=policy)


def env_float(env_name, path, default, env=None, policy=None):
    return _pick(env, env_name, None, path, default, _cast_float, policy_arg=policy)


def env_bool(env_name, path, default, env=None, policy=None):
    return _pick(env, env_name, None, path, default, _cast_bool, policy_arg=policy)


def env_str(env_name, path, default, env=None, policy=None):
    def _s(v, d):
        return d if v is None else str(v)
    return _pick(env, env_name, None, path, default, _s, policy_arg=policy)


def describe(env=None):
    """Компактное описание эффективной политики (для --show-policy)."""
    env = os.environ if env is None else env
    pol = active(env)
    return {
        "env": {
            "COLLECTOR_PROFILE": env.get("COLLECTOR_PROFILE", ""),
            "COLLECTOR_POLICY_FILE": env.get("COLLECTOR_POLICY_FILE", ""),
            "COLLECTOR_POLICY_JSON": "<set>" if env.get("COLLECTOR_POLICY_JSON") else "",
        },
        "profile": get(pol, "meta.profile", DEFAULT_PROFILE),
        "policy": pol,
    }


def strong_probe_ok(row):
    """Независимые признаки реального выхода (не заглушка с 204).

    tg_ok/rt_ok могут отсутствовать в старых записях mobile_history — это не
    считается провалом; явный False обязан отказать в rescue. Дополнительно
    gstatic + yt_media_ok=True — сильное доказательство Google/YouTube даже
    при gemini=err/sorry (геоблок) и нулевой скорости speed.cloudflare.
    """
    if not isinstance(row, dict):
        return False
    if row.get("yt_media_ok") is False:
        return False
    if row.get("tg_ok") is False or row.get("rt_ok") is False:
        return False
    # Старые записи verified.json не содержали yt_media_ok/stage: если Gemini
    # подтверждён как ok, это по-прежнему сильное доказательство. Новые пробы
    # с gstatic + googlevideo открывают rescue даже при gemini=err/sorry.
    if str(row.get("gemini") or "") == "ok":
        return True
    return (row.get("yt_media_ok") is True
            and str(row.get("stage") or "") == "gstatic")


def speed_gate_ok(row, min_speed):
    """Пропускать ли ноду по скорости.

    Нулевой speed при speed_measured=True не всегда мёртвая нода: speed URL
    (Cloudflare) может блокироваться на выходе, пока gstatic/Gemini/YouTube
    media/Telegram/RT работают. Такие «сильные» нули не режем; реальные
    медленные (0 < speed < min_speed) и нули без подтверждений — режем.
    """
    if not isinstance(row, dict) or not row.get("delay"):
        return False
    if not row.get("speed_measured"):
        return True
    try:
        sp = float(row.get("speed") or 0.0)
    except Exception:
        sp = 0.0
    if sp >= float(min_speed):
        return True
    return sp <= 0.0 and strong_probe_ok(row)


def google_gate_ok(row):
    """Google/YouTube-гейт: gstatic 204, Gemini ok или подтверждённый googlevideo.

    googlevideo (yt_media_ok=True) — не менее сильное доказательство, чем
    gstatic/gemini: нода с cp-cf-геоблоком Gemini может нормально работать
    для YouTube. Явный False не спасает.
    """
    if not isinstance(row, dict):
        return False
    return (str(row.get("stage") or "") == "gstatic"
            or str(row.get("gemini") or "") == "ok"
            or row.get("yt_media_ok") is True)


def youtube_gate_ok(row, yt_max_ms, rescue_min_speed=0.5):
    """YouTube-гейт: медленный TTFB главной не приговор быстрой gemini-ok ноде.

    Если медиа-CDN (yt_media_ok=True) отвечает, gemini=ok и скорость реально
    высокая, оставляем ноду (клиент увидит медленный старт страницы, но видео
    пойдёт); иначе yt_ms > порога отсекает.
    """
    if not isinstance(row, dict):
        return True
    try:
        yt = int(row.get("yt_ms") or 0)
    except Exception:
        yt = 0
    if yt <= int(yt_max_ms or 0):
        return True
    # Старые записи без yt_media_ok — неизвестно, а не провал: не режем их
    # по одному отсутствию поля, если gemini ok и скорость выше порога.
    if row.get("gemini") == "ok" and row.get("yt_media_ok") is not False:
        try:
            sp = float(row.get("speed") or 0.0)
        except Exception:
            sp = 0.0
        return sp >= float(rescue_min_speed)
    return False


# --- Встроенные профили -----------------------------------------------------

BALANCED = copy.deepcopy(_BASE)

EXPLORE = _merge(_BASE, {
    "backlog": {
        "budget": 900,
        "mode": "ucb",
        "ucb_beta": 0.60,
        "history_runs": 12,
        "verified_enough": 60,
        "raw_cap": 60,
        "skip_home_lists": False,
        "src_history_runs": 12,
        "per_src_divisor": 8,
        "per_src_min": 60,
    },
    "history": {
        "mh_max_age_h": 48.0,
        "mh_max_fails": 4,
        "proven_runs": 2,
        "tested_ttl_s": 3600,
    },
    "selection": {
        "per_addr": 6,
        "per_net": 8,
        "explore_share": 0.70,
        "speed_mid": 0.03,
        "vless_weights": {
            "ws": 40,
            "reality_non_ru": 40,
            "reality_ru": 0,
            "grpc_reality": 15,
            "global_sni": 15,
            "non_443": 10,
            "cf_aws": -10,
        },
        "proven_bonus": {"vless": 25, "hy2": 10},
    },
    "speed": {"min_speed": 0.08},
    "sources": {"workers": 48, "recent": True, "half_life_h": 12.0},
    "dns": {"timeout_s": 0.5, "concurrency": 128},
    "budgets": {
        "total": 480,
        "defaults": {"anytls": 60, "tuic": 35, "ss": 100, "hy2": 60, "vless": 140, "trojan": 35},
        "floors": {"anytls": 30, "tuic": 8, "ss": 20, "hy2": 15, "vless": 80, "trojan": 20},
        "caps": {"anytls": 110, "tuic": 40, "ss": 120, "hy2": 70, "vless": 240, "trojan": 100},
        "bonuses": {"anytls": 1.2, "trojan": 1.2},
        "vmess": 120,
    },
})

STRICT = _merge(_BASE, {
    "backlog": {
        "budget": 350,
        "mode": "ucb",
        "ucb_beta": 0.20,
        "history_runs": 8,
        "verified_enough": 200,
        "raw_cap": 0,
        "skip_home_lists": True,
        "use_home_snapshots": "0",
        "src_history_runs": 6,
        "per_src_divisor": 12,
        "per_src_min": 25,
    },
    "history": {
        "mh_max_age_h": 6.0,
        "mh_max_fails": 1,
        "proven_runs": 3,
        "tested_ttl_s": 7200,
    },
    "selection": {
        "per_addr": 2,
        "per_net": 3,
        "explore_share": 0.40,
        "vless_weights": {
            "ws": 35,
            "reality_non_ru": 40,
            "reality_ru": -40,
            "grpc_reality": 10,
            "global_sni": 10,
            "non_443": 5,
            "cf_aws": -40,
        },
        "proven_bonus": {"vless": 35, "hy2": 10},
    },
    "speed": {"min_speed": 0.30},
    "sources": {"workers": 24, "timeout_s": 25.0, "recent": True, "half_life_h": 48.0},
    "dns": {"timeout_s": 0.5, "concurrency": 96},
    "budgets": {
        "total": 360,
        "floors": {"anytls": 30, "tuic": 5, "ss": 5, "hy2": 5, "vless": 40, "trojan": 25},
        "vmess": 30,
    },
})

BUILTIN_PROFILES = {
    "balanced": BALANCED,
    "explore": EXPLORE,
    "strict": STRICT,
}
