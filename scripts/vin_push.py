#!/usr/bin/env python3
"""vin_push.py — собрать конфиг для OpenWrt-клиента (Винокурова) на N100 и залить.

Роутер больше НЕ меряет ноды сам (на 248 МБ это ловило OOM): конфиг строится здесь
из общей базы geo.json (замер router_refresh: gemini/ag/gcountry/скорость),
проверяется `sing-box check` и применяется на роутере с бэкапом и откатом.

Использование: python3 vin_push.py [--no-apply]
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
import time

HOME = os.path.expanduser("~")
SCRIPTS = os.path.join(HOME, "proxy-sub-builder", "scripts")
SBGEN = os.path.join(SCRIPTS, "sbgen.py")
SINGBOX = os.path.join(HOME, "bin", "sing-box")
GEO = os.path.join(HOME, "vpn_results", "router", "geo.json")
URL_NODES = "https://raw.githubusercontent.com/st0rer/proxy-sub/main/nodes.txt"
URL_V2RAY = "https://raw.githubusercontent.com/st0rer/proxy-sub/main/v2ray.txt"
def _secret(name, default=""):
    try:
        return open(os.path.join(HOME, ".hermes", "secrets", name)).read().strip()
    except OSError:
        return default


def _env_val(key):
    for line in _secret("push_hosts.env").splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip()
    return ""


HOST = os.environ.get("VIN_HOST") or _env_val("VIN_HOST")
PASSFILE = os.path.join(HOME, ".hermes", "secrets", "router_pass")
LOG = os.path.join(HOME, "vpn_results", "router", "vin_push.log")


def log(msg):
    line = "[%s] [vin_push] %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg)
    print(line)
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def sh(argv, env=None, timeout=120, **kw):
    return subprocess.run(argv, capture_output=True, text=True, env=env,
                          timeout=timeout, **kw)


def rssh(cmd, timeout=120):
    pw = open(PASSFILE).read().strip()
    argv = ["sshpass", "-p", pw, "ssh", "-o", "StrictHostKeyChecking=no",
            "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
            "-o", "ConnectTimeout=10", HOST, cmd]
    return sh(argv, timeout=timeout)


def rscp(local, remote, timeout=120):
    pw = open(PASSFILE).read().strip()
    argv = ["sshpass", "-p", pw, "scp", "-O", "-o", "StrictHostKeyChecking=no",
            "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
            local, HOST + ":" + remote]
    return sh(argv, timeout=timeout)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-apply", action="store_true", help="только собрать и проверить")
    ap.add_argument("--src", default="", help="готовый файл со ссылками нод")
    args = ap.parse_args()

    if not os.path.exists(GEO):
        log("ОШИБКА: нет базы %s" % GEO)
        return 1
    tmp = tempfile.mkdtemp(prefix="vin_")
    src = args.src or os.path.join(tmp, "nodes.txt")
    if not args.src:
        ok = False
        for url in (URL_NODES, URL_V2RAY):
            r = sh(["curl", "-sf", "-m", "30", "-o", src, url])
            if r.returncode == 0 and os.path.getsize(src) > 0:
                ok = True
                break
        if not ok:
            log("ОШИБКА: не скачал список нод")
            return 1

    cfg = os.path.join(tmp, "config.json")
    env = {**os.environ, "SINGBOX_SOURCE": src, "SINGBOX_CONFIG": cfg,
           "SINGBOX_OWN_NODES": os.path.join(HOME, ".hermes", "secrets", "own_nodes_vin.json"),
           "SB_AUTO_URL": "https://www.gstatic.com/generate_204"}
    r = sh([sys.executable, SBGEN, "--geo", GEO, "--exclude", "RU",
            "--strict", "--require-gemini", "--allow-sorry-proxy"], env=env, timeout=300)
    if r.returncode != 0:
        log("ОШИБКА sbgen: %s" % (r.stderr or r.stdout or "")[:300])
        return 1
    # нет своих туннелей — убираем my-wireguard из селекторов, если появился
    c = json.load(open(cfg, encoding="utf-8"))
    has_own = any((e.get("tag") == "my-wireguard") for e in c.get("endpoints", []))
    if not has_own:
        for o in c.get("outbounds", []):
            if o.get("type") in ("selector", "urltest"):
                o["outbounds"] = [m for m in (o.get("outbounds") or []) if m != "my-wireguard"]
                if o.get("default") == "my-wireguard":
                    o["default"] = (o.get("outbounds") or [None])[0]
        c["outbounds"] = [o for o in c.get("outbounds", []) if o.get("tag") != "my-wireguard"]
    # стартовые селекторы = рабочий urltest-режим (пин здесь не проверяется с роутера,
    # а мёртвый pin в default = «нет выхода» сразу после рестарта)
    _gdef = next((o.get("default") for o in c["outbounds"] if o.get("tag") == "gcp" and o.get("type") == "selector"), None)
    prefs = {"proxy": "auto", "video": "video-auto", "media": "video-auto"}
    if _gdef:
        prefs["gcp"] = _gdef
    for o in c.get("outbounds", []):
        if o.get("type") == "selector":
            mem = o.get("outbounds") or []
            want = prefs.get(o.get("tag"))
            if want and want in mem:
                o["default"] = want
    json.dump(c, open(cfg, "w", encoding="utf-8"), ensure_ascii=False, indent=4)
    # публичная копия без секретов (endpoints=[]) — запасной fallback для роутера с GitHub
    try:
        pub = os.path.join(HOME, "vpn_results", "sub-yota", "vin-sbx.json")
        os.makedirs(os.path.dirname(pub), exist_ok=True)
        json.dump(c, open(pub, "w", encoding="utf-8"), ensure_ascii=False, indent=4)
    except Exception as e:
        log("не смог сохранить публичную копию vin-sbx.json: %s" % e)

    r = sh([SINGBOX, "check", "-c", cfg])
    if r.returncode != 0:
        log("ОШИБКА check: %s" % (r.stderr or "")[:300])
        return 1
    n_nodes = sum(1 for o in c.get("outbounds", []) if o.get("server"))
    sel = {o["tag"]: [len(o.get("outbounds") or []), o.get("default")]
           for o in c.get("outbounds", []) if o.get("type") in ("selector", "urltest")}
    log("собран конфиг: %d нод, селекторы: %s" % (n_nodes, sel))
    if n_nodes < 3:
        log("ОШИБКА: слишком мало нод (%d) — на роутер не кладу" % n_nodes)
        return 1
    if args.no_apply:
        log("--no-apply: не заливаю (конфиг в %s)" % cfg)
        return 0

    r = rscp(cfg, "/tmp/vin_config.new.json")
    if r.returncode != 0:
        log("ОШИБКА scp: %s" % (r.stderr or "")[:200])
        return 1
    remote = (
        # check полного конфига на 248 МБ не влезает рядом с работающим sing-box (OOM),
        # поэтому проверяем/меняем при остановленном сервисе (~10-15 с простоя):
        "/etc/init.d/singbox-watchdog stop 2>/dev/null || true; "
        "/etc/init.d/sing-box stop; sleep 1; "
        "if ! /usr/bin/sing-box check -c /tmp/vin_config.new.json; then "
        "  echo CHECK_FAIL; /etc/init.d/sing-box start; "
        "  /etc/init.d/singbox-watchdog start 2>/dev/null || true; exit 1; fi; "
        "cp /etc/sing-box/config.json /etc/sing-box/config.json.bak-vinpush 2>/dev/null || true; "
        "cp /tmp/vin_config.new.json /etc/sing-box/config.json; "
        "/etc/init.d/sing-box start; sleep 8; "
        "if /etc/init.d/sing-box status 2>&1 | grep -q running; then "
        "  /etc/init.d/singbox-watchdog start 2>/dev/null || true; "
        "  echo APPLIED; "
        "else "
        "  echo RESTART_FAIL; "
        "  cp /etc/sing-box/config.json.bak-vinpush /etc/sing-box/config.json; "
        "  /etc/init.d/sing-box start; exit 1; "
        "fi; "
        "rm -f /tmp/vin_config.new.json"
    )
    r = rssh(remote, timeout=120)
    out = (r.stdout or "") + (r.stderr or "")
    if "APPLIED" in out and r.returncode == 0:
        v = rssh("sleep 4; /etc/init.d/sing-box status 2>&1 | head -1; "
                 "for x in proxy gcp video auto; do printf '%s ' $x; "
                 "curl -s -m 4 http://127.0.0.1:9090/proxies/$x | "
                 "sed 's/.*\"now\": \"\\([^\"]*\\)\".*/\\1/'; echo; done; "
                 "curl -s -m 6 --socks5-hostname 127.0.0.1:1080 -o /dev/null "
                 "-w 'socks204=%{http_code}\\n' https://www.gstatic.com/generate_204")
        log("применено на роутере:\n" + ((v.stdout or "") + (v.stderr or "")).strip())
        return 0
    log("ОШИБКА применения: %s" % out[-300:])
    return 1


if __name__ == "__main__":
    sys.exit(main())
