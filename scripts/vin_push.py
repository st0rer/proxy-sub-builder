#!/usr/bin/env python3
"""vin_push.py — собрать конфиг для OpenWrt-клиента (Винокурова) на N100 и залить.

Роутер больше НЕ меряет ноды сам (на 248 МБ это ловило OOM): конфиг строится здесь
из общей базы geo.json (замер router_refresh: gemini/ag/gcountry/скорость),
проверяется `sing-box check` и применяется на роутере с бэкапом и откатом.

Использование: python3 vin_push.py [--no-apply]
"""
import argparse
import atexit
import json
import os
import re
import shutil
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


def _save_public(c):
    """Запасная публичная копия для fallback с GitHub — только для УСПЕШНО применённого конфига."""
    try:
        pub = os.path.join(HOME, "vpn_results", "sub-yota", "vin-sbx.json")
        os.makedirs(os.path.dirname(pub), exist_ok=True)
        json.dump(c, open(pub, "w", encoding="utf-8"), ensure_ascii=False, indent=4)
    except Exception as e:
        log("не смог сохранить публичную копию vin-sbx.json: %s" % e)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-apply", action="store_true", help="только собрать и проверить")
    ap.add_argument("--src", default="", help="готовый файл со ссылками нод")
    args = ap.parse_args()

    if not os.path.exists(GEO):
        log("ОШИБКА: нет базы %s" % GEO)
        return 1
    tmp = tempfile.mkdtemp(prefix="vin_")
    atexit.register(shutil.rmtree, tmp, ignore_errors=True)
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
    prefs = {"proxy": "auto"}
    if _gdef:
        prefs["gcp"] = _gdef
    for o in c.get("outbounds", []):
        if o.get("type") == "selector":
            mem = o.get("outbounds") or []
            # media/video: первым идёт свой NaiveProxy (play2go/vdsina), затем fast/video-auto.
            if o.get("tag") in ("video", "media"):
                want = next((m for m in mem if m in ("my-naive-play2go", "my-naive")), None)
                if not want and "video-auto" in mem:
                    want = "video-auto"
                if not want and "fast" in mem:
                    want = "fast"
            else:
                want = prefs.get(o.get("tag"))
            if want and want in mem:
                o["default"] = want
    # Сохраняем рабочие ноды текущего конфига роутера в urltest-группах auto/video-auto:
    # новый конфиг из N100-geo может не работать с сети Винокуровой (17.12 — полный
    # аутэдж после пуша 12 нод vles-*), а старые живые ноды дадут fallback.
    try:
        rr = rssh("cat /etc/sing-box/config.json")
        old = json.loads(rr.stdout or "{}")
        old_out = {o.get("tag"): o for o in old.get("outbounds", []) if o.get("tag")}
        old_auto = []
        for g in old.get("outbounds", []):
            if g.get("type") == "urltest" and g.get("tag") in ("auto", "video-auto"):
                old_auto += [m for m in (g.get("outbounds") or []) if m in old_out]
        old_auto = list(dict.fromkeys(old_auto))
        new_by_tag = {o.get("tag"): o for o in c.get("outbounds", []) if o.get("tag")}
        old_gcp, old_proxy = [], []
        for g in old.get("outbounds", []):
            if g.get("type") == "selector" and g.get("tag") == "gcp":
                old_gcp = [m for m in (g.get("outbounds") or []) if m in old_out
                           and not m.startswith(("my-", "storervpn", "auto", "gcp", "proxy", "video", "media"))]
            if g.get("type") == "selector" and g.get("tag") == "proxy":
                old_proxy = [m for m in (g.get("outbounds") or []) if m in old_out
                             and not m.startswith(("my-", "storervpn", "auto", "gcp", "proxy", "video", "media"))]
        old_gcp = list(dict.fromkeys(old_gcp))
        old_proxy = list(dict.fromkeys(old_proxy))
        keep = []
        for tag in old_auto:
            if tag.startswith(("my-", "storervpn", "auto", "video-", "gcp", "proxy", "media")):
                continue
            if tag not in new_by_tag:
                c["outbounds"].append(old_out[tag])
                new_by_tag[tag] = old_out[tag]
            keep.append(tag)
        for tag in old_gcp + old_proxy:
            if tag not in new_by_tag:
                c["outbounds"].append(old_out[tag])
                new_by_tag[tag] = old_out[tag]
        for o in c.get("outbounds", []):
            if o.get("type") == "urltest" and o.get("tag") in ("auto", "video-auto"):
                cur = list(o.get("outbounds") or [])
                for tag in keep:
                    if tag not in cur:
                        cur.append(tag)
                o["outbounds"] = cur
            elif o.get("type") == "urltest" and o.get("tag") == "gcp-auto":
                cur = list(o.get("outbounds") or [])
                for tag in old_gcp:
                    if tag not in cur:
                        cur.append(tag)
                o["outbounds"] = cur
            elif o.get("type") == "selector" and o.get("tag") == "proxy":
                cur = list(o.get("outbounds") or [])
                for tag in old_proxy:
                    if tag not in cur:
                        cur.append(tag)
                o["outbounds"] = cur
        if keep or old_gcp or old_proxy:
            log("сохранены рабочие ноды прошлого конфига: auto=%s gcp=%s proxy=%s"
                % (keep[:8], old_gcp[:8], old_proxy[:8]))
    except Exception as e:
        log("не смог перенести ноды прошлого конфига: %s" % e)
    json.dump(c, open(cfg, "w", encoding="utf-8"), ensure_ascii=False, indent=4)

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
                 "c=000; for i in 1 2 3; do c=$(curl -s -m 10 --socks5-hostname 127.0.0.1:1080 -o /dev/null "
                 "-w '%{http_code}' https://www.gstatic.com/generate_204); [ \"$c\" = 204 ] && break; sleep 3; done; "
                 "echo socks204=$c")
        res = (v.stdout or "") + (v.stderr or "")
        m = re.search(r"socks204=(\d+)", res)
        code = m.group(1) if m else ""
        if code != "204":
            rb = rssh("cp /etc/sing-box/config.json.bak-vinpush /etc/sing-box/config.json; "
                      "/etc/init.d/sing-box restart; sleep 5; /etc/init.d/sing-box status 2>&1 | head -1; "
                      "curl -s -m 10 --socks5-hostname 127.0.0.1:1080 -o /dev/null "
                      "-w 'rollback204=%{http_code}\\n' https://www.gstatic.com/generate_204")
            log("новый конфиг не тянет с сети роутера (socks204=%s) — ОТКАТ на предыдущий:\n" % code
                + ((rb.stdout or "") + (rb.stderr or "")).strip())
            return 1
        _save_public(c)
        log("применено на роутере:\n" + res.strip())
        return 0
    log("ОШИБКА применения: %s" % out[-300:])
    return 1


if __name__ == "__main__":
    sys.exit(main())
