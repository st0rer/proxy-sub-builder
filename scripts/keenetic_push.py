#!/usr/bin/env python3
"""keenetic_push.py — собрать keenetic-sbx.json (свой WG-ключ + IPv6-endpoint VDS)
и залить на второй Keenetic-клиент (Entware) по приватной сети ZeroTier.

Приватный ключ WG не публикуется: конфиг живёт только на N100 и доставляется
по приватной сети; на роутере — только check / бэкап / замена / рестарт.
"""
import os, re, subprocess, sys, time

HOME = os.path.expanduser("~")
SCRIPTS = os.path.join(HOME, "proxy-sub-builder", "scripts")
CFG = os.path.join(HOME, "vpn_results", "sub-yota", "keenetic-sbx.json")
PW_FILE = os.path.join(HOME, ".hermes", "secrets", "keenetic_root_pw")
LOG = os.path.join(HOME, "vpn_results", "router", "keenetic_push.log")


def _hosts_env():
    out = {}
    try:
        for line in open(os.path.join(HOME, ".hermes", "secrets", "push_hosts.env")):
            if "=" in line and not line.strip().startswith("#"):
                k, v = line.strip().split("=", 1)
                out[k] = v
    except OSError:
        pass
    return out


ENV = _hosts_env()
HOST = os.environ.get("KEENETIC_HOST") or ENV.get("KEENETIC_HOST", "")
PORT = os.environ.get("KEENETIC_SSH_PORT") or ENV.get("KEENETIC_SSH_PORT", "22")


def log(msg):
    line = "[%s] [keenetic_push] %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg)
    print(line)
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def run(argv, timeout=180, **kw):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, **kw)


def ssh(cmd, timeout=120):
    pw = open(PW_FILE).read().strip()
    return run(["sshpass", "-p", pw, "ssh", "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                "-o", "PreferredAuthentications=password",
                "-o", "PubkeyAuthentication=no", "-o", "ConnectTimeout=10",
                "-p", PORT, HOST, cmd], timeout=timeout)


def scp(local, remote, timeout=120):
    pw = open(PW_FILE).read().strip()
    return run(["sshpass", "-p", pw, "scp", "-O", "-P", PORT,
                "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                "-o", "PreferredAuthentications=password",
                "-o", "PubkeyAuthentication=no", local, HOST + ":" + remote], timeout=timeout)


def main():
    r = run([sys.executable, os.path.join(SCRIPTS, "make_sbx_sub.py")], timeout=120)
    if r.returncode != 0:
        log("ОШИБКА make_sbx_sub: " + (r.stderr or r.stdout or "")[-200:])
        return 1
    if not os.path.exists(CFG):
        log("ОШИБКА: нет " + CFG)
        return 1
    r = scp(CFG, "/opt/tmp/lx.new.json")
    if r.returncode != 0:
        log("ОШИБКА scp: " + (r.stderr or "")[-200:])
        return 1
    remote = (
        "set -e; "
        "/opt/bin/sing-box check -c /opt/tmp/lx.new.json || { echo CHECK_FAIL; rm -f /opt/tmp/lx.new.json; exit 1; }; "
        "if cmp -s /opt/tmp/lx.new.json /opt/etc/sing-box/lx.json; then echo SAME; rm -f /opt/tmp/lx.new.json; exit 0; fi; "
        "cp /opt/etc/sing-box/lx.json /opt/etc/sing-box/lx.json.bak-push 2>/dev/null || true; "
        "mv /opt/tmp/lx.new.json /opt/etc/sing-box/lx.json; sync; "
        "/opt/etc/init.d/S99sing-box restart >/dev/null 2>&1 || true; "
        "sleep 6; "
        "ps w | grep -q '[s]ing-box run' && echo APPLIED || { echo RESTART_FAIL; exit 1; }; "
    )
    r = ssh(remote, timeout=120)
    out = (r.stdout or "") + (r.stderr or "")
    if "SAME" in out:
        log("конфиг не изменился")
        return 0
    if "APPLIED" in out:
        v = ssh("sleep 4; c=000; for i in 1 2 3; do "
                "c=$(/opt/bin/curl -s -m 12 --socks5-hostname 192.168.1.1:10808 "
                "-o /dev/null -w '%{http_code}' https://www.gstatic.com/generate_204); "
                "[ \"$c\" = 204 ] && break; sleep 4; done; "
                "echo socks204=$c; "
                "/opt/bin/curl -s -m 10 --socks5 127.0.0.1:10809 -o /dev/null "
                "-w 'wgprobe204=%{http_code} %{time_total}s\\n' "
                "https://www.gstatic.com/generate_204")
        res = (v.stdout or "") + (v.stderr or "")
        m = re.search(r"socks204=(\d+)", res)
        code = m.group(1) if m else ""
        if code != "204":
            rb = ssh("cp /opt/etc/sing-box/lx.json.bak-push /opt/etc/sing-box/lx.json; "
                     "/opt/etc/init.d/S99sing-box restart >/dev/null 2>&1 || true; sleep 6; "
                     "ps w | grep -q '[s]ing-box run' && echo ROLLBACK_APPLIED || echo ROLLBACK_FAIL; "
                     "c=000; for i in 1 2 3; do c=$(/opt/bin/curl -s -m 12 --socks5-hostname 192.168.1.1:10808 "
                     "-o /dev/null -w '%{http_code}' https://www.gstatic.com/generate_204); "
                     "[ \"$c\" = 204 ] && break; sleep 4; done; echo rollback204=$c")
            log("новый конфиг не тянет с сети роутера (socks204=%s) — ОТКАТ на предыдущий: " % code
                + ((rb.stdout or "") + (rb.stderr or "")).strip())
            return 1
        log("применено: " + res.strip())
        return 0
    log("ОШИБКА применения: " + out[-300:])
    return 1


if __name__ == "__main__":
    sys.exit(main())
