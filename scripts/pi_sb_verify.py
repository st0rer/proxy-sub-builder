#!/usr/bin/env python3
"""pi_sb_verify.py — проверка нод с малинки через sing-box (вместо mihomo 1.18).

Зачем: mihomo 1.18.10 на Cortex-A53 не обновить (новее — segfault), а anytls и tuic
он не знает вообще (`unsupport proxy type: anytls`). sing-box 1.14.4 arm64 на этой
же малинке работает и умеет оба протокола.

  pi_sb_verify.py <sb.json> <nodes.json> <out.json>

nodes.json: [{"name": "N0", "port": 21000, "link": "anytls://...", "dst": ["ip", 443]}]
Конфиг sing-box со socks-слушателями уже собран на N100 (там же парсеры).
"""
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time

SB = "/opt/vpntest/sing-box"
SB_PROBE = "/opt/vpntest/sb-probe"
# Один URL — источник ложных отсевов: замер 16.11 на 42 отвергнутых нодах дал
# 4 живых (27% от достижимых). Причина в том, что gstatic у части выходов режется,
# а данные при этом ходят. Поэтому три ступени и одна повторная попытка.
DELAY_STAGES = (
    ("https://www.gstatic.com/generate_204", 5, "gstatic"),
    ("http://cp.cloudflare.com/generate_204", 6, "cp-cf"),
)
QUIC_PROTOS = ("hy2", "hysteria2", "hysteria", "tuic")
# Для Yota LTE: 1.2 МБ достаточно для выхода из TCP Slow Start и замера скорости для большего числа нод в бюджете 45 МБ
SPEED_URL = os.environ.get("SPEED_URL", "https://speed.cloudflare.com/__down?bytes=1200000")
SPEED_TOP = int(os.environ.get("SPEED_TOP", "30"))
BUDGET_MB = float(os.environ.get("BUDGET_MB", "45"))
DELAY_TIMEOUT = int(os.environ.get("DELAY_TIMEOUT", "12"))
DNS_Q = bytes.fromhex("abcd01000001000000000000076578616d706c6503636f6d0000010001")


def socks5_udp_dns(port, dst=("1.1.1.1", 53), timeout=5.0):
    """UDP через SOCKS5: реальный DNS-запрос. TCP-проверка о UDP ничего не говорит,
    а звонки Telegram и QUIC-видео живут только на UDP."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(("127.0.0.1", port))
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return False
        s.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + b"\x00\x00")
        rep = s.recv(10)
        if len(rep) < 10 or rep[1] != 0:
            return False
        relay = (socket.inet_ntoa(rep[4:8]), struct.unpack(">H", rep[8:10])[0])
        if relay[0] == "0.0.0.0" or relay[1] == 0:
            relay = ("127.0.0.1", port)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(timeout)
        pkt = b"\x00\x00\x00\x01" + socket.inet_aton(dst[0]) + struct.pack(">H", dst[1]) + DNS_Q
        u.sendto(pkt, relay)
        data, _ = u.recvfrom(2048)
        u.close()
        if len(data) < 12:
            return False
        dns = data[10:]
        return len(dns) > 12 and dns[3] & 0x0F == 0 and struct.unpack(">H", dns[6:8])[0] > 0
    except Exception:
        return False
    finally:
        s.close()


def mem_avail_mb():
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) // 1024
    except Exception:
        pass
    return 0


def kill_stale():
    killed = 0
    pids = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) == os.getpid():
            continue
        try:
            args = open(f"/proc/{pid}/cmdline", "rb").read().split(b"\0")
        except Exception:
            continue
        if args and any(p in args[0] for p in (b"sing-box", b"mihomo")):
            try:
                os.kill(int(pid), 15)
                pids.append(int(pid))
                killed += 1
            except Exception:
                pass
    if pids:
        time.sleep(1.2)
        # Добиваем зависшие процессы через SIGKILL, освобождая порты 21000+
        for pid in pids:
            try:
                os.kill(pid, 9)
            except Exception:
                pass
    return killed


def sweep(workdir):
    freed = 0
    try:
        for name in os.listdir(workdir):
            p = os.path.join(workdir, name)
            if not os.path.isfile(p):
                continue
            if name.endswith(".log") and os.path.getsize(p) > 512 * 1024:
                os.truncate(p, 0)
                freed += 1
            elif name.endswith((".json", ".yaml")) and name not in ("nodes.json", "sb.json", "out.json"):
                if time.time() - os.path.getmtime(p) > 3600:
                    os.remove(p)
                    freed += 1
    except Exception:
        pass
    return freed


def curl_probe(port, url, max_time, fmt="%{http_code} %{time_total}"):
    r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", fmt, "--max-time", str(max_time),
                        "--socks5-hostname", f"127.0.0.1:{port}", url],
                       capture_output=True, text=True, timeout=max_time + 3)
    return r.stdout.strip().split()


UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"


def check_gemini_gate(port, timeout=5):
    """Проверка доступности Google Gemini и Antigravity (Cloud Code PA).

    1) daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist:
       POST {} -> 401 (или 200) = локация принята, IP чистый. 400/403 = геоблок / отказ.
    2) gemini.google.com/app:
       GET -> 200 = интерфейс Gemini открывается. 403 / sorry = бан IP или капча.

    Возвращает статус: 'ok', 'geoblock', 'sorry' или 'err'.
    Не отсекает ноды ложно при сетевом джиттере мобильного канала.
    """
    cmd_lca = [
        "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
        "--max-time", str(timeout), "--connect-timeout", "3",
        "-X", "POST", "-H", "Content-Type: application/json", "-d", "{}",
        "-A", UA,
        "--socks5-hostname", f"127.0.0.1:{port}",
        "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist",
    ]
    try:
        r_lca = subprocess.run(cmd_lca, capture_output=True, text=True, timeout=timeout + 2)
        glca = r_lca.stdout.strip()
    except Exception:
        glca = "000"

    # Явный региональный отказ со стороны Google Cloud Code (РФ/Иран и т.п.)
    if glca in ("400", "403"):
        return "geoblock"

    cmd_gem = [
        "curl", "-s", "-D", "-", "-o", "/dev/null",
        "--max-time", str(timeout), "--connect-timeout", "3",
        "-A", UA,
        "--socks5-hostname", f"127.0.0.1:{port}",
        "https://gemini.google.com/app",
    ]
    try:
        r_gem = subprocess.run(cmd_gem, capture_output=True, text=True, timeout=timeout + 2)
        hdr = r_gem.stdout
    except Exception:
        hdr = ""

    code, loc = "", ""
    for line in hdr.splitlines():
        if line.startswith("HTTP/"):
            parts = line.split()
            if len(parts) > 1:
                code = parts[1]
        elif line.lower().startswith("location:"):
            loc = line.split(":", 1)[1].strip()

    # Анализ ответов:
    # 1. Явные блокировки
    if "sorry" in loc.lower():
        return "sorry"   # Анти-бот капча Google Sorry
    if code in ("400", "403") or (code.startswith("3") and "not-available" in loc.lower()):
        return "geoblock"

    # 2. Подтверждённый успех
    if code == "200" or (code.startswith("3") and "accounts.google.com" in loc.lower()):
        return "ok"
    if glca in ("401", "200"):
        # Если loadCodeAssist принял локацию, но gemini.google.com дал таймаут из-за
        # радиоканала Yota, нода пригодна для Antigravity и Cloud Code — не отсекаем её ложно.
        return "ok"

    return code or "err"


def _parse_speed_bytes(url):
    m = re.search(r"bytes=(\d+)", url or "")
    return int(m.group(1)) if m else 1200000


def _invoke_sb_probe(nodes, mode="verify", par=16, timeout=7, tries=2,
                     check_16k=True, ip=True, gemini=True, tls_check=False,
                     speed_top=0, speed_par=2, speed_bytes=2500000, speed_timeout=15,
                     speed_samples=1):
    cmd = [
        SB_PROBE,
        "-input", "-",
        "-mode", mode,
        "-par", str(par),
        "-timeout", str(timeout),
        "-tries", str(tries),
        "-check-16k=" + ("true" if check_16k else "false"),
        "-ip=" + ("true" if ip else "false"),
        "-gemini=" + ("true" if gemini else "false"),
        "-tls-check=" + ("true" if tls_check else "false"),
        "-speed-top", str(speed_top),
        "-speed-par", str(speed_par),
        "-speed-bytes", str(speed_bytes),
        "-speed-timeout", str(speed_timeout),
        "-speed-samples", str(speed_samples),
    ]
    try:
        node_timeout = int(os.environ.get("PI_NODE_TIMEOUT", "45"))
    except ValueError:
        node_timeout = 45
    cmd += ["-node-timeout", str(node_timeout)]
    r = subprocess.run(cmd, input=json.dumps({"nodes": nodes}, ensure_ascii=False),
                       capture_output=True, text=True)
    rows = []
    for line in (r.stdout or "").splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    if r.returncode != 0 and not rows:
        return None
    return rows


def run_native_probe(cfg_path, nodes, out_f, avail):
    """Быстрая нативная проверка через /opt/vpntest/sb-probe без sing-box+curl."""
    try:
        cfg_data = json.load(open(cfg_path))
    except Exception:
        return None
    obs_by_tag = {
        ob["tag"]: ob
        for ob in cfg_data.get("outbounds", [])
        if ob.get("tag") and ob.get("type") not in ("direct", "block", "dns")
    }
    probe_nodes = [
        {
            "tag": n["name"],
            "link": n["link"],
            "proto": obs_by_tag[n["name"]].get("type", ""),
            "outbound": obs_by_tag[n["name"]],
        }
        for n in nodes
        if n.get("name") in obs_by_tag
    ]
    if not probe_nodes:
        return None
    probe_by_tag = {p["tag"]: p for p in probe_nodes}

    skip_gemini = os.environ.get("SKIP_GEMINI_GATE") == "1"
    skip_exit_ip = os.environ.get("SKIP_EXIT_IP") == "1"
    need_exit_ip = os.environ.get("REQUIRE_EXIT_IP") == "1"
    allow_ru = os.environ.get("ALLOW_RU") == "1"
    skip_16k = os.environ.get("SKIP_16K_GATE") == "1"
    skip_tls = os.environ.get("SKIP_TLS_CHECK") == "1"
    par = int(os.environ.get("PI_PROBE_PAR", str(40 if avail > 200 else 20)))
    tries = int(os.environ.get("PI_PROBE_TRIES", "2"))

    t0 = time.time()
    print(f"  нативная проверка sb-probe для {len(probe_nodes)} нод (par={par}, tries={tries})…", flush=True)
    p1 = _invoke_sb_probe(
        probe_nodes, mode="verify", par=par, timeout=DELAY_TIMEOUT, tries=tries,
        check_16k=(not skip_16k), ip=(not skip_exit_ip), gemini=(not skip_gemini),
        tls_check=(not skip_tls),
        speed_top=0,
    )
    if p1 is None:
        return None

    by_tag = {r.get("tag", ""): r for r in p1}
    traffic = sum(int(r.get("bytes_used") or 0) for r in p1) / 1e6
    if traffic <= 0:
        traffic = len(probe_nodes) * 0.02

    rows = []
    for n in nodes:
        r = by_tag.get(n["name"], {})
        alive = bool(r.get("alive"))
        tls_mitm = bool(r.get("tls_mitm"))
        delay = int(r.get("delay") or 0) if (alive and not tls_mitm) else 0
        rows.append({
            **n,
            "delay": delay,
            "speed": None,
            "speed_measured": False,
            # UDP-проверка теперь настоящая (DNS через outbound); для старых данных поля нет.
            "udp": bool(r.get("udp_ok")) if alive and not tls_mitm else False,
            "udp_ok": bool(r.get("udp_ok")) if alive and not tls_mitm else False,
            "yt_media_ok": bool(r.get("yt_media_ok")) if alive and not tls_mitm else False,
            "stage": "tls_mitm" if (alive and tls_mitm) else (r.get("stage") or ""),
            "gemini": (r.get("gemini") or ("skip" if skip_gemini else "err")) if (alive and not tls_mitm) else "skip",
            "ag": (str(r.get("ag") or "") if (alive and not tls_mitm) else ""),
            "tg_ok": bool(r.get("tg_ok")) if (alive and not tls_mitm) else False,
            "rt_ok": bool(r.get("rt_ok")) if (alive and not tls_mitm) else False,
            "tls_mitm": tls_mitm,
            "ip": r.get("ip") or "",
            "cc": str(r.get("cc") or "").upper(),
            "yt_ms": int(r.get("yt_ms") or 0),
            "gcountry": str(r.get("gcountry") or ""),
            "high_port": bool(r.get("high_port")),
        })

    live0 = [r for r in rows if r["delay"]]
    mitm_cnt = sum(1 for r in rows if r.get("tls_mitm"))
    gem_ok = sum(1 for r in live0 if r.get("gemini") == "ok")
    ag_ok = sum(1 for r in live0 if str(r.get("ag") or "") in ("200", "401", "ok"))
    tgrt_ok = sum(1 for r in live0 if r.get("tg_ok") and r.get("rt_ok"))
    ru_cnt = sum(1 for r in live0 if r.get("cc") == "RU")
    print(f"  sb-probe фаза 1: {len(live0)} живых за {time.time()-t0:.1f} c, "
          f"Gemini ok: {gem_ok}, AG ok: {ag_ok}, TG+RT ok: {tgrt_ok}, TLS-MITM: {mitm_cnt}, RU: {ru_cnt}", flush=True)

    if not allow_ru:
        rows = [r for r in rows if r.get("cc") != "RU"]
    if need_exit_ip:
        rows = [r for r in rows if not r["delay"] or r.get("ip")]

    live = sorted([r for r in rows if r["delay"]],
                  key=lambda r: (0 if r.get("gemini") == "ok" else 1,
                                 0 if (r.get("tg_ok") and r.get("rt_ok")) else 1,
                                 r["delay"]))
    speed_bytes = _parse_speed_bytes(SPEED_URL)
    speed_samples = max(1, int(os.environ.get("PI_SPEED_SAMPLES", "2")))
    per_mb = max(0.5, (speed_bytes * speed_samples) / 1e6)
    rem_budget = max(0.0, BUDGET_MB - traffic)
    max_speed = min(SPEED_TOP, int(rem_budget // per_mb))
    cands = live[:max_speed]
    if cands:
        sp_nodes = [probe_by_tag[r["name"]] for r in cands if r["name"] in probe_by_tag]
        p2 = _invoke_sb_probe(
            sp_nodes, mode="speed", par=min(max(len(sp_nodes), 2), 6), timeout=DELAY_TIMEOUT,
            tries=1, check_16k=False, ip=False, gemini=False,
            speed_top=len(sp_nodes), speed_par=2, speed_bytes=speed_bytes, speed_timeout=15,
            speed_samples=speed_samples,
        )
        if p2 is not None:
            sp_map = {r.get("tag", ""): r for r in p2}
            traffic += sum(int(r.get("bytes_used") or 0) for r in p2) / 1e6
            for r in cands:
                sr = sp_map.get(r["name"], {})
                r["speed"] = round(float(sr.get("speed_MBps") or 0.0), 2)
                r["speed_measured"] = bool(sr.get("speed_measured", False))
                print(f"  скорость {r['speed']:>5.2f} МБ/с gemini={r.get('gemini', 'skip')}  {r['link'][:44]}", flush=True)
    elif live and BUDGET_MB - traffic < per_mb:
        print(f"  бюджет {BUDGET_MB} МБ исчерпан — скорость дальше не меряю", flush=True)

    tail = live[len(cands):]
    tail_bytes = int(os.environ.get("PI_TAIL_SPEED_BYTES", "131072"))
    tail_mb = max(0.15, tail_bytes / 1e6)
    max_tail = int(max(0.0, BUDGET_MB - traffic) // tail_mb)
    tail_cands = tail[:max_tail]
    if tail_cands and tail_bytes > 0:
        t_nodes = [probe_by_tag[r["name"]] for r in tail_cands if r["name"] in probe_by_tag]
        p3 = _invoke_sb_probe(
            t_nodes, mode="speed", par=min(max(len(t_nodes), 2), 8), timeout=DELAY_TIMEOUT,
            tries=1, check_16k=False, ip=False, gemini=False,
            speed_top=len(t_nodes), speed_par=4, speed_bytes=tail_bytes, speed_timeout=10,
        )
        if p3 is not None:
            t_map = {r.get("tag", ""): r for r in p3}
            traffic += sum(int(r.get("bytes_used") or 0) for r in p3) / 1e6
            t_ok, t_zero = 0, 0
            for r in tail_cands:
                sr = t_map.get(r["name"], {})
                r["speed"] = round(float(sr.get("speed_MBps") or 0.0), 2)
                r["speed_measured"] = bool(sr.get("speed_measured", False))
                if r["speed"] > 0:
                    t_ok += 1
                else:
                    t_zero += 1
            print(f"  добор замера скорости ({tail_bytes // 1024} КБ) для {len(tail_cands)} нод: едут {t_ok}, встали {t_zero}", flush=True)

    # Повторный замер для «нулевых»: живая нода, у которой замер сорвался на конгестии/таймауте,
    # иначе вылетает из подписки как «живая без скорости» (15.12 таких было 9 из 40).
    zc = [r for r in live if r.get("speed_measured") and float(r.get("speed") or 0) < 0.02]
    if zc and os.environ.get("PI_RETRY_ZERO_SPEED", "1") == "1":
        zb = int(os.environ.get("PI_ZERO_SPEED_BYTES", "131072"))
        z_nodes = [probe_by_tag[r["name"]] for r in zc if r["name"] in probe_by_tag]
        p4 = _invoke_sb_probe(
            z_nodes, mode="speed", par=min(max(len(z_nodes), 2), 4), timeout=25,
            tries=1, check_16k=False, ip=False, gemini=False,
            speed_top=len(z_nodes), speed_par=3, speed_bytes=zb, speed_timeout=22,
        )
        if p4 is not None:
            z_map = {r.get("tag", ""): r for r in p4}
            traffic += sum(int(r.get("bytes_used") or 0) for r in p4) / 1e6
            z_ok = 0
            for r in zc:
                sr = z_map.get(r["name"], {})
                sp2 = round(float(sr.get("speed_MBps") or 0.0), 2)
                if sp2 > float(r.get("speed") or 0):
                    r["speed"] = sp2
                    r["speed_measured"] = bool(sr.get("speed_measured", False))
                    if sp2 > 0:
                        z_ok += 1
            print(f"  повторный замер для {len(zc)} нулевых: поехали {z_ok}", flush=True)

    live_final = [r for r in rows if r["delay"]]
    json.dump(rows, open(out_f, "w"))
    print(f"итог: {len(live_final)} из {len(nodes)} живых, трафик ≈ {traffic:.1f} МБ", flush=True)
    return 0


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        return 2
    cfg, nodes_f, out_f = sys.argv[1:4]
    nodes = json.load(open(nodes_f))
    workdir = os.path.dirname(cfg)

    killed = kill_stale()
    if killed:
        print(f"  добил висящих sing-box: {killed}", flush=True)
    swept = sweep(workdir)
    if swept:
        print(f"  убрал старых файлов: {swept}", flush=True)
    avail = mem_avail_mb()
    if avail < 120:
        print(f"мало памяти ({avail} МБ) — прогон отменён", file=sys.stderr)
        return 4

    def tcp_ok(n):
        if n["link"].split("://")[0] in QUIC_PROTOS:
            return True          # у QUIC TCP-порт закрыт штатно
        dst = n.get("dst")
        if dst:
            h, p = dst[0], dst[1]
        else:
            host = n["link"].split("://", 1)[1].split("#")[0]
            if "@" in host:
                host = host.split("@", 1)[1]
            host = host.split("?")[0].split("/")[0]
            h, _, p = host.rpartition(":")
            if not h:
                h, p = host, "443"
        try:
            port_num = int(p)
        except Exception:
            return False
        # На мобильном интернете (Yota 4G через модем) часто случаются задержки
        # радиоканала (RRC-переходы, джиттер). Таймаут 4.5 с + 1 ретрай на 3.5 с
        # спасают до 30% ложно-отсеянных узлов.
        for attempt, to in enumerate((4.5, 3.5)):
            s = socket.socket()
            s.settimeout(to)
            try:
                s.connect((h, port_num))
                return True
            except Exception:
                pass
            finally:
                s.close()
        return False

    import concurrent.futures as cf
    t0 = time.time()
    with cf.ThreadPoolExecutor(max_workers=16) as ex:
        flags = list(ex.map(tcp_ok, nodes))
    nodes = [n for n, ok in zip(nodes, flags) if ok]
    print(f"  фаза 0 (TCP): {len(nodes)} из {len(flags)} достижимы, {time.time()-t0:.1f} c", flush=True)
    if not nodes:
        json.dump([], open(out_f, "w"))
        return 0

    if os.environ.get("PI_USE_SB_PROBE", "1") == "1" and os.path.exists(SB_PROBE):
        rc = run_native_probe(cfg, nodes, out_f, avail)
        if rc is not None:
            return rc
        print("  sb-probe не сработал, откат на sing-box+curl", flush=True)

    log = open(os.path.join(workdir, "singbox.log"), "w")
    proc = subprocess.Popen([SB, "run", "-c", cfg], stdout=log, stderr=subprocess.STDOUT)
    try:
        # ждём, пока поднимутся listeners (sing-box стартует быстрее mihomo)
        t0 = time.time()
        ready = False
        while time.time() - t0 < 15:
            if proc.poll() is None and os.path.exists(f"/proc/{proc.pid}"):
                time.sleep(1.2)
                ready = True
                break
            time.sleep(0.3)
        if not ready or proc.poll() is not None:
            print("sing-box не поднялся:", open(os.path.join(workdir, "singbox.log")).read()[-600:],
                  file=sys.stderr)
            return 3
        # На Raspberry Pi 3 ровно 4 ядра (Cortex-A53): больше 4 воркеров создаёт
        # перегрузку планировщика ядра и троттлинг CPU. Ограничиваем сверху 4.
        par = min(4, 4 if avail > 250 else 2)

        def try_stages(port, stages):
            """Пройти лестницу URL, вернуть (задержка_мс, метка_этапа) или (0, "")."""
            for url, mt, label in stages:
                out = curl_probe(port, url, mt, "%{http_code} %{size_download} %{time_total}")
                code = out[0] if out else "000"
                size = int(float(out[1])) if len(out) > 2 else 0
                # Проверка размера тела: заглушка (страница воркера, портал оператора)
                # отвечает 200 и проходит по коду, но трафика не везёт. 16 КБ — тот
                # самый запрос, значит меньше 15 КБ пришло не от CDN.
                if code == "200" and "bytes=" in url and size < 15000:
                    code = "short"
                if code in ("204", "200"):
                    return (int(float(out[2]) * 1000) if len(out) > 2 else 1), label
            return 0, ""

        def probe(n):
            delay, stage = try_stages(n["port"], list(DELAY_STAGES))
            udp = socks5_udp_dns(n["port"]) if delay else False
            return {**n, "delay": delay, "speed": None, "speed_measured": False,
                    "udp": udp, "stage": stage}

        rows = []
        with cf.ThreadPoolExecutor(max_workers=par) as ex:
            for r in ex.map(probe, nodes):
                rows.append(r)
                if r["delay"]:
                    print(f"  {r['delay']:>5} мс  udp={'да ' if r['udp'] else 'нет'}  [{r['stage']}]  {r['link'][:42]}",
                          flush=True)

        # Второй проход по «мёртвым» с длинными таймаутами. 2 ступени (10s + 8s)
        # возвращают флапающие ноды, не задерживая прогон на 40+ с на каждый мертвый узел.
        RECOVERY = (("http://cp.cloudflare.com/generate_204", 10, "cp-cf-r"),
                    ("https://www.gstatic.com/generate_204", 8, "gstatic-r"))
        dead = [r for r in rows if not r["delay"]]
        rec_max = int(os.environ.get("RECOVERY_MAX", "140"))
        if dead and os.environ.get("NO_RECOVERY") != "1":
            subset = dead[:rec_max]
            skipped = len(dead) - len(subset)
            print(f"  второй проход по {len(subset)} мёртвым (длинные таймауты)"
                  + (f", пропущено {skipped} сверх лимита RECOVERY_MAX" if skipped else ""),
                  flush=True)
            def redo(r):
                delay, stage = try_stages(r["port"], RECOVERY)
                if delay:
                    udp = socks5_udp_dns(r["port"])
                    print(f"  +{delay:>5} мс  [{stage}]  {r['link'][:42]}", flush=True)
                    return {**r, "delay": delay, "stage": stage, "udp": udp}
                return r
            t1 = time.time()
            with cf.ThreadPoolExecutor(max_workers=par) as ex:
                fixed = list(ex.map(redo, subset))
            by_port = {r["port"]: r for r in fixed}
            rows = [by_port.get(r["port"], r) for r in rows]
            print(f"  второй проход: {time.time()-t1:.0f} c, живых стало "
                  f"{sum(1 for r in rows if r['delay'])}", flush=True)

        def fast_exit_info(port):
            """Быстрый запрос выходного IP и страны через cdn-cgi/trace (~250 Б) с резервом ipify."""
            try:
                out = subprocess.run(["curl", "-s", "--max-time", "4", "--connect-timeout", "3",
                                      "--socks5-hostname", f"127.0.0.1:{port}",
                                      "http://cp.cloudflare.com/cdn-cgi/trace"],
                                     capture_output=True, text=True, timeout=5)
                if out.returncode == 0 and "ip=" in (out.stdout or ""):
                    kv = dict(line.split("=", 1) for line in out.stdout.splitlines() if "=" in line)
                    ip = kv.get("ip", "").strip()
                    cc = kv.get("loc", "").strip().upper()
                    if ip:
                        return ip, cc
            except Exception:
                pass
            try:
                out = subprocess.run(["curl", "-s", "--max-time", "4", "--connect-timeout", "3",
                                      "--socks5-hostname", f"127.0.0.1:{port}",
                                      "https://api.ipify.org?format=json"],
                                     capture_output=True, text=True, timeout=5)
                j = json.loads(out.stdout or "{}")
                return (j.get("ip") or "").strip(), ""
            except Exception:
                return "", ""

        live0 = [r for r in rows if r["delay"]]
        skip_gemini = os.environ.get("SKIP_GEMINI_GATE") == "1"
        skip_exit_ip = os.environ.get("SKIP_EXIT_IP") == "1"
        need_exit_ip = os.environ.get("REQUIRE_EXIT_IP") == "1"
        allow_ru = os.environ.get("ALLOW_RU") == "1"

        # Объединяем проверку гейта Gemini и выходного IP/страны в один параллельный проход
        def verify_live(r):
            gres = check_gemini_gate(r["port"]) if not skip_gemini else "skip"
            ip, cc = ("", "") if skip_exit_ip else fast_exit_info(r["port"])
            return {**r, "gemini": gres, "ip": ip, "cc": cc}

        if live0:
            print(f"  проверка гейта Gemini/Antigravity и выходного IP для {len(live0)} живых нод…", flush=True)
            t_gate = time.time()
            with cf.ThreadPoolExecutor(max_workers=par) as ex:
                rows_live = list(ex.map(verify_live, live0))
            live_map = {r["name"]: r for r in rows_live}
            rows = [live_map.get(r["name"], r) for r in rows]
            gem_ok = sum(1 for r in rows_live if r.get("gemini") == "ok")
            ru_cnt = sum(1 for r in rows_live if r.get("cc") == "RU")
            print(f"  гейт Gemini/Antigravity пройден: {gem_ok} из {len(live0)}, RU-выходов: {ru_cnt} ({time.time()-t_gate:.1f} c)", flush=True)

        if not allow_ru:
            rows = [r for r in rows if r.get("cc") != "RU"]
        if need_exit_ip:
            rows = [r for r in rows if not r["delay"] or r.get("ip")]
        traffic = len(nodes) * 0.009
        # Приоритет в замере скорости: сначала ноды, прошедшие гейт Gemini/Antigravity,
        # чтобы вписаться в BUDGET_MB именно нужными для работы нодами!
        live = sorted([r for r in rows if r["delay"]],
                      key=lambda r: (0 if r.get("gemini") == "ok" else 1, r["delay"]))
        for r in live[:SPEED_TOP]:
            if traffic >= BUDGET_MB:
                print(f"  бюджет {BUDGET_MB} МБ исчерпан — скорость дальше не меряю", flush=True)
                break
            out = curl_probe(r["port"], SPEED_URL, 15, "%{speed_download}")
            try:
                r["speed"] = round(float(out[0]) / 1e6, 2) if out else 0.0
                r["speed_measured"] = True
            except ValueError:
                r["speed"] = 0.0
                r["speed_measured"] = True
            traffic += 2.5
            print(f"  скорость {r['speed']:>5.2f} МБ/с gemini={r.get('gemini', 'skip')}  {r['link'][:44]}", flush=True)

        # Проверка реальной передачи данных (16 КБ) для остальных живых нод вне SPEED_TOP:
        # отлавливает ноды, которые пропускают только 204 (0 байт), но виснут под ТСПУ на 16 КБ.
        rest_live = [r for r in live[SPEED_TOP:] if r.get("stage") != "body16k"]
        if rest_live and os.environ.get("SKIP_16K_GATE") != "1" and traffic < BUDGET_MB:
            def _chk16(r):
                out = curl_probe(r["port"], "https://speed.cloudflare.com/__down?bytes=16384",
                                 10, "%{http_code} %{size_download}")
                code = out[0] if out else "000"
                sz = int(float(out[1])) if len(out) > 1 else 0
                return r, (code == "200" and sz >= 15000)

            stalled = 0
            with cf.ThreadPoolExecutor(max_workers=par) as ex:
                for r, ok16 in ex.map(_chk16, rest_live):
                    traffic += 0.016
                    if not ok16:
                        r["delay"] = 0
                        r["stage"] = "stall16k"
                        stalled += 1
            if stalled:
                print(f"  16KB-контроль отбросил залипающих (ТСПУ/заглушка): {stalled} из {len(rest_live)}", flush=True)

        live_final = [r for r in rows if r["delay"]]
        json.dump(rows, open(out_f, "w"))
        print(f"итог: {len(live_final)} из {len(nodes)} живых, трафик ≈ {traffic:.1f} МБ", flush=True)
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        log.close()


if __name__ == "__main__":
    raise SystemExit(main())
