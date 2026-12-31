#!/usr/bin/env python3
"""publish_pub.py — выложить подписку в публичный GitHub (repo или gist).

Цель: публичный репозиторий из GITHUB_REPO (raw.githubusercontent.com
доступен из РФ даже когда IP твоего VDS в бане).
Gist используется, если у токена есть scope `gist` (у fine-grained PAT его обычно нет).

Запуск: python3 publish_pub.py [--gist]
Состояние: $PROXY_SUB_HOME/secrets/pub_target.json
"""
import base64, json, os, subprocess, sys, time, urllib.error, urllib.request
from concurrent.futures import ThreadPoolExecutor
import paths  # noqa: E402  (локальные пути проекта)

SUB = os.path.join(paths.OUT, "sub")
STATE = os.path.join(paths.SECRETS, "pub_target.json")
FILES = ["v2ray.txt", "clash.yaml", "nodes.txt", "hy2.txt", "hy2_nodes.txt",
         "vless.txt", "vless_nodes.txt", "reality.txt", "reality_nodes.txt",
         "ss.txt", "ss_nodes.txt", "singbox.json", "index.json",
         # отдельная подписка: только ноды, прошедшие Google-гейт Gemini/Antigravity
         "antigravity.txt", "antigravity-sbx.json",
         # объединённая best-of для телефона: Yota-проверенные первыми + лучшие общие
         "best.txt", "best-nodes.txt"]


GH_TOKEN_FILE = os.path.join(paths.SECRETS, "gh_token")
GIST_TOKEN_FILE = os.path.join(paths.SECRETS, "gist_token")


def gh_token():
    env = os.environ.get("GITHUB_TOKEN")
    if env:
        return env.strip()
    if os.path.exists(GH_TOKEN_FILE):
        t = open(GH_TOKEN_FILE).read().strip()
        if t:
            return t
    try:
        return subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return os.environ.get("GITHUB_TOKEN", "")


def gist_token():
    """Отдельный токен только для gist (classic PAT со scope gist): gh-токен обычно без прав на gist."""
    if os.path.exists(GIST_TOKEN_FILE):
        t = open(GIST_TOKEN_FILE).read().strip()
        if t:
            return t
    return os.environ.get("GIST_TOKEN") or gh_token()


def token(kind="repo"):
    return gist_token() if kind == "gist" else gh_token()


def api(method, path, body=None, raw=False, kind="repo"):
    kw = {"method": method,
          "headers": {"Authorization": "Bearer " + token(kind),
                      "Accept": "application/vnd.github+json",
                      "User-Agent": "hermes-agent"}}
    if body is not None:
        kw["data"] = json.dumps(body).encode()
    # GitHub изредка отдаёт 401/5xx на валидный токен (наблюдалось 16.11.2026:
    # repo publish упал с 401, через минуту тот же токен работал). Одна попытка
    # на этом месте оставляла клиента со старым файлом, поэтому ретраим.
    last = None
    for attempt in range(3):
        req = urllib.request.Request("https://api.github.com" + path, **kw)
        try:
            with urllib.request.urlopen(req, timeout=40) as r:
                data = r.read()
                return data if raw else json.loads(data or b"{}")
        except urllib.error.HTTPError as e:
            body = e.read()[:200].decode("utf-8", "replace")
            last = f"{e.code} {body}"
            if e.code in (401, 403, 429, 500, 502, 503) and attempt < 2:
                time.sleep(4 * (attempt + 1))
                continue
            raise RuntimeError(last)
        except Exception as e:                      # таймауты/обрывы
            last = f"{type(e).__name__} {e}"
            if attempt < 2:
                time.sleep(3 * (attempt + 1))
                continue
            raise RuntimeError(last)
    raise RuntimeError(last or "unknown")


def _collect_secret_values(o, key=""):
    """Собрать значения из чувствительных полей личных нод/ключей."""
    out = []
    sensitive = ("uuid", "path", "password", "passwd", "private_key", "public_key",
                 "header_protection_key", "preshared_key", "server", "address",
                 "sni", "peer", "host")
    if isinstance(o, dict):
        for k, v in o.items():
            kl = str(k).lower()
            if isinstance(v, (dict, list)):
                out += _collect_secret_values(v, kl)
            elif any(s in kl for s in sensitive) and isinstance(v, str) and len(v.strip()) >= 4:
                out.append(v.strip())
    elif isinstance(o, list):
        for v in o:
            out += _collect_secret_values(v, key)
    return out


def _personal_needles():
    """Личные узлы xhttp/naive/WG/AWG: домены, IP, uuid, path и ключи — только в секретах."""
    # Конкретные адреса/домены личных узлов в публичном коде не храним:
    # они читаются из secrets/*.json (extra_node, own_nodes_*, awg/clients,
    # et_gateway), а здесь остаются только общие префиксы тегов.
    vals = ["my-naive", "my-wireguard", "my-easytier", "storervpn-"]
    files = ["extra_node.json", "own_nodes_router.json", "own_nodes_vin.json",
             "awg/clients.json", "et_gateway.json"]
    for fn in files:
        p = os.path.join(paths.SECRETS, fn)
        try:
            with open(p, encoding="utf-8") as f:
                vals += _collect_secret_values(json.load(f))
        except Exception:
            pass
    # dedupe, keep non-empty; avoid 1-2 char junk
    res = []
    seen = set()
    for v in vals:
        v = (v or "").strip()
        if len(v) < 4 or v.lower() in seen:
            continue
        seen.add(v.lower())
        res.append(v)
    return res


def _strip_personal(name, content):
    """Никогда не выкладывать личные узлы (my-*, storervpn-*) и пробные inbound в публичный GitHub."""
    NEEDLES = _personal_needles()
    if name.endswith(".json"):
        try:
            c = json.loads(content)
            if isinstance(c, dict) and "outbounds" in c:
                changed = False
                probes = {"xprobe", "naiveprobe", "naiveprobe2", "wgprobe",
                          "socks-own1", "socks-own2", "socks-own3"}
                bad = []
                for o in c.get("outbounds", []):
                    tag = o.get("tag") or ""
                    blob = json.dumps(o, ensure_ascii=False).lower()
                    if tag.startswith(("my-", "storervpn-")) or any(n.lower() in blob for n in NEEDLES):
                        bad.append(tag)
                # endpoint'ы (например личный WireGuard my-wireguard) тоже не публикуем
                bad_eps = []
                for e in c.get("endpoints", []) or []:
                    tag = e.get("tag") or ""
                    blob = json.dumps(e, ensure_ascii=False).lower()
                    if tag.startswith(("my-", "storervpn-")) or any(n.lower() in blob for n in NEEDLES):
                        bad_eps.append(e)
                        if tag:
                            bad.append(tag)
                        changed = True
                if bad:
                    changed = True
                    c["outbounds"] = [o for o in c["outbounds"] if o.get("tag") not in bad]
                    for o in c["outbounds"]:
                        if o.get("type") in ("selector", "urltest"):
                            m = [x for x in (o.get("outbounds") or []) if x not in bad]
                            o["outbounds"] = m
                            if o.get("default") in bad:
                                o["default"] = ("auto" if "auto" in m else
                                                "video-auto" if "video-auto" in m else
                                                "fast" if "fast" in m else
                                                "auto-all" if "auto-all" in m else
                                                (m or ["direct"])[0])
                if bad_eps:
                    c["endpoints"] = [e for e in c.get("endpoints", []) if e not in bad_eps]
                inb0 = c.get("inbounds", [])
                inb = [i for i in inb0 if i.get("tag") not in probes]
                if len(inb) != len(inb0):
                    changed = True
                    c["inbounds"] = inb
                if isinstance(c.get("route"), dict):
                    rules = c["route"].get("rules", [])
                    nr = []
                    for r in rules:
                        changed_r = False
                        if r.get("outbound") in bad:
                            changed = True
                            continue
                        for k in ("inbound", "inbounds"):
                            if isinstance(r.get(k), list):
                                nk = [x for x in r[k] if x not in probes]
                                if nk != r[k]:
                                    r[k] = nk
                                    changed_r = True
                                    changed = True
                        if changed_r and not r.get("inbound") and not r.get("inbounds"):
                            continue
                        nr.append(r)
                    if changed:
                        if c["route"].get("final") in bad:
                            c["route"]["final"] = "auto" if any(o.get("tag") == "auto" for o in c.get("outbounds", [])) else "direct"
                        c["route"]["rules"] = nr
                if changed:
                    return json.dumps(c, ensure_ascii=False, indent=1)
                return content
        except Exception:
            pass
    lines = [l for l in content.splitlines() if not any(n.lower() in l.lower() for n in NEEDLES)]
    return "\n".join(lines) + ("\n" if content.endswith("\n") and lines else "")


def payload(include_countries=True):
    out = {}
    for f in FILES:
        p = os.path.join(SUB, f)
        if os.path.exists(p):
            out[f] = open(p, encoding="utf-8").read()
    # Разбивка рабочих нод по странам (countries/DE.txt, countries/DE-b64.txt, countries/index.json)
    if include_countries:
        cdir = os.path.join(SUB, "countries")
        if os.path.isdir(cdir):
            for fn in sorted(os.listdir(cdir)):
                if fn.endswith(".txt") or fn == "index.json":
                    p = os.path.join(cdir, fn)
                    if os.path.isfile(p):
                        out[f"countries/{fn}"] = open(p, encoding="utf-8").read()
    # мобильная подписка (проверена с сети Yota) — отдельными файлами с префиксом,
    # чтобы клиент мог держать два профиля и не путать домашние ноды с мобильными
    yota = os.path.join(os.path.dirname(SUB.rstrip("/")), "sub-yota")
    for src, dst in (("nodes-yota.txt", "yota-nodes.txt"), ("yota.txt", "yota.txt"),
                     ("clash.yaml", "yota-clash.yaml"), ("singbox.json", "yota-singbox.json"),
                     ("xray.json", "yota-xray.json"), ("xhttp.txt", "yota-xhttp.txt"),
                     ("sbx.json", "yota-sbx.json"), ("vin-sbx.json", "vin-sbx.json")):
        p = os.path.join(yota, src)
        if os.path.exists(p):
            out[dst] = open(p, encoding="utf-8").read()
    return {k: _strip_personal(k, v) for k, v in out.items()}


def to_repo(repo, branch="main", readme=None):
    """Один коммит на прогон (blobs -> tree -> commit -> ref), без трёх отдельных коммитов."""
    files = payload(include_countries=True)
    if not files:
        raise RuntimeError("нечего публиковать: $PROXY_SUB_HOME/out/sub пуста")
    if readme:
        files["README.md"] = readme
    blobs = {}
    try:
        blob_workers = max(1, int(os.environ.get("PUB_BLOB_WORKERS", "6")))
    except ValueError:
        blob_workers = 6

    def upload_blob(item):
        name, content = item
        r = api("POST", f"/repos/{repo}/git/blobs", {"content": content, "encoding": "utf-8"})
        return name, r["sha"]

    with ThreadPoolExecutor(max_workers=min(blob_workers, max(1, len(files)))) as pool:
        for name, sha in pool.map(upload_blob, files.items()):
            blobs[name] = sha

    try:
        head = api("GET", f"/repos/{repo}/git/ref/heads/{branch}")["object"]["sha"]
    except Exception:
        head = None
    base_tree = None
    if head:
        base_tree = api("GET", f"/repos/{repo}/git/commits/{head}")["tree"]["sha"]

    # Сохраняем неуправляемые файлы (например README.md), но заменяем countries/* целиком,
    # чтобы в репозитории не копились мёртвые файлы стран из прошлых прогонов.
    preserved = []
    use_base = True
    if base_tree:
        try:
            existing = api("GET", f"/repos/{repo}/git/trees/{base_tree}?recursive=1").get("tree", [])
            if isinstance(existing, list):
                for item in existing:
                    if item.get("type") != "blob":
                        continue
                    path = item.get("path", "")
                    if path in files or path.startswith("countries/"):
                        continue
                    preserved.append({"path": path, "mode": item.get("mode", "100644"),
                                      "type": "blob", "sha": item["sha"]})
                use_base = False
        except Exception:
            use_base = True

    entries = preserved + [{"path": n, "mode": "100644", "type": "blob", "sha": s} for n, s in blobs.items()]
    tree_body = {"tree": entries}
    if use_base and base_tree:
        tree_body["base_tree"] = base_tree
    tree = api("POST", f"/repos/{repo}/git/trees", tree_body)["sha"]

    commit_body = {"message": "auto: обновление подписки " + time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
                   "tree": tree, "parents": [head] if head else []}
    commit = api("POST", f"/repos/{repo}/git/commits", commit_body)["sha"]

    if head:
        try:
            api("PATCH", f"/repos/{repo}/git/refs/heads/{branch}", {"sha": commit, "force": False})
        except RuntimeError as e:
            if "422" in str(e) or "fast forward" in str(e).lower():
                # Конкурентный пуш сдвинул HEAD — перечитываем свежий HEAD и повторяем коммит поверх него
                head = api("GET", f"/repos/{repo}/git/ref/heads/{branch}")["object"]["sha"]
                commit_body["parents"] = [head]
                commit = api("POST", f"/repos/{repo}/git/commits", commit_body)["sha"]
                api("PATCH", f"/repos/{repo}/git/refs/heads/{branch}", {"sha": commit, "force": False})
            else:
                raise
    else:
        api("POST", f"/repos/{repo}/git/refs", {"ref": f"refs/heads/{branch}", "sha": commit})
    # read-back: успешный ответ GitHub ещё не значит, что ветка сдвинулась на наш коммит
    got = api("GET", f"/repos/{repo}/git/ref/heads/{branch}")["object"]["sha"]
    if got != commit:
        raise RuntimeError(f"ветка {branch} указывает на {got[:8]}, а не на наш {commit[:8]}")
    return [f"https://raw.githubusercontent.com/{repo}/{branch}/{n}" for n in files if n != "README.md"]


def to_gist():
    st = json.load(open(STATE)) if os.path.exists(STATE) else {}
    gid = st.get("gist_id", "")
    gist_files = {k: v for k, v in payload(include_countries=False).items() if v and v.strip()}
    body = {"description": "Free proxy subscription (auto-refreshed daily)",
            "files": {k: {"content": v} for k, v in gist_files.items()}}
    if gid:
        api("PATCH", f"/gists/{gid}", body, kind="gist")
    else:
        body["public"] = True
        gid = api("POST", "/gists", body, kind="gist")["id"]
        st["gist_id"] = gid
    # read-back: raw.githubusercontent кэшируется, поэтому сверяем через API
    # сверяем все файлы: успешный PATCH ещё не значит, что гист принял каждый
    got_files = api("GET", f"/gists/{gid}", kind="gist")["files"]
    bad = [n for n, c in gist_files.items() if (got_files.get(n) or {}).get("content") != c]
    if bad:
        raise RuntimeError("gist не принял файлы: " + ", ".join(bad))
    user = api("GET", "/user", kind="gist")["login"]
    st["user"] = user
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    json.dump(st, open(STATE, "w"), indent=1)
    os.chmod(STATE, 0o600)
    return [f"https://gist.githubusercontent.com/{user}/{gid}/raw/{n}" for n in gist_files]


def main():
    if not payload():
        print("нет файлов подписки — сначала publish_sub.py")
        return 1
    use_gist = "--gist" in sys.argv
    repo = os.environ.get("GITHUB_REPO", "")
    if not repo and not use_gist and os.path.exists(STATE):
        try:
            st = json.load(open(STATE))
            repo = st.get("repo", "")
            if not repo and st.get("user"):
                repo = f"{st['user']}/proxy-sub"
        except Exception:
            pass
    if not repo and not use_gist:
        print("ошибка: не задан GITHUB_REPO и не найден в secrets/pub_target.json")
        return 1

    def publish_once():
        return to_gist() if use_gist else to_repo(repo)

    try:
        urls = None
        _last = None
        for _att in range(3):
            try:
                urls = publish_once()
                _last = None
                break
            except Exception as _e:
                _last = _e
                _m = str(_e)
                if _att < 2 and any(t in _m for t in ("422", "Tree SHA", "IncompleteRead", "timed out", "timeout", "502", "503", "500", "Connection reset", "RemoteDisconnected", "Connection aborted")):
                    time.sleep(3 * (_att + 1))
                    continue
                raise
        if _last is not None:
            raise _last
    except Exception as e:
        msg = str(e)
        # GitHub отдаёт 401 «Bad credentials» на валидный токен пачками. Второй
        # токен (classic PAT из secrets/gist_token) обычно умеет и repo, и gist.
        alt = gist_token()
        if not use_gist and alt and ("401" in msg or "403" in msg):
            print("repo: основной токен отбит, пробую второй")
            os.environ["GITHUB_TOKEN"] = alt
            try:
                urls = publish_once()
            except Exception as e2:
                print(f"ошибка публикации: {e2}")
                return 1
        else:
            print(f"ошибка публикации: {msg}")
            if use_gist and "403" in msg:
                print("  → токену не хватает прав на gist: нужен classic PAT со scope gist")
                print("    echo '<token>' > $PROXY_SUB_HOME/secrets/gist_token && chmod 600 ...")
            return 1
    print("подписка доступна:")
    for u in urls:
        print("  " + u)
    return 0


if __name__ == "__main__":
    sys.exit(main())
