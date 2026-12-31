#!/usr/bin/env python3
"""discover_sources.py — периодический поиск новых публичных фидов на GitHub/GitLab.

Не запускается внутри 4-часового refresh: это отдельный лёгкий источник
кандидатов (1-2 раза в сутки). Найденные URL складываются в
$CACHE/discovered_sources.json, а scan_any.dynamic_community_sources() добавляет
их в общий collect. Дальше работают существующие таймауты, карантин мёртвых
источников и UCB/ROI — мусорные/блоатерные фиды сами выпадают.

Запуск:
  python3 scripts/discover_sources.py [--max-new 15] [--max-repos 24]
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import paths  # noqa: E402

OUT = os.path.join(paths.CACHE, "discovered_sources.json")
UA = "Mozilla/5.0 (hermes-source-discovery)"
ALLOW_EXT = (".txt", ".yaml", ".yml", ".json", ".conf", ".list")
FILE_KEYWORDS = ("vless", "v2ray", "hy2", "hysteria", "clash", "proxy", "nodes",
                 "config", "sub", "reality", "trojan", "mixed", "all", "list")
BAD_PATH = ("readme", "license", "changelog", ".github/", "docs/", "doc/",
            "examples/", "node_modules/", "package.json", "package-lock.json",
            "yarn.lock", "dockerfile", "requirements", "setup.py", "tsconfig",
            "test/", "tests/", ".git/")
LINK_RE = re.compile(
    r'(?:vless|vmess|trojan|ss|ssr|hy2|hysteria2|hysteria|tuic|anytls|juicity)://[^\s"\'<>]+'
)


def gh_token():
    for k in ("GITHUB_TOKEN", "GH_TOKEN"):
        v = os.environ.get(k, "").strip()
        if v:
            return v
    p = os.path.join(paths.SECRETS, "gh_token")
    try:
        v = open(p, encoding="utf-8").read().strip()
        if v:
            return v
    except OSError:
        pass
    try:
        v = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True,
                           timeout=8, check=True).stdout.strip()
        if v:
            return v
    except Exception:
        pass
    return ""


def api_get(url, token="", timeout=20, max_bytes=8_000_000):
    hdr = {"User-Agent": UA, "Accept": "application/vnd.github+json"}
    if token and "api.github.com" in url:
        hdr["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, headers=hdr)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        if "api.github.com" not in url and "gitlab.com/api" not in url:
            # raw-файл: не тянем больше max_bytes
            return r.read(max_bytes)
        return json.loads(r.read(max_bytes).decode("utf-8", "replace"))


def _existing_known():
    """URL-ы, уже присутствующие в статических источниках или кэше поиска."""
    known = set()
    try:
        import scan_any as sa
        for v in sa.SOURCES.values():
            any_url = str(v)
            known.add(any_url if any_url.startswith("http")
                      else "https://raw.githubusercontent.com/" + any_url)
    except Exception:
        pass
    try:
        d = json.load(open(OUT, encoding="utf-8"))
        for meta in (d.get("sources") or {}).values():
            if isinstance(meta, dict) and meta.get("url"):
                known.add(meta["url"])
    except Exception:
        pass
    return known


def candidate_file(path, size):
    """Подходит ли файл в дереве репозитория под прокси-фид (без скачивания)."""
    p = str(path or "").strip().lstrip("./")
    if not p or not size or size < 200 or size > 2_500_000:
        return False
    low = p.lower()
    if any(b in low for b in BAD_PATH):
        return False
    if "archive/" in low or "broken" in low:
        return False
    if not low.endswith(ALLOW_EXT):
        return False
    base = low.rsplit("/", 1)[-1]
    if base.startswith(("." , "readme", "license", "changelog")):
        return False
    # ключевые слова либо в имени файла, либо в родительской папке
    return any(k in low for k in FILE_KEYWORDS)


def _link_count(raw):
    """Проверяем содержимое: plain/base64/yaml-фид должен содержать ссылки."""
    try:
        text = raw[:1_000_000].decode("utf-8", "ignore")
    except Exception:
        return 0
    n = len(LINK_RE.findall(text))
    if n >= 2:
        return n
    # base64-строки (в т.ч. без паддинга) — часть подписок отдаётся целиком в base64
    import base64
    for m in re.finditer(r"[A-Za-z0-9+/=_-]{80,}", text):
        s = m.group(0)
        try:
            dec = base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "ignore")
            n += len(LINK_RE.findall(dec))
        except Exception:
            pass
        if n >= 2:
            return n
    return n


def validate_source(url):
    try:
        raw = api_get(url, timeout=20, max_bytes=1_500_000)
        if not isinstance(raw, (bytes, bytearray)):
            return 0, ""
        b = bytes(raw)
        n = _link_count(b)
        if n < 2:
            return 0, ""
        return n, hashlib.sha1(b).hexdigest()
    except Exception:
        return 0, ""


def gh_search(token, max_repos=24):
    """Поиск репозиториев GitHub по ключевым словам среди недавних обновлений."""
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=14)).strftime("%Y-%m-%d")
    queries = [
        f"vless in:name,description archived:false pushed:>{since}",
        f"v2ray-configs in:name,description archived:false pushed:>{since}",
        f"hysteria2 in:name,description archived:false pushed:>{since}",
        f"free-v2ray in:name,description archived:false pushed:>{since}",
    ]
    found, seen = [], set()
    for q in queries:
        u = "https://api.github.com/search/repositories?" + urllib.parse.urlencode({
            "q": q, "sort": "updated", "order": "desc", "per_page": 12,
        })
        try:
            data = api_get(u, token=token)
            items = data.get("items") or []
        except Exception as e:
            print(f"github search {q[:28]}: {e}", flush=True)
            continue
        for it in items:
            full = it.get("full_name", "")
            if not full or full in seen or it.get("archived") or it.get("fork"):
                continue
            seen.add(full)
            found.append(it)
        if len(found) >= max_repos:
            break
    return found[:max_repos]


def gh_candidates(repo, token, known, seen_hashes=None):
    """Файлы-кандидаты из дерева GitHub-репозитория + проверка содержимого."""
    seen_hashes = seen_hashes if seen_hashes is not None else set()
    full = repo.get("full_name", "")
    branch = repo.get("default_branch") or "main"
    out = []
    if not full:
        return out
    try:
        data = api_get(
            f"https://api.github.com/repos/{full}/git/trees/{urllib.parse.quote(branch, safe='')}?recursive=1",
            token=token,
        )
        tree = data.get("tree") or []
    except Exception as e:
        print(f"  gh tree {full}: {e}", flush=True)
        return out
    files = []
    for it in tree:
        if it.get("type") != "blob":
            continue
        p = it.get("path", "")
        if candidate_file(p, it.get("size")):
            files.append((it.get("size", 0), p))
    # сначала небольшие файлы с явными именами фидов
    files.sort(key=lambda x: (0 if any(k in x[1].lower() for k in ("vless", "v2ray", "hy2", "clash", "all", "sub")) else 1,
                              x[0]))
    for size, p in files[:3]:
        url = (f"https://raw.githubusercontent.com/{full}/"
               f"{urllib.parse.quote(branch, safe='')}/{urllib.parse.quote(p, safe='/')}")
        if url in known:
            continue
        n, content_sha1 = validate_source(url)
        if not n:
            print(f"  gh reject {full}:{p} (links<2)", flush=True)
            continue
        if content_sha1 in seen_hashes:
            print(f"  gh skip {full}:{p} (same content)", flush=True)
            continue
        seen_hashes.add(content_sha1)
        out.append({
            "provider": "github", "repo": full, "path": p, "url": url,
            "branch": branch, "links": n, "sha1": content_sha1,
            "stars": int(repo.get("stargazers_count") or 0),
            "pushed_at": repo.get("pushed_at") or "",
        })
        if len(out) >= 2:
            break
        print(f"  gh ok {full}:{p} links={n}", flush=True)
    return out


def gl_search(max_repos=12):
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    found, seen = [], set()
    for q in ("v2ray", "vless", "hysteria2"):
        u = "https://gitlab.com/api/v4/projects?" + urllib.parse.urlencode({
            "search": q, "order_by": "last_activity_at", "sort": "desc",
            "per_page": 8, "simple": "true",
        })
        try:
            items = api_get(u, timeout=15) or []
        except Exception as e:
            print(f"gitlab search {q}: {e}", flush=True)
            continue
        for it in items:
            pid = it.get("id")
            full = it.get("path_with_namespace", "")
            if not pid or not full or full in seen or it.get("visibility") != "public":
                continue
            la = str(it.get("last_activity_at") or "")
            if la and la < since:
                continue
            seen.add(full)
            found.append(it)
        if len(found) >= max_repos:
            break
    return found[:max_repos]


def gl_candidates(proj, known, seen_hashes=None):
    seen_hashes = seen_hashes if seen_hashes is not None else set()
    full = proj.get("path_with_namespace", "")
    branch = proj.get("default_branch") or "main"
    pid = proj.get("id")
    out = []
    if not full or not pid:
        return out
    try:
        tree = api_get(
            f"https://gitlab.com/api/v4/projects/{pid}/repository/tree?"
            + urllib.parse.urlencode({"recursive": "true", "per_page": 100}),
            timeout=15,
        )
        if not isinstance(tree, list):
            tree = []
    except Exception as e:
        print(f"  gl tree {full}: {e}", flush=True)
        return out
    files = []
    for it in tree:
        if it.get("type") != "blob":
            continue
        p = it.get("path", "")
        size = it.get("size") or 0
        if candidate_file(p, size or 200):
            files.append((size or 0, p))
    files.sort(key=lambda x: x[0])
    for size, p in files[:2]:
        url = (f"https://gitlab.com/{full}/-/raw/{urllib.parse.quote(branch, safe='')}/"
               f"{urllib.parse.quote(p, safe='/')}")
        if url in known:
            continue
        n, content_sha1 = validate_source(url)
        if not n:
            continue
        if content_sha1 in seen_hashes:
            print(f"  gl skip {full}:{p} (same content)", flush=True)
            continue
        seen_hashes.add(content_sha1)
        out.append({
            "provider": "gitlab", "repo": full, "path": p, "url": url,
            "branch": branch, "links": n, "sha1": content_sha1,
            "stars": int(proj.get("star_count") or 0),
            "pushed_at": proj.get("last_activity_at") or "",
        })
        print(f"  gl ok {full}:{p} links={n}", flush=True)
        if len(out) >= 2:
            break
    return out


def source_name(provider, repo, path, url):
    safe = re.sub(r"[^a-z0-9]+", "_", (repo + "_" + path).lower()).strip("_")
    h = hashlib.sha1(url.encode("utf-8")).hexdigest()[:8]
    return f"{'gh' if provider == 'github' else 'gl'}_{safe[:38]}_{h}"


def load_out():
    try:
        d = json.load(open(OUT, encoding="utf-8"))
        if isinstance(d, dict) and isinstance(d.get("sources"), dict):
            return d
    except Exception:
        pass
    return {"version": 1, "sources": {}}


def merge_discovered(old, new_items, max_new=15, now=None):
    """Объединить старые/новые находки, дедуп по URL, убрать старое/битое."""
    now = time.time() if now is None else now
    srcs = dict(old.get("sources") or {})
    known_urls = {m.get("url") for m in srcs.values() if isinstance(m, dict)}
    added = 0
    for it in new_items:
        url = it.get("url")
        if not url or url in known_urls:
            continue
        if added >= max_new:
            break
        name = source_name(it.get("provider", "github"), it.get("repo", ""), it.get("path", ""), url)
        base = name
        n = 2
        while name in srcs:
            name = f"{base}_{n}"
            n += 1
        srcs[name] = dict(it, name=name, first_seen=now, last_seen=now, ok=True, fail_count=0)
        known_urls.add(url)
        added += 1
    for name, meta in list(srcs.items()):
        if not isinstance(meta, dict):
            srcs.pop(name, None)
            continue
        try:
            age_days = (now - float(meta.get("last_seen") or meta.get("first_seen") or now)) / 86400.0
        except Exception:
            age_days = 999
        if age_days > 30 or int(meta.get("fail_count") or 0) >= 2:
            srcs.pop(name, None)
    if len(srcs) > 80:
        items = sorted(srcs.items(), key=lambda kv: float(kv[1].get("last_seen") or 0), reverse=True)
        srcs = dict(items[:80])
    return {"version": 1, "updated": now, "sources": srcs}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-repos", type=int, default=24)
    ap.add_argument("--max-new", type=int, default=15)
    args = ap.parse_args()
    token = gh_token()
    known = _existing_known()
    seen_hashes = set()
    print(f"github api: {'token' if token else 'anonymous'}; known sources: {len(known)}", flush=True)
    found = []
    gh_repos = gh_search(token, max_repos=args.max_repos) if os.environ.get("DISCOVER_GITHUB", "1") != "0" else []
    for repo in gh_repos:
        if len(found) >= args.max_new:
            break
        try:
            found.extend(gh_candidates(repo, token, known, seen_hashes))
        except Exception as e:
            print(f"gh {repo.get('full_name')}: {e}", flush=True)
    gl_repos = gl_search(max_repos=10) if os.environ.get("DISCOVER_GITLAB", "1") != "0" else []
    for proj in gl_repos:
        if len(found) >= args.max_new:
            break
        try:
            found.extend(gl_candidates(proj, known, seen_hashes))
        except Exception as e:
            print(f"gl {proj.get('path_with_namespace')}: {e}", flush=True)
    old = load_out()
    merged = merge_discovered(old, found, max_new=args.max_new)
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    tmp = OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(merged, f, ensure_ascii=False, indent=1)
    os.replace(tmp, OUT)
    added = len(merged["sources"]) - len(old.get("sources") or {})
    print(f"discovered: candidates={len(found)} added={added} total={len(merged['sources'])} -> {OUT}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
