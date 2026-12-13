#!/usr/bin/env python3
"""Тесты гейта локализации Google, выбора пин-ноды и пула надёжных нод."""
import subprocess
import json
import tempfile
import importlib.util
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
sys.path.insert(0, SCRIPTS)


def _load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(SCRIPTS, name + ".py"))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"не загрузился {name}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


sbgen = _load("sbgen")
pick_pin = _load("pick_pin")
reliable_pool = _load("reliable_pool")


class TestGoogleBad(unittest.TestCase):

    def test_regional_hosts_are_bad(self):
        self.assertTrue(sbgen.google_bad({"google_host": "www.google.com.hk"}))
        self.assertTrue(sbgen.google_bad({"google_host": "google.cn"}))
        self.assertTrue(sbgen.google_bad({"google_host": "www.google.ru"}))
        self.assertTrue(sbgen.google_bad({"google_bad": True}))

    def test_clean_hosts_pass(self):
        self.assertFalse(sbgen.google_bad({"google_host": "www.google.com"}))
        self.assertFalse(sbgen.google_bad({"google_host": "www.google.de"}))
        self.assertFalse(sbgen.google_bad({}))
        self.assertFalse(sbgen.google_bad(None))


class TestPickPinFile(unittest.TestCase):

    def test_only_known_tags(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            pin = os.path.join(d, "pinned_node")
            with open(pin, "w", encoding="utf-8") as f:
                f.write("vles-1\n")
            self.assertEqual(sbgen.pick_pin(pin, ["vles-0", "vles-1"]), "vles-1")
            self.assertEqual(sbgen.pick_pin(pin, ["vles-0"]), "")
            self.assertEqual(sbgen.pick_pin(os.path.join(d, "absent"), ["vles-0"]), "")


class TestPickPin(unittest.TestCase):

    def setUp(self):
        self.cfg = {"outbounds": [
            {"tag": "dead", "type": "vless", "server": "1.1.1.1", "server_port": 443},
            {"tag": "gated", "type": "vless", "server": "2.2.2.2", "server_port": 443},
            {"tag": "best", "type": "anytls", "server": "3.3.3.3", "server_port": 443},
        ]}
        self.geo = {
            "vless|1.1.1.1|443": {"cc": "US"},
            "vless|2.2.2.2|443": {"cc": "DE", "tls_ok": True, "gemini": "ok", "rt": "000"},
            "anytls|3.3.3.3|443": {"cc": "TW", "tls_ok": True, "gemini": "ok", "rt": "200"},
        }

    def test_prefers_gate_then_gemini_then_rt(self):
        self.assertEqual(pick_pin.pick(self.geo, self.cfg), ("best", 7))

    def test_skips_google_tainted_node(self):
        cfg = {"outbounds": [
            {"tag": "hk", "type": "vless", "server": "5.5.5.5", "server_port": 443},
            {"tag": "de", "type": "vless", "server": "6.6.6.6", "server_port": 443},
        ]}
        geo = {
            "vless|5.5.5.5|443": {"tls_ok": True, "gemini": "ok", "google_bad": True},
            "vless|6.6.6.6|443": {"tls_ok": True, "gemini": "ok", "google_host": "www.google.com"},
        }
        self.assertEqual(pick_pin.pick(geo, cfg)[0], "de")

    def test_apply_sets_only_group_members(self):
        cfg = {"outbounds": [
            {"type": "selector", "tag": "proxy", "outbounds": ["a", "b"], "default": "a"},
            {"type": "selector", "tag": "gcp", "outbounds": ["a"], "default": "a"},
        ]}
        self.assertEqual(pick_pin.apply(cfg, "b"), ["proxy"])
        self.assertEqual(cfg["outbounds"][0]["default"], "b")
        self.assertEqual(cfg["outbounds"][1]["default"], "a")


class TestPickPinLatency(unittest.TestCase):
    """Задержка и высокие порты: нода с равным баллом, но медленнее — не пин."""

    def setUp(self):
        self.cfg = {"outbounds": [
            {"tag": "slow", "type": "vless", "server": "1.1.1.1", "server_port": 443},
            {"tag": "fast", "type": "vless", "server": "2.2.2.2", "server_port": 443},
        ]}

    def _e(self, ms1, ms2, port="200"):
        return {"cc": "US", "tls_ok": True, "gemini": "ok", "rt": "200",
                "ag": "401", "google_host": "www.google.com",
                "ms204": ms1, "ms204b": ms2, "p8443": port}

    def test_faster_node_wins_on_equal_score(self):
        geo = {"vless|1.1.1.1|443": self._e(1300, 1250), "vless|2.2.2.2|443": self._e(320, 340)}
        self.assertEqual(pick_pin.pick(geo, self.cfg)[0], "fast")

    def test_old_geo_without_latency_still_works(self):
        geo = {"vless|1.1.1.1|443": {"cc": "US", "tls_ok": True, "gemini": "ok", "rt": "200"},
               "vless|2.2.2.2|443": {"cc": "US", "tls_ok": True, "gemini": "ok", "rt": "200"}}
        self.assertEqual(pick_pin.pick(geo, self.cfg)[0], "slow")

    def test_both_204_failed_is_excluded(self):
        geo = {"vless|1.1.1.1|443": self._e(0, 0), "vless|2.2.2.2|443": self._e(900, 950)}
        self.assertEqual(pick_pin.pick(geo, self.cfg)[0], "fast")

    def test_high_port_check_adds_point(self):
        geo = {"vless|1.1.1.1|443": self._e(300, 310, port="200"),
               "vless|2.2.2.2|443": self._e(300, 310, port="000")}
        # 4 tls + 2 gemini + 2 ag + 1 rt = 9, +1 за высокие порты у "slow"
        self.assertEqual(pick_pin.pick(geo, self.cfg), ("slow", 10))
        self.assertEqual(pick_pin.score(geo["vless|2.2.2.2|443"]), 9)

    def test_sticky_pin_dropped_when_slower_than_1500(self):
        geo = {"vless|1.1.1.1|443": self._e(2100, 2050), "vless|2.2.2.2|443": self._e(300, 310)}
        self.assertEqual(pick_pin.pick(geo, self.cfg, prev="slow")[0], "fast")

    def test_sticky_pin_kept_when_close(self):
        geo = {"vless|1.1.1.1|443": self._e(700, 720), "vless|2.2.2.2|443": self._e(300, 310)}
        self.assertEqual(pick_pin.pick(geo, self.cfg, prev="slow")[0], "slow")


class TestPickPinSpeed(unittest.TestCase):
    """Скорость: пинг не гарантирует трафик (vles-6: 391 мс и 2 КБ/с)."""

    def setUp(self):
        self.cfg = {"outbounds": [
            {"tag": "ping_only", "type": "vless", "server": "1.1.1.1", "server_port": 443},
            {"tag": "real", "type": "vless", "server": "2.2.2.2", "server_port": 443},
        ]}

    def _e(self, speed, ms=300):
        e = {"cc": "US", "tls_ok": True, "gemini": "ok", "rt": "200", "ag": "401",
             "google_host": "www.google.com", "ms204": ms, "ms204b": ms, "p8443": "200"}
        if speed is not None:
            e["speed"] = speed
        return e

    def test_slow_throughput_excluded(self):
        geo = {"vless|1.1.1.1|443": self._e(0.002), "vless|2.2.2.2|443": self._e(0.8)}
        self.assertEqual(pick_pin.pick(geo, self.cfg)[0], "real")

    def test_faster_throughput_wins_on_equal_score(self):
        geo = {"vless|1.1.1.1|443": self._e(0.3), "vless|2.2.2.2|443": self._e(1.2)}
        self.assertEqual(pick_pin.pick(geo, self.cfg)[0], "real")

    def test_unknown_speed_keeps_old_behaviour(self):
        geo = {"vless|1.1.1.1|443": self._e(None), "vless|2.2.2.2|443": self._e(None)}
        self.assertEqual(pick_pin.pick(geo, self.cfg)[0], "ping_only")

    def test_good_gate_fast_node_beats_slow_one(self):
        # оба прошли полный гейт; скорость решает, а не порядок в конфиге
        geo = {"vless|1.1.1.1|443": self._e(0.28), "vless|2.2.2.2|443": self._e(2.4)}
        self.assertEqual(pick_pin.pick(geo, self.cfg)[0], "real")

    def test_slow_youtube_ttfb_excluded(self):
        # vles-0-подобная нода: полоса есть, но Google душит — TTFB 8 с
        geo = {"vless|1.1.1.1|443": {**self._e(2.0), "yt_ms": 8000},
               "vless|2.2.2.2|443": {**self._e(0.6), "yt_ms": 900}}
        self.assertEqual(pick_pin.pick(geo, self.cfg)[0], "real")

    def test_fast_youtube_ttfb_preferred(self):
        geo = {"vless|1.1.1.1|443": {**self._e(2.0), "yt_ms": 3500},
               "vless|2.2.2.2|443": {**self._e(0.6), "yt_ms": 800}}
        self.assertEqual(pick_pin.pick(geo, self.cfg)[0], "real")

    def test_speed_bonus_point(self):
        # 4 tls + 2 gemini + 2 ag + 1 rt + 1 p8443 = 10; скорость >=0.5 даёт +1
        self.assertEqual(pick_pin.score(self._e(1.5)), 11)
        self.assertEqual(pick_pin.score(self._e(0.2)), 10)


class TestReliablePool(unittest.TestCase):

    def test_verdict_rules(self):
        ok = {"tg": "302", "gemini": "200", "bytes16": 16384, "google_host": "www.google.com"}
        self.assertTrue(reliable_pool.verdict(ok))
        self.assertFalse(reliable_pool.verdict({**ok, "google_bad": True}))
        self.assertFalse(reliable_pool.verdict({**ok, "gemini": "sorry"}))
        self.assertFalse(reliable_pool.verdict({**ok, "bytes16": 1024}))
        self.assertFalse(reliable_pool.verdict({**ok, "tg": "000"}))
        self.assertFalse(reliable_pool.verdict(None))

    def test_candidate_thresholds(self):
        rows = {
            "a": {"runs_ok": 30, "runs_total": 32, "consecutive_fails": 0},
            "b": {"runs_ok": 5, "runs_total": 9, "consecutive_fails": 0},
            "c": {"runs_ok": 40, "runs_total": 41, "consecutive_fails": 3},
        }
        got = [l for l, _ in reliable_pool.candidates(rows, min_runs=15, max_fails=0, limit=0)]
        self.assertEqual(got, ["a"])


    def test_verdict_accepts_204_and_rejects_loadcodeassist_geoblock(self):
        self.assertTrue(reliable_pool.verdict({
            "tg": "302", "gemini": "204", "ag": "401", "bytes16": 16384, "google_host": "www.google.com",
        }))
        self.assertFalse(reliable_pool.verdict({
            "tg": "302", "gemini": "200", "ag": "400", "bytes16": 16384, "google_host": "www.google.com",
        }))

    def test_check_live_passes_urls_to_curl(self):
        from unittest.mock import MagicMock, patch
        seen_cmds = []
        def fake_run(cmd, **kwargs):
            seen_cmds.append(cmd)
            url = cmd[-1]
            if "16384" in url:
                return MagicMock(returncode=0, stdout="200:16384")
            if "google.com/" in url:
                return MagicMock(returncode=0, stdout="https://www.google.com/")
            if "loadCodeAssist" in url:
                return MagicMock(returncode=0, stdout="401")
            if "api.telegram.org" in url:
                return MagicMock(returncode=0, stdout="302:0")
            if "gemini.google.com" in url:
                return MagicMock(returncode=0, stdout="204:0")
            return MagicMock(returncode=0, stdout="200:0")

        with patch.object(reliable_pool.subprocess, "Popen") as mp,              patch.object(reliable_pool.subprocess, "run", side_effect=fake_run):
            parsed = [("vless://1@1.1.1.1:443", {"type": "vless", "server": "1.1.1.1", "server_port": 443})]
            res = reliable_pool.check_live(parsed, socks_port=18182, clash_port=19192, timeout=3)
        self.assertEqual(len(res), 1)
        info = next(iter(res.values()))
        self.assertEqual(info["bytes16"], 16384)
        self.assertEqual(info["ag"], "401")
        self.assertTrue(reliable_pool.verdict(info))
        curl_cmds = [c for c in seen_cmds if c and c[0] == "curl" and "--socks5-hostname" in c]
        self.assertTrue(all(c[-1].startswith("https://") for c in curl_cmds))

    def test_pick_pin_skips_hk_and_loadcodeassist_geoblock(self):
        cfg = {"outbounds": [
            {"tag": "hk_ip", "type": "vless", "server": "1.1.1.1", "server_port": 443},
            {"tag": "ag_bad", "type": "vless", "server": "2.2.2.2", "server_port": 443},
            {"tag": "us_ok", "type": "vless", "server": "3.3.3.3", "server_port": 443},
        ]}
        geo = {
            "vless|1.1.1.1|443": {"cc": "HK", "tls_ok": True, "gemini": "ok", "google_host": "www.google.com"},
            "vless|2.2.2.2|443": {"cc": "US", "tls_ok": True, "gemini": "ok", "ag": "400", "google_host": "www.google.com"},
            "vless|3.3.3.3|443": {"cc": "US", "tls_ok": True, "gemini": "ok", "ag": "401", "google_host": "www.google.com"},
        }
        tag, sc = pick_pin.pick(geo, cfg)
        self.assertEqual(tag, "us_ok")
        self.assertEqual(sc, 8)



    def test_bench_mode_no_gcp_rule(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, 'nodes.txt')
            cfg_p = os.path.join(td, 'cfg.json')
            open(src, 'w').write(
                'vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=tcp#US\n'
            )
            env = {**os.environ, 'SINGBOX_SOURCE': src, 'SINGBOX_CONFIG': cfg_p,
                   'SINGBOX_NO_OWN': '1', 'SINGBOX_MODE': 'socks', 'SINGBOX_BENCH': '1'}
            subprocess.check_call([sys.executable, os.path.join(ROOT, 'scripts', 'sbgen.py')], env=env)
            cfg = json.load(open(cfg_p))
            outs = [r.get('outbound') for r in cfg['route']['rules']]
            self.assertNotIn('gcp', outs)
            self.assertNotIn('video', outs)


    def test_sticky_pin_and_ag_priority(self):
        cfg = {"outbounds": [
            {"tag": "n0", "type": "vless", "server": "1.1.1.1", "server_port": 443},
            {"tag": "n1", "type": "vless", "server": "2.2.2.2", "server_port": 443},
            {"tag": "n2", "type": "vless", "server": "3.3.3.3", "server_port": 443},
        ]}
        geo = {
            "vless|1.1.1.1|443": {"cc": "US", "tls_ok": True, "gemini": "ok", "ag": "000", "rt": "200", "google_host": "www.google.com"},
            "vless|2.2.2.2|443": {"cc": "DE", "tls_ok": True, "gemini": "ok", "ag": "401", "rt": "200", "google_host": "www.google.com"},
            "vless|3.3.3.3|443": {"cc": "US", "tls_ok": True, "gemini": "ok", "ag": "401", "rt": "200", "google_host": "www.google.com"},
        }
        self.assertEqual(pick_pin.pick(geo, cfg, prev="n2")[0], "n2")
        self.assertEqual(pick_pin.pick(geo, cfg, prev="n0")[0], "n1")

    def test_sbgen_excludes_ag_000_from_gcp_when_401_present(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "nodes.txt")
            geo_p = os.path.join(td, "geo.json")
            cfg_p = os.path.join(td, "cfg.json")
            open(src, "w").write(
                "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=tcp#US0\n"
                "vless://22222222-2222-2222-2222-222222222222@5.6.7.8:443?type=tcp#DE1\n"
            )
            json.dump({
                "vless|1.2.3.4|443": {"cc": "US", "tls_ok": True, "gemini": "ok", "ag": "000", "google_host": "www.google.com"},
                "vless|5.6.7.8|443": {"cc": "DE", "tls_ok": True, "gemini": "ok", "ag": "401", "google_host": "www.google.com"},
            }, open(geo_p, "w"))
            env = {**os.environ, "SINGBOX_SOURCE": src, "SINGBOX_CONFIG": cfg_p, "SINGBOX_NO_OWN": "1", "SINGBOX_MODE": "socks"}
            subprocess.check_call([sys.executable, os.path.join(ROOT, "scripts", "sbgen.py"), "--geo", geo_p, "--strict"], env=env)
            cfg = json.load(open(cfg_p))
            gcp = next(o for o in cfg["outbounds"] if o.get("tag") == "gcp")
            self.assertIn("vles-1", gcp["outbounds"])
            self.assertNotIn("vles-0", gcp["outbounds"])


    def test_exit_net24_cap_and_gist_nonempty(self):
        import scan_any as sa
        import publish_pub as pp
        from unittest.mock import patch
        ips = {f"v{i}": f"163.123.193.{i}" for i in range(1, 7)}
        ips["v99"] = "185.44.66.12"
        ips["v6a"] = "2a01:4f8:c010:24b7::1"
        ips["v6b"] = "2a01:4f8:c010:24b7::2"
        ips["v6c"] = "2a01:4f8:c010:24b7::3"
        geo = {ip: {"cc": "DE", "city": "Frankfurt", "isp": "Tempest"} for ip in ips.values()}
        with patch.dict(os.environ, {"MAX_PER_EXIT_NET24": "2"}):
            live = sa._resolve_and_filter_ips(ips, geo, set(), max_per_exit=2)
        net24_counts = {}
        for _, ip, _ in live:
            n24 = ".".join(ip.split(".")[:3])
            net24_counts[n24] = net24_counts.get(n24, 0) + 1
        self.assertEqual(net24_counts.get("163.123.193"), 2)
        self.assertEqual(net24_counts.get("185.44.66"), 1)
        self.assertEqual(sum(1 for _, ip, _ in live if ip.startswith("2a01:4f8:c010:24b7")), 2)

        seen_bodies = []
        def fake_api(method, path, body=None, raw=False, kind="repo"):
            if method in ("PATCH", "POST") and "/gists" in path:
                seen_bodies.append(body)
                return {"id": "gid1"}
            if method == "GET" and "/gists/" in path:
                return {"files": {"nodes.txt": {"content": "vless://1@1.1.1.1:443"}}}
            return {"login": "st0rer"}
        with patch.object(pp, "payload", return_value={"nodes.txt": "vless://1@1.1.1.1:443", "hy2.txt": ""}), \
             patch.object(pp, "api", side_effect=fake_api), \
             patch.object(pp.os.path, "exists", return_value=False), \
             patch("builtins.open", create=True), \
             patch.object(pp.os, "chmod"):
            pp.to_gist()
        self.assertIn("nodes.txt", seen_bodies[0]["files"])
        self.assertNotIn("hy2.txt", seen_bodies[0]["files"])

    def test_sharded_probe_zero_net_and_yota_verified_first(self):
        import tempfile, json
        from unittest.mock import patch
        import sb_verify as sbv
        import scan_any as sa
        import mobile_push as mp

        # 1) sb_verify.run_sb_probe_sharded splits >= 80 nodes across 4 shards and merges results
        nodes = [{"tag": f"N{i}", "link": f"vless://1@1.1.1.{i%200+1}:443", "proto": "vless", "outbound": {}} for i in range(100)]
        calls = []
        def fake_probe(sub_nodes, **kwargs):
            calls.append(len(sub_nodes))
            return [{"tag": n["tag"], "alive": True} for n in sub_nodes]
        with patch.object(sbv, "run_sb_probe", side_effect=fake_probe):
            merged = sbv.run_sb_probe_sharded(nodes, workers=4, mode="latency")
        self.assertEqual(len(calls), 4)
        self.assertEqual(sum(calls), 100)
        self.assertEqual(len(merged), 100)

        # 2) _dead_zero_nets_from_history isolates 0.00 MB/s farms while preserving healthy /24s
        with tempfile.TemporaryDirectory() as tmp:
            hf = os.path.join(tmp, "history.json")
            hist = {
                "ss://a@163.123.193.1:443": {"ip": "163.123.193.1", "speed": 0.0},
                "ss://b@163.123.193.2:443": {"ip": "163.123.193.2", "speed": 0.0},
                "vless://c@50.7.13.10:443": {"ip": "50.7.13.10", "speed": 2.4},
            }
            open(hf, "w", encoding="utf-8").write(json.dumps(hist))
            bad_nets = sa._dead_zero_nets_from_history(hf)
            self.assertIn("163.123.193", bad_nets)
            self.assertNotIn("50.7.13", bad_nets)
            ips = {f"z{i}": f"163.123.193.{i}" for i in range(1, 5)}
            for i in range(1, 5):
                ips[f"h{i}"] = f"50.7.13.{i}"
            geo = {ip: {"cc": "DE", "city": "FRA", "isp": "Test"} for ip in ips.values()}
            live = sa._resolve_and_filter_ips(ips, geo, set(), max_per_exit=2, bad_nets=bad_nets)
            z_kept = sum(1 for _, ip, _ in live if ip.startswith("163.123.193."))
            h_kept = sum(1 for _, ip, _ in live if ip.startswith("50.7.13."))
            self.assertEqual(z_kept, 1)
            self.assertEqual(h_kept, 4)

            # 3) mobile_push skips blind raw pool when N100 provides enough verified fast nodes
            verif = [
                {"link": f"vless://11111111-1111-1111-1111-11111111111{i}@45.10.{i}.1:443?security=reality&pbk=abc#Fast{i}",
                 "cc": "DE", "delay": 80 + i, "speed_MBps": 3.0 - i * 0.2}
                for i in range(6)
            ]
            open(os.path.join(tmp, "verified.json"), "w", encoding="utf-8").write(json.dumps(verif))
            open(os.path.join(tmp, "alive.json"), "w", encoding="utf-8").write("{}")
            open(os.path.join(tmp, "all_links.json"), "w", encoding="utf-8").write(json.dumps([
                "vless://99999999-9999-9999-9999-999999999999@199.1.1.1:443?security=reality&pbk=abc#RawUnverified"
            ]))
            env = {"PI_VERIFIED_ENOUGH": "5", "PI_N_VLESS": "10", "FAST_TCP_PRECHECK": "0"}
            with patch.dict(os.environ, env), patch("mobile_push.CACHE", tmp), patch("mobile_push.FAST_TCP_PRECHECK", False):
                cands = mp.pick_candidates()
            self.assertTrue(any("45.10.0.1" in c for c in cands))
            self.assertFalse(any("RawUnverified" in c for c in cands))


    def test_ucb_prefers_real_winners_over_untested_or_megabloater(self):
        import tempfile, cache_db as cdb
        with tempfile.TemporaryDirectory() as tmp:
            db = cdb.CollectorDB(os.path.join(tmp, "c.db"))
            try:
                smap = {}
                # 1) Empty 0/1 source
                smap["vless://1@1.1.1.1:443"] = "empty_1"
                # 2) Huge bloater: 600 tested, 1 alive, 0 verified (<1%)
                bloater_urls = [f"vless://1@2.2.{i//200}.{i%200+1}:443" for i in range(600)]
                for u in bloater_urls:
                    smap[u] = "mega_dump"
                # 3) Proven winner: 40 tested, 10 alive, 6 verified
                win_urls = [f"ss://YWVzLTEyOC1nY206cGFzcw==@3.3.3.{i+1}:8388" for i in range(40)]
                for u in win_urls:
                    smap[u] = "winner_src"
                db.record_source_outcomes(smap, list(smap.keys()), alive_urls=[bloater_urls[0]] + win_urls[:10], verified_urls=win_urls[:6], scope="home")
                ucb = db.get_ucb_source_weights("home", ["empty_1", "mega_dump", "winner_src"])
                self.assertTrue(ucb["mega_dump"]["bloater"])
                self.assertFalse(ucb["winner_src"]["bloater"])
                self.assertGreater(ucb["winner_src"]["score"], ucb["empty_1"]["score"])
                self.assertGreater(ucb["winner_src"]["score"], ucb["mega_dump"]["score"])
            finally:
                db.close()


    def test_pick_pin_throughput_beats_small_yt_jitter(self):
        cfg = {"outbounds": [
            {"tag": "slow_bw", "type": "vless", "server": "1.1.1.1", "server_port": 443},
            {"tag": "fast_bw", "type": "vless", "server": "2.2.2.2", "server_port": 443},
        ]}
        base = {"cc": "US", "tls_ok": True, "gemini": "ok", "rt": "200", "ag": "401",
                "google_host": "www.google.com", "ms204": 300, "ms204b": 300, "p8443": "200"}
        geo = {
            "vless|1.1.1.1|443": {**base, "speed": 0.22, "yt_ms": 1100},
            "vless|2.2.2.2|443": {**base, "speed": 3.50, "yt_ms": 1300},
        }
        self.assertEqual(pick_pin.pick(geo, cfg)[0], "fast_bw")

    def test_publish_sub_score_uses_engine_gates(self):
        import publish_sub as ps
        h = {"runs_ok": 4, "runs_total": 4, "consecutive_fails": 0, "speed": 1.5}
        good = ps.calc_node_score(h, speed=1.5, gemini="ok", ag="401", yt_ms=900, high_port=True, delay=300)
        geob = ps.calc_node_score(h, speed=1.5, gemini="ok", ag="403", yt_ms=900, high_port=True, delay=300)
        slow_yt = ps.calc_node_score(h, speed=1.5, gemini="ok", ag="401", yt_ms=7000, high_port=True, delay=300)
        self.assertGreater(good, geob)
        self.assertGreater(good, slow_yt)


if __name__ == "__main__":
    unittest.main()
