#!/usr/bin/env python3
"""Тесты исправлений замера скорости, расширения пула router_refresh и shell-обвязки."""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
sys.path.insert(0, SCRIPTS)

import router_refresh as rr  # noqa: E402
import scan_any as sa  # noqa: E402


class TestRouterRefreshCandidatePool(unittest.TestCase):
    def test_collect_extra_candidates_merges_and_filters(self):
        with tempfile.TemporaryDirectory() as td:
            rel_p = os.path.join(td, "reliable.txt")
            ver_p = os.path.join(td, "verified.json")
            hist_p = os.path.join(td, "history.json")
            now = 2_000_000_000.0

            with open(rel_p, "w", encoding="utf-8") as f:
                f.write("vless://rel1@1.1.1.1:443\nvless://dup@2.2.2.2:443\n")

            json.dump([
                {"link": "vless://ver_fast@3.3.3.3:443", "cc": "NL", "speed_MBps": 2.4, "delay": 300},
                {"link": "vless://ver_ru@4.4.4.4:443", "cc": "RU", "speed_MBps": 5.0, "delay": 100},
                {"link": "vless://ver_slow@5.5.5.5:443", "cc": "DE", "speed_MBps": 0.05, "delay": 500},
            ], open(ver_p, "w", encoding="utf-8"))
            os.utime(ver_p, (now - 100, now - 100))

            json.dump({
                "vless://hist_ok@6.6.6.6:443": {"cc": "DE", "speed": 1.8, "runs_ok": 5, "consecutive_fails": 0, "ts": now - 3600},
                "vless://hist_fail@7.7.7.7:443": {"cc": "US", "speed": 3.0, "runs_ok": 5, "consecutive_fails": 1, "ts": now - 1000},
                "vless://hist_stale@8.8.8.8:443": {"cc": "US", "speed": 3.0, "runs_ok": 5, "consecutive_fails": 0, "ts": now - 8 * 24 * 3600},
                "vless://hist_ru@9.9.9.9:443": {"cc": "RU", "speed": 3.0, "runs_ok": 5, "consecutive_fails": 0, "ts": now - 1000},
            }, open(hist_p, "w", encoding="utf-8"))

            extra = rr.collect_extra_candidates(
                existing_links=["vless://dup@2.2.2.2:443"],
                min_speed=0.2,
                max_extra=10,
                local_reliable=rel_p,
                local_verified=ver_p,
                local_history=hist_p,
                local_alive=None,
                fetch_remote_reliable=False,
                now=now,
            )
            self.assertIn("vless://rel1@1.1.1.1:443", extra)
            self.assertIn("vless://ver_fast@3.3.3.3:443", extra)
            self.assertIn("vless://ver_slow@5.5.5.5:443", extra)
            self.assertIn("vless://hist_ok@6.6.6.6:443", extra)
            self.assertNotIn("vless://dup@2.2.2.2:443", extra)
            self.assertNotIn("vless://ver_ru@4.4.4.4:443", extra)
            self.assertNotIn("vless://hist_fail@7.7.7.7:443", extra)
            self.assertNotIn("vless://hist_stale@8.8.8.8:443", extra)
            self.assertNotIn("vless://hist_ru@9.9.9.9:443", extra)
            # Fast verified candidate must come before slow verified candidate
            self.assertLess(extra.index("vless://ver_fast@3.3.3.3:443"), extra.index("vless://ver_slow@5.5.5.5:443"))

    def test_collect_extra_candidates_respects_cap(self):
        with tempfile.TemporaryDirectory() as td:
            hist_p = os.path.join(td, "history.json")
            now = 2_000_000_000.0
            json.dump({
                f"vless://h{i}@10.0.0.{i}:443": {"cc": "NL", "speed": float(i), "runs_ok": 2, "consecutive_fails": 0, "ts": now - 600}
                for i in range(1, 20)
            }, open(hist_p, "w", encoding="utf-8"))
            extra = rr.collect_extra_candidates(
                existing_links=[],
                max_extra=5,
                local_reliable=None,
                local_verified=None,
                local_history=hist_p,
                local_alive=None,
                fetch_remote_reliable=False,
                now=now,
            )
            self.assertEqual(len(extra), 5)
            self.assertEqual(extra[0], "vless://h19@10.0.0.19:443")


class TestScanAnySpeedMode(unittest.TestCase):
    def test_phase2_uses_speed_mode_and_false_default(self):
        fake_sbv = mock.MagicMock()
        fake_sbv.build_probe_nodes.return_value = [
            {"tag": "v0", "link": "vless://a@1.1.1.1:443", "proto": "vless", "outbound": {}},
            {"tag": "v1", "link": "vless://b@2.2.2.2:443", "proto": "vless", "outbound": {}},
        ]
        fake_sbv.run_sb_probe_sharded.return_value = [
            {"tag": "v0", "alive": True, "ip": "1.1.1.1", "delay": 250, "gemini": "ok", "ag": "401", "yt_ms": 900, "high_port": True, "tg_ok": True, "rt_ok": True},
            {"tag": "v1", "alive": True, "ip": "2.2.2.2", "delay": 310, "gemini": "ok", "ag": "401", "yt_ms": 1200, "high_port": True, "tg_ok": True, "rt_ok": True},
        ]
        # Phase 2 only returns v0; v1 is missing to verify default speed_measured=False
        fake_sbv.run_sb_probe.return_value = [
            {"tag": "v0", "alive": True, "speed_MBps": 3.45, "speed_measured": True},
        ]
        geo_cache = {
            "1.1.1.1": {"cc": "NL", "city": "Amsterdam", "isp": "ISP1"},
            "2.2.2.2": {"cc": "DE", "city": "Frankfurt", "isp": "ISP2"},
        }
        with mock.patch.object(sa, "_dead_zero_nets_from_history", return_value=set()):
            res = sa._verify_batch_sb_probe(
                [("vless://a@1.1.1.1:443", 250), ("vless://b@2.2.2.2:443", 310)],
                geo_cache,
                set(),
                2,
                fake_sbv,
            )
        self.assertEqual(len(res), 2)
        kwargs = fake_sbv.run_sb_probe.call_args.kwargs
        self.assertEqual(kwargs.get("mode"), "speed")
        by_ip = {r["ip"]: r for r in res}
        self.assertEqual(by_ip["1.1.1.1"]["speed_MBps"], 3.45)
        self.assertTrue(by_ip["1.1.1.1"]["speed_measured"])
        self.assertEqual(by_ip["2.2.2.2"]["speed_MBps"], 0.0)
        self.assertFalse(by_ip["2.2.2.2"]["speed_measured"])

    def test_partial_sb_probe_forces_fallback(self):
        fake_sbv = mock.MagicMock()
        fake_sbv.build_probe_nodes.return_value = [
            {"tag": "v0", "link": "vless://a@1.1.1.1:443", "proto": "vless", "outbound": {}},
            {"tag": "v1", "link": "vless://b@2.2.2.2:443", "proto": "vless", "outbound": {}},
        ]
        fake_sbv.run_sb_probe_sharded.return_value = [
            {"tag": "v0", "alive": True, "ip": "1.1.1.1", "delay": 250},
        ]
        with mock.patch.object(sa, "_dead_zero_nets_from_history", return_value=set()):
            res = sa._verify_batch_sb_probe(
                [("vless://a@1.1.1.1:443", 250), ("vless://b@2.2.2.2:443", 310)],
                {}, set(), 2, fake_sbv)
        self.assertIsNone(res)
        fake_sbv.run_sb_probe.assert_not_called()


class TestGoProbeAndShellInvariants(unittest.TestCase):
    def test_go_probe_speed_fixes_present(self):
        src = open(os.path.join(ROOT, "go-probe", "main.go"), encoding="utf-8").read()
        self.assertIn("tBody := time.Now()", src)
        self.assertIn('if *mode == "speed"', src)
        self.assertIn('if strings.Contains(speedURL, "cloudflare")', src)

    def test_shell_scripts_syntax(self):
        for sh_bin, rel in [
            ("bash", "scripts/lib/env.sh"),
            ("bash", "scripts/mobile_watch.sh"),
            ("sh", "router/openwrt/files/etc/sing-box/apply_prepared.sh"),
        ]:
            r = subprocess.run([sh_bin, "-n", os.path.join(ROOT, rel)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{rel} syntax error: {r.stderr}")

    def test_refresh_yota_whitelist_preserves_subscription(self):
        src = open(os.path.join(ROOT, "scripts", "refresh_yota.sh"), encoding="utf-8").read()
        self.assertIn("Yota whitelist-режим: результаты невалидны, подписку не меняю", src)




class TestYotaPrefilterAndDirtyNodes(unittest.TestCase):
    def test_compute_yota_budgets_cuts_dead_protocols_and_boosts_leaders(self):
        import cache_db as cdb
        with tempfile.TemporaryDirectory() as td:
            rdir = os.path.join(td, "20261213-1300")
            os.makedirs(rdir, exist_ok=True)
            rows = (
                [{"link": f"trojan://p@1.1.1.{i}:443", "delay": 200 if i < 6 else 0} for i in range(17)]
                + [{"link": f"anytls://p@2.2.2.{i}:443", "delay": 250 if i < 5 else 0} for i in range(20)]
                + [{"link": f"vless://u@3.3.3.{i}:443", "delay": 300 if i < 9 else 0} for i in range(133)]
                + [{"link": f"ss://YWVzLTEyOC1nY206cGFzcw==@4.4.4.{i}:8388", "delay": 0} for i in range(33)]
                + [{"link": f"tuic://u:p@5.5.5.{i}:443", "delay": 0} for i in range(18)]
                + [{"link": f"hy2://p@6.6.6.{i}:443", "delay": 400 if i == 0 else 0} for i in range(41)]
            )
            json.dump({"out": rows}, open(os.path.join(rdir, "run.json"), "w", encoding="utf-8"))
            with mock.patch.dict(os.environ, {}, clear=False):
                for ek in ("PI_N_HY2", "PI_N_VLESS", "PI_N_SS", "PI_N_ANYTLS", "PI_N_TUIC", "PI_N_TROJAN"):
                    os.environ.pop(ek, None)
                b = cdb.compute_yota_budgets(td)
            self.assertEqual(b["ss"], 10)
            self.assertEqual(b["tuic"], 5)
            self.assertGreaterEqual(b["trojan"], 80)
            self.assertGreaterEqual(b["anytls"], 80)

    def test_prefilter_live_n100_disabled_keeps_yota_candidates(self):
        import mobile_push as mp
        links = ["vless://a@1.1.1.1:443", "hy2://b@2.2.2.2:443", "ss://c@3.3.3.3:443"]
        with mock.patch.object(mp, "N100_SB_PREFILTER", False):
            self.assertEqual(mp.prefilter_live_n100(links), links)

    def test_prefilter_live_n100_filters_dead_and_sorts_by_delay(self):
        import mobile_push as mp
        links = ["vless://a@1.1.1.1:443", "vless://b@2.2.2.2:443", "vless://c@3.3.3.3:443"]
        with mock.patch.object(mp, "N100_SB_PREFILTER", True),              mock.patch.object(mp.os.path, "exists", return_value=True),              mock.patch.object(mp.sbv, "build_probe_nodes", return_value=[{"tag": "p0"}, {"tag": "p1"}, {"tag": "p2"}]),              mock.patch.object(mp.sbv, "run_sb_probe_sharded", return_value=[
                 {"tag": "p0", "link": links[0], "alive": True, "delay": 450},
                 {"tag": "p1", "link": links[1], "alive": False, "delay": 0},
                 {"tag": "p2", "link": links[2], "alive": True, "delay": 180},
             ]):
            res = mp.prefilter_live_n100(links)
        self.assertEqual(res, [links[2], links[0]])

    def test_sbgen_allow_sorry_proxy_keeps_gcp_strict(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "nodes.txt")
            geo_p = os.path.join(td, "geo.json")
            out_p = os.path.join(td, "config.json")
            with open(src, "w", encoding="utf-8") as f:
                f.write("\n".join([
                    "vless://11111111-1111-1111-1111-111111111111@10.0.0.1:443?security=tls&sni=a.com#clean",
                    "vless://22222222-2222-2222-2222-222222222222@10.0.0.2:443?security=tls&sni=b.com#sorry_fast",
                    "vless://33333333-3333-3333-3333-333333333333@10.0.0.3:443?security=tls&sni=c.com#dirty_no_tg",
                ]) + "\n")
            json.dump({
                "vless|10.0.0.1|443": {"cc": "NL", "gemini": "ok", "ag": "401", "tg": "200", "tls_ok": True, "speed": 0.5},
                "vless|10.0.0.2|443": {"cc": "DE", "gemini": "sorry", "ag": "401", "tg": "200", "tls_ok": True, "speed": 1.2},
                "vless|10.0.0.3|443": {"cc": "PL", "gemini": "ok", "ag": "000", "tg": "000", "tls_ok": False, "speed": 3.4},
            }, open(geo_p, "w", encoding="utf-8"))
            env = {**os.environ, "SINGBOX_SOURCE": src, "SINGBOX_CONFIG": out_p, "SINGBOX_NO_OWN": "1", "SINGBOX_NO_CF": "1"}
            r = subprocess.run(
                [sys.executable, os.path.join(SCRIPTS, "sbgen.py"), "--geo", geo_p, "--exclude", "RU", "--strict", "--require-gemini", "--allow-sorry-proxy"],
                env=env, capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            cfg = json.load(open(out_p, encoding="utf-8"))
            srv_tags = {o["server"]: o["tag"] for o in cfg["outbounds"] if o.get("server")}
            self.assertIn("10.0.0.1", srv_tags)
            self.assertIn("10.0.0.2", srv_tags)
            self.assertNotIn("10.0.0.3", srv_tags)
            gcp_sel = next(o for o in cfg["outbounds"] if o.get("tag") == "gcp")
            self.assertIn(srv_tags["10.0.0.1"], gcp_sel["outbounds"])
            self.assertNotIn(srv_tags["10.0.0.2"], gcp_sel["outbounds"])
            # video-auto must put faster 1.2 MB/s node first (verifying speed key fix!)
            video_auto = next(o for o in cfg["outbounds"] if o.get("tag") == "video-auto")
            self.assertEqual(video_auto["outbounds"][0], srv_tags["10.0.0.2"])




class TestFunnelAndSourcesUpgrades(unittest.TestCase):
    def test_go_probe_test_urls_https_only(self):
        src = open(os.path.join(ROOT, "go-probe", "main.go"), encoding="utf-8").read()
        self.assertIn('"https://cp.cloudflare.com/generate_204"', src)
        self.assertIn('"https://www.google.com/generate_204"', src)
        self.assertNotIn('"http://connectivitycheck.gstatic.com/generate_204"', src)
        self.assertNotIn('"http://cp.cloudflare.com/generate_204"', src)

    def test_pi_sb_verify_uses_speed_mode_in_p2_and_p3(self):
        src = open(os.path.join(ROOT, "scripts", "pi_sb_verify.py"), encoding="utf-8").read()
        self.assertGreaterEqual(src.count('mode="speed"'), 2)

    def test_sources_pruned_bloaters_and_added_fresh_feeds(self):
        for dead in ("kort_ru_ss", "au1rxx_tuic", "coldwater_tuic", "coldwater_hy2", "nikita_3", "byewhitelists"):
            self.assertNotIn(dead, sa.SOURCES)
        for fresh in ("fastnodes_anytls", "fastnodes_verified", "radikal_top100", "zieng2_wl_lite", "igareck_wl_chk", "kort_trojan"):
            self.assertIn(fresh, sa.SOURCES)

    def test_merge_cumulative_alive_keeps_fresh_and_drops_retested_dead(self):
        with tempfile.TemporaryDirectory() as td:
            ap = os.path.join(td, "alive.json")
            mp = os.path.join(td, "alive_meta.json")
            now = 2_000_000_000.0
            json.dump({
                "vless://kept@1.1.1.1:443": 200,
                "vless://died@2.2.2.2:443": 250,
                "vless://stale@3.3.3.3:443": 300,
            }, open(ap, "w", encoding="utf-8"))
            json.dump({
                "vless://kept@1.1.1.1:443": now - 3600,
                "vless://died@2.2.2.2:443": now - 3600,
                "vless://stale@3.3.3.3:443": now - 20 * 3600,
            }, open(mp, "w", encoding="utf-8"))
            merged = sa.merge_cumulative_alive(
                ap,
                {"vless://fresh@4.4.4.4:443": 150},
                tested_urls={"vless://died@2.2.2.2:443", "vless://fresh@4.4.4.4:443"},
                ttl_sec=14 * 3600,
                now=now,
            )
            self.assertIn("vless://kept@1.1.1.1:443", merged)
            self.assertIn("vless://fresh@4.4.4.4:443", merged)
            self.assertNotIn("vless://died@2.2.2.2:443", merged)
            self.assertNotIn("vless://stale@3.3.3.3:443", merged)

    def test_sbgen_respects_bench_socks_and_clash_ports(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "nodes.txt")
            out_p = os.path.join(td, "bench.json")
            with open(src, "w", encoding="utf-8") as f:
                f.write("vless://11111111-1111-1111-1111-111111111111@10.0.0.1:443?security=tls&sni=a.com#n1\n")
            env = {
                **os.environ,
                "SINGBOX_SOURCE": src,
                "SINGBOX_CONFIG": out_p,
                "SINGBOX_MODE": "socks",
                "SINGBOX_NO_OWN": "1",
                "SINGBOX_NO_CF": "1",
                "SINGBOX_BENCH": "1",
                "SINGBOX_SOCKS_PORT": "1090",
                "SINGBOX_CLASH_PORT": "9091",
            }
            r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "sbgen.py")], env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            cfg = json.load(open(out_p, encoding="utf-8"))
            socks_in = next(i for i in cfg["inbounds"] if i.get("tag") == "socks-in")
            self.assertEqual(socks_in["listen_port"], 1090)
            self.assertEqual(cfg["experimental"]["clash_api"]["external_controller"], "127.0.0.1:9091")

    def test_trap_snis_allows_ru_whitelist_on_reality_blocks_gov_and_non_reality(self):
        # Commercial RU whitelist SNI on VLESS+Reality MUST be allowed (Yota mobile bypass)
        self.assertFalse(sa.is_useless_candidate("vless://u@1.2.3.4:443?security=reality&pbk=abc&sni=ozon.ru", for_singbox=True))
        self.assertFalse(sa.is_useless_candidate("vless://u@1.2.3.4:443?security=reality&pbk=abc&sni=vk.com", for_singbox=True))
        self.assertFalse(sa.is_useless_candidate("vless://u@1.2.3.4:443?security=reality&pbk=abc&sni=yandex.ru", for_singbox=True))
        # Gov SNIs remain blocked even on Reality
        self.assertTrue(sa.is_useless_candidate("vless://u@1.2.3.4:443?security=reality&pbk=abc&sni=gosuslugi.ru", for_singbox=True))
        # Non-Reality TLS/WS with RU SNI remains blocked
        self.assertTrue(sa.is_useless_candidate("vless://u@1.2.3.4:443?security=tls&type=ws&sni=ozon.ru", for_singbox=True))

    def test_mobile_push_defaults_to_native_no_fragment(self):
        src = open(os.path.join(SCRIPTS, "mobile_push.py"), encoding="utf-8").read()
        self.assertIn('os.environ.get("PI_TLS_FRAGMENT", "0") == "1"', src)
        self.assertIn('enable_fragment=pi_frag', src)

    def test_go_probe_three_tier_https_speed_fallback(self):
        src = open(os.path.join(ROOT, "go-probe", "main.go"), encoding="utf-8").read()
        self.assertIn("https://cachefly.cachefly.net/1mb.test", src)
        self.assertIn("https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb", src)
        self.assertIn("resp.StatusCode != 200 && resp.StatusCode != 206", src)


if __name__ == "__main__":
    unittest.main()
