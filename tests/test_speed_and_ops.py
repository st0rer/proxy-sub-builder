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
                "vless://hist_stale@8.8.8.8:443": {"cc": "US", "speed": 3.0, "runs_ok": 5, "consecutive_fails": 0, "ts": now - 60 * 3600},
                "vless://hist_ru@9.9.9.9:443": {"cc": "RU", "speed": 3.0, "runs_ok": 5, "consecutive_fails": 0, "ts": now - 1000},
            }, open(hist_p, "w", encoding="utf-8"))

            extra = rr.collect_extra_candidates(
                existing_links=["vless://dup@2.2.2.2:443"],
                min_speed=0.2,
                max_extra=10,
                local_reliable=rel_p,
                local_verified=ver_p,
                local_history=hist_p,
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


if __name__ == "__main__":
    unittest.main()
