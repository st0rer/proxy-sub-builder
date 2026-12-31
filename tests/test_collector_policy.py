#!/usr/bin/env python3
"""Тесты слоя политик сборщика: профили, переопределения и интеграция квот."""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import collector_policy as cp  # noqa: E402
import cache_db as cdb  # noqa: E402


class TestCollectorPolicy(unittest.TestCase):
    def test_builtin_profiles_differ(self):
        bal = cp.load_policy(env={})
        exp = cp.load_policy(env={"COLLECTOR_PROFILE": "explore"})
        strict = cp.load_policy(env={"COLLECTOR_PROFILE": "strict"})
        self.assertEqual(bal["backlog"]["budget"], 600)
        self.assertEqual(exp["backlog"]["budget"], 900)
        self.assertLess(strict["backlog"]["budget"], bal["backlog"]["budget"])
        self.assertLess(exp["speed"]["min_speed"], bal["speed"]["min_speed"])
        self.assertGreater(strict["speed"]["min_speed"], bal["speed"]["min_speed"])
        self.assertGreater(exp["selection"]["per_addr"], bal["selection"]["per_addr"])
        self.assertLess(strict["selection"]["per_addr"], bal["selection"]["per_addr"])

    def test_inline_and_file_deep_merge_without_mutating_base(self):
        ext = cp.load_policy(
            env={
                "COLLECTOR_PROFILE": "balanced",
                "COLLECTOR_POLICY_JSON": json.dumps({"speed": {"min_speed": 0.42}}),
            }
        )
        self.assertEqual(ext["speed"]["min_speed"], 0.42)
        self.assertEqual(ext["budgets"]["total"], 360)
        self.assertEqual(cp.BUILTIN_PROFILES["balanced"]["speed"]["min_speed"], 0.15)

        with tempfile.TemporaryDirectory() as td:
            fp = os.path.join(td, "policy.json")
            with open(fp, "w", encoding="utf-8") as f:
                json.dump({"extends": "explore", "backlog": {"budget": 1234}}, f)
            p = cp.load_policy(env={"COLLECTOR_POLICY_FILE": fp})
            self.assertEqual(p["backlog"]["budget"], 1234)
            self.assertEqual(p["backlog"]["mode"], "ucb")
            self.assertEqual(p["speed"]["min_speed"], 0.08)

    def test_explicit_env_wins_over_profile(self):
        env = {"COLLECTOR_PROFILE": "explore", "PI_PER_ADDR": "9", "PI_MIN_SPEED": "0.37"}
        self.assertEqual(cp.env_int("PI_PER_ADDR", "selection.per_addr", 4, env=env), 9)
        self.assertEqual(cp.env_float("PI_MIN_SPEED", "speed.min_speed", 0.15, env=env), 0.37)
        self.assertEqual(cp.env_int("PI_PER_ADDR", "selection.per_addr", 4, env={"COLLECTOR_PROFILE": "explore"}), 6)

    def test_unknown_profile_falls_back_to_balanced(self):
        p = cp.active(env={"COLLECTOR_PROFILE": "does-not-exist"})
        self.assertEqual(p["backlog"]["budget"], 600)
        self.assertEqual(p["speed"]["min_speed"], 0.15)

    def test_compute_yota_budgets_accepts_policy(self):
        pol = cp.load_policy(env={})
        pol["budgets"] = {
            "total": 15,
            "defaults": {"anytls": 5, "tuic": 4, "ss": 3, "hy2": 2, "vless": 1, "trojan": 0},
            "floors": {"anytls": 1, "tuic": 1, "ss": 1, "hy2": 1, "vless": 1, "trojan": 1},
            "caps": {"anytls": 10, "tuic": 10, "ss": 10, "hy2": 10, "vless": 10, "trojan": 10},
            "bonuses": {"anytls": 1.0, "trojan": 1.0},
            "history_runs": 2,
            "min_samples": 50,
            "dead_min_checks": 15,
        }
        with tempfile.TemporaryDirectory() as td:
            b = cdb.compute_yota_budgets(td, policy=pol)
        self.assertEqual(b, {"anytls": 5, "tuic": 4, "ss": 3, "hy2": 2, "vless": 1, "trojan": 0})

    def test_backlog_proto_caps_reads_static_policy(self):
        import mobile_push as mp
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(mp, "CACHE", td), \
             mock.patch.dict(os.environ, {
                 "COLLECTOR_PROFILE": "balanced",
                 "COLLECTOR_POLICY_JSON": json.dumps({
                     "backlog": {"mode": "static", "proto": "vless=7,vmess=3,hy2=2"}
                 }),
                 "PI_BACKLOG_PROTO": "",
             }, clear=False):
            caps, mode = mp.backlog_proto_caps(10)
        self.assertEqual(mode, "static")
        self.assertEqual(caps["vless"], 7)
        self.assertEqual(caps["vmess"], 3)
        self.assertEqual(caps["hy2"], 2)

    def test_describe_redacts_inline_json(self):
        d = cp.describe(env={"COLLECTOR_PROFILE": "top", "COLLECTOR_POLICY_JSON": "{}"})
        self.assertEqual(d["env"]["COLLECTOR_POLICY_JSON"], "<set>")

    def test_gate_rescues_zero_speed_only_with_strong_probes(self):
        strong = {
            "delay": 472, "speed_measured": True, "speed": 0.0,
            "gemini": "ok", "yt_media_ok": True, "tg_ok": True, "rt_ok": True,
        }
        self.assertTrue(cp.speed_gate_ok(strong, 0.15))
        self.assertFalse(cp.speed_gate_ok({**strong, "speed": 0.07}, 0.15))
        self.assertFalse(cp.speed_gate_ok({**strong, "gemini": "err"}, 0.15))
        self.assertFalse(cp.speed_gate_ok({**strong, "yt_media_ok": False}, 0.15))
        self.assertFalse(cp.speed_gate_ok({**strong, "tg_ok": False}, 0.15))
        self.assertFalse(cp.speed_gate_ok({**strong, "delay": 0}, 0.15))
        # gstatic+googlevideo — достаточная проба, даже если Gemini геоблокирован
        gstatic_media = {"delay": 400, "speed_measured": True, "speed": 0.0,
                         "gemini": "err", "stage": "gstatic", "yt_media_ok": True}
        self.assertTrue(cp.speed_gate_ok(gstatic_media, 0.15))
        # Старые verified.json без yt_media_ok/stage, но с gemini=ok — не терять
        legacy_ok = {"delay": 472, "speed_measured": True, "speed": 0.0,
                     "gemini": "ok", "tg_ok": True, "rt_ok": True}
        self.assertTrue(cp.speed_gate_ok(legacy_ok, 0.15))

    def test_source_policy_profiles_and_env(self):
        bal = cp.load_policy(env={})
        exp = cp.load_policy(env={"COLLECTOR_PROFILE": "explore"})
        strict = cp.load_policy(env={"COLLECTOR_PROFILE": "strict"})
        self.assertEqual(bal["sources"]["workers"], 32)
        self.assertEqual(exp["sources"]["workers"], 48)
        self.assertEqual(strict["sources"]["workers"], 24)
        self.assertEqual(bal["dns"]["concurrency"], 128)
        self.assertEqual(strict["dns"]["concurrency"], 96)
        self.assertGreater(exp["selection"]["explore_share"], bal["selection"]["explore_share"])
        self.assertLess(strict["selection"]["explore_share"], bal["selection"]["explore_share"])
        self.assertEqual(cp.env_int("SCAN_SOURCE_WORKERS", "sources.workers", 32,
                                    env={"SCAN_SOURCE_WORKERS": "7"}), 7)
        self.assertEqual(cp.env_float("SCAN_SOURCE_TIMEOUT", "sources.timeout_s", 20.0,
                                      env={"COLLECTOR_PROFILE": "explore"}), 20.0)
        self.assertEqual(cp.env_int("FAST_DNS_CONCURRENCY", "dns.concurrency", 128,
                                    env={"FAST_DNS_CONCURRENCY": "33"}), 33)

    def test_fast_dns_literals_and_cache_format(self):
        import fast_dns
        res = fast_dns.resolve_many(["1.2.3.4", "2001:db8::1"], cache=False)
        self.assertEqual(res["1.2.3.4"], "1.2.3.4")
        self.assertEqual(res["2001:db8::1"], "2001:db8::1")
        self.assertTrue(fast_dns.re_is_ip("1.2.3.4"))
        self.assertTrue(fast_dns.re_is_ip("2001:db8::1"))
        self.assertFalse(fast_dns.re_is_ip("example.invalid"))

    def test_source_roi_recent_decay_and_disable(self):
        with tempfile.TemporaryDirectory() as td:
            db = cdb.CollectorDB(os.path.join(td, "c.db"))
            try:
                smap = {f"vless://u@1.1.1.{i}:443#x": "src" for i in range(100)}
                db.record_source_outcomes(smap, list(smap.keys()), scope="home")
                with db.conn() as c:
                    c.execute("UPDATE source_roi_recent SET updated=updated-72*3600 WHERE source='src'")
                smap2 = {f"vless://v@2.2.2.{i}:443#y": "src" for i in range(10)}
                db.record_source_outcomes(smap2, list(smap2.keys()),
                                          alive_urls=list(smap2.keys()),
                                          verified_urls=list(smap2.keys()), scope="home")
                u = db.get_ucb_source_weights("home", ["src"])["src"]
                # 24ч half-life, 72ч пауза => старые 100 * 0.125 + новые 10 = 22.5
                self.assertAlmostEqual(u["tested"], 22.5, delta=0.2)
                self.assertEqual(u["tested_total"], 110)
                self.assertAlmostEqual(u["verified"], 10.0, delta=0.2)
                with mock.patch.dict(os.environ, {"SOURCE_RECENT": "0"}, clear=False):
                    u0 = db.get_ucb_source_weights("home", ["src"])["src"]
                self.assertEqual(u0["tested"], 110)
                self.assertEqual(u0["verified"], 10.0)
            finally:
                db.close()

    def test_youtube_gate_missing_media_is_unknown_not_false(self):
        fast_bad_ttfb = {"yt_ms": 8372, "speed": 1.4, "gemini": "ok", "yt_media_ok": None}
        self.assertTrue(cp.youtube_gate_ok(fast_bad_ttfb, 5000, 0.15))
        self.assertFalse(cp.youtube_gate_ok({**fast_bad_ttfb, "yt_media_ok": False}, 5000, 0.15))

    def test_google_gate_accepts_google_or_proven_youtube_media(self):
        self.assertTrue(cp.google_gate_ok({"stage": "gstatic", "gemini": "err"}))
        self.assertTrue(cp.google_gate_ok({"stage": "cp-cf", "gemini": "ok"}))
        self.assertTrue(cp.google_gate_ok({"stage": "cp-cf", "gemini": "err", "yt_media_ok": True}))
        self.assertFalse(cp.google_gate_ok({"stage": "cp-cf", "gemini": "err", "yt_media_ok": False}))
        self.assertFalse(cp.google_gate_ok({}))

    def test_youtube_gate_rescues_fast_gemini_media_node(self):
        fast_bad_ttfb = {"yt_ms": 8372, "speed": 1.4, "gemini": "ok", "yt_media_ok": True}
        self.assertTrue(cp.youtube_gate_ok(fast_bad_ttfb, 5000, 0.15))
        self.assertTrue(cp.youtube_gate_ok({**fast_bad_ttfb, "speed": 0.43}, 5000, 0.15))
        self.assertFalse(cp.youtube_gate_ok({**fast_bad_ttfb, "speed": 0.1}, 5000, 0.15))
        self.assertFalse(cp.youtube_gate_ok({**fast_bad_ttfb, "yt_media_ok": False}, 5000, 0.15))
        self.assertFalse(cp.youtube_gate_ok({**fast_bad_ttfb, "gemini": "sorry"}, 5000, 0.15))
        self.assertTrue(cp.youtube_gate_ok({**fast_bad_ttfb, "yt_ms": 4500}, 5000, 0.15))
        self.assertEqual(cp.load_policy(env={})["gates"]["yt_rescue_min_speed"], 0.15)


if __name__ == "__main__":
    unittest.main()
