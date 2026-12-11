#!/usr/bin/env python3
"""Тесты гейта локализации Google, выбора пин-ноды и пула надёжных нод."""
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


if __name__ == "__main__":
    unittest.main()
