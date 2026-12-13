#!/usr/bin/env python3
"""Тесты гейтов движка (sb_verify.apply_gates): задержка и высокие порты."""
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


sbv = _load("sb_verify")


class TestApplyGates(unittest.TestCase):
    def setUp(self):
        self._ms = sbv.MAX_DELAY_MS
        self._hp = sbv.REQUIRE_HIGH_PORT
        sbv.MAX_DELAY_MS = 0
        sbv.REQUIRE_HIGH_PORT = False

    def tearDown(self):
        sbv.MAX_DELAY_MS = self._ms
        sbv.REQUIRE_HIGH_PORT = self._hp

    def row(self, **kw):
        base = {"link": "vless://x@1.1.1.1:443", "alive": True, "delay": 300,
                "speed_MBps": 1.0, "stage": "204", "high_port": True}
        base.update(kw)
        return base

    def test_off_by_default(self):
        r = sbv.apply_gates(self.row(delay=5000, high_port=False))
        self.assertTrue(r["alive"])
        self.assertNotIn("reason", r)

    def test_slow_node_gated(self):
        sbv.MAX_DELAY_MS = 1500
        r = sbv.apply_gates(self.row(delay=2100))
        self.assertFalse(r["alive"])
        self.assertEqual(r["reason"], "gate:slow-2100ms")

    def test_fast_node_passes(self):
        sbv.MAX_DELAY_MS = 1500
        r = sbv.apply_gates(self.row(delay=320))
        self.assertTrue(r["alive"])

    def test_no_high_port_gated(self):
        sbv.REQUIRE_HIGH_PORT = True
        r = sbv.apply_gates(self.row(high_port=False))
        self.assertFalse(r["alive"])
        self.assertEqual(r["reason"], "gate:no-high-port")

    def test_high_port_unknown_not_gated(self):
        sbv.REQUIRE_HIGH_PORT = True
        r = self.row()
        r.pop("high_port")
        r = sbv.apply_gates(r)
        self.assertFalse(r["alive"])
        self.assertEqual(r["reason"], "gate:no-high-port")

    def test_dead_row_untouched(self):
        sbv.MAX_DELAY_MS = 1500
        r = sbv.apply_gates({"link": "x", "alive": False, "reason": "16k-short", "delay": 0})
        self.assertEqual(r["reason"], "16k-short")


if __name__ == "__main__":
    unittest.main()
