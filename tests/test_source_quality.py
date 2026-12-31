#!/usr/bin/env python3
"""Качество источников: старый source_stats не должен делать мусорный фид tier1."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import scan_any as sa


class TestSourceQuality(unittest.TestCase):
    def test_stale_good_stats_overridden_by_recent_roi(self):
        old = {"pattn_all": {"tested": 598, "verified": 137}}
        recent = {"pattn_all": {"tested": 2555.0, "verified": 8.2, "bloater": False}}
        self.assertFalse(sa.source_learned_good("pattn_all", old, recent))

    def test_high_recent_roi_is_trusted(self):
        old = {}
        recent = {"radikal": {"tested": 848.0, "verified": 19.4, "bloater": False},
                  "igareck_ru": {"tested": 350.0, "verified": 25.8, "bloater": False}}
        self.assertTrue(sa.source_learned_good("radikal", old, recent))
        self.assertTrue(sa.source_learned_good("igareck_ru", old, recent))

    def test_bloater_and_low_test_count_not_trusted(self):
        recent = {"x": {"tested": 1000.0, "verified": 50.0, "bloater": True},
                  "small": {"tested": 10.0, "verified": 10.0, "bloater": False},
                  "fresh_zero": {"tested": 0.0, "verified": 0.0, "bloater": False}}
        self.assertFalse(sa.source_learned_good("x", {}, recent))
        self.assertFalse(sa.source_learned_good("small", {}, recent))
        # Старый source_stats не спасает источник, у которого в DB нет свежих тестов
        old = {"fresh_zero": {"tested": 500, "verified": 200}}
        self.assertFalse(sa.source_learned_good("fresh_zero", old, recent))


if __name__ == "__main__":
    unittest.main()
