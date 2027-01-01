#!/usr/bin/env python3
"""Тесты make_best_sub: best = свежий verified + Yota, без старых хвостов и дублей."""
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import make_best_sub as mb
import paths


class TestBestSub(unittest.TestCase):
    def test_verified_filter_and_canonical_dedupe(self):
        with tempfile.TemporaryDirectory() as tmp:
            sub = os.path.join(tmp, "sub")
            yota = os.path.join(tmp, "sub-yota")
            os.makedirs(sub)
            os.makedirs(yota)
            # canonical duplicate: same connection, different remark/query order
            good = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&sni=a.com&type=ws&path=/ws#A"
            dup = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?type=ws&path=%2Fws&sni=a.com&security=tls#B"
            stale = "vless://99999999-2222-3333-4444-555555555555@9.9.9.9:443?security=tls&sni=b.com#Old"
            open(os.path.join(sub, "nodes.txt"), "w").write("\n".join([good, stale]) + "\n")
            open(os.path.join(yota, "nodes-yota.txt"), "w").write(dup + "\n")
            open(os.path.join(tmp, "verified.json"), "w").write(json.dumps([
                {"link": good, "speed_MBps": 2.0, "delay": 100}
            ]))
            with patch.object(mb, "SUB", sub), patch.object(mb, "YOTA", yota), \
                    patch.object(mb, "OUT", tmp), patch.object(paths, "CACHE", tmp):
                rc = mb.main()
            self.assertEqual(rc, 0)
            out = [x.strip() for x in open(os.path.join(sub, "best-nodes.txt")) if x.strip()]
            self.assertEqual(len(out), 1)
            self.assertEqual(out[0], dup)  # Yota has priority, stale home filtered
            self.assertNotIn(stale, out)


if __name__ == "__main__":
    unittest.main()
