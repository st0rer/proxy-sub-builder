#!/usr/bin/env python3
"""Масштабные/мусорные тесты: дедуп-фильтр не падает и GC чистит большие файлы."""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import scan_any as sa
import gc_engine as gc


class TestScaleGc(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="scale-gc-test-")
        self.scr = os.path.join(self.tmp, "scratch")
        self.cache = os.path.join(self.tmp, "cache")
        self.res = os.path.join(self.tmp, "out")
        for d in (self.scr, self.cache, self.res):
            os.makedirs(d)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_dedupe_scale_with_garbage_and_variants(self):
        links = []
        for i in range(1500):
            uid = f"{i:08x}-2222-3333-4444-{i:012x}"
            ip = f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}"
            links.append(f"vless://{uid}@{ip}:443?security=tls&sni=s{i}.example.com&type=ws&path=/w{i}#{i}A")
            links.append(f"VLESS://{uid.upper()}@{ip}:443?type=ws&path=%2Fw{i}&sni=S{i}.EXAMPLE.COM&security=tls#{i}B")
            if i % 3 == 0:
                links.append(f"hysteria2://p{i}@{ip}:8443?sni=h{i}.example.com#{i}C")
                links.append(f"hy2://p{i}@{ip}:8443?sni=H{i}.EXAMPLE.COM#{i}D")
            if i % 5 == 0:
                import base64
                links.append("ss://" + base64.b64encode(b"aes-128-gcm:p").decode() + f"@{ip}:8388#x")
                links.append("ss://" + base64.b64encode(f"aes-128-gcm:p@{ip}:8388".encode()).decode() + "#y")
        links += ["vless://broken@:99999", "<html>", "vmess://notbase64",
                  "hy2://::::", "notes", ""] * 20
        out = sa.dedupe_connections(links, drop_unparseable=True)
        # 1500 vless + 500 hy2 (i%3) + 300 ss (i%5) = 2300 уникальных подключений
        self.assertEqual(len(out), 2300)
        for l in out[:300]:
            self.assertIsNotNone(sa.connection_key(l))

    def test_gc_old_backups_removed(self):
        oldb = os.path.join(self.cache, "all_links.before-fresh-20260101.json")
        newb = os.path.join(self.cache, "all_links.before-fresh-now.json")
        open(oldb, "w").write("[]")
        open(newb, "w").write("[]")
        old = time.time() - 3 * 86400
        os.utime(oldb, (old, old))
        freed = {"backups": 0}
        with mock.patch("gc_engine.CACHE", self.cache):
            gc.gc_old_backups(freed)
        self.assertFalse(os.path.exists(oldb))
        self.assertTrue(os.path.exists(newb))
        self.assertGreater(freed["backups"], 0)

    def test_gc_scale_cleans_history_web_scratch_without_errors(self):
        now = time.time()
        old = now - 4 * 3600
        p = os.path.join(self.scr, "scan_old.json")
        open(p, "w").write("{}")
        os.utime(p, (old, old))
        geo = os.path.join(self.scr, "geoip.metadb")
        open(geo, "w").write("x")
        os.utime(geo, (old, old))
        for i in range(8):
            open(os.path.join(self.res, f"clean_old_{i}.txt"), "w").write("x\n")
        hist = {f"old-{i}": now - 40 * 86400 for i in range(2000)}
        hist.update({f"new-{i}": now - i for i in range(2000)})
        json.dump(hist, open(os.path.join(self.cache, "history.json"), "w"))
        with open(os.path.join(self.cache, "web_links.txt"), "w") as f:
            for i in range(10000):
                f.write(f"vless://u{i % 3000}@10.0.0.1:443?security=tls#w{i}\n")
        freed = {"scratch": 0, "clean": 0, "history": 0, "web_dedup": 0, "log": 0}
        oldg = (gc.SCRATCH, gc.CACHE, gc.RES, gc.cdb)
        try:
            gc.SCRATCH, gc.CACHE, gc.RES, gc.cdb = self.scr, self.cache, self.res, None
            gc.gc_scratch(freed); gc.gc_clean(freed); gc.gc_history(freed); gc.gc_web(freed)
        finally:
            gc.SCRATCH, gc.CACHE, gc.RES, gc.cdb = oldg
        self.assertFalse(os.path.exists(p))
        self.assertTrue(os.path.exists(geo))
        left = json.load(open(os.path.join(self.cache, "history.json")))
        self.assertEqual(len(left), 2000)
        self.assertTrue(all(k.startswith("new-") for k in left))
        lines = open(os.path.join(self.cache, "web_links.txt")).read().splitlines()
        self.assertLessEqual(len(lines), gc.WEB_MAX)
        self.assertGreater(len(lines), 0)
        self.assertEqual(freed["history"], 2000)
        self.assertGreater(freed["web_dedup"], 0)


if __name__ == "__main__":
    unittest.main()
