#!/usr/bin/env python3
"""Тесты discover_sources: фильтр файлов и слияние находок (без сети)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import discover_sources as ds


class TestDiscoverSources(unittest.TestCase):
    def test_candidate_file_filters(self):
        self.assertTrue(ds.candidate_file("sub/vless.txt", 5000))
        self.assertTrue(ds.candidate_file("configs/hysteria2.yaml", 1200))
        self.assertTrue(ds.candidate_file("all/nodes.txt", 800))
        self.assertFalse(ds.candidate_file("README.md", 500))
        self.assertFalse(ds.candidate_file("package.json", 500))
        self.assertFalse(ds.candidate_file("vless.txt", 10))
        self.assertFalse(ds.candidate_file("vless.txt", 9_000_000))
        self.assertFalse(ds.candidate_file("docs/vless.txt", 5000))
        self.assertFalse(ds.candidate_file("image.png", 5000))

    def test_merge_discovered_dedup_and_expiry(self):
        old = {"sources": {"old": {"url": "https://raw.githubusercontent.com/a/b/main/x.txt",
                                   "ok": True, "last_seen": 1000, "fail_count": 0}}}
        items = [
            {"provider": "github", "repo": "a/b", "path": "x.txt",
             "url": "https://raw.githubusercontent.com/a/b/main/x.txt", "links": 3},
            {"provider": "github", "repo": "a/b", "path": "y.txt",
             "url": "https://raw.githubusercontent.com/a/b/main/y.txt", "links": 4},
            {"provider": "gitlab", "repo": "g/p", "path": "vless.txt",
             "url": "https://gitlab.com/g/p/-/raw/main/vless.txt", "links": 5},
        ]
        now = 1000 + 31 * 86400
        m = ds.merge_discovered(old, items, max_new=5, now=now)
        urls = {m["sources"][k]["url"] for k in m["sources"]}
        self.assertNotIn("https://raw.githubusercontent.com/a/b/main/x.txt", urls)  # aged out
        self.assertIn("https://raw.githubusercontent.com/a/b/main/y.txt", urls)
        self.assertIn("https://gitlab.com/g/p/-/raw/main/vless.txt", urls)

    def test_link_count_plain_and_base64(self):
        import base64
        raw = ("vless://u@1.2.3.4:443?security=tls\n"
               "trojan://p@5.6.7.8:443\n").encode()
        self.assertGreaterEqual(ds._link_count(raw), 2)
        b64 = base64.b64encode(raw).decode()
        self.assertGreaterEqual(ds._link_count(b64.encode()), 2)


if __name__ == "__main__":
    unittest.main()
