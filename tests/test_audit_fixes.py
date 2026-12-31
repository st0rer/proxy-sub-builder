#!/usr/bin/env python3
"""Тесты исправлений глубокого аудита: парсеры, SQLite/GeoIP, UCB1, rc=3 unblock, sbgen и GC."""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import cache_db as cdb
import find_free_vpn as ffv
import gc_engine as gc
import mobile_push as mp
import pi_sb_verify as psb
import publish_sub as ps
import sb_verify as sbv
import sbgen
import scan_any as sa
import sub_snapshot as ss_snap
import tg_scrape as tgs


class TestAuditFixes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_trojan_security_tls_not_converted_to_vless(self):
        tr = "trojan://secretpass@example.com:443?security=tls&sni=example.com&type=ws#Troj"
        self.assertEqual(ffv.normalize_link(tr), tr)
        tr_uuid = "trojan://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=example.com#TrojUUID"
        self.assertEqual(ffv.normalize_link(tr_uuid), tr_uuid)
        # А вот явная Reality-маскировка под trojan:// должна стать vless://
        fake_tr = "trojan://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&pbk=abc&sni=a.com"
        self.assertTrue(ffv.normalize_link(fake_tr).startswith("vless://"))

    def test_parse_vless_unquotes_percent_uuid(self):
        u = "vless://%311111111-2222-3333-4444-55555555555%35@1.2.3.4:443?security=reality&pbk=abc"
        p = ffv.parse_vless(u)
        self.assertEqual(p["uuid"], "11111111-2222-3333-4444-555555555555")

    def test_tg_sub_url_html_unescape_and_cooldown(self):
        html_page = (
            '<div data-post="chan/10">sub: https://sub.example.com/subapi?token=abc&amp;format=v2ray</div>'
        )
        seen_urls = []
        with patch.object(tgs, "fetch", side_effect=[(html_page, 200), ("", 200)]), \
             patch.object(tgs, "fetch_sub_links", side_effect=lambda u: seen_urls.append(u) or []):
            tgs.scan_channel("chan", None, 1, fetched_subs={})
        self.assertEqual(seen_urls, ["https://sub.example.com/subapi?token=abc&format=v2ray"])

        now = int(time.time())
        stats = {
            "dead_ch": {"zero_runs": 7, "cooldown_until": now + 3600, "runs": 10},
            "good_ch": {"zero_runs": 0, "verified_alive": 3, "rare_links": 5, "runs": 10},
        }
        with patch.object(tgs, "LIST_URLS", []), patch.object(tgs, "load", return_value={"dead_ch": {}, "good_ch": {}}):
            picked = tgs.channels(10, stats)
        self.assertIn("good_ch", picked)
        self.assertNotIn("dead_ch", picked)

    def test_sqlite_store_ucb_and_yota_budgets(self):
        db = cdb.CollectorDB(os.path.join(self.tmp, "test.db"))
        try:
            self.assertEqual(cdb.normalize_history_entry(1700000000.0)["ts"], 1700000000.0)
            db.mark_source_status("dyn_dead", False, "HTTP Error 404")
            db.mark_source_status("dyn_dead", False, "HTTP Error 404")
            self.assertTrue(db.is_dead_source("dyn_dead"))
            db.mark_source_status("dyn_dead", True)
            self.assertFalse(db.is_dead_source("dyn_dead"))

            # Bloater: 200 проверок и 0 verified
            smap = {f"vless://11111111-1111-1111-1111-{i:012d}@1.2.3.4:443": "mineral_nodes" for i in range(200)}
            smap["anytls://pass@5.6.7.8:443"] = "barabara_merged"
            db.record_source_outcomes(
                smap,
                list(smap.keys()),
                alive_urls=["anytls://pass@5.6.7.8:443"],
                verified_urls=["anytls://pass@5.6.7.8:443"],
                scope="home",
            )
            ucb = db.get_ucb_source_weights("home", ["mineral_nodes", "barabara_merged"])
            self.assertTrue(ucb["mineral_nodes"]["bloater"])
            self.assertFalse(ucb["barabara_merged"]["bloater"])
            self.assertGreater(ucb["barabara_merged"]["score"], ucb["mineral_nodes"]["score"])
        finally:
            db.close()

        # Yota adaptive budgets from run.json
        runs_dir = os.path.join(self.tmp, "runs", "20261205-1830")
        os.makedirs(runs_dir, exist_ok=True)
        out_rows = ([{"link": f"anytls://p@1.1.1.{i}:443", "delay": 100} for i in range(20)] +
                    [{"link": f"ss://YWVzLTEyOC1nY206cGFzcw==@2.2.2.{i}:8388", "delay": 120} for i in range(25)] +
                    [{"link": f"vless://u@3.3.3.{i}:443", "delay": 0} for i in range(100)])
        with open(os.path.join(runs_dir, "run.json"), "w", encoding="utf-8") as f:
            json.dump({"out": out_rows}, f)
        with patch.dict(os.environ, {}, clear=False):
            for k in ("PI_N_HY2", "PI_N_VLESS", "PI_N_SS", "PI_N_ANYTLS", "PI_N_TUIC", "PI_N_TROJAN"):
                os.environ.pop(k, None)
            budgets = cdb.compute_yota_budgets(os.path.join(self.tmp, "runs"))
        self.assertGreaterEqual(budgets["ss"], budgets["vless"] // 2)
        self.assertLessEqual(budgets["vless"], 95)

    def test_geoip_mmdb_lookup_if_available(self):
        if os.path.exists(os.path.expanduser("~/.proxy-sub/scratch/geoip.metadb")):
            res = cdb.geoip_lookup("8.8.8.8")
            self.assertEqual(res.get("cc"), "US")

    def test_publish_sub_unblocks_rc3_when_gate_pruned_stale(self):
        out_dir = os.path.join(self.tmp, "sub")
        os.makedirs(out_dir, exist_ok=True)
        # Создаём старую подписку с 6 нодами и свежим mtime (как после restore/touch)
        old_links = [f"vless://11111111-1111-1111-1111-{i:012d}@10.0.0.{i+1}:443?security=reality&pbk=abc" for i in range(6)]
        with open(os.path.join(out_dir, "nodes.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(old_links) + "\n")
        fresh = "hy2://pass@45.86.158.1:8443?sni=a.com#Fresh"
        stale_alive = "vless://22222222-2222-2222-2222-222222222222@45.86.158.2:443?security=reality&pbk=abc#StaleOk"
        stale_dead = "vless://33333333-3333-3333-3333-333333333333@45.86.158.3:443?security=reality&pbk=abc#StaleDead"

        with open(os.path.join(self.tmp, "verified.json"), "w", encoding="utf-8") as f:
            json.dump([{"link": fresh, "cc": "DE", "delay": 50, "speed_MBps": 3.0}], f)
        with open(os.path.join(self.tmp, "history.json"), "w", encoding="utf-8") as f:
            json.dump({}, f)

        def mock_sb_run(cmd, *args, **kwargs):
            m = MagicMock()
            m.stdout = json.dumps({"link": stale_alive, "alive": True}) + "\n" + json.dumps({"link": stale_dead, "alive": False}) + "\n"
            m.returncode = 0
            return m

        env = {"SUB_OUT": out_dir, "SUB_MIN_NODES": "2", "NO_MERGE": "1", "GATE_ENGINE": "singbox"}
        with patch.dict(os.environ, env), patch("publish_sub.CACHE", self.tmp), \
             patch("publish_sub.load_links", return_value=[fresh, stale_alive, stale_dead]), \
             patch("publish_sub.owned_links", return_value=[]), \
             patch("os.path.exists", side_effect=lambda p: True if str(p).endswith("sing-box") else os.path.isfile(p) or os.path.isdir(p)), \
             patch("subprocess.run", side_effect=mock_sb_run):
            rc = ps.main()
        # Раньше 2 < 6*0.5 давало вечный rc=3; теперь после отсева гейтом старых нод публикуется без блока!
        self.assertEqual(rc, 0)
        idx = json.load(open(os.path.join(out_dir, "index.json"), encoding="utf-8"))
        self.assertIn("published_ts", idx)

    def test_sbgen_modern_utls_dns_and_interrupt(self):
        tr = sbgen.parse_trojan("trojan://pw@t.example.com:443?sni=t.example.com")
        self.assertEqual(tr["tls"]["utls"]["fingerprint"], "chrome")
        any_ob = sbgen.parse_anytls("anytls://pw@a.example.com:443?sni=a.example.com")
        self.assertEqual(any_ob["tls"]["utls"]["fingerprint"], "chrome")
        ss_ob = sbgen.parse_ss("ss://YWVzLTEyOC1nY206cGFzcw==@s.example.com:8388?plugin=obfs-local%3Bobfs%3Dtls")
        self.assertEqual(ss_ob.get("plugin"), "obfs-local")

        src = os.path.join(self.tmp, "nodes.txt")
        out = os.path.join(self.tmp, "sb.json")
        with open(src, "w", encoding="utf-8") as f:
            f.write("vless://11111111-2222-3333-4444-555555555555@45.86.158.1:443?security=reality&sni=dl.google.com&pbk=4guBGe6r_cFxgQJeUGvfPCYwcQ2TXURlGOs6vyqH1kY\n")
        with patch.dict(os.environ, {"SINGBOX_SOURCE": src, "SINGBOX_CONFIG": out, "SINGBOX_CF_NODE": os.path.join(self.tmp, "none.json")}), \
             patch.object(sys, "argv", ["sbgen.py"]):
            sbgen.main()
        cfg = json.load(open(out, encoding="utf-8"))
        self.assertIn("dns", cfg)
        auto = next(o for o in cfg["outbounds"] if o["tag"] == "auto")
        self.assertIs(auto["interrupt_exist_connections"], False)
        sniff_rule = next(r for r in cfg["route"]["rules"] if r.get("action") == "sniff")
        self.assertIn("socks-in", sniff_rule["inbound"])

    def test_gc_engine_cleans_json_scratch_keeps_geo(self):
        scr = os.path.join(self.tmp, "scratch")
        os.makedirs(scr, exist_ok=True)
        old_scan = os.path.join(scr, "scan_sb_0.json")
        keep_geo = os.path.join(scr, "geoip.metadb")
        for p in (old_scan, keep_geo):
            with open(p, "w", encoding="utf-8") as f:
                f.write("{}")
            os.utime(p, (time.time() - 5 * 3600, time.time() - 5 * 3600))
        freed = {"scratch": 0}
        with patch("gc_engine.SCRATCH", scr):
            gc.gc_scratch(freed)
        self.assertFalse(os.path.exists(old_scan))
        self.assertTrue(os.path.exists(keep_geo))

    def test_sub_snapshot_without_mihomo(self):
        sub_d = os.path.join(self.tmp, "sub")
        os.makedirs(sub_d, exist_ok=True)
        with open(os.path.join(sub_d, "nodes.txt"), "w", encoding="utf-8") as f:
            f.write("vless://11111111-2222-3333-4444-555555555555@1.1.1.1:443#N1\n")
        with open(os.path.join(sub_d, "index.json"), "w", encoding="utf-8") as f:
            json.dump({"count": 1}, f)
        with patch("sub_snapshot.SUB", sub_d), patch("sub_snapshot.MIN_NODES", 1):
            ok, msg = ss_snap.check(quiet=True)
        self.assertTrue(ok, msg)

    def test_mobile_push_filters_speedtest_trap(self):
        with open(os.path.join(self.tmp, "all_links.json"), "w", encoding="utf-8") as f:
            json.dump([
                "vless://11111111-1111-1111-1111-111111111111@www.speedtest.net:443?security=tls&sni=www.speedtest.net",
                "anytls://pass@45.86.158.10:443?sni=example.com",
            ], f)
        with open(os.path.join(self.tmp, "alive.json"), "w", encoding="utf-8") as f:
            json.dump({}, f)
        with patch("mobile_push.CACHE", self.tmp), patch("mobile_push.FAST_TCP_PRECHECK", False):
            cands = mp.pick_candidates()
        self.assertFalse(any("speedtest.net" in c for c in cands))
        self.assertTrue(any("45.86.158.10" in c for c in cands))

    def test_sb_verify_native_probe_build_and_fallback(self):
        v_ok = "vless://11111111-2222-3333-4444-555555555555@1.1.1.1:443?security=tls&sni=example.com#OK"
        v_bad_flow = "vless://11111111-2222-3333-4444-555555555555@2.2.2.2:443?security=reality&flow=xtls-rprx-vision-udp443#Bad"
        nodes = sbv.build_probe_nodes([v_ok, v_bad_flow])
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0]["tag"], "N0")
        self.assertEqual(nodes[0]["outbound"]["type"], "vless")

        fake_bin = os.path.join(self.tmp, "sb-probe")
        open(fake_bin, "w").close()
        mock_ok = MagicMock(
            returncode=0,
            stdout=json.dumps({"tag": "N0", "link": v_ok, "proto": "vless", "alive": True, "delay": 210, "speed_MBps": 2.4, "stage": "gstatic"}) + "\n",
        )
        with patch("sb_verify.subprocess.run", return_value=mock_ok):
            rows = sbv.run_sb_probe(nodes, probe_bin=fake_bin)
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["alive"])
        self.assertEqual(rows[0]["delay"], 210)

        mock_fail = MagicMock(returncode=1, stdout="")
        with patch("sb_verify.subprocess.run", return_value=mock_fail):
            self.assertIsNone(sbv.run_sb_probe(nodes, probe_bin=fake_bin))

    def test_scan_any_verify_batch_sb_probe_filters_ru_and_dup_ip(self):
        l1 = "vless://11111111-1111-1111-1111-111111111111@10.0.0.1:443?security=tls&sni=a.com#US1"
        l2 = "vless://11111111-1111-1111-1111-111111111111@10.0.0.2:443?security=tls&sni=b.com#USDup"
        l3 = "vless://11111111-1111-1111-1111-111111111111@10.0.0.3:443?security=tls&sni=c.com#RU1"
        top = [(l1, 100), (l2, 120), (l3, 90)]

        calls = []
        def fake_run_probe(nodes, **kwargs):
            calls.append((nodes, kwargs))
            if kwargs.get("speed_top", 0) == 0:
                return [
                    {"tag": "v0", "link": l1, "alive": True, "delay": 180, "ip": "8.8.8.8", "cc": "US"},
                    {"tag": "v1", "link": l2, "alive": True, "delay": 190, "ip": "8.8.8.8", "cc": "US"},
                    {"tag": "v2", "link": l3, "alive": True, "delay": 150, "ip": "77.88.8.8", "cc": "RU"},
                ]
            return [{"tag": n["tag"], "speed_MBps": 4.25} for n in nodes]

        geo_cache = {
            "8.8.8.8": {"cc": "US", "city": "Ashburn", "isp": "Google", "ts": int(time.time())},
            "77.88.8.8": {"cc": "RU", "city": "Moscow", "isp": "Yandex", "ts": int(time.time())},
        }
        with patch.object(sbv, "run_sb_probe", side_effect=fake_run_probe):
            res = sa._verify_batch_sb_probe(top, geo_cache, {"RU"}, 1, sbv)
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["link"], l1)
        self.assertEqual(res[0]["cc"], "US")
        self.assertEqual(res[0]["speed_MBps"], 4.25)
        self.assertEqual(len(calls), 2)
        self.assertEqual(len(calls[1][0]), 1)
        self.assertEqual(calls[1][0][0]["tag"], "v0")

    def test_pi_sb_verify_native_probe_budget_and_gemini_priority(self):
        cfg_p = os.path.join(self.tmp, "sb.json")
        out_p = os.path.join(self.tmp, "out.json")
        nodes = [
            {"name": "N0", "port": 21000, "link": "vless://1@1.1.1.1:443", "dst": ["1.1.1.1", 443]},
            {"name": "N1", "port": 21001, "link": "vless://2@2.2.2.2:443", "dst": ["2.2.2.2", 443]},
            {"name": "N2", "port": 21002, "link": "vless://3@3.3.3.3:443", "dst": ["3.3.3.3", 443]},
        ]
        cfg = {"outbounds": [
            {"type": "vless", "tag": "N0"},
            {"type": "vless", "tag": "N1"},
            {"type": "vless", "tag": "N2"},
            {"type": "direct", "tag": "direct"},
        ]}
        json.dump(cfg, open(cfg_p, "w"))

        calls = []
        def fake_invoke(pnodes, **kwargs):
            calls.append(([x["tag"] for x in pnodes], kwargs))
            if kwargs.get("speed_top", 0) == 0:
                return [
                    {"tag": "N0", "alive": True, "delay": 100, "gemini": "sorry", "ip": "5.5.5.5", "cc": "DE", "stage": "gstatic", "bytes_used": 20000},
                    {"tag": "N1", "alive": True, "delay": 350, "gemini": "ok", "ip": "6.6.6.6", "cc": "US", "stage": "gstatic", "bytes_used": 20000},
                    {"tag": "N2", "alive": True, "delay": 90, "gemini": "ok", "ip": "7.7.7.7", "cc": "RU", "stage": "gstatic", "bytes_used": 20000},
                ]
            return [{"tag": "N1", "speed_MBps": 3.5, "speed_measured": True, "bytes_used": 2500000}]

        with patch.object(psb, "_invoke_sb_probe", side_effect=fake_invoke), \
             patch.object(psb, "BUDGET_MB", 1.5), \
             patch.object(psb, "SPEED_TOP", 10), \
             patch.dict(os.environ, {"ALLOW_RU": "0"}, clear=False):
            rc = psb.run_native_probe(cfg_p, nodes, out_p, 300)
        self.assertEqual(rc, 0)
        # Пасс 2 (добор хвоста 128 КБ) идёт по N1 (gemini=ok) первым, затем N0
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1][0][0], "N1")
        self.assertIn("N0", calls[1][0])
        saved = json.load(open(out_p))
        self.assertEqual({r["name"] for r in saved}, {"N0", "N1"})
        by_name = {r["name"]: r for r in saved}
        self.assertEqual(by_name["N1"]["speed"], 3.5)
        self.assertTrue(by_name["N1"]["speed_measured"])
        self.assertFalse(by_name["N0"]["speed_measured"])

        with patch.object(psb, "_invoke_sb_probe", return_value=None):
            self.assertIsNone(psb.run_native_probe(cfg_p, nodes, out_p, 300))

    def test_httpupgrade_supported_in_sb_verify_sbgen_and_scan_any(self):
        url = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&type=httpupgrade&host=cdn.example.com&path=/ws#HU"
        p = ffv.link_to_proxy(url, "HU")
        self.assertTrue(sa._sb_supported(p))
        self.assertFalse(sa.is_useless_candidate(url, for_singbox=True))
        ob1 = sbv.to_singbox(p, "N0")
        self.assertEqual(ob1["transport"], {"type": "httpupgrade", "path": "/ws", "host": "cdn.example.com"})
        ob2 = sbgen.parse_vless(url)
        self.assertEqual(ob2["transport"], {"type": "httpupgrade", "path": "/ws", "host": "cdn.example.com"})

    def test_publish_sub_score_respects_row_gemini(self):
        entry = {"runs_ok": 1, "runs_total": 1}
        self.assertGreater(
            ps.calc_node_score(entry, speed=1.5, gemini="ok"),
            ps.calc_node_score(entry, speed=1.5, gemini="sorry"),
        )

    def test_compute_yota_budgets_360_default(self):
        b = cdb.compute_yota_budgets(runs_dir=self.tmp)
        self.assertEqual(sum(b.values()), 360)
        self.assertEqual(b["anytls"], 50)
        self.assertEqual(b["tuic"], 30)

    def test_safe_url_unescape_preserves_note_and_fixes_amp(self):
        raw = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=tls&amp;type=ws&note=@FreeOnlineVPN"
        clean = ffv.safe_url_unescape(raw)
        self.assertNotIn("¬", clean)
        self.assertIn("&type=ws&note=@FreeOnlineVPN", clean)

    def test_singbox_to_links_extracts_anytls_and_reality(self):
        sb_doc = json.dumps({
            "outbounds": [
                {"type": "anytls", "tag": "A1", "server": "1.2.3.4", "server_port": 443, "password": "secret",
                 "tls": {"enabled": True, "server_name": "a.com", "utls": {"fingerprint": "chrome"}}},
                {"type": "vless", "tag": "V1", "server": "5.6.7.8", "server_port": 443,
                 "uuid": "11111111-2222-3333-4444-555555555555",
                 "tls": {"enabled": True, "server_name": "dl.google.com",
                         "reality": {"enabled": True, "public_key": "4guBGe6r_cFxgQJeUGvfPCYwcQ2TXURlGOs6vyqH1kY", "short_id": "1234"}}},
                {"type": "direct", "tag": "direct"},
            ]
        })
        ext = sa.extract_raw_links(sb_doc.encode())
        self.assertTrue(any(l.startswith("anytls://secret@1.2.3.4:443") for l in ext))
        self.assertTrue(any(l.startswith("vless://11111111-2222-3333-4444-555555555555@5.6.7.8:443") and "pbk=" in l for l in ext))
        ext_tg = tgs.extract(sb_doc)
        self.assertTrue(any(l.startswith("anytls://secret@1.2.3.4:443") for l in ext_tg))

    def test_batch_dns_alive_filters_nxdomain_with_cache(self):
        import socket as _sock
        links = [
            "vless://1@1.1.1.1:443?security=tls",
            "vless://2@ok.example.org:443?security=tls",
            "vless://3@dead.invalid.tld:443?security=tls",
        ]
        def fake_getaddr(host, *args, **kwargs):
            if host == "ok.example.org":
                return [(_sock.AF_INET, _sock.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
            raise _sock.gaierror("NXDOMAIN")
        with patch.object(sa, "CACHE", self.tmp), \
             patch("socket.getaddrinfo", side_effect=fake_getaddr):
            kept = sa.batch_dns_alive(links)
        self.assertEqual(kept, links[:2])
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "dns_cache.json")))

    def test_asymmetric_fragment_in_sbgen_and_live_sibling_boost(self):
        url = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=example.com"
        with patch.dict(os.environ, {"SINGBOX_TLS_FRAGMENT": "1"}, clear=False):
            ob = sbgen.parse_vless(url)
        self.assertTrue(ob["tls"].get("fragment"))
        self.assertEqual(ob["tls"].get("fragment_fallback_delay"), "150ms")
        vf = os.path.join(self.tmp, "verified.json")
        alive_f = os.path.join(self.tmp, "alive.json")
        json.dump([{"link": url, "delay": 100, "speed_MBps": 1.2}], open(vf, "w"))
        json.dump({}, open(alive_f, "w"))
        sib = "vless://11111111-2222-3333-4444-555555555555@9.9.9.9:8443?security=tls&sni=example.com"
        other = "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@8.8.8.8:443?security=tls&sni=example.com"
        with patch.object(sa, "VERIFIED_F", vf), \
             patch.object(sa, "ALIVE_F", alive_f), \
             patch("paths.OUT", self.tmp):
            boosted = sa._live_sibling_boost([url, sib, other], set(), limit=10)
        self.assertEqual(boosted, [sib])


    def test_protocol_architecture_upgrades(self):
        import sb_verify as sbv, find_free_vpn as ffv, scan_any as sa, paths
        # 1) WS ?ed=2560 + ?proxyip= сохраняет proxyip в path и выносит max_early_data
        ws_url = "vless://11111111-2222-3333-4444-555555555555@cdn.example.com:443?security=tls&type=ws&path=%2F%3Fproxyip%3D1.2.3.4%26ed%3D2560&packetEncoding=xudp&sni=cdn.example.com"
        p_ws = sa.sanitize_proxy(ffv.link_to_proxy(ws_url, "W0"))
        ob_ws = sbv.to_singbox(p_ws, "W0", enable_fragment=True, is_mobile=True)
        self.assertEqual(ob_ws["packet_encoding"], "xudp")
        self.assertEqual(ob_ws["transport"]["path"], "/?proxyip=1.2.3.4")
        self.assertEqual(ob_ws["transport"]["max_early_data"], 2560)
        self.assertEqual(ob_ws["transport"]["early_data_header_name"], "Sec-WebSocket-Protocol")
        sg_ws = sbgen.parse_vless(ws_url)
        self.assertEqual(sg_ws["packet_encoding"], "xudp")
        self.assertEqual(sg_ws["transport"]["max_early_data"], 2560)

        # 2) Reality fp=random нормализуется в chrome
        rel_url = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&pbk=4guBGe6r_cFxgQJeUGvfPCYwcQ2TXURlGOs6vyqH1kY&sni=cloudflare.com&fp=random"
        ob_rel = sbv.to_singbox(sa.sanitize_proxy(ffv.link_to_proxy(rel_url, "R0")), "R0", enable_fragment=False)
        self.assertEqual(ob_rel["tls"]["utls"]["fingerprint"], "chrome")
        self.assertEqual(sbgen.parse_vless(rel_url)["tls"]["utls"]["fingerprint"], "chrome")

        # 3) Hysteria2 mport + Brutal (дома) vs BBR (на Yota/mobile)
        hy_url = "hy2://pass@1.2.3.4:443?mport=20000-21000&upmbps=30&downmbps=80&sni=bing.com&insecure=1"
        p_hy = sa.sanitize_proxy(ffv.link_to_proxy(hy_url, "H0"))
        ob_hy_home = sbv.to_singbox(p_hy, "H0", enable_fragment=False, is_mobile=False)
        ob_hy_mob = sbv.to_singbox(p_hy, "H0", enable_fragment=True, is_mobile=True)
        self.assertEqual(ob_hy_home["server_ports"], ["20000:21000"])
        self.assertNotIn("server_port", ob_hy_home)
        self.assertEqual(ob_hy_home["up_mbps"], 30)
        self.assertEqual(ob_hy_home["down_mbps"], 80)
        self.assertNotIn("up_mbps", ob_hy_mob)
        self.assertNotIn("down_mbps", ob_hy_mob)

        # 4) TUIC heartbeat + zero_rtt + ALPN h3, AnyTLS idle pool
        tuic_url = "tuic://11111111-2222-3333-4444-555555555555:pw@1.2.3.4:8443?reduce_rtt=1&udp_relay_mode=quic&sni=t.example.com"
        ob_tuic = sbv.to_singbox(sa.sanitize_proxy(ffv.link_to_proxy(tuic_url, "T0")), "T0", enable_fragment=False)
        self.assertEqual(ob_tuic["heartbeat"], "10s")
        self.assertTrue(ob_tuic["zero_rtt_handshake"])
        self.assertEqual(ob_tuic["udp_relay_mode"], "quic")
        self.assertEqual(ob_tuic["tls"]["alpn"], ["h3"])

        any_url = "anytls://pw@a.example.com:443?sni=a.example.com"
        p_any = sa.sanitize_proxy(ffv.link_to_proxy(any_url, "A0"))
        self.assertEqual(sbv.to_singbox(p_any, "A0", enable_fragment=False, is_mobile=False)["min_idle_session"], 1)
        self.assertEqual(sbv.to_singbox(p_any, "A0", enable_fragment=True, is_mobile=True)["min_idle_session"], 0)
        self.assertTrue(sbgen.parse_anytls(any_url)["tls"].get("record_fragment"))

        # 5) Валидация через реальный sing-box check
        sb_bin = paths.binary("sing-box")
        if os.path.exists(sb_bin):
            ok_chk, err_chk = sbv.check_cfg(
                {"log": {"level": "error"}, "outbounds": [ob_ws, ob_rel, ob_hy_home, ob_tuic,
                 sbv.to_singbox(p_any, "A0", enable_fragment=False, is_mobile=False),
                 {"type": "direct", "tag": "direct"}]},
                os.path.join(self.tmp, "proto_chk.json"),
            )
            self.assertTrue(ok_chk, err_chk)

    def test_tail_speed_and_tcp_order_measured_first(self):
        # 1) SUB_ORDER=tcp ставит измеренные рабочие ноды (даже anytls/hy2) выше непроверенных vless
        sub_from = os.path.join(self.tmp, "mobile_results.json")
        out_dir = os.path.join(self.tmp, "sub-yota")
        l_unmeas = "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443?security=tls&sni=a.com#UnmeasVless"
        l_any = "anytls://pw@2.2.2.2:443?sni=b.com#FastAny"
        l_vless = "vless://22222222-2222-2222-2222-222222222222@3.3.3.3:443?security=tls&sni=c.com#FastVless"
        rows = [
            {"name": "N0", "link": l_unmeas, "delay": 3200, "speed": None, "speed_measured": False, "cc": "DE", "gemini": "ok"},
            {"name": "N1", "link": l_any, "delay": 500, "speed": 0.45, "speed_measured": True, "cc": "NL", "gemini": "ok"},
            {"name": "N2", "link": l_vless, "delay": 450, "speed": 0.55, "speed_measured": True, "cc": "FI", "gemini": "ok"},
        ]
        json.dump(rows, open(sub_from, "w"))
        env = {
            "SUB_FROM": sub_from, "SUB_OUT": out_dir, "SUB_ORDER": "tcp",
            "SUB_MIN_SPEED": "0.03", "SUB_MIN_NODES": "1", "SKIP_XRAY_GATE": "1",
            "NO_MERGE": "1", "SUB_NODES": "nodes-yota.txt", "SUB_V2RAY": "yota.txt",
            "PROXY_SUB_CACHE": self.tmp,
        }
        with patch.dict(os.environ, env), patch("publish_sub.CACHE", self.tmp):
            rc = ps.main()
        self.assertEqual(rc, 0)
        pub = [l.strip() for l in open(os.path.join(out_dir, "nodes-yota.txt")) if l.strip()]
        self.assertEqual(pub, [l_vless, l_any, l_unmeas])

        # 2) pi_sb_verify проливает 128 КБ на хвост (live[SPEED_TOP:]) и отсекает зависающие на 128 КБ
        cfg_p = os.path.join(self.tmp, "sb2.json")
        out_p = os.path.join(self.tmp, "out2.json")
        nodes = [
            {"name": "N0", "port": 21000, "link": "vless://1@1.1.1.1:443", "dst": ["1.1.1.1", 443]},
            {"name": "N1", "port": 21001, "link": "vless://2@2.2.2.2:443", "dst": ["2.2.2.2", 443]},
        ]
        cfg = {"outbounds": [{"type": "vless", "tag": "N0"}, {"type": "vless", "tag": "N1"}, {"type": "direct", "tag": "direct"}]}
        calls = []
        def fake_probe(pnodes, **kw):
            calls.append(kw)
            if len(calls) == 1:
                return [
                    {"tag": "N0", "alive": True, "delay": 200, "ip": "1.1.1.1", "cc": "DE", "gemini": "ok", "bytes_used": 20000},
                    {"tag": "N1", "alive": True, "delay": 800, "ip": "2.2.2.2", "cc": "NL", "gemini": "ok", "bytes_used": 20000},
                ]
            if len(calls) == 2:
                return [{"tag": "N0", "speed_MBps": 1.2, "speed_measured": True, "bytes_used": 1200000}]
            return [{"tag": "N1", "speed_MBps": 0.0, "speed_measured": True, "bytes_used": 10000}]
        with open(cfg_p, "w", encoding="utf-8") as cf_f:
            json.dump(cfg, cf_f)
        with patch.dict(os.environ, {"PI_TAIL_SPEED_BYTES": "131072"}), \
             patch.object(psb, "SPEED_TOP", 1), \
             patch.object(psb, "BUDGET_MB", 50), \
             patch.object(psb, "_invoke_sb_probe", side_effect=fake_probe):
            rc2 = psb.run_native_probe(cfg_p, nodes, out_p, 500)
        self.assertEqual(rc2, 0)
        # 4-й вызов — повторный замер «нулевой» N1 (живая нода, замер сорвался)
        self.assertEqual(len(calls), 4)
        self.assertEqual(calls[2]["speed_bytes"], 131072)
        self.assertEqual(calls[3]["mode"], "speed")
        out_rows = json.load(open(out_p))
        by_n = {r["name"]: r for r in out_rows}
        self.assertEqual(by_n["N0"]["speed"], 1.2)
        self.assertTrue(by_n["N1"]["speed_measured"])
        self.assertEqual(by_n["N1"]["speed"], 0.0)

    def test_sbgen_tls_ok_strict_filter_and_telegram_auto_url(self):
        links = [
            "vless://11111111-2222-3333-4444-555555555555@1.1.1.1:443?security=tls&sni=good.example#Good",
            "anytls://secret@2.2.2.2:443?sni=mitm.example#BadTLS",
        ]
        src_f = os.path.join(self.tmp, "nodes.txt")
        geo_f = os.path.join(self.tmp, "geo.json")
        out_f = os.path.join(self.tmp, "cfg.json")
        with open(src_f, "w") as f:
            f.write("\n".join(links))
        json.dump({
            "vless|1.1.1.1|443": {"cc": "US", "gemini": "ok", "tls_ok": True},
            "anytls|2.2.2.2|443": {"cc": "HK", "gemini": "ok", "tls_ok": False},
        }, open(geo_f, "w"))
        with patch.dict(os.environ, {"SINGBOX_SOURCE": src_f, "SINGBOX_CONFIG": out_f,
                                     "SINGBOX_OWN_NODES": os.path.join(self.tmp, "none.json"),
                                     "SINGBOX_CF_NODE": os.path.join(self.tmp, "none2.json"),
                                     "SINGBOX_EXTRA_GCP": os.path.join(self.tmp, "none3.json")}, clear=False):
            with patch.object(sys, "argv", ["sbgen.py", "--geo", geo_f, "--strict"]):
                sbgen.main()
        cfg = json.load(open(out_f))
        srvs = [o["server"] for o in cfg["outbounds"] if o.get("server")]
        self.assertEqual(srvs, ["1.1.1.1"])
        auto_ut = next(o for o in cfg["outbounds"] if o.get("tag") == "auto")
        self.assertEqual(auto_ut["url"], "https://api.telegram.org/")

    def test_pi_sb_verify_drops_tls_mitm_and_prioritizes_tg_rt(self):
        cfg_p = os.path.join(self.tmp, "sb2.json")
        out_p = os.path.join(self.tmp, "out2.json")
        nodes = [
            {"name": "N0", "port": 21000, "link": "vless://1@1.1.1.1:443", "dst": ["1.1.1.1", 443]},
            {"name": "N1", "port": 21001, "link": "vless://2@2.2.2.2:443", "dst": ["2.2.2.2", 443]},
            {"name": "N2", "port": 21002, "link": "anytls://3@3.3.3.3:443", "dst": ["3.3.3.3", 443]},
        ]
        json.dump({"outbounds": [
            {"type": "vless", "tag": "N0"},
            {"type": "vless", "tag": "N1"},
            {"type": "anytls", "tag": "N2"},
            {"type": "direct", "tag": "direct"},
        ]}, open(cfg_p, "w"))

        calls = []
        def fake_invoke(pnodes, **kwargs):
            calls.append(([x["tag"] for x in pnodes], kwargs))
            if kwargs.get("speed_top", 0) == 0:
                return [
                    {"tag": "N0", "alive": True, "delay": 100, "gemini": "ok", "tg_ok": False, "rt_ok": False, "tls_mitm": False, "ip": "5.5.5.5", "cc": "DE", "stage": "gstatic", "bytes_used": 20000},
                    {"tag": "N1", "alive": True, "delay": 250, "gemini": "ok", "tg_ok": True, "rt_ok": True, "tls_mitm": False, "ip": "6.6.6.6", "cc": "US", "stage": "gstatic", "bytes_used": 20000},
                    {"tag": "N2", "alive": True, "delay": 80, "gemini": "ok", "tg_ok": True, "rt_ok": False, "tls_mitm": True, "ip": "7.7.7.7", "cc": "HK", "stage": "gstatic", "bytes_used": 20000},
                ]
            return [{"tag": n["tag"], "speed_MBps": 2.0, "speed_measured": True, "bytes_used": 1000000} for n in pnodes]

        with patch.object(psb, "_invoke_sb_probe", side_effect=fake_invoke),              patch.object(psb, "BUDGET_MB", 1.5),              patch.object(psb, "SPEED_TOP", 1),              patch.dict(os.environ, {"ALLOW_RU": "0"}, clear=False):
            rc = psb.run_native_probe(cfg_p, nodes, out_p, 300)
        self.assertEqual(rc, 0)
        # N2 (tls_mitm) dropped; SPEED_TOP=1 picks N1 (tg_ok & rt_ok) ahead of faster-delay N0;
        # затем tail-замер добирает N0, но N1 остаётся первым
        self.assertEqual(calls[1][0][0], "N1")
        saved = {r["name"]: r for r in json.load(open(out_p))}
        self.assertEqual(saved["N2"]["delay"], 0)
        self.assertEqual(saved["N2"]["stage"], "tls_mitm")


if __name__ == "__main__":
    unittest.main()
