#!/usr/bin/env python3
import json
import os
import tempfile
import unittest
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import sbgen

class TestSbGen(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.src_file = os.path.join(self.tmpdir, "nodes.txt")
        self.out_file = os.path.join(self.tmpdir, "config.json")
        sample_nodes = [
            "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&sni=dl.google.com&fp=chrome&pbk=4guBGe6r_cFxgQJeUGvfPCYwcQ2TXURlGOs6vyqH1kY&sid=123456#TestVless",
            "hysteria2://mypassword@hy2.example.com:8443/?sni=myhy2.org#TestHy2",
            "ss://YWVzLTEyOC1nY206cGFzczEyMw==@ss.example.com:8388#TestSS"
        ]
        with open(self.src_file, "w", encoding="utf-8") as f:
            f.write("\n".join(sample_nodes))
        # Детерминированность: «своя» CF-нода из ~/.hermes/secrets/cf_node.json
        # добавляется в outbounds первой и тоже имеет type=vless, из-за чего
        # поиск «первого vless» находил её вместо проверяемой ноды.
        os.environ["SINGBOX_CF_NODE"] = os.path.join(self.tmpdir, "no_cf.json")
        os.environ["SINGBOX_EXTRA_GCP"] = os.path.join(self.tmpdir, "no_extra.json")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_sbgen_tun_mode(self):
        os.environ["SINGBOX_SOURCE"] = self.src_file
        os.environ["SINGBOX_CONFIG"] = self.out_file
        os.environ["SINGBOX_MODE"] = "tun"
        os.environ["SINGBOX_TUN_DEV"] = "sb0"
        os.environ["SINGBOX_TUN_MTU"] = "1200"
        sbgen.main()

        self.assertTrue(os.path.exists(self.out_file))
        with open(self.out_file, encoding="utf-8") as f:
            cfg = json.load(f)
        inbounds = cfg["inbounds"]
        tun_in = next((i for i in inbounds if i["type"] == "tun"), None)
        self.assertIsNotNone(tun_in)
        self.assertEqual(tun_in["interface_name"], "sb0")
        self.assertEqual(tun_in["mtu"], 1200)

        # Check route rules have action sniff
        sniff_rule = next((r for r in cfg["route"]["rules"] if r.get("action") == "sniff"), None)
        self.assertIsNotNone(sniff_rule)
        self.assertIn("tun-in", sniff_rule["inbound"])

        # Check outbounds contain parsed nodes
        outbounds = cfg["outbounds"]
        tags = [o["tag"] for o in outbounds]
        self.assertIn("auto", tags)
        self.assertIn("gcp", tags)
        self.assertIn("proxy", tags)
        vless_ob = next((o for o in outbounds if o.get("type") == "vless"), None)
        self.assertIsNotNone(vless_ob)
        self.assertTrue(vless_ob.get("tls", {}).get("record_fragment"))

    def test_sbgen_tproxy_mode(self):
        os.environ["SINGBOX_SOURCE"] = self.src_file
        os.environ["SINGBOX_CONFIG"] = self.out_file
        os.environ["SINGBOX_MODE"] = "tproxy"
        os.environ["SINGBOX_TPROXY_PORT"] = "12345"
        sbgen.main()

        with open(self.out_file, encoding="utf-8") as f:
            cfg = json.load(f)
        inbounds = cfg["inbounds"]
        tproxy_in = next((i for i in inbounds if i["type"] == "tproxy"), None)
        self.assertIsNotNone(tproxy_in)
        self.assertEqual(tproxy_in["listen_port"], 12345)

        sniff_rule = next((r for r in cfg["route"]["rules"] if r.get("action") == "sniff"), None)
        self.assertIsNotNone(sniff_rule)
        self.assertIn("tproxy-in", sniff_rule["inbound"])

    def test_gcp_routing_and_candidates(self):
        os.environ["SINGBOX_SOURCE"] = self.src_file
        os.environ["SINGBOX_CONFIG"] = self.out_file
        sbgen.main()

        with open(self.out_file, encoding="utf-8") as f:
            cfg = json.load(f)

        # Check gcp selector
        gcp = next((o for o in cfg["outbounds"] if o.get("tag") == "gcp"), None)
        self.assertIsNotNone(gcp)
        self.assertEqual(gcp["type"], "selector")
        self.assertNotEqual(gcp["default"], "cf")
        # Сам gcp теперь делегирует в gcp-auto (строгий пул) + auto; имена нод — в gcp-auto.
        gcp_auto = next((o for o in cfg["outbounds"] if o.get("tag") == "gcp-auto"), None)
        self.assertIsNotNone(gcp_auto)
        self.assertTrue(any(t.startswith("hyst") or t.startswith("vles") for t in gcp_auto["outbounds"]))

        # By default unified_delay is off for sing-box < 1.14 compatibility
        self.assertNotIn("unified_delay", cfg.get("experimental", {}))

        # Check that SINGBOX_UNIFIED_DELAY=1 enables it
        os.environ["SINGBOX_UNIFIED_DELAY"] = "1"
        try:
            sbgen.main()
            with open(self.out_file, encoding="utf-8") as f:
                cfg_delay = json.load(f)
            self.assertTrue(cfg_delay.get("experimental", {}).get("unified_delay", {}).get("enabled", False))
        finally:
            os.environ.pop("SINGBOX_UNIFIED_DELAY", None)

        # Check route rules for antigravity.google and googleapis
        gcp_rule = next((r for r in cfg["route"]["rules"] if r.get("outbound") == "gcp"), None)
        self.assertIsNotNone(gcp_rule)
        domains = gcp_rule.get("domain_suffix", [])
        self.assertIn("antigravity.google", domains)
        self.assertIn("googleapis.com", domains)

    def test_video_routing_and_quic_reject(self):
        os.environ["SINGBOX_SOURCE"] = self.src_file
        os.environ["SINGBOX_CONFIG"] = self.out_file
        sbgen.main()

        with open(self.out_file, encoding="utf-8") as f:
            cfg = json.load(f)

        # 1. Проверяем наличие селектора video и urltest video-auto
        video_sel = next((o for o in cfg["outbounds"] if o.get("tag") == "video"), None)
        self.assertIsNotNone(video_sel)
        self.assertEqual(video_sel["type"], "selector")
        self.assertEqual(video_sel["default"], "video-auto")

        video_auto = next((o for o in cfg["outbounds"] if o.get("tag") == "video-auto"), None)
        self.assertIsNotNone(video_auto)
        self.assertEqual(video_auto["type"], "urltest")

        # 2. Проверяем правило сброса QUIC (UDP 443) для видеодоменов
        quic_rule = next((r for r in cfg["route"]["rules"]
                          if r.get("network") == "udp" and r.get("port") == 443 and r.get("action") == "reject"), None)
        self.assertIsNotNone(quic_rule)
        self.assertEqual(quic_rule.get("method"), "default")
        # QUIC режется универсально (без domain_suffix): это правило ловит весь UDP/443
        self.assertNotIn("domain_suffix", quic_rule)

        # 3. Проверяем правило направления видеодомена в outbound media (video — алиас/селектор)
        media_rule = next((r for r in cfg["route"]["rules"] if r.get("outbound") == "media"), None)
        self.assertIsNotNone(media_rule)
        self.assertIn("googlevideo.com", media_rule.get("domain_suffix", []))

        # 4. Проверяем валидность сгенерированного конфига через реальный sing-box check (если бинарник есть)
        import shutil, subprocess, paths
        _p_sb = paths.binary("sing-box")
        sb_bin = shutil.which("sing-box") or (_p_sb if os.path.exists(_p_sb) else None) or (
            r"C:\Users\Storer\bin\sing-box.exe" if os.path.exists(r"C:\Users\Storer\bin\sing-box.exe") else None
        )
        if sb_bin:
            res = subprocess.run([sb_bin, "check", "-c", self.out_file], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"sing-box check failed: {res.stderr}")

    def test_additional_protocols_and_sip002(self):
        # Outline SIP002 Base64 format: ss://BASE64(method:password@host:port)
        import base64
        ss_body = base64.b64encode(b"chacha20-ietf-poly1305:mypass@ss-outline.example.com:8388").decode()
        ss_link = f"ss://{ss_body}#OutlineNode"
        parsed_ss = sbgen.parse_ss(ss_link)
        self.assertIsNotNone(parsed_ss)
        self.assertEqual(parsed_ss["server"], "ss-outline.example.com")
        self.assertEqual(parsed_ss["server_port"], 8388)
        self.assertEqual(parsed_ss["method"], "chacha20-ietf-poly1305")

        # Trojan
        trojan_link = "trojan://trojanpass@trojan.example.com:443?sni=trojan.example.com#TrojanNode"
        parsed_tr = sbgen.parse_trojan(trojan_link)
        self.assertIsNotNone(parsed_tr)
        self.assertEqual(parsed_tr["type"], "trojan")
        self.assertEqual(parsed_tr["password"], "trojanpass")
        self.assertEqual(parsed_tr["tls"]["server_name"], "trojan.example.com")

        # AnyTLS
        anytls_link = "anytls://anypass@anytls.example.com:443?sni=anytls.example.com#AnyTlsNode"
        parsed_any = sbgen.parse_anytls(anytls_link)
        self.assertIsNotNone(parsed_any)
        self.assertEqual(parsed_any["type"], "anytls")
        self.assertEqual(parsed_any["password"], "anypass")

        # TUIC
        tuic_link = "tuic://11111111-2222-3333-4444-555555555555:tuicpass@tuic.example.com:8443?sni=tuic.example.com#TuicNode"
        parsed_tuic = sbgen.parse_tuic(tuic_link)
        self.assertIsNotNone(parsed_tuic)
        self.assertEqual(parsed_tuic["type"], "tuic")
        self.assertEqual(parsed_tuic["uuid"], "11111111-2222-3333-4444-555555555555")

        # VMess
        vmess_json = json.dumps({"v": "2", "ps": "VMessNode", "add": "vmess.example.com", "port": "443", "id": "11111111-2222-3333-4444-555555555555", "aid": "0", "net": "ws", "path": "/ws", "tls": "tls"})
        vmess_link = "vmess://" + base64.b64encode(vmess_json.encode()).decode()
        parsed_vmess = sbgen.parse_vmess(vmess_link)
        self.assertIsNotNone(parsed_vmess)
        self.assertEqual(parsed_vmess["type"], "vmess")
        self.assertEqual(parsed_vmess["server"], "vmess.example.com")
        self.assertEqual(parsed_vmess["server_port"], 443)

    def test_vless_trailing_slash_preserves_reality(self):
        import find_free_vpn as ffv
        url = "vless://11111111-2222-3333-4444-555555555555@example.com:443/?security=reality&sni=test.com&pbk=4guBGe6r_cFxgQJeUGvfPCYwcQ2TXURlGOs6vyqH1kY#TrailingSlash"
        p = ffv.parse_vless(url)
        self.assertIsNotNone(p)
        self.assertEqual(p["security"], "reality")
        self.assertEqual(p["sni"], "test.com")
        self.assertEqual(p["pbk"], "4guBGe6r_cFxgQJeUGvfPCYwcQ2TXURlGOs6vyqH1kY")


if __name__ == "__main__":
    unittest.main()
