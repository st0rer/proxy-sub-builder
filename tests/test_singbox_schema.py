#!/usr/bin/env python3
"""Тесты валидации конфигов sing-box и безопасности flow."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import sb_verify as sbv
import mobile_push as mp
import find_free_vpn as ffv
import scan_any as sa


class TestSingboxSchema(unittest.TestCase):

    def test_vless_reality_singbox_outbound(self):
        link = "vless://11111111-2222-3333-4433-555555555555@1.2.3.4:443?security=reality&pbk=abcdefghijklmnopqrstuvwxyz0123456789ABCDEF=&sid=123456&sni=dl.google.com&flow=xtls-rprx-vision#Node1"
        p = ffv.link_to_proxy(link, "N0")
        p = sa.sanitize_proxy(p)
        ob = sbv.to_singbox(p, "N0")

        self.assertIsNotNone(ob)
        self.assertEqual(ob["type"], "vless")
        self.assertEqual(ob["server"], "1.2.3.4")
        self.assertEqual(ob["server_port"], 443)
        self.assertEqual(ob["flow"], "xtls-rprx-vision")

        # Проверяем структуру Reality
        tls = ob.get("tls", {})
        self.assertTrue(tls.get("reality", {}).get("enabled"))
        self.assertEqual(tls["reality"]["public_key"], "abcdefghijklmnopqrstuvwxyz0123456789ABCDEF=")
        self.assertEqual(tls["reality"]["short_id"], "123456")
        # По умолчанию мобильная фрагментация использует record_fragment без задержки TCP-сегментации
        self.assertTrue(tls.get("record_fragment"))
        self.assertNotIn("fragment", tls)
        # А при явном SB_TCP_FRAGMENT=1 включается и TCP fragment с fallback_delay
        ob_tcp = sbv.to_singbox(p, "N0", enable_fragment=True)
        import unittest.mock as _mock
        with _mock.patch.dict(os.environ, {"SB_TCP_FRAGMENT": "1"}):
            ob_tcp = sbv.to_singbox(p, "N0", enable_fragment=True)
        self.assertTrue(ob_tcp["tls"].get("fragment"))
        self.assertEqual(ob_tcp["tls"].get("fragment_fallback_delay"), "500ms")

    def test_unsupported_flow_excluded_in_sb_verify(self):
        # Если flow битый (например xtls-rprx-vision-udp443), build() должен его выбросить,
        # чтобы sing-box не упал на старте
        bad_link = "vless://11111111-2222-3333-4433-555555555555@1.2.3.4:443?security=reality&pbk=abcdefghijklmnopqrstuvwxyz0123456789ABCDEF=&sni=dl.google.com&flow=xtls-rprx-vision-udp443#BadFlow"
        good_link = "vless://22222222-3333-4433-5555-666666666666@1.2.3.5:443?security=reality&pbk=abcdefghijklmnopqrstuvwxyz0123456789ABCDEF=&sni=dl.google.com&flow=xtls-rprx-vision#GoodFlow"

        cfg, meta = sbv.build([bad_link, good_link])
        outbounds = cfg.get("outbounds", [])

        # В outbounds должна попасть только good_link + direct (всего 2)
        outbound_tags = [o["tag"] for o in outbounds]
        self.assertIn("direct", outbound_tags)
        self.assertEqual(len(meta), 1)
        self.assertEqual(list(meta.values())[0]["link"], good_link)

    def test_unsupported_flow_excluded_in_mobile_push(self):
        # Проверяем, что в mobile_push.build_sb_config также отсекается битый flow
        bad_link = "vless://11111111-2222-3333-4433-555555555555@1.2.3.4:443?security=reality&pbk=abcdefghijklmnopqrstuvwxyz0123456789ABCDEF=&sni=dl.google.com&flow=xtls-rprx-vision-udp443#BadFlow"
        good_link = "vless://22222222-3333-4433-5555-666666666666@1.2.3.5:443?security=reality&pbk=abcdefghijklmnopqrstuvwxyz0123456789ABCDEF=&sni=dl.google.com&flow=xtls-rprx-vision#GoodFlow"

        _yaml, _nodes, pairs = mp.build_config([bad_link, good_link])
        sb_cfg, used, sb_nodes = mp.build_sb_config(pairs)

        # Битый flow должен быть отсеян и из конфига, и из sb_nodes
        self.assertEqual(used, 1)
        self.assertEqual(len(sb_nodes), 1)
        self.assertEqual(sb_nodes[0]["link"], good_link)


    def test_sanitize_bad_fp_ws_and_ss2022(self):
        # Невалидный fp и кривой % в ws-path не должны валить конфиг sing-box
        link = "vless://11111111-2222-3333-4433-555555555555@1.2.3.4:443?security=tls&type=ws&path=/%..bad&fp=unsafe&sni=example.com#BadMeta"
        p = sa.sanitize_proxy(ffv.link_to_proxy(link, "N0"))
        self.assertIsNotNone(p)
        self.assertEqual(p["client-fingerprint"], "chrome")
        self.assertEqual(p["ws-opts"]["path"], "/%25..bad")

        ob = sbv.to_singbox(p, "N0", enable_fragment=False)
        self.assertEqual(ob["tls"]["utls"]["fingerprint"], "chrome")
        self.assertNotIn("fragment", ob["tls"])
        self.assertEqual(ob["transport"]["path"], "/%25..bad")

        # Невалидный base64 в SS 2022 должен отбрасываться на этапе sanitize_proxy
        bad_ss = {"type": "ss", "server": "1.2.3.4", "port": 8388, "cipher": "2022-blake3-aes-256-gcm",
                  "password": "!" * 44}
        self.assertIsNone(sa.sanitize_proxy(bad_ss))


    def test_sb_checker_probe_config_and_metrics(self):
        import sb_checker as sbc
        sample_sub = {
            "outbounds": [
                {"type": "selector", "tag": "PROXY", "outbounds": ["node-1"]},
                {"type": "vless", "tag": "node-1", "server": "1.2.3.4", "server_port": 443, "uuid": "u"},
                {"type": "anytls", "tag": "node-2", "server": "5.6.7.8", "server_port": 443, "password": "p"},
                {"type": "direct", "tag": "direct"},
            ]
        }
        cfg, items = sbc.build_probe_config(sample_sub, base_port=24000)
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["port"], 24000)
        self.assertEqual(items[1]["port"], 24001)
        self.assertEqual([o["tag"] for o in cfg["outbounds"]], ["node-1", "node-2", "direct"])
        txt = sbc.render_metrics([{"tag": "node-1", "proto": "vless", "address": "1.2.3.4:443", "latency_ms": 350}])
        self.assertIn('sb_proxy_latency_ms{address="1.2.3.4:443",name="node-1",protocol="vless"} 350', txt)


if __name__ == "__main__":
    unittest.main()
