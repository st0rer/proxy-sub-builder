#!/usr/bin/env python3
"""Тесты дедупликации и извлечения host:port (_host_of, dedupe_connections)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import scan_any as sa


class TestDedup(unittest.TestCase):

    def test_host_of_vless_ipv4(self):
        link = "vless://12345678-1234-1234-1234-123456789abc@192.0.2.1:443?type=tcp"
        hp = sa._host_of(link)
        self.assertEqual(hp, ("192.0.2.1", 443))

    def test_host_of_vless_ipv6(self):
        link = "vless://12345678-1234-1234-1234-123456789abc@[2001:db8::1]:8443?type=tcp"
        hp = sa._host_of(link)
        self.assertEqual(hp, ("2001:db8::1", 8443))

    def test_host_of_ss_legacy(self):
        # ss://base64(method:password@host:port)
        # aes-128-gcm:pass@10.0.0.1:8388
        link = "ss://YWVzLTEyOC1nY206cGFzc0AxMC4wLjAuMTo4Mzg4#Node"
        hp = sa._host_of(link)
        self.assertEqual(hp, ("10.0.0.1", 8388))

    def test_host_of_hy2_with_special_characters_in_password(self):
        # Пароль может содержать '@' или ':'
        link = "hysteria2://user@pass:secret@my.host.net:443/?sni=my.host.net"
        hp = sa._host_of(link)
        self.assertEqual(hp, ("my.host.net", 443))

    def test_dedupe_connections_identical(self):
        # Две абсолютно одинаковые ноды, но с разными именами (#Remark)
        l1 = "vless://11111111-2222-3333-4433-555555555555@1.2.3.4:443?security=tls&sni=a.com&type=ws&path=/ws#RemarkA"
        l2 = "vless://11111111-2222-3333-4433-555555555555@1.2.3.4:443?security=tls&sni=a.com&type=ws&path=/ws#RemarkB"
        deduped = sa.dedupe_connections([l1, l2])
        self.assertEqual(len(deduped), 1)

    def test_dedupe_connections_cdn_preservation(self):
        # Один и тот же IP:порт (например, Cloudflare), но разные SNI и пути
        l1 = "vless://11111111-2222-3333-4433-555555555555@104.16.1.1:443?security=tls&sni=site1.com&type=ws&path=/vless#Node1"
        l2 = "vless://99999999-8888-7777-6666-555555555555@104.16.1.1:443?security=tls&sni=site2.com&type=ws&path=/chat#Node2"
        deduped = sa.dedupe_connections([l1, l2])
        # Обе ноды должны сохраниться, так как это разные сервисы за одним CDN IP!
        self.assertEqual(len(deduped), 2)

    def test_dedupe_vless_different_encoding_and_query_order(self):
        u = "11111111-2222-3333-4444-555555555555"
        l1 = (f"vless://{u}@Example.COM:443?security=tls&sni=SNI.Example.com"
              "&type=ws&path=%2Fws&host=CDN.Example.com#One")
        l2 = (f"VLESS://{u.upper()}@example.com.:443?host=cdn.example.com"
              "&path=/ws&type=ws&sni=sni.example.com&security=tls#Two")
        self.assertEqual(len(sa.dedupe_connections([l1, l2])), 1)

    def test_dedupe_protocol_boundaries_and_security(self):
        u = "11111111-2222-3333-4444-555555555555"
        vless_tls = f"vless://{u}@1.2.3.4:443?security=tls&sni=a.com&type=ws&path=/ws"
        vless_real = (f"vless://{u}@1.2.3.4:443?security=reality&sni=a.com&type=ws"
                      "&path=/ws&pbk=abcdef123456")
        vless_real2 = (f"vless://{u}@1.2.3.4:443?security=reality&sni=a.com&type=ws"
                       "&path=/ws&pbk=fedcba654321")
        import base64, json
        vm = "vmess://" + base64.b64encode(json.dumps({
            "v": "2", "ps": "rename", "add": "1.2.3.4", "port": "443", "id": u,
            "aid": "0", "net": "ws", "type": "none", "host": "",
            "path": "/ws", "tls": "tls", "sni": "a.com",
        }).encode()).decode()
        deduped = sa.dedupe_connections([vless_tls, vless_real, vless_real2, vm])
        self.assertEqual(len(deduped), 4)

    def test_dedupe_hy2_alias_vs_hysteria_v1(self):
        h1 = "hy2://pass@h.com:443?sni=h.com#a"
        h2 = "hysteria2://pass@H.COM.:443?sni=H.COM#b"
        hy1 = "hysteria://h.com:443?auth=pass"
        self.assertEqual(len(sa.dedupe_connections([h1, h2])), 1)
        self.assertEqual(len(sa.dedupe_connections([h1, hy1])), 2)

    def test_dedupe_vmess_ps_only_and_ss_forms(self):
        import base64, json
        u = "11111111-2222-3333-4444-555555555555"
        vm1 = "vmess://" + base64.b64encode(json.dumps({
            "v": "2", "ps": "A", "add": "1.2.3.4", "port": 443, "id": u,
            "aid": 0, "net": "tcp", "type": "none", "tls": "",
        }).encode()).decode()
        vm2 = "vmess://" + base64.b64encode(json.dumps({
            "v": "2", "ps": "B", "add": "1.2.3.4", "port": "443", "id": u.upper(),
            "aid": "0", "net": "tcp", "type": "none", "tls": "",
        }).encode()).decode()
        self.assertEqual(len(sa.dedupe_connections([vm1, vm2])), 1)
        ss1 = "ss://" + base64.b64encode(b"aes-128-gcm:pass@10.0.0.1:8388").decode() + "#Legacy"
        ss2 = "ss://" + base64.b64encode(b"aes-128-gcm:pass").decode() + "@10.0.0.1:8388#Sip002"
        self.assertEqual(len(sa.dedupe_connections([ss1, ss2])), 1)

    def test_connection_key_domain_ip_via_hostmap(self):
        u = "11111111-2222-3333-4444-555555555555"
        a = sa.connection_key(f"vless://{u}@host.example.com:443?security=tls&sni=host.example.com",
                              resolve=True, hostmap={"host.example.com": "1.2.3.4"})
        b = sa.connection_key(f"vless://{u}@1.2.3.4:443?security=tls&sni=host.example.com")
        self.assertEqual(a, b)


    def test_is_useless_candidate_and_diverse_cap(self):
        self.assertTrue(sa.is_useless_candidate("vless://u@1.2.3.4:443?security=none", for_singbox=True))
        self.assertTrue(sa.is_useless_candidate("vless://u@1.2.3.4:443?security=reality&sni=gosuslugi.ru", for_singbox=True))
        self.assertTrue(sa.is_useless_candidate("vless://u@1.2.3.4:443?security=tls&type=xhttp&sni=example.com", for_singbox=True))
        self.assertFalse(sa.is_useless_candidate("vless://u@1.2.3.4:443?security=reality&sni=apple.com", for_singbox=True))

        # 5 links in same /24, 3 on same ip:port -> per_addr=2, per_net=3 caps to 3
        links = [
            "vless://a@10.20.30.1:443",
            "vless://b@10.20.30.1:443",
            "vless://c@10.20.30.1:443",
            "vless://d@10.20.30.2:443",
            "vless://e@10.20.30.3:443",
            "vless://f@10.20.31.1:443",
        ]
        capped = sa.diverse_cap(links, per_addr=2, per_net=3)
        self.assertEqual(len(capped), 4)
        self.assertNotIn("vless://c@10.20.30.1:443", capped)
        self.assertNotIn("vless://e@10.20.30.3:443", capped)
        self.assertIn("vless://f@10.20.31.1:443", capped)


if __name__ == "__main__":
    unittest.main()
