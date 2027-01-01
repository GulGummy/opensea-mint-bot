"""Jalur proxy resmi untuk jaringan fake-IP: deteksi otomatis
aman (DNS fake-IP + proxy env VM -> CONNECT), FCFS_ALLOW_PROXY=1
memaksa, =0 mematikan deteksi. TLS end-to-end hostname asli,
tanpa melonggarkan anti-rebinding direct."""
import os
import socket
import threading
import unittest
from unittest import mock

from fcfs_mint.pinned_http import PinnedHttpError, pinned_request


def serve_proxy(connect_response=b"HTTP/1.1 200 Connection Established\r\n\r\n",
                inner=b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                      b"Connection: close\r\n\r\nok"):
    """Socketpair yang berperan sebagai proxy: baca CONNECT, balas,
    lalu baca request dalam tunnel dan balas inner. Return
    (client_sock, seen_dict)."""
    left, right = socket.socketpair()
    seen = {}

    def run():
        try:
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = right.recv(4096)
                if not chunk:
                    return
                buf += chunk
            seen["connect"] = buf
            right.sendall(connect_response)
            if b" 200 " not in connect_response.split(b"\r\n")[0]:
                return
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = right.recv(4096)
                if not chunk:
                    return
                buf += chunk
            seen["inner"] = buf
            right.sendall(inner)
        finally:
            right.close()

    threading.Thread(target=run, daemon=True).start()
    return left, seen


class ProxyConnectTests(unittest.TestCase):
    def env(self, **kw):
        base = {"FCFS_ALLOW_PROXY": "1",
                "HTTPS_PROXY": "http://user:pass@proxy.example:3128",
                "https_proxy": "", "ALL_PROXY": "", "all_proxy": "",
                "NO_PROXY": "", "no_proxy": "",
                "FCFS_ALLOW_FAKE_IP_DNS": ""}
        base.update(kw)
        return mock.patch.dict(os.environ, base)

    def proxy_resolver(self, host, port, proto=0):
        assert host == "proxy.example"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                 ("192.0.2.10", port))]

    def test_connect_tunnel_tls_hostname_no_target_dns(self):
        sock, seen = serve_proxy()
        connected = []

        def connector(ip, port, timeout):
            connected.append((ip, port))
            return sock

        def resolver(host, port, proto=0):
            raise AssertionError("DNS target lokal tidak boleh dipakai")

        tls_hosts = []
        with self.env():
            status, _h, raw = pinned_request(
                "https://api.opensea.io/api/v2/drops?limit=1",
                kind="opensea-api",
                headers={"X-API-KEY": "test-key"},
                resolver=resolver, connector=connector,
                proxy_resolver=self.proxy_resolver,
                tls_wrapper=lambda s, h: tls_hosts.append(h) or s)
        self.assertEqual((status, raw), (200, b"ok"))
        self.assertEqual(connected, [("192.0.2.10", 3128)])
        # CONNECT wajib authority host:port eksplisit.
        self.assertTrue(seen["connect"].startswith(
            b"CONNECT api.opensea.io:443 HTTP/1.1\r\n"))
        self.assertIn(b"Proxy-Authorization: Basic ", seen["connect"])
        # API key hanya di dalam tunnel (TLS di dunia nyata),
        # tidak pernah di request CONNECT ke proxy.
        self.assertNotIn(b"test-key", seen["connect"])
        self.assertIn(b"X-API-KEY: test-key", seen["inner"])
        self.assertIn(b"Host: api.opensea.io", seen["inner"])
        self.assertEqual(tls_hosts, ["api.opensea.io"])

    def test_fake_ip_plus_proxy_env_auto_detected(self):
        # VM teman: DNS fake-IP + proxy env, tanpa opt-in manual ->
        # CONNECT otomatis, DNS lokal target tidak dipakai konek.
        sock, seen = serve_proxy()
        connected = []

        def resolver(host, port, proto=0):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                     ("198.18.244.112", port))]

        with self.env(FCFS_ALLOW_PROXY=""):
            status, _h, raw = pinned_request(
                "https://api.opensea.io/", kind="opensea-api",
                resolver=resolver,
                connector=lambda ip, port, timeout:
                    connected.append((ip, port)) or sock,
                proxy_resolver=self.proxy_resolver,
                tls_wrapper=lambda s, h: s)
        self.assertEqual((status, raw), (200, b"ok"))
        self.assertEqual(connected, [("192.0.2.10", 3128)])
        self.assertTrue(seen["connect"].startswith(
            b"CONNECT api.opensea.io:443 "))

    def test_fake_ip_proxy_opt_out_rejected_with_fix_steps(self):
        def resolver(host, port, proto=0):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                     ("198.18.244.112", port))]

        with self.env(FCFS_ALLOW_PROXY="0"):
            with self.assertRaises(Exception) as ctx:
                pinned_request("https://api.opensea.io/",
                               kind="opensea-api", resolver=resolver,
                               connector=lambda *a: self.fail(
                                   "tidak boleh konek"))
        msg = str(ctx.exception)
        self.assertIn("198.18", msg)
        self.assertIn("FCFS_ALLOW_PROXY=1", msg)
        self.assertIn("FCFS_ALLOW_FAKE_IP_DNS=1", msg)
        self.assertIn("systemd tidak mewarisi env", msg)

    def test_fake_ip_no_proxy_env_rejected_with_fix_steps(self):
        def resolver(host, port, proto=0):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                     ("198.18.244.112", port))]

        with self.env(FCFS_ALLOW_PROXY="", HTTPS_PROXY=""):
            with self.assertRaises(Exception) as ctx:
                pinned_request("https://api.opensea.io/",
                               kind="opensea-api", resolver=resolver,
                               connector=lambda *a: self.fail(
                                   "tidak boleh konek"))
        self.assertIn("Perbaikan:", str(ctx.exception))

    def test_public_dns_proxy_env_ignored_direct(self):
        # DNS publik: proxy env tidak dipakai, direct terpin.
        def resolver(host, port, proto=0):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                     ("93.184.216.34", port))]

        left, right = socket.socketpair()

        def run():
            try:
                right.recv(4096)
                right.sendall(b"HTTP/1.1 200 OK\r\n"
                              b"Content-Length: 2\r\n\r\nok")
            finally:
                right.close()

        threading.Thread(target=run, daemon=True).start()
        connected = []
        with self.env(FCFS_ALLOW_PROXY=""):
            status, _h, raw = pinned_request(
                "https://api.opensea.io/", kind="opensea-api",
                resolver=resolver,
                connector=lambda ip, port, timeout:
                    connected.append((ip, port)) or left,
                tls_wrapper=lambda s, h: s)
        self.assertEqual((status, raw), (200, b"ok"))
        self.assertEqual(connected, [("93.184.216.34", 443)])

    def test_network_mode_note_no_proxy_value(self):
        from fcfs_mint.pinned_http import network_mode_note

        def resolver(host, port, proto=0):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                     ("198.18.244.112", port))]

        with self.env(FCFS_ALLOW_PROXY=""):
            note = network_mode_note("https://api.opensea.io/api/v2",
                                     resolver=resolver)
        self.assertIn("proxy env VM terdeteksi", note)
        self.assertNotIn("proxy.example", note)
        self.assertNotIn("pass", note)

    def test_rpc_client_auto_proxy_on_fake_ip(self):
        from fcfs_mint.rpc import RpcClient

        def resolver(host, port, proto=0):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                     ("198.18.244.112", port))]

        with self.env(FCFS_ALLOW_PROXY=""):
            client = RpcClient("https://rpc.example",
                               resolver=resolver)
        self.assertTrue(client._via_proxy)
        self.assertEqual(client._route_mode, "proxy-otomatis")

    def test_no_proxy_bypasses_proxy(self):
        def resolver(host, port, proto=0):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                     ("93.184.216.34", port))]

        left, right = socket.socketpair()

        def run():
            try:
                right.recv(4096)
                right.sendall(b"HTTP/1.1 200 OK\r\n"
                              b"Content-Length: 2\r\n\r\nok")
            finally:
                right.close()

        threading.Thread(target=run, daemon=True).start()
        with self.env(NO_PROXY=".opensea.io"):
            status, _h, raw = pinned_request(
                "https://api.opensea.io/", kind="opensea-api",
                resolver=resolver,
                connector=lambda ip, port, timeout: left,
                tls_wrapper=lambda s, h: s)
        self.assertEqual((status, raw), (200, b"ok"))

    def test_proxy_reject_no_direct_fallback(self):
        sock, seen = serve_proxy(
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
        calls = []

        def connector(ip, port, timeout):
            calls.append((ip, port))
            return sock

        with self.env():
            with self.assertRaises(PinnedHttpError) as ctx:
                pinned_request(
                    "https://api.opensea.io/", kind="opensea-api",
                    connector=connector,
                    proxy_resolver=self.proxy_resolver,
                    tls_wrapper=lambda s, h: s)
        self.assertIn("tidak fallback direct", str(ctx.exception))
        self.assertEqual(calls, [("192.0.2.10", 3128)])

    def test_invalid_proxy_scheme_fail_closed(self):
        with self.env(HTTPS_PROXY="socks5://proxy.example:1080"):
            with self.assertRaises(PinnedHttpError):
                pinned_request(
                    "https://api.opensea.io/", kind="opensea-api",
                    connector=lambda *a: self.fail("tidak boleh konek"),
                    tls_wrapper=lambda s, h: s)

    def test_proxy_leftover_bytes_rejected(self):
        sock, _seen = serve_proxy(
            b"HTTP/1.1 200 OK\r\n\r\nJUNK")
        with self.env():
            with self.assertRaises(PinnedHttpError) as ctx:
                pinned_request(
                    "https://api.opensea.io/", kind="opensea-api",
                    connector=lambda ip, port, timeout: sock,
                    proxy_resolver=self.proxy_resolver,
                    tls_wrapper=lambda s, h: s)
        self.assertIn("tak terduga", str(ctx.exception))

    def test_rpc_client_skips_local_dns_in_proxy_mode(self):
        from fcfs_mint.rpc import RpcClient

        def resolver(host, port, proto=0):
            raise AssertionError("DNS lokal tidak boleh dipakai")

        with self.env():
            client = RpcClient("https://rpc.example",
                               resolver=resolver)
        self.assertTrue(client._via_proxy)
        self.assertEqual(client._pinned_ips, [])

    def test_radar_once_failure_not_silent(self):
        # Uji install --once yang gagal DNS/proxy wajib raise
        # dengan sebab + langkah perbaikan, bukan exit 0 diam.
        from fcfs_mint.radar import NftRadar, RadarError

        radar = object.__new__(NftRadar)
        radar._stop = False
        radar.sleep = lambda _s: None
        radar.log = lambda _m: None

        class State:
            def acquire_lock(self): pass
            def load(self): pass
            def release_lock(self): pass

        radar.state = State()

        def boom():
            raise RadarError(
                "OpenSea API tidak terjangkau: fake-IP; "
                "Perbaikan: FCFS_ALLOW_PROXY=1")

        radar.poll_once = boom
        with self.assertRaises(RadarError) as ctx:
            radar.run(max_rounds=1)
        self.assertIn("Perbaikan:", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
