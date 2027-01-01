"""Regresi temuan audit GPT v1.3.0/v1.4.0: scan-leak fail-closed
(+untracked/.env), DNS pinning, ABI ketat,
secp256k1, nonce terjadwal, deployment eksplisit, fake-IP opt-in,
alamat conduit terverifikasi. Semua offline, kunci mainan."""
import os
import subprocess
import tempfile
import unittest

from fcfs_mint.abi import canonical_type, encode_call, encode_value
from fcfs_mint.bot import MintBot
from fcfs_mint.config import Config, SafetyError, resolve_public_url
from fcfs_mint.hide import OPENSEA_CONDUIT_OPERATOR, resolve_collection
from fcfs_mint.keccak import keccak256
from fcfs_mint.seadrop import SeaDropError, select_deployment
from fcfs_mint.secp256k1 import (N, private_to_address, public_key,
                                 sign_hash, verify_hash)

ROOT = os.path.join(os.path.dirname(__file__), "..")
NFT = "0x" + "11" * 20
NFT2 = "0x" + "22" * 20
TEST_KEY = 1  # kunci mainan publik, bukan wallet siapa pun


class ScanLeakFailClosed(unittest.TestCase):
    def run_scan(self, cwd):
        return subprocess.run(
            ["sh", os.path.join(ROOT, "scan-leak.sh")],
            cwd=cwd, capture_output=True, text=True)

    def git(self, cwd, *args):
        subprocess.run(["git"] + list(args), cwd=cwd, check=True,
                       capture_output=True,
                       env={**os.environ,
                            "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
                            "GIT_COMMITTER_NAME": "t",
                            "GIT_COMMITTER_EMAIL": "t@t"})

    def test_not_a_git_repo_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            r = self.run_scan(d)
            self.assertEqual(r.returncode, 2)
            self.assertNotIn("bersih:", r.stdout)

    def test_repo_without_commit_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            self.git(d, "init", "-q")
            r = self.run_scan(d)
            self.assertEqual(r.returncode, 2)

    def test_clean_repo_passes_and_planted_secret_fails(self):
        with tempfile.TemporaryDirectory() as d:
            self.git(d, "init", "-q")
            with open(os.path.join(d, "a.txt"), "w") as fh:
                fh.write("halo\n")
            self.git(d, "add", ".")
            self.git(d, "commit", "-qm", "awal")
            r = self.run_scan(d)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("working tree (tracked+untracked): bersih", r.stdout)
            self.assertIn("riwayat git: bersih", r.stdout)
            # Secret palsu di working tree -> exit 1.
            with open(os.path.join(d, "a.txt"), "a") as fh:
                fh.write("api_key = " + "A" * 24 + "\n")
            r = self.run_scan(d)
            self.assertEqual(r.returncode, 1)
            # Commit lalu hapus: riwayat tetap ketahuan.
            self.git(d, "add", ".")
            self.git(d, "commit", "-qm", "tanam")
            with open(os.path.join(d, "a.txt"), "w") as fh:
                fh.write("halo\n")
            self.git(d, "add", ".")
            self.git(d, "commit", "-qm", "hapus")
            r = self.run_scan(d)
            self.assertEqual(r.returncode, 1)
            self.assertIn("riwayat git", r.stderr)


class AbiStrict(unittest.TestCase):
    def test_solidity_docs_vectors(self):
        sam = encode_call("sam(bytes,bool,uint256[])",
                          [b"dave", True, [1, 2, 3]])
        self.assertTrue(sam.hex().startswith("a5643bf2"))
        self.assertIn("64617665", sam.hex())  # "dave"
        f = encode_call("f(uint256,uint32[],bytes10,bytes)",
                        [0x123, [0x456, 0x789], b"1234567890",
                         b"Hello, world!"])
        self.assertTrue(f.hex().startswith("8be65246"))

    def test_bool_string_rejected(self):
        for bad in ("false", "true", 2, None, []):
            with self.assertRaises(ValueError, msg=repr(bad)):
                encode_value("bool", bad)
        self.assertEqual(encode_value("bool", True)[-1], 1)
        self.assertEqual(encode_value("bool", 0)[-1], 0)

    def test_int_width_and_range(self):
        for bad_type in ("uint7", "uint264", "uint0", "int9", "bytes33",
                         "bytes0", "fixed128x18", "uint256[0]"):
            with self.assertRaises(ValueError, msg=bad_type):
                canonical_type(bad_type)
        with self.assertRaises(ValueError):
            encode_value("uint8", 256)
        with self.assertRaises(ValueError):
            encode_value("int8", 128)
        with self.assertRaises(ValueError):
            encode_value("uint256", True)  # bool bukan int di sini
        with self.assertRaises(ValueError):
            encode_value("bytes4", b"abc")
        self.assertEqual(canonical_type("uint"), "uint256")
        self.assertEqual(canonical_type("(uint,bool)[]"),
                         "(uint256,bool)[]")

    def test_tuple_and_nested_arrays(self):
        enc = encode_call("g((uint256,string),uint256[][])",
                          [[5, "hi"], [[1, 2], [3]]])
        self.assertEqual(len(enc) % 32, 4)
        fixed = encode_value("uint256[2]", [7, 8])
        self.assertEqual(len(fixed), 64)
        with self.assertRaises(ValueError):
            encode_value("uint256[2]", [7])
        with self.assertRaises(ValueError):
            encode_value("(uint256,bool)", [1])  # tuple kurang isi
        with self.assertRaises(ValueError):
            encode_call("mint(uint256)", ["bukan-angka"])


class Secp256k1Vectors(unittest.TestCase):
    def test_address_and_deterministic_signature(self):
        self.assertEqual(private_to_address(1),
                         "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf")
        h = keccak256(b"")
        r, s, rec = sign_hash(1, h)
        self.assertEqual(
            r, 0x3925438bf9bdfed9cb8d9d9467f8fc624f389846f0db71f4f5c84b483077da6)
        self.assertEqual(
            s, 0x2ca68cb1027ace392bc6a84fe0ba29288aa07942f571f56201dd33c009ee3886)
        self.assertEqual(rec, 1)
        self.assertLessEqual(s, N // 2)  # low-s
        self.assertEqual(sign_hash(1, h), (r, s, rec))  # RFC6979

    def test_verify_and_invalid(self):
        h = keccak256(b"uji")
        r, s, _ = sign_hash(2, h)
        self.assertTrue(verify_hash(public_key(2), h, r, s))
        self.assertFalse(verify_hash(public_key(3), h, r, s))
        self.assertFalse(verify_hash(public_key(2), h, r, N - s))
        self.assertFalse(verify_hash(public_key(2), h, 0, s))
        self.assertFalse(verify_hash((1, 1), h, r, s))  # bukan kurva
        for bad_key in (0, N, True, "1"):
            with self.assertRaises(ValueError):
                sign_hash(bad_key, h)
        with self.assertRaises(ValueError):
            sign_hash(1, b"pendek")


class NonceScheduled(unittest.TestCase):
    def bot_with_nonces(self, nonces):
        sent = []

        class Rpc:
            def call(self, method, params=None):
                if method == "eth_chainId":
                    return "0x1"
                if method == "eth_call":
                    return "0x"
                if method == "eth_estimateGas":
                    return hex(100000)
                if method == "eth_getBlockByNumber":
                    return {"baseFeePerGas": hex(10_000_000_000)}
                if method == "eth_maxPriorityFeePerGas":
                    return hex(1_000_000_000)
                if method == "eth_getTransactionCount":
                    return hex(nonces.pop(0))
                if method == "eth_sendRawTransaction":
                    sent.append(params[0])
                    from fcfs_mint.tx import tx_hash
                    return tx_hash(bytes.fromhex(params[0][2:]))
                if method == "eth_getTransactionReceipt":
                    return {"status": "0x1", "blockNumber": hex(1)}
                raise AssertionError(method)

        clock = [1000.0]
        cfg = Config(rpc_url="https://rpc.example", chain_id=1,
                     contract=NFT, function_signature="mint(uint256)",
                     args=[1], value_wei=0, max_value_wei=10 ** 16,
                     open_time="1970-01-01T00:16:41+00:00",
                     poll_interval_seconds=0.01,
                     receipt_timeout_seconds=5,
                     state_file=os.path.join(
                         tempfile.mkdtemp(prefix="fcfs-state-"),
                         "state.json"))
        bot = MintBot(cfg, Rpc(), TEST_KEY, log=lambda *a: None,
                      now=lambda: clock[0],
                      sleep=lambda s: clock.__setitem__(0, clock[0] + s))
        return bot, sent

    def test_nonce_unchanged_uses_presigned(self):
        bot, sent = self.bot_with_nonces([7, 7])
        result = bot.run()
        self.assertEqual(result["status"], "success")
        self.assertEqual(len(sent), 1)

    def test_nonce_changed_resigns_with_new_nonce(self):
        bot, sent = self.bot_with_nonces([7, 9])
        result = bot.run()
        self.assertEqual(result["status"], "success")
        self.assertEqual(len(sent), 1)

    def test_nonce_backwards_aborts(self):
        bot, sent = self.bot_with_nonces([7, 5])
        with self.assertRaises(Exception):
            bot.run()
        self.assertEqual(sent, [])


class DeploymentSelection(unittest.TestCase):
    CONTRACTS = [{"address": NFT, "chain": "ethereum"},
                 {"address": NFT2, "chain": "base"}]

    def test_ambiguous_requires_explicit_choice(self):
        with self.assertRaises(SeaDropError) as ctx:
            select_deployment(self.CONTRACTS)
        self.assertIn("ethereum", str(ctx.exception))
        self.assertIn("base", str(ctx.exception))

    def test_explicit_chain_and_contract(self):
        chosen, _ = select_deployment(self.CONTRACTS, chain="base")
        self.assertEqual(chosen["address"], NFT2)
        chosen, _ = select_deployment(self.CONTRACTS, contract=NFT)
        self.assertEqual(chosen["chain"], "ethereum")
        chosen, _ = select_deployment(self.CONTRACTS, chain_id=8453)
        self.assertEqual(chosen["address"], NFT2)
        with self.assertRaises(SeaDropError):
            select_deployment(self.CONTRACTS, chain_id=57073)
        with self.assertRaises(SeaDropError):
            select_deployment(self.CONTRACTS, chain="ink")

    def test_hide_resolve_multi(self):
        class Client:
            def get_collection(self, slug):
                return {"collection": slug, "contracts":
                        DeploymentSelection.CONTRACTS, "fees": []}
        with self.assertRaises(Exception):
            resolve_collection(Client(), "contoh")
        info = resolve_collection(Client(), "contoh", chain="base")
        self.assertEqual(info["contract"], NFT2)
        self.assertEqual(len(info["deployments"]), 2)


class FakeIpOptIn(unittest.TestCase):
    def resolver(self, ip):
        return lambda host, port, proto=0: [(2, 1, 6, "", (ip, port))]

    def test_fake_ip_rejected_by_default_allowed_opt_in(self):
        os.environ.pop("FCFS_ALLOW_FAKE_IP_DNS", None)
        with self.assertRaises(SafetyError):
            resolve_public_url("https://rpc.example", "rpc",
                               resolver=self.resolver("198.18.1.1"))
        os.environ["FCFS_ALLOW_FAKE_IP_DNS"] = "1"
        try:
            self.assertEqual(
                resolve_public_url("https://rpc.example", "rpc",
                                   resolver=self.resolver("198.18.1.1")),
                ["198.18.1.1"])
            # Range privat lain tetap ditolak walau opt-in.
            with self.assertRaises(SafetyError):
                resolve_public_url("https://rpc.example", "rpc",
                                   resolver=self.resolver("10.0.0.5"))
        finally:
            os.environ.pop("FCFS_ALLOW_FAKE_IP_DNS", None)

    def test_reserved_ranges_rejected(self):
        for ip in ("192.0.2.1", "198.51.100.1", "203.0.113.1",
                   "240.0.0.1", "100.64.1.1", "2001:db8::1"):
            with self.assertRaises(SafetyError, msg=ip):
                resolve_public_url("https://rpc.example", "rpc",
                                   resolver=self.resolver(ip))


class ConduitVerified(unittest.TestCase):
    def test_conduit_operator_is_verified_address(self):
        # ConduitController.getConduit(standard key) on-chain + docs
        # ProjectOpenSea/seaport. Alamat lama 0x00963f... tidak dikenal.
        self.assertEqual(OPENSEA_CONDUIT_OPERATOR.lower(),
                         "0x1e0049783f008a0085193e00003d00cd54003c71")


if __name__ == "__main__":
    unittest.main()


class ScanLeakUntrackedEnv(ScanLeakFailClosed):
    def clean_repo(self, d):
        self.git(d, "init", "-q")
        with open(os.path.join(d, ".gitignore"), "w") as fh:
            fh.write(".env*\n*.key\n")
        with open(os.path.join(d, "a.txt"), "w") as fh:
            fh.write("halo\n")
        self.git(d, "add", ".")
        self.git(d, "commit", "-qm", "awal")

    def test_untracked_secret_fails_without_printing_it(self):
        with tempfile.TemporaryDirectory() as d:
            self.clean_repo(d)
            secret = "B" * 24
            with open(os.path.join(d, "baru.txt"), "w") as fh:
                fh.write("api_key = " + secret + "\n")
            r = self.run_scan(d)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("baru.txt", r.stdout + r.stderr)
            self.assertNotIn(secret, r.stdout + r.stderr)

    def test_ignored_env_secret_fails_without_printing_it(self):
        with tempfile.TemporaryDirectory() as d:
            self.clean_repo(d)
            secret = "C" * 24
            with open(os.path.join(d, ".env"), "w") as fh:
                fh.write("OPENSEA_API_KEY=" + secret + "\n")
            # api_key pattern: nama env di atas tidak cocok pola;
            # pakai bentuk yang memang pola secret.
            with open(os.path.join(d, ".env"), "a") as fh:
                fh.write("api_key=" + secret + "\n")
            r = self.run_scan(d)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn(".env", r.stdout + r.stderr)
            self.assertNotIn(secret, r.stdout + r.stderr)

    def test_ignored_env_clean_passes(self):
        with tempfile.TemporaryDirectory() as d:
            self.clean_repo(d)
            with open(os.path.join(d, ".env"), "w") as fh:
                fh.write("MODE=uji\n")
            r = self.run_scan(d)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("file ignored (.env/rahasia): bersih", r.stdout)


class DnsPinning(unittest.TestCase):
    def _serve_once(self, response):
        import socket as socket_mod
        import threading
        left, right = socket_mod.socketpair()

        def serve():
            try:
                right.recv(65536)
                right.sendall(response)
            finally:
                right.close()
        threading.Thread(target=serve, daemon=True).start()
        return left

    def test_connects_to_resolved_ip_tls_hostname_original(self):
        import socket as socket_mod
        from fcfs_mint.pinned_http import pinned_request
        seen = {}
        calls = {"resolve": 0}

        def resolver(host, port, proto=0):
            calls["resolve"] += 1
            # Jawaban kedua (rebinding) tidak boleh pernah diminta.
            ip = "93.184.216.34" if calls["resolve"] == 1 else "127.0.0.1"
            return [(socket_mod.AF_INET, socket_mod.SOCK_STREAM, 6, "",
                     (ip, port))]

        def connector(ip, port, timeout):
            seen["ip"] = ip
            seen["port"] = port
            return self._serve_once(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                b"Connection: close\r\n\r\nok")

        def tls_wrapper(sock, host):
            seen["tls_host"] = host
            return sock

        status, _h, raw = pinned_request(
            "https://rpc.example/path?q=1", method="POST", body=b"{}",
            kind="rpc", resolver=resolver, connector=connector,
            tls_wrapper=tls_wrapper)
        self.assertEqual(status, 200)
        self.assertEqual(raw, b"ok")
        self.assertEqual(seen["ip"], "93.184.216.34")
        self.assertEqual(seen["tls_host"], "rpc.example")
        self.assertEqual(calls["resolve"], 1)

    def test_rebinding_answer_rejected_before_connect(self):
        import socket as socket_mod
        from fcfs_mint.config import SafetyError as SE
        from fcfs_mint.pinned_http import pinned_request

        def resolver(host, port, proto=0):
            return [(socket_mod.AF_INET, socket_mod.SOCK_STREAM, 6, "",
                     ("169.254.169.254", port))]

        def connector(ip, port, timeout):
            raise AssertionError("tidak boleh konek ke IP internal")

        with self.assertRaises(SE):
            pinned_request("https://rpc.example/", kind="rpc",
                           resolver=resolver, connector=connector)

    def test_redirect_status_returned_not_followed(self):
        import socket as socket_mod
        from fcfs_mint.pinned_http import pinned_request

        def resolver(host, port, proto=0):
            return [(socket_mod.AF_INET, socket_mod.SOCK_STREAM, 6, "",
                     ("93.184.216.34", port))]

        def connector(ip, port, timeout):
            return self._serve_once(
                b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\n"
                b"Location: https://127.0.0.1/\r\n"
                b"Connection: close\r\n\r\n")

        status, headers, _raw = pinned_request(
            "https://rpc.example/", kind="rpc", resolver=resolver,
            connector=connector, tls_wrapper=lambda s, h: s)
        self.assertEqual(status, 302)
