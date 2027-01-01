"""Audit integrasi mock: RPC/DNS/chain, mint, nonce, recovery.

Semua offline, kunci uji publik, tidak ada transaksi nyata.
"""
import json
import os
import socket
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from fcfs_mint.bot import MintBot, MintError
from fcfs_mint.pinned_http import PinnedHttpError
from fcfs_mint.rpc import RpcClient, RpcError
from fcfs_mint.tx import tx_hash
from test_all import MockRpc, generic_cfg, TEST_KEY


def resolver_for(ip):
    def resolve(host, port, proto=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]
    return resolve


class RpcPayloadValidation(unittest.TestCase):
    def client(self):
        return RpcClient("https://rpc.example",
                         resolver=resolver_for("93.184.216.34"))

    def call_with(self, payload):
        raw = json.dumps(payload).encode()
        with mock.patch("fcfs_mint.rpc.pinned_request",
                        return_value=(200, {}, raw)):
            return self.client().call("eth_chainId", [])

    def test_result_null_is_valid(self):
        self.assertIsNone(self.call_with(
            {"jsonrpc": "2.0", "id": 1, "result": None}))

    def test_missing_result_rejected(self):
        with self.assertRaisesRegex(RpcError, "tepat satu"):
            self.call_with({"jsonrpc": "2.0", "id": 1})

    def test_id_mismatch_rejected(self):
        with self.assertRaisesRegex(RpcError, "id 99 tidak cocok"):
            self.call_with({"jsonrpc": "2.0", "id": 99,
                            "result": "0x1"})

    def test_result_and_error_rejected(self):
        with self.assertRaisesRegex(RpcError, "tepat satu"):
            self.call_with({"jsonrpc": "2.0", "id": 1, "result": "0x1",
                            "error": {"code": -1, "message": "x"}})

    def test_dead_pin_reresolves_once(self):
        ips = iter(["93.184.216.34", "93.184.216.35"])
        seen = []

        def resolve(host, port, proto=0):
            ip = next(ips)
            seen.append(("resolve", ip))
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                     (ip, port))]

        def request(url, **kw):
            seen.append(("request", list(kw["pinned_ips"])))
            if len([x for x in seen if x[0] == "request"]) == 1:
                raise PinnedHttpError("connect refused", kind="connect")
            return 200, {}, b'{"jsonrpc":"2.0","id":1,"result":"0x1"}'

        client = RpcClient("https://rpc.example", resolver=resolve)
        with mock.patch("fcfs_mint.rpc.pinned_request", request):
            self.assertEqual(client.call("eth_chainId", []), "0x1")
        self.assertEqual(seen, [
            ("resolve", "93.184.216.34"),
            ("request", ["93.184.216.34"]),
            ("resolve", "93.184.216.35"),
            ("request", ["93.184.216.35"]),
        ])

    def test_tls_failure_not_retried(self):
        calls = []

        def request(url, **kw):
            calls.append(1)
            raise PinnedHttpError("cert mismatch", kind="tls")

        with mock.patch("fcfs_mint.rpc.pinned_request", request):
            with self.assertRaisesRegex(RpcError, "cert mismatch"):
                self.client().call("eth_chainId", [])
        self.assertEqual(len(calls), 1)


class ScriptedRpc(MockRpc):
    def __init__(self, receipts=None, send_errors=None, **kw):
        super().__init__(receipts=receipts, **kw)
        self.send_errors = list(send_errors or [])
        self.receipt_errors = []

    def call(self, method, params=None):
        if method == "eth_sendRawTransaction" and self.send_errors:
            err = self.send_errors.pop(0)
            if err:
                self.sent.append(params[0])
                raise RpcError(err)
        if method == "eth_getTransactionReceipt" and self.receipt_errors:
            err = self.receipt_errors.pop(0)
            if err:
                raise RpcError(err)
        return super().call(method, params)


def bot_for(rpc, clock=None, **cfg_kw):
    if clock is None:
        return MintBot(generic_cfg(**cfg_kw), rpc, TEST_KEY,
                       log=lambda *a: None)

    def fake_sleep(seconds):
        clock[0] += max(seconds, 0.06)

    return MintBot(generic_cfg(**cfg_kw), rpc, TEST_KEY,
                   log=lambda *a: None, now=lambda: clock[0],
                   sleep=fake_sleep)


class RecoveryFlow(unittest.TestCase):
    def test_receipt_polling_transient_error_retries(self):
        rpc = ScriptedRpc(receipts=[{"status": "0x1",
                                     "blockNumber": "0x7b"}])
        rpc.receipt_errors = ["timeout sesaat", "HTTP 502 sesaat"]
        result = bot_for(rpc).run()
        self.assertEqual(result["status"], "success")
        self.assertEqual(len(rpc.sent), 1)

    def test_receipt_without_status_is_not_revert(self):
        rpc = ScriptedRpc(receipts=[
            {"blockNumber": "0x7b"},
            {"status": "0x1", "blockNumber": "0x7c"}])
        result = bot_for(rpc).run()
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["block"], 0x7c)

    def test_receipt_without_status_times_out_manual(self):
        clock = [1000.0]
        rpc = ScriptedRpc(receipts=[{"blockNumber": "0x7b"}] * 50)
        bot = bot_for(rpc, clock=clock, receipt_timeout_seconds=0.2,
                      pending_timeout_seconds=100)
        with self.assertRaisesRegex(MintError, "cek manual"):
            bot.run()
        self.assertEqual(len(rpc.sent), 1)

    def test_replacement_underpriced_bumps_again(self):
        clock = [1000.0]
        rpc = ScriptedRpc(
            receipts=[None, None, None,
                      {"status": "0x1", "blockNumber": "0x7b"}],
            send_errors=[None, "replacement transaction underpriced"])
        result = bot_for(rpc, clock=clock).run()
        self.assertEqual(result["status"], "success")
        self.assertGreaterEqual(len(rpc.sent), 3)

    def test_speedup_nonce_too_low_stops_manual(self):
        clock = [1000.0]
        rpc = ScriptedRpc(receipts=[None] * 20,
                          send_errors=[None, "nonce too low"])
        with self.assertRaisesRegex(MintError, "cek manual"):
            bot_for(rpc, clock=clock).run()

    def test_initial_nonce_too_low_stops(self):
        rpc = ScriptedRpc(send_errors=["nonce too low"])
        with self.assertRaisesRegex(MintError, "nonce sudah terpakai"):
            bot_for(rpc).run()
        self.assertEqual(len(rpc.sent), 1)

    def test_already_known_uses_local_hash(self):
        rpc = ScriptedRpc(send_errors=["already known"])
        result = bot_for(rpc).run()
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["tx_hash"],
                         tx_hash(bytes.fromhex(rpc.sent[0][2:])))

    def test_broadcast_hash_mismatch_stops(self):
        class LyingRpc(ScriptedRpc):
            def call(self, method, params=None):
                if method == "eth_sendRawTransaction":
                    self.sent.append(params[0])
                    return "0x" + "cd" * 32
                return super().call(method, params)

        with self.assertRaisesRegex(MintError, "tidak cocok"):
            bot_for(LyingRpc()).run()

    def test_chain_mismatch_and_bad_gas_stop_before_send(self):
        class WrongChain(MockRpc):
            def call(self, method, params=None):
                if method == "eth_chainId":
                    return hex(8453)
                return super().call(method, params)

        rpc = WrongChain()
        with self.assertRaisesRegex(MintError, "chain_id RPC"):
            bot_for(rpc).run()
        self.assertEqual(rpc.sent, [])

        class BadGas(MockRpc):
            def call(self, method, params=None):
                if method == "eth_estimateGas":
                    return None
                return super().call(method, params)

        rpc = BadGas()
        with self.assertRaisesRegex(MintError, "estimasi gas"):
            bot_for(rpc).run()
        self.assertEqual(rpc.sent, [])


if __name__ == "__main__":
    unittest.main()
