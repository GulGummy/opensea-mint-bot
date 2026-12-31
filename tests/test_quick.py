"""Tes jalur cepat + preflight. Offline, mock RPC."""
import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fcfs_mint.config import SafetyError
from fcfs_mint.preflight import run_preflight, signer_status
from fcfs_mint.quick import build_config, main, parse_opensea_link, \
    resolve_chain
from test_all import NFT, MockRpc, seadrop_cfg

DROP = (0, 1000, 9999999999, 5, 1000, 0)  # free, maks 5/wallet


class QuickMock(MockRpc):
    def call(self, method, params=None):
        if method == "eth_blockNumber":
            return hex(12345)
        if method == "eth_getBalance":
            return hex(10 ** 16)
        return super().call(method, params)


class ParseLink(unittest.TestCase):
    def test_collection(self):
        p = parse_opensea_link("https://opensea.io/collection/abc-def")
        self.assertEqual(p["slug"], "abc-def")

    def test_item(self):
        p = parse_opensea_link(
            "https://opensea.io/item/ink/%s/147" % NFT)
        self.assertEqual((p["chain"], p["contract"], p["token_id"]),
                         ("ink", NFT, "147"))

    def test_address(self):
        self.assertEqual(parse_opensea_link(NFT)["contract"], NFT)


class Caps(unittest.TestCase):
    def test_cap_harga_wajib(self):
        with self.assertRaises(SafetyError):
            build_config({}, "ink", NFT, "", 1, None, 10 ** 9)

    def test_cap_gas_wajib(self):
        with self.assertRaises(SafetyError):
            build_config({}, "ink", NFT, "", 1, 0, 0)

    def test_chain_ink(self):
        cid, rpc = resolve_chain("ink")
        self.assertEqual(cid, 57073)
        self.assertIn("inkonchain", rpc)


class Preflight(unittest.TestCase):
    def test_ok(self):
        cfg = seadrop_cfg(max_fee_per_gas_wei=100 * 10 ** 9)
        ok, lines, detail = run_preflight(
            cfg, QuickMock(public_drop=DROP), address=NFT,
            heartbeat_path="/tidak/ada.json")
        self.assertTrue(ok, lines)
        self.assertEqual(detail["balance_wei"], 10 ** 16)

    def test_signer_basi(self):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".json", delete=False) as fh:
            json.dump({"ts": time.time() - 1000, "sessions": [1]}, fh)
            path = fh.name
        self.assertFalse(signer_status(path)["hidup"])
        cfg = seadrop_cfg(max_fee_per_gas_wei=100 * 10 ** 9)
        ok, lines, _ = run_preflight(
            cfg, QuickMock(public_drop=DROP), address=NFT,
            heartbeat_path=path, need_signer=True)
        self.assertFalse(ok)


class QuickMain(unittest.TestCase):
    def run_quick(self, extra):
        rpc = QuickMock(public_drop=DROP)
        rc = main(["https://opensea.io/collection/contoh",
                   "--contract", NFT, "--chain", "ethereum",
                   "--address", NFT, "--max-value-wei", "0",
                   "--max-fee-gwei", "100"] + extra,
                  rpc_factory=lambda: rpc)
        return rc, rpc

    def test_probe_tanpa_transaksi(self):
        rc, rpc = self.run_quick([])
        self.assertEqual(rc, 0)
        self.assertEqual(rpc.sent, [])

    def test_broadcast_tanpa_yes_ditolak(self):
        rc, rpc = self.run_quick(["--broadcast"])
        self.assertEqual(rc, 2)
        self.assertEqual(rpc.sent, [])


if __name__ == "__main__":
    unittest.main()
