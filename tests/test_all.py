"""Tests offline: vektor kripto + mock RPC. Jalankan dari root repo:
python3 -m unittest discover -s tests -v
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fcfs_mint.abi import encode_call, selector
from fcfs_mint.bot import MintBot, MintError
from fcfs_mint.config import Config, SafetyError, build_generic_calldata
from fcfs_mint.keccak import keccak256
from fcfs_mint.keys import load_private_key
from fcfs_mint.rpc import RpcError
from fcfs_mint.seadrop import SeaDropError, prepare_seadrop_mint
from fcfs_mint.secp256k1 import private_to_address
from fcfs_mint.tx import sign_legacy

TEST_KEY = 1  # kunci uji publik, bukan milik siapa pun
NFT = "0x" + "11" * 20
SEADROP = "0x00005EA00Ac477B1030CE78506496e8C2dE24bf5"


def word(v):
    return v.to_bytes(32, "big")


class MockRpc:
    def __init__(self, public_drop=None, allowlist_root=b"\x00" * 32,
                 receipts=None, call_reverts=False):
        self.public_drop = public_drop
        self.allowlist_root = allowlist_root
        self.receipts = list(receipts or [])
        self.call_reverts = call_reverts
        self.sent = []
        self.calls = []

    def call(self, method, params=None):
        params = params or []
        self.calls.append((method, params))
        if method == "eth_chainId":
            return hex(1)
        if method == "eth_call":
            data = params[0]["data"]
            if data.startswith("0x" + selector("getPublicDrop(address)").hex()):
                d = self.public_drop
                raw = b"".join(word(x) for x in d)
                return "0x" + raw.hex()
            if data.startswith("0x" + selector(
                    "getAllowListMerkleRoot(address)").hex()):
                return "0x" + self.allowlist_root.hex()
            if data.startswith("0x" + selector(
                    "getAllowedFeeRecipients(address)").hex()):
                raw = word(32) + word(1) + word(int(
                    "0000a26b00c1F0DF003000390027140000fAa719", 16))
                return "0x" + raw.hex()
            if self.call_reverts:
                raise RpcError("execution reverted", 3,
                               "0x08c379a0" + (word(32) + word(8)
                                               + b"sold out" + b"\x00" * 24
                                               ).hex())
            return "0x"
        if method == "eth_getCode":
            return "0x60006000"
        if method == "eth_estimateGas":
            return hex(100000)
        if method == "eth_getBlockByNumber":
            return {"baseFeePerGas": hex(10_000_000_000)}
        if method == "eth_maxPriorityFeePerGas":
            return hex(1_000_000_000)
        if method == "eth_getTransactionCount":
            return hex(7)
        if method == "eth_sendRawTransaction":
            self.sent.append(params[0])
            from fcfs_mint.tx import tx_hash
            return tx_hash(bytes.fromhex(params[0][2:]))
        if method == "eth_getTransactionReceipt":
            if self.receipts:
                return self.receipts.pop(0)
            return {"status": "0x1", "blockNumber": hex(123)}
        raise AssertionError("method tak terduga: " + method)


def _test_state_file():
    return os.path.join(tempfile.mkdtemp(prefix="fcfs-state-"),
                        "state.json")


def generic_cfg(**kw):
    base = dict(rpc_url="https://rpc.example", chain_id=1, contract=NFT,
                state_file=_test_state_file(),
                function_signature="mint(uint256)", args=[1],
                value_wei=10**15, max_value_wei=10**16,
                poll_interval_seconds=0.01, pending_timeout_seconds=0.05,
                receipt_timeout_seconds=5)
    base.update(kw)
    return Config(**base).validate()


def seadrop_cfg(**kw):
    base = dict(rpc_url="https://rpc.example", chain_id=1, mode="seadrop",
                state_file=_test_state_file(),
                contract=NFT, max_value_wei=10**18, quantity=2,
                poll_interval_seconds=0.01)
    base.update(kw)
    return Config(**base).validate()


class CryptoVectors(unittest.TestCase):
    def test_keccak_empty(self):
        self.assertEqual(
            keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")

    def test_keccak_abc(self):
        self.assertEqual(
            keccak256(b"abc").hex(),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")

    def test_address_key_1(self):
        self.assertEqual(private_to_address(1).lower(),
                         "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf")

    def test_eip155_vector(self):
        key = int("46" * 32, 16)
        raw = sign_legacy(key, 1, 9, 20_000_000_000, 21000,
                          "0x3535353535353535353535353535353535353535",
                          10**18, b"")
        self.assertEqual(
            raw.hex(),
            "f86c098504a817c80082520894353535353535353535353535353535353535"
            "3535880de0b6b3a76400008025a028ef61340bd939bc2195fe53756786600"
            "3e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b38"
            "00ccf555c9f3dc64214b297fb1966a3b6d83")

    def test_selector_transfer(self):
        self.assertEqual(selector("transfer(address,uint256)").hex(),
                         "a9059cbb")


class Safety(unittest.TestCase):
    def test_blocked_approve(self):
        cfg = generic_cfg(function_signature="approve(address,uint256)",
                          args=[NFT, 1])
        with self.assertRaises(SafetyError):
            build_generic_calldata(cfg)

    def test_blocked_set_approval_for_all(self):
        cfg = generic_cfg(
            function_signature="setApprovalForAll(address,bool)",
            args=[NFT, True])
        with self.assertRaises(SafetyError):
            build_generic_calldata(cfg)

    def test_value_over_cap(self):
        with self.assertRaises(SafetyError):
            generic_cfg(value_wei=10**17, max_value_wei=10**16)


class GenericFlow(unittest.TestCase):
    def test_dry_run_sends_nothing(self):
        rpc = MockRpc()
        bot = MintBot(generic_cfg(), rpc, TEST_KEY, log=lambda *a: None)
        result = bot.run(dry_run=True)
        self.assertEqual(result["status"], "dry-run")
        self.assertEqual(rpc.sent, [])

    def test_simulation_revert_stops(self):
        rpc = MockRpc(call_reverts=True)
        bot = MintBot(generic_cfg(), rpc, TEST_KEY, log=lambda *a: None)
        with self.assertRaises(MintError) as ctx:
            bot.run()
        self.assertIn("sold out", str(ctx.exception))
        self.assertEqual(rpc.sent, [])

    def test_broadcast_success(self):
        rpc = MockRpc()
        bot = MintBot(generic_cfg(), rpc, TEST_KEY, log=lambda *a: None)
        result = bot.run()
        self.assertEqual(result["status"], "success")
        self.assertEqual(len(rpc.sent), 1)
        self.assertTrue(rpc.sent[0].startswith("0x02"))  # EIP-1559

    def test_pending_speedup_then_success(self):
        rpc = MockRpc(receipts=[None, None, None,
                                 {"status": "0x1", "blockNumber": "0x7b"}])
        clock = [1000.0]

        def fake_sleep(seconds):
            clock[0] += max(seconds, 0.06)

        bot = MintBot(generic_cfg(), rpc, TEST_KEY, log=lambda *a: None,
                      now=lambda: clock[0], sleep=fake_sleep)
        result = bot.run()
        self.assertEqual(result["status"], "success")
        self.assertGreaterEqual(len(rpc.sent), 2)  # ada replacement tx

    def test_onchain_revert_stops(self):
        rpc = MockRpc(receipts=[{"status": "0x0", "blockNumber": "0x7b"}])
        bot = MintBot(generic_cfg(), rpc, TEST_KEY, log=lambda *a: None)
        with self.assertRaises(MintError):
            bot.run()
        self.assertEqual(len(rpc.sent), 1)  # tidak retry membabi buta


class SeaDropFlow(unittest.TestCase):
    # harga 0.01 ETH, mulai 1000, selesai 2000, maks 5, fee 1000 bps,
    # restrict fee recipients = 1
    DROP = (10**16, 1000, 4102444800, 5, 1000, 1)

    def test_prepare_public_drop(self):
        rpc = MockRpc(public_drop=self.DROP)
        to, data, value, open_ts, drop = prepare_seadrop_mint(
            seadrop_cfg(), rpc, private_to_address(TEST_KEY),
            log=lambda *a: None)
        self.assertEqual(to, SEADROP)
        self.assertEqual(value, 2 * 10**16)  # harga x quantity
        self.assertEqual(open_ts, 1000.0)
        self.assertEqual(data[:4], selector(
            "mintPublic(address,address,address,uint256)"))

    def test_allowlist_only_stops(self):
        rpc = MockRpc(public_drop=(0, 0, 0, 0, 0, 0),
                      allowlist_root=b"\x01" * 32)
        with self.assertRaises(SeaDropError) as ctx:
            prepare_seadrop_mint(seadrop_cfg(), rpc,
                                 private_to_address(TEST_KEY),
                                 log=lambda *a: None)
        self.assertIn("allowlist", str(ctx.exception))

    def test_quantity_over_limit(self):
        rpc = MockRpc(public_drop=self.DROP)
        with self.assertRaises(SeaDropError):
            prepare_seadrop_mint(seadrop_cfg(quantity=6), rpc,
                                 private_to_address(TEST_KEY),
                                 log=lambda *a: None)

    def test_price_over_cap(self):
        rpc = MockRpc(public_drop=self.DROP)
        with self.assertRaises(SafetyError):
            prepare_seadrop_mint(seadrop_cfg(max_value_wei=10**15), rpc,
                                 private_to_address(TEST_KEY),
                                 log=lambda *a: None)

    def test_slug_without_key_stops(self):
        rpc = MockRpc(public_drop=self.DROP)
        cfg = seadrop_cfg(contract="", collection_slug="contoh-koleksi")
        os.environ.pop("OPENSEA_API_KEY", None)
        with self.assertRaises(SeaDropError):
            prepare_seadrop_mint(cfg, rpc, private_to_address(TEST_KEY),
                                 log=lambda *a: None)

    def test_slug_with_mock_fetcher(self):
        rpc = MockRpc(public_drop=self.DROP)
        cfg = seadrop_cfg(contract="", collection_slug="contoh-koleksi")
        os.environ["OPENSEA_API_KEY"] = "kunci-uji"
        try:
            to, data, value, open_ts, drop = prepare_seadrop_mint(
                cfg, rpc, private_to_address(TEST_KEY),
                log=lambda *a: None,
                fetcher=lambda url, key: {"contracts": [{"address": NFT}]})
        finally:
            os.environ.pop("OPENSEA_API_KEY", None)
        self.assertEqual(value, 2 * 10**16)


class KeyFile(unittest.TestCase):
    def test_key_file_permissions(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write("0x" + "00" * 31 + "01")
            path = fh.name
        try:
            os.chmod(path, 0o644)
            with self.assertRaises(PermissionError):
                load_private_key(path)
            os.chmod(path, 0o600)
            self.assertEqual(load_private_key(path), 1)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
