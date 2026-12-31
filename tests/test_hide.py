"""Tes mode hide OpenSea. Offline: API + RPC di-mock, tanpa key asli."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fcfs_mint.abi import selector
from fcfs_mint.hide import (HideError, OpenSeaClient, build_listing_params,
                            load_api_key, main, order_digest,
                            resolve_collection, sign_listing)
from fcfs_mint.secp256k1 import private_to_address

NFT = "0x" + "ab" * 20
KEY = 1
OFFERER = private_to_address(KEY)
FEES = [{"bps": 100, "recipient": "0x" + "11" * 20, "required": True},
        {"bps": 500, "recipient": "0x" + "22" * 20, "required": True},
        {"bps": 250, "recipient": "0x" + "33" * 20, "required": False}]


def fake_fetcher(calls):
    def fetcher(method, url, headers, body):
        calls.append((method, url, body))
        assert headers["X-API-KEY"] == "test-key"
        assert headers["User-Agent"]
        if url.endswith("/collections/demo"):
            return 200, {"collection": "demo", "name": "Demo",
                         "contracts": [{"address": NFT, "chain": "ink"}],
                         "fees": [
                             {"fee": 1.0, "recipient": "0x" + "11" * 20,
                              "required": True},
                             {"fee": 5.0, "recipient": "0x" + "22" * 20,
                              "required": True}]}
        if "/orders/ink/seaport/listings" in url:
            return 201, {"order": {"order_hash": "0x" + "cd" * 32}}
        return 404, {"errors": ["not found"]}
    return fetcher


class MockRpc:
    def call(self, method, params=None):
        data = params[0]["data"]
        if data.startswith("0x" + selector("ownerOf(uint256)").hex()):
            return "0x" + "0" * 24 + OFFERER[2:]
        if data.startswith("0x" + selector("isApprovedForAll(address,address)").hex()):
            return "0x" + (1).to_bytes(32, "big").hex()
        if data.startswith("0x" + selector("getCounter(address)").hex()):
            return "0x" + (3).to_bytes(32, "big").hex()
        raise AssertionError(data)


class HideTest(unittest.TestCase):
    def setUp(self):
        os.environ["OPENSEA_API_KEY"] = "test-key"
        self.key_file = tempfile.NamedTemporaryFile(
            "w", delete=False, suffix=".key")
        self.key_file.write("0x" + "0" * 63 + "1")
        self.key_file.close()
        os.chmod(self.key_file.name, 0o600)

    def tearDown(self):
        os.environ.pop("OPENSEA_API_KEY", None)
        os.unlink(self.key_file.name)

    def test_resolve_slug(self):
        calls = []
        info = resolve_collection(
            OpenSeaClient("test-key", fetcher=fake_fetcher(calls)),
            "https://opensea.io/collection/demo")
        self.assertEqual(info["contract"], NFT)
        self.assertEqual(info["chain"], "ink")
        self.assertEqual(info["chain_id"], 57073)
        self.assertEqual([f["bps"] for f in info["fees"]], [100, 500])

    def test_api_error_no_key_leak(self):
        client = OpenSeaClient("test-key", fetcher=fake_fetcher([]))
        with self.assertRaises(HideError) as ctx:
            client.get_collection("nope")
        self.assertNotIn("test-key", str(ctx.exception))

    def test_listing_params_fee_split(self):
        params = build_listing_params(OFFERER, NFT, 5500, 100000, FEES,
                                      1000, 1900, 3, salt=42)
        amounts = [int(c["startAmount"]) for c in params["consideration"]]
        self.assertEqual(sum(amounts), 100000)
        self.assertEqual(amounts, [94000, 1000, 5000])  # fee opsional skip
        self.assertEqual(params["totalOriginalConsiderationItems"], 3)

    def test_sign_digest_deterministic(self):
        params = build_listing_params(OFFERER, NFT, 5500, 100000, FEES,
                                      1000, 1900, 3, salt=42)
        sig, digest = sign_listing(params, 57073, KEY)
        self.assertEqual(len(sig), 132)
        self.assertIn(sig[-2:], ("1b", "1c"))
        self.assertEqual(digest, "0x" + order_digest(params, 57073).hex())
        other = build_listing_params(OFFERER, NFT, 5500, 100001, FEES,
                                     1000, 1900, 3, salt=42)
        self.assertNotEqual(order_digest(other, 57073).hex(),
                            digest[2:])

    def test_cli_list_dry_run_no_post(self):
        calls = []
        rc = main(["list", "demo", "--token-id", "5500",
                   "--price-wei", "100000", "--key-file", self.key_file.name],
                  fetcher=fake_fetcher(calls),
                  rpc_factory=lambda: MockRpc(), now=lambda: 1000)
        self.assertEqual(rc, 0)
        self.assertFalse(any(m == "POST" for m, _, _ in calls))

    def test_cli_list_post_needs_yes(self):
        rc = main(["list", "demo", "--token-id", "5500",
                   "--price-wei", "100000", "--key-file", self.key_file.name,
                   "--post"],
                  fetcher=fake_fetcher([]), rpc_factory=lambda: MockRpc())
        self.assertEqual(rc, 2)

    def test_cli_list_post_mock(self):
        calls = []
        rc = main(["list", "demo", "--token-id", "5500",
                   "--price-eth", "0.0001", "--key-file", self.key_file.name,
                   "--post", "--yes"],
                  fetcher=fake_fetcher(calls),
                  rpc_factory=lambda: MockRpc(), now=lambda: 1000)
        self.assertEqual(rc, 0)
        posts = [c for c in calls if c[0] == "POST"]
        self.assertEqual(len(posts), 1)
        body = posts[0][2]
        self.assertEqual(body["parameters"]["offerer"], OFFERER)
        self.assertEqual(len(body["signature"]), 132)

    def test_load_api_key_file_perm(self):
        os.environ.pop("OPENSEA_API_KEY", None)
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write("file-key\n")
            path = fh.name
        try:
            os.chmod(path, 0o644)
            with self.assertRaises(HideError):
                load_api_key(path)
            os.chmod(path, 0o600)
            self.assertEqual(load_api_key(path), "file-key")
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
