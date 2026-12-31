"""Regresi keamanan hasil audit: config env, URL, slug, calldata."""
import json
import os
import unittest

from fcfs_mint.abi import encode_call, selector
from fcfs_mint.config import (Config, ConfigError, SafetyError,
                              check_calldata_safety, validate_slug,
                              validate_url)

NFT = "0x" + "11" * 20


def cfg(**kw):
    base = dict(rpc_url="https://rpc.example", chain_id=1, contract=NFT,
                function_signature="mint(uint256)", args=[1],
                value_wei=0, max_value_wei=10 ** 16)
    base.update(kw)
    return Config(**base)


class SecurityRegression(unittest.TestCase):
    def test_env_names_locked(self):
        with self.assertRaises(SafetyError):
            cfg(opensea_api_key_env="FCFS_PRIVATE_KEY").validate()
        with self.assertRaises(SafetyError):
            cfg(webhook_url_env="FCFS_PRIVATE_KEY").validate()

    def test_rpc_https_only_except_localhost(self):
        with self.assertRaises(SafetyError):
            validate_url("http://rpc.example", "rpc")
        with self.assertRaises(SafetyError):
            validate_url("https://169.254.169.254/latest", "rpc")
        self.assertEqual(validate_url("http://127.0.0.1:8545", "rpc"),
                         "http://127.0.0.1:8545")

    def test_slug_traversal_rejected(self):
        with self.assertRaises(SafetyError):
            validate_slug("../etc")
        self.assertEqual(validate_slug("contoh-abc_1"), "contoh-abc_1")

    def test_multicall_hiding_approve_rejected(self):
        inner = encode_call("approve(address,uint256)",
                            ["0x" + "22" * 20, 1])
        outer = selector("multicall(bytes[])") + (32).to_bytes(32, "big") \
            + (1).to_bytes(32, "big") + (32).to_bytes(32, "big") \
            + len(inner).to_bytes(32, "big") + inner \
            + b"\x00" * (-len(inner) % 32)
        with self.assertRaises(SafetyError):
            check_calldata_safety(outer, 0, 10 ** 16)

    def test_example_configs_have_fee_caps(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        for name in ("config.example.json", "config.seadrop.example.json"):
            with open(os.path.join(root, name)) as fh:
                data = json.load(fh)
            self.assertGreater(data["max_fee_per_gas_wei"], 0, name)
            self.assertGreater(data["max_total_fee_wei"], 0, name)


    def test_setup_guide_requires_asking_owner_cap(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        with open(os.path.join(root, "README.md")) as fh:
            readme = fh.read()
        for phrase in ("wajib tanya pemiliknya langsung",
                       "cap total per transaksi",
                       "Tidak boleh asumsi cap bawaan",
                       "tetap mati"):
            self.assertIn(phrase, readme)
        with open(os.path.join(root, "README.en.md")) as fh:
            readme_en = fh.read()
        for phrase in ("must ask the owner directly",
                       "total cap per transaction",
                       "Never assume a default cap",
                       "stay off"):
            self.assertIn(phrase, readme_en)
        with open(os.path.join(root, "config.watch.example.json")) as fh:
            watch = json.load(fh)
        self.assertIs(watch["watch_auto_mint"], False)


if __name__ == "__main__":
    unittest.main()
