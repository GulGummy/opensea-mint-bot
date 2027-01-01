"""Tests fitur v1.1: gas otomatis+cap, notifikasi webhook, multi-wallet,
watcher, slug fallback, probe read-only. Semua offline (mock RPC)."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fcfs_mint.bot import MintBot
from fcfs_mint.config import Config, ConfigError
from fcfs_mint.gas import GasError, estimate_fees
from fcfs_mint.multi import run_multi
from fcfs_mint.notify import notify_result, resolve_webhook_url
from fcfs_mint.rpc import RpcError
from fcfs_mint.seadrop import (normalize_collection_input, probe_drop,
                               resolve_slug)
from fcfs_mint.watcher import Watcher, diff_snapshots, plan_for_entry
from test_all import MockRpc, generic_cfg, seadrop_cfg, word

NFT = "0x" + "11" * 20
GWEI = 10 ** 9


class GasMock:
    def __init__(self, fee_history=None, base_fee=10 * GWEI,
                 priority=1 * GWEI, gas_price=12 * GWEI):
        self.fee_history = fee_history
        self.base_fee = base_fee
        self.priority = priority
        self.gas_price = gas_price

    def call(self, method, params=None):
        if method == "eth_feeHistory":
            if self.fee_history is None:
                raise RpcError("method not supported", -32601)
            return self.fee_history
        if method == "eth_getBlockByNumber":
            return {"baseFeePerGas": hex(self.base_fee)}
        if method == "eth_maxPriorityFeePerGas":
            return hex(self.priority)
        if method == "eth_gasPrice":
            return hex(self.gas_price)
        raise AssertionError(method)


def fee_history(base_next=11 * GWEI, reward=2 * GWEI):
    return {"baseFeePerGas": [hex(10 * GWEI)] * 5 + [hex(base_next)],
            "reward": [[hex(reward)]] * 5}


class GasAuto(unittest.TestCase):
    def test_fee_history_estimate(self):
        rpc = GasMock(fee_history=fee_history())
        priority, max_fee = estimate_fees(rpc, generic_cfg())
        self.assertEqual(priority, 2 * GWEI)
        self.assertEqual(max_fee, 11 * GWEI * 2 + 2 * GWEI)

    def test_fallback_block_and_priority(self):
        priority, max_fee = estimate_fees(GasMock(), generic_cfg())
        self.assertEqual(priority, 1 * GWEI)
        self.assertEqual(max_fee, 21 * GWEI)

    def test_fallback_gas_price(self):
        rpc = GasMock(base_fee=0, priority=0, gas_price=12 * GWEI)
        priority, max_fee = estimate_fees(rpc, generic_cfg())
        self.assertEqual(max_fee, 24 * GWEI)

    def test_cap_clamps_max_fee(self):
        cfg = generic_cfg(max_fee_per_gas_wei=15 * GWEI,
                          fee_flex_percent=0)
        priority, max_fee = estimate_fees(
            GasMock(fee_history=fee_history()), cfg)
        self.assertEqual(max_fee, 15 * GWEI)
        self.assertLessEqual(priority, 15 * GWEI)

    def test_base_fee_over_cap_stops(self):
        cfg = generic_cfg(max_fee_per_gas_wei=5 * GWEI,
                          fee_flex_percent=0)
        with self.assertRaises(GasError):
            estimate_fees(GasMock(fee_history=fee_history()), cfg)

    def test_speedup_bump_and_cap(self):
        cfg = generic_cfg(max_fee_per_gas_wei=100 * GWEI)
        rpc = GasMock(fee_history=fee_history())
        p1, m1 = estimate_fees(rpc, cfg)
        p2, m2 = estimate_fees(rpc, cfg, bump=1.25, previous=(p1, m1))
        self.assertGreaterEqual(p2, int(p1 * 1.125))
        self.assertGreaterEqual(m2, int(m1 * 1.125))
        tight = generic_cfg(max_fee_per_gas_wei=m1,
                            fee_flex_percent=0)
        with self.assertRaises(GasError):
            estimate_fees(rpc, tight, bump=1.25, previous=(p1, m1))

    def test_fee_multiplier(self):
        cfg = generic_cfg(fee_multiplier=2.0)
        priority, _ = estimate_fees(GasMock(fee_history=fee_history()),
                                    cfg)
        self.assertEqual(priority, 4 * GWEI)


class Notify(unittest.TestCase):
    def test_webhook_posted_and_logged(self):
        sent = []
        logs = []
        cfg = generic_cfg(webhook_url="https://hooks.example/abc")
        ok = notify_result(
            cfg, {"status": "success", "wallet": NFT, "tx_hash": "0x12",
                  "block": 5, "value_wei": 10},
            log=logs.append,
            poster=lambda u, b: sent.append((u, json.loads(b))) or 200)
        self.assertTrue(ok)
        self.assertEqual(sent[0][0], "https://hooks.example/abc")
        self.assertEqual(sent[0][1]["event"], "fcfs_mint_result")
        self.assertEqual(sent[0][1]["tx_hash"], "0x12")
        self.assertTrue(any("hasil-json:" in line for line in logs))

    def test_webhook_env_wins_and_failure_not_fatal(self):
        cfg = generic_cfg(webhook_url="https://hooks.example/config")
        os.environ["FCFS_WEBHOOK_URL"] = "https://hooks.example/env"
        try:
            self.assertEqual(resolve_webhook_url(cfg),
                             "https://hooks.example/env")
            ok = notify_result(cfg, {"status": "error", "error": "x"},
                               log=lambda m: None,
                               poster=lambda u, b: 500)
            self.assertFalse(ok)  # gagal webhook tidak raise
        finally:
            os.environ.pop("FCFS_WEBHOOK_URL", None)

    def test_no_webhook_configured(self):
        os.environ.pop("FCFS_WEBHOOK_URL", None)
        self.assertFalse(notify_result(
            generic_cfg(), {"status": "dry-run"}, log=lambda m: None))


class MultiWallet(unittest.TestCase):
    def test_two_wallets_parallel(self):
        rpcs = []

        def factory():
            rpc = MockRpc()
            rpcs.append(rpc)
            return rpc

        results = run_multi(generic_cfg(), factory, [1, 2],
                            log=lambda m: None)
        self.assertEqual([r["status"] for r in results],
                         ["success", "success"])
        self.assertNotEqual(results[0]["wallet"], results[1]["wallet"])
        self.assertEqual(sum(len(r.sent) for r in rpcs), 2)

    def test_one_wallet_fails_other_continues(self):
        made = []

        def factory():
            rpc = MockRpc(call_reverts=bool(made))
            made.append(rpc)
            return rpc

        results = run_multi(generic_cfg(), factory, [1, 2],
                            log=lambda m: None)
        statuses = sorted(r["status"] for r in results)
        self.assertEqual(statuses, ["error", "success"])

    def test_duplicate_key_files_rejected(self):
        with self.assertRaises(ConfigError):
            generic_cfg(key_files=["a.key", "a.key"])


class SlugFallback(unittest.TestCase):
    def test_address_and_url_inputs(self):
        self.assertEqual(normalize_collection_input(NFT), NFT)
        self.assertEqual(
            normalize_collection_input(
                "https://opensea.io/collection/contoh-abc"),
            "contoh-abc")
        # alamat langsung tidak butuh API key sama sekali
        os.environ.pop("OPENSEA_API_KEY", None)
        self.assertEqual(resolve_slug(NFT, "OPENSEA_API_KEY"), NFT)


class Probe(unittest.TestCase):
    def test_probe_read_only(self):
        rpc = MockRpc(public_drop=(10 ** 16, 1000, 4102444800, 5, 1000, 1))
        result = probe_drop(seadrop_cfg(), rpc)
        self.assertTrue(result["public_drop"]["configured"])
        self.assertEqual(result["public_drop"]["mint_price_wei"], 10 ** 16)
        self.assertFalse(result["has_allowlist"])
        self.assertEqual(rpc.sent, [])


class WatcherFlow(unittest.TestCase):
    DROP = (10 ** 16, 1000, 4102444800, 5, 1000, 1)

    def watch_cfg(self, **kw):
        base = dict(watchlist=[{"contract": NFT, "label": "contoh"}],
                    watch_interval_seconds=0.01)
        base.update(kw)
        return seadrop_cfg(**base)

    def test_poll_plan_and_no_auto_mint_by_default(self):
        rpc = MockRpc(public_drop=self.DROP)
        watcher = Watcher(self.watch_cfg(), lambda: rpc,
                          private_keys=[1], log=lambda m: None,
                          now=lambda: 1500.0, sleep=lambda s: None)
        events = watcher.poll_once()
        self.assertEqual(events[0]["plan"]["total_value_wei"],
                         2 * 10 ** 16)
        self.assertIn("mati", events[0]["auto_mint"])
        self.assertEqual(rpc.sent, [])  # tidak mint tanpa izin eksplisit

    def test_change_detection(self):
        rpc = MockRpc(public_drop=self.DROP)
        watcher = Watcher(self.watch_cfg(), lambda: rpc,
                          log=lambda m: None, now=lambda: 1500.0,
                          sleep=lambda s: None)
        watcher.poll_once()
        rpc.public_drop = (2 * 10 ** 16, 1000, 4102444800, 5, 1000, 1)
        events = watcher.poll_once()
        self.assertTrue(any("mint_price_wei" in c
                            for c in events[0]["changes"]))
        self.assertEqual(diff_snapshots(
            {"configured": True}, {"configured": True}), [])

    def test_auto_mint_when_explicitly_enabled(self):
        rpc = MockRpc(public_drop=self.DROP)
        cfg = self.watch_cfg(watch_auto_mint=True, quantity=1)
        watcher = Watcher(cfg, lambda: rpc, private_keys=[1],
                          log=lambda m: None, now=lambda: 1500.0,
                          sleep=lambda s: None)
        events = watcher.poll_once()
        self.assertEqual(events[0]["auto_mint"][0]["status"], "success")
        self.assertEqual(len(rpc.sent), 1)
        watcher.poll_once()  # ronde kedua: tidak auto-mint lagi
        self.assertEqual(len(rpc.sent), 1)

    def test_plan_rejects_over_cap(self):
        cfg = self.watch_cfg(max_value_wei=10 ** 15)
        probe = {"nft_contract": NFT, "has_allowlist": False,
                 "public_drop": {"configured": True,
                                 "mint_price_wei": 10 ** 16,
                                 "start_time": 1, "end_time": 2,
                                 "max_per_wallet": 5}}
        plan, reason = plan_for_entry(cfg, {"contract": NFT}, probe)
        self.assertIsNone(plan)
        self.assertIn("max_value_wei", reason)

    def test_watchlist_validation(self):
        with self.assertRaises(ConfigError):
            seadrop_cfg(watchlist=[{"label": "tanpa kontrak"}])


if __name__ == "__main__":
    unittest.main()
