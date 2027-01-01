"""Tes multi-wallet maks 10 mint barengan paralel (mock, offline).

Kunci uji kecil 1..11 adalah kunci publik mainan, bukan milik
siapa pun. Tidak ada transaksi nyata: semua RPC mock.
"""
import json
import os
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fcfs_mint.cli import _load_keys
from fcfs_mint.config import ConfigError
from fcfs_mint.keys import MAX_WALLETS
from fcfs_mint.multi import run_multi
from fcfs_mint import radar as radar_module
from fcfs_mint.radar import (NftRadar, RadarConfig, RadarError,
                            load_radar_config)
from fcfs_mint.secp256k1 import private_to_address
from fcfs_mint.watcher import Watcher
from test_all import MockRpc, NFT, generic_cfg, seadrop_cfg
from test_radar import NOW, FakeApi, RadarRpc, radar_cfg


class BarrierRpc(MockRpc):
    """RPC mock yang membuktikan broadcast benar-benar paralel:
    eth_sendRawTransaction menunggu semua wallet sampai di titik
    kirim sebelum ada yang boleh lanjut."""

    def __init__(self, barrier, sent_box, lock):
        super().__init__()
        self.barrier = barrier
        self.sent_box = sent_box
        self.lock = lock

    def call(self, method, params=None):
        if method == "eth_sendRawTransaction":
            self.barrier.wait(timeout=10)
            with self.lock:
                self.sent_box.append(params[0])
        return super().call(method, params)


class MultiWallet10(unittest.TestCase):
    def test_ten_wallets_mint_in_parallel(self):
        barrier = threading.Barrier(MAX_WALLETS)
        sent_box, lock = [], threading.Lock()

        def factory():
            return BarrierRpc(barrier, sent_box, lock)

        results = run_multi(generic_cfg(), factory,
                            list(range(1, MAX_WALLETS + 1)),
                            log=lambda m: None)
        self.assertEqual([r["status"] for r in results],
                         ["success"] * MAX_WALLETS)
        self.assertEqual([r["wallet_index"] for r in results],
                         list(range(1, MAX_WALLETS + 1)))
        self.assertTrue(all(r["wallet_count"] == MAX_WALLETS
                            for r in results))
        self.assertEqual(len({r["wallet"] for r in results}),
                         MAX_WALLETS)
        self.assertEqual(len(sent_box), MAX_WALLETS)
        # Tx tiap wallet beda (nonce/cap/tanda tangan sendiri).
        self.assertEqual(len(set(sent_box)), MAX_WALLETS)

    def test_eleven_wallets_rejected_everywhere(self):
        keys11 = list(range(1, MAX_WALLETS + 2))
        with self.assertRaises(ValueError):
            run_multi(generic_cfg(), lambda: MockRpc(), keys11,
                      log=lambda m: None)
        with self.assertRaises(ConfigError):
            generic_cfg(key_files=["k%d.key" % i for i in keys11])
        with self.assertRaises(ValueError):
            Watcher(seadrop_cfg(), lambda: MockRpc(),
                    private_keys=keys11, log=lambda m: None)

    def test_duplicate_key_rejected(self):
        with self.assertRaises(ValueError):
            run_multi(generic_cfg(), lambda: MockRpc(), [1, 2, 1],
                      log=lambda m: None)

    def test_cli_all_wallets_and_wallet_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for i in range(1, 4):
                path = os.path.join(tmp, "burner-%d.key" % i)
                with open(path, "w") as fh:
                    fh.write("%064x\n" % i)
                os.chmod(path, 0o600)
                paths.append(path)
            cfg = generic_cfg(key_files=paths)
            self.assertEqual(_load_keys(cfg, [], all_wallets=True),
                             [1, 2, 3])
            self.assertEqual(
                _load_keys(cfg, [], wallet_count=2), [1, 2])
            with self.assertRaises(ValueError):
                _load_keys(cfg, [], wallet_count=MAX_WALLETS + 1)
            with self.assertRaises(ValueError):
                _load_keys(cfg, [], wallet_count=4)
            with self.assertRaises(ValueError):
                _load_keys(generic_cfg(), [], all_wallets=True)
            # Key sama dari file berbeda ditolak.
            dup = os.path.join(tmp, "burner-dup.key")
            with open(dup, "w") as fh:
                fh.write("%064x\n" % 1)
            os.chmod(dup, 0o600)
            with self.assertRaises(ValueError):
                _load_keys(generic_cfg(key_files=[paths[0], dup]), [])


class WatcherMultiWallet(unittest.TestCase):
    def test_watcher_ten_wallets_parallel_one_fails(self):
        drop = (10 ** 16, 1000, 4102444800, 5, 1000, 1)
        made = []
        lock = threading.Lock()

        def factory(entry_cfg=None):
            with lock:
                rpc = MockRpc(public_drop=drop,
                              call_reverts=len(made) == 3)
                made.append(rpc)
                return rpc

        cfg = seadrop_cfg(
            watchlist=[{"contract": NFT, "label": "contoh"}],
            watch_interval_seconds=0.01, watch_auto_mint=True)
        watcher = Watcher(
            cfg, factory,
            private_keys=list(range(1, MAX_WALLETS + 1)),
            log=lambda m: None, now=lambda: 1500.0,
            sleep=lambda s: None)
        events = watcher.poll_once()
        results = events[0]["auto_mint"]
        self.assertEqual(len(results), MAX_WALLETS)
        statuses = sorted(r["status"] for r in results)
        self.assertEqual(statuses.count("success"), MAX_WALLETS - 1)
        self.assertEqual(statuses.count("error"), 1)
        self.assertEqual(
            len({r["wallet"] for r in results}), MAX_WALLETS)


class RadarSingleWallet(unittest.TestCase):
    """Radar cukup 1 wallet; multi-wallet maks 10 hanya bot
    link target/watcher."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state_file = os.path.join(self.tmp.name, "state.json")
        self.now = [float(NOW)]
        self.api = FakeApi()
        self.rpc = RadarRpc((0, NOW - 3600, NOW + 86400, 5, 1000, 1))
        self.logs = []

    def tearDown(self):
        self.tmp.cleanup()

    def make(self, cfg=None):
        return NftRadar(
            cfg or radar_cfg(self.state_file), self.api,
            rpc_factory=lambda chain: self.rpc, private_key=1,
            log=self.logs.append, now=lambda: self.now[0],
            sleep=lambda s: self.now.__setitem__(0, self.now[0] + s),
            broadcast=True, verbose=True)

    def run_radar(self, radar):
        radar.state.acquire_lock()
        try:
            radar.state.load()
            return radar.poll_once()
        finally:
            radar.state.release_lock()

    def test_radar_one_wallet_success_and_restart_no_double(self):
        out = self.run_radar(self.make())
        self.assertEqual([r["status"] for r in out["results"]],
                         ["success"])
        self.assertNotIn("wallet_index", out["results"][0])
        self.assertNotIn("wallet_count", out["results"][0])
        self.assertEqual(len(self.rpc.sent), 1)
        self.api.supply = 130
        self.api.owners = 65
        self.now[0] += 3600
        out2 = self.run_radar(self.make())
        self.assertEqual([r["status"] for r in out2["results"]],
                         ["skipped-minted"])
        self.assertEqual(len(self.rpc.sent), 1)

    def test_radar_legacy_key_files_config_rejected(self):
        path = os.path.join(self.tmp.name, "radar.json")
        with open(path, "w") as fh:
            json.dump({"key_files": ["~/a.key", "~/b.key"]}, fh)
        with self.assertRaisesRegex(RadarError, "cukup 1 wallet"):
            load_radar_config(path)
        self.assertFalse(hasattr(RadarConfig(), "key_files"))
        with self.assertRaises(TypeError):
            NftRadar(radar_cfg(self.state_file), FakeApi(),
                     private_keys=[1, 2], log=lambda m: None)

    def test_docs_and_examples_radar_one_wallet_bot_multi(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        for name, needles in (
                ("README.md", ("maks 10 wallet", "--all-wallets",
                               "--wallet-count", "Radar cukup\n1 wallet")),
                ("README.en.md", ("max 10 wallets", "--all-wallets",
                                  "--wallet-count",
                                  "Radar uses exactly 1 wallet"))):
            with open(os.path.join(root, name)) as fh:
                text = fh.read()
            for needle in needles:
                self.assertIn(needle, text, "%s: %s" % (name, needle))
        with open(os.path.join(
                root, "config.radar.example.json")) as fh:
            radar_example = json.load(fh)
        self.assertNotIn("key_files", radar_example)
        self.assertEqual(radar_example["key_file"],
                         "~/burner-radar.key")


class WalletInitFailure(unittest.TestCase):
    """Audit GPT v1.7.0: init satu wallet gagal (rpc_factory
    raise) tidak boleh menjatuhkan hasil multi-wallet."""

    def test_multi_rpc_factory_fails_one_wallet_others_succeed(self):
        calls = []
        lock = threading.Lock()
        logs, posted = [], []

        def factory():
            with lock:
                calls.append(1)
                first = len(calls) == 1
            if first:
                # Error sengaja menggemakan key + URL bertoken:
                # tidak boleh bocor ke hasil/log/webhook.
                raise RuntimeError(
                    "rpc init gagal private_key=%064x "
                    "https://rpc.example/path?token=rahasia123" % 2)
            return MockRpc()

        cfg = generic_cfg(webhook_url="https://hooks.example/abc")
        results = run_multi(
            cfg, factory, [1, 2, 3], log=logs.append,
            poster=lambda u, b: posted.append(b.decode()) or 200)
        self.assertEqual(len(results), 3)
        statuses = [r["status"] for r in results]
        self.assertEqual(statuses.count("success"), 2)
        self.assertEqual(statuses.count("error"), 1)
        self.assertEqual([r["wallet_index"] for r in results],
                         [1, 2, 3])
        failed = [r for r in results if r["status"] == "error"][0]
        self.assertIn("[REDACTED]", failed["error"])
        blob = json.dumps(results) + "\n".join(logs) + "".join(posted)
        self.assertNotIn("%064x" % 2, blob)
        self.assertNotIn("rahasia123", blob)
        self.assertTrue(posted)  # notify error tetap terkirim aman

    def test_multi_notify_log_failure_does_not_lose_results(self):
        calls = []
        lock = threading.Lock()

        def factory():
            with lock:
                calls.append(1)
                first = len(calls) == 1
            if first:
                raise RuntimeError("rpc init gagal")
            return MockRpc()

        def bad_log(_message):
            raise RuntimeError("log rusak")

        results = run_multi(generic_cfg(), factory, [1, 2],
                            log=bad_log)
        self.assertEqual(sorted(r["status"] for r in results),
                         ["error", "success"])

    def test_watcher_rpc_factory_fails_one_wallet_others_succeed(self):
        drop = (10 ** 16, 1000, 4102444800, 5, 1000, 1)
        calls = []
        lock = threading.Lock()

        def factory(entry_cfg=None):
            with lock:
                calls.append(1)
                n = len(calls)
            # Panggilan pertama = probe drop; panggilan kedua =
            # init wallet pertama yang gagal.
            if n == 2:
                raise RuntimeError(
                    "rpc init gagal private_key=%064x" % 1)
            return MockRpc(public_drop=drop)

        cfg = seadrop_cfg(
            watchlist=[{"contract": NFT, "label": "contoh"}],
            watch_interval_seconds=0.01, watch_auto_mint=True)
        watcher = Watcher(cfg, factory, private_keys=[1, 2, 3],
                          log=lambda m: None, now=lambda: 1500.0,
                          sleep=lambda s: None)
        results = watcher.poll_once()[0]["auto_mint"]
        self.assertEqual(len(results), 3)
        statuses = [r["status"] for r in results]
        self.assertEqual(statuses.count("success"), 2)
        self.assertEqual(statuses.count("error"), 1)
        self.assertNotIn("%064x" % 1, json.dumps(results))

    def test_radar_rpc_factory_init_error_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            api = FakeApi()
            logs, posted = [], []

            def factory(chain):
                raise RuntimeError(
                    "rpc init gagal private_key=%064x" % 1)

            cfg = radar_cfg(os.path.join(tmp, "state.json"))
            cfg.webhook_url = "https://hooks.example/abc"
            radar = NftRadar(
                cfg, api, rpc_factory=factory, private_key=1,
                log=logs.append, now=lambda: float(NOW),
                sleep=lambda s: None,
                poster=lambda u, b: posted.append(b.decode()) or 200,
                broadcast=True, verbose=True)
            radar.state.acquire_lock()
            try:
                radar.state.load()
                out = radar.poll_once()
            finally:
                radar.state.release_lock()
            self.assertEqual([r["status"] for r in out["results"]],
                             ["error"])
            blob = (json.dumps(out["results"]) + "\n".join(logs)
                    + "".join(posted))
            self.assertIn("[REDACTED]", blob)
            self.assertNotIn("%064x" % 1, blob)

    def test_radar_private_to_address_init_error_safe(self):
        """Init alamat wallet tunggal Radar gagal: konstruktor
        tidak jatuh, hasil status error, ringkasan teredaksi."""
        def failing_private_to_address(key):
            raise RuntimeError(
                "init alamat gagal private_key=%064x "
                "https://rpc.example/path?token=rahasia123" % key)

        with tempfile.TemporaryDirectory() as tmp:
            api = FakeApi()
            rpc = RadarRpc((0, NOW - 3600, NOW + 86400, 5, 1000, 1))
            logs, posted = [], []
            cfg = radar_cfg(os.path.join(tmp, "state.json"))
            cfg.webhook_url = "https://hooks.example/abc"
            with patch.object(radar_module, "private_to_address",
                              failing_private_to_address):
                radar = NftRadar(
                    cfg, api, rpc_factory=lambda chain: rpc,
                    private_key=1, log=logs.append,
                    now=lambda: float(NOW), sleep=lambda s: None,
                    poster=lambda u, b: posted.append(b.decode())
                    or 200,
                    broadcast=True, verbose=True)
                summary = radar.wallet_summary()
                radar.state.acquire_lock()
                try:
                    radar.state.load()
                    out = radar.poll_once()
                finally:
                    radar.state.release_lock()
            self.assertEqual(radar.sender, "")
            self.assertIn("wallet error init:", summary)
            self.assertIn("[REDACTED]", summary)
            self.assertEqual([r["status"] for r in out["results"]],
                             ["error"])
            self.assertEqual(out["results"][0]["wallet"], "")
            self.assertEqual(len(rpc.sent), 0)
            blob = (summary + json.dumps(out["results"])
                    + "\n".join(logs) + "".join(posted))
            self.assertNotIn("%064x" % 1, blob)
            self.assertNotIn("rahasia123", blob)

if __name__ == "__main__":
    unittest.main()
