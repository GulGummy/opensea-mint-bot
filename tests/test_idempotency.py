"""Regresi idempotency FCFS utama v1.7.5 -> 1.7.6.

Tx unknown/timeout tidak boleh mint kedua pada run ulang/restart/
proses lain. Semua mock offline, kunci uji publik, tanpa mint nyata.
"""
import json
import os
import subprocess
import sys
import stat
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from fcfs_mint.bot import MintBot, MintError
from fcfs_mint.config import ConfigError, build_generic_calldata
from fcfs_mint.idempotency import (IdempotencyError,
                                   IdempotencyStore, execution_key)
from fcfs_mint.multi import run_multi
from fcfs_mint.rpc import RpcError
from fcfs_mint.secp256k1 import private_to_address
from fcfs_mint.tx import tx_hash
from test_all import MockRpc, NFT, TEST_KEY, generic_cfg


class IdemRpc(MockRpc):
    def __init__(self, receipts=None, send_errors=None):
        super().__init__(receipts=receipts)
        self.send_errors = list(send_errors or [])
        self.txs = {}
        self.counts = {"latest": 7, "pending": 7}
        self.state_file = ""
        self.state_at_broadcast = None

    def call(self, method, params=None):
        params = params or []
        if method == "eth_getTransactionCount":
            return hex(self.counts[params[1]])
        if method == "eth_getTransactionByHash":
            return self.txs.get(params[0])
        if method == "eth_sendRawTransaction":
            if self.state_file and self.state_at_broadcast is None:
                with open(self.state_file) as fh:
                    self.state_at_broadcast = json.load(fh)
            if self.send_errors:
                err = self.send_errors.pop(0)
                if err:
                    self.sent.append(params[0])
                    raise RpcError(err)
        return super().call(method, params)


def bot_for(cfg, rpc, clock=None):
    if clock is None:
        return MintBot(cfg, rpc, TEST_KEY, log=lambda *a: None)

    def fake_sleep(seconds):
        clock[0] += max(seconds, 0.06)

    return MintBot(cfg, rpc, TEST_KEY, log=lambda *a: None,
                   now=lambda: clock[0], sleep=fake_sleep)


def only_record(state_file):
    with open(state_file) as fh:
        records = json.load(fh)["records"]
    assert len(records) == 1, records
    return list(records.values())[0]


class IdempotencyFlow(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state_file = os.path.join(self.tmp.name, "state.json")

    def tearDown(self):
        self.tmp.cleanup()

    def cfg(self, **kw):
        kw.setdefault("state_file", self.state_file)
        return generic_cfg(**kw)

    def test_claim_hash_nonce_saved_before_broadcast(self):
        rpc = IdemRpc()
        rpc.state_file = self.state_file
        result = bot_for(self.cfg(), rpc).run()
        self.assertEqual(result["status"], "success")
        at_broadcast = list(
            rpc.state_at_broadcast["records"].values())[0]
        self.assertEqual(at_broadcast["status"], "claimed")
        self.assertTrue(at_broadcast["broadcast_attempted"])
        self.assertEqual(at_broadcast["nonce"], 7)
        self.assertEqual(
            at_broadcast["tx_hash"],
            tx_hash(bytes.fromhex(rpc.sent[0][2:])))
        record = only_record(self.state_file)
        self.assertEqual(record["status"], "success")
        self.assertEqual(record["tx_hash"], result["tx_hash"])
        self.assertEqual(
            oct(os.stat(self.state_file).st_mode)[-3:], "600")

    def test_timeout_unknown_restart_no_second_mint(self):
        clock = [1000.0]
        cfg = self.cfg(receipt_timeout_seconds=0.2,
                       pending_timeout_seconds=100)
        rpc = IdemRpc(receipts=[None] * 50)
        with self.assertRaises(MintError) as ctx:
            bot_for(cfg, rpc, clock).run()
        self.assertEqual(ctx.exception.kind, "unknown")
        self.assertEqual(len(rpc.sent), 1)
        record = only_record(self.state_file)
        self.assertEqual(record["status"], "unknown")
        self.assertEqual(record["nonce"], 7)
        old_hash = record["tx_hash"]
        self.assertTrue(old_hash)

        # Restart: tx lama masih pending di RPC -> ditolak.
        data = build_generic_calldata(cfg)
        rpc.txs[old_hash] = {
            "hash": old_hash,
            "from": private_to_address(TEST_KEY),
            "to": NFT, "value": hex(cfg.value_wei),
            "input": "0x" + data.hex(), "nonce": hex(7),
            "blockNumber": None}
        rpc.receipts = [None]
        with self.assertRaises(MintError) as ctx:
            bot_for(cfg, rpc).run()
        self.assertEqual(ctx.exception.kind, "idempotency")
        self.assertEqual(ctx.exception.idempotency_status, "unknown")
        self.assertEqual(len(rpc.sent), 1)

        # Tx lama ternyata sukses -> tetap ditolak mint kedua.
        rpc.txs = {}
        rpc.receipts = [{"status": "0x1", "blockNumber": "0x7b",
                         "transactionHash": old_hash}]
        with self.assertRaises(MintError) as ctx:
            bot_for(cfg, rpc).run()
        self.assertEqual(ctx.exception.idempotency_status, "success")
        self.assertEqual(ctx.exception.tx_hash, old_hash)
        self.assertEqual(len(rpc.sent), 1)
        self.assertEqual(only_record(self.state_file)["status"],
                         "success")

        # Mint kedua yang disengaja wajib execution_id baru.
        cfg2 = self.cfg(execution_id="mint-kedua-disengaja")
        rpc.receipts = []
        result = bot_for(cfg2, rpc).run()
        self.assertEqual(result["status"], "success")
        self.assertEqual(len(rpc.sent), 2)

    def test_success_restart_rejected_dry_run_allowed(self):
        cfg = self.cfg()
        rpc = IdemRpc()
        self.assertEqual(bot_for(cfg, rpc).run()["status"], "success")
        with self.assertRaises(MintError) as ctx:
            bot_for(cfg, rpc).run()
        self.assertEqual(ctx.exception.idempotency_status, "success")
        self.assertEqual(len(rpc.sent), 1)
        # Dry-run tidak mint dan tidak mengubah state.
        self.assertEqual(bot_for(cfg, rpc).run(dry_run=True)["status"],
                         "dry-run")
        self.assertEqual(len(rpc.sent), 1)

    def test_reverted_checked_before_release_then_retry(self):
        cfg = self.cfg()
        rpc = IdemRpc(receipts=[
            {"status": "0x0", "blockNumber": "0x7b"},
            # Recovery run kedua mengecek receipt revert lama dulu.
            {"status": "0x0", "blockNumber": "0x7b"},
            {"status": "0x1", "blockNumber": "0x7c"}])
        with self.assertRaises(MintError) as ctx:
            bot_for(cfg, rpc).run()
        self.assertEqual(ctx.exception.kind, "reverted")
        rpc.counts = {"latest": 8, "pending": 8}
        result = bot_for(cfg, rpc).run()
        self.assertEqual(result["status"], "success")
        self.assertEqual(len(rpc.sent), 2)
        record = only_record(self.state_file)
        self.assertEqual(record["attempts"], 2)
        self.assertEqual(record["nonce"], 8)
        self.assertTrue(record["previous_hashes"])

    def test_unknown_nonce_unused_reclaim_same_nonce(self):
        clock = [1000.0]
        cfg = self.cfg(receipt_timeout_seconds=0.2,
                       pending_timeout_seconds=100)
        rpc = IdemRpc(receipts=[None] * 50)
        with self.assertRaises(MintError):
            bot_for(cfg, rpc, clock).run()
        # Recovery: receipt/tx lama tidak ketemu, nonce belum
        # terpakai -> klaim ulang dipaksa nonce sama (replacement,
        # bukan mint kedua), lalu sukses.
        rpc.receipts = [None,
                        {"status": "0x1", "blockNumber": "0x7b"}]
        rpc.counts = {"latest": 7, "pending": 7}
        result = bot_for(cfg, rpc).run()
        self.assertEqual(result["status"], "success")
        self.assertEqual(len(rpc.sent), 2)
        record = only_record(self.state_file)
        self.assertEqual(record["nonce"], 7)
        self.assertEqual(record["attempts"], 2)

    def test_unknown_nonce_consumed_without_receipt_rejected(self):
        clock = [1000.0]
        cfg = self.cfg(receipt_timeout_seconds=0.2,
                       pending_timeout_seconds=100)
        rpc = IdemRpc(receipts=[None] * 50)
        with self.assertRaises(MintError):
            bot_for(cfg, rpc, clock).run()
        rpc.receipts = [None]
        rpc.counts = {"latest": 8, "pending": 8}
        with self.assertRaises(MintError) as ctx:
            bot_for(cfg, rpc).run()
        self.assertEqual(ctx.exception.idempotency_status, "unknown")
        self.assertEqual(len(rpc.sent), 1)

    def test_broadcast_generic_error_unknown_restart_rejected(self):
        cfg = self.cfg()
        rpc = IdemRpc(send_errors=["timeout jaringan sesaat"])
        with self.assertRaises(MintError) as ctx:
            bot_for(cfg, rpc).run()
        self.assertEqual(ctx.exception.kind, "unknown")
        record = only_record(self.state_file)
        self.assertEqual(record["status"], "unknown")
        self.assertTrue(record["tx_hash"])
        rpc.receipts = [None]
        rpc.counts = {"latest": 7, "pending": 8}
        with self.assertRaises(MintError):
            bot_for(cfg, rpc).run()
        self.assertEqual(len(rpc.sent), 1)

    def test_replacement_same_nonce_recorded(self):
        clock = [1000.0]
        cfg = self.cfg()
        rpc = IdemRpc(receipts=[None, None, None,
                                {"status": "0x1",
                                 "blockNumber": "0x7b"}])
        result = bot_for(cfg, rpc, clock).run()
        self.assertEqual(result["status"], "success")
        self.assertGreaterEqual(len(rpc.sent), 2)
        record = only_record(self.state_file)
        self.assertEqual(record["nonce"], 7)
        self.assertGreaterEqual(len(record["hashes"]), 2)
        self.assertTrue(record["replacements"])
        for replacement in record["replacements"]:
            self.assertEqual(replacement["nonce"], 7)
            self.assertIn(replacement["from_hash"], record["hashes"])
            self.assertIn(replacement["to_hash"], record["hashes"])
        with self.assertRaises(MintError):
            bot_for(cfg, rpc).run()
        self.assertEqual(len(rpc.sent), len(record["hashes"]))

    def test_claimed_no_hash_crash_reclaims_active_lock_rejects(self):
        cfg = self.cfg()
        data = build_generic_calldata(cfg)
        key, fingerprint, payload = execution_key(
            cfg.chain_id, private_to_address(TEST_KEY), NFT, data,
            cfg.quantity)
        store = IdempotencyStore(self.state_file)
        store.claim(key, fingerprint, payload, cfg.value_wei)
        # Lock eksekusi dipegang proses/thread lain: ditolak.
        rpc = IdemRpc()
        with store.execution_lock(key) as acquired:
            self.assertTrue(acquired)
            with self.assertRaises(MintError) as ctx:
                bot_for(cfg, rpc).run()
            self.assertEqual(ctx.exception.idempotency_status,
                             "claimed")
            self.assertEqual(rpc.sent, [])
        # Lock lepas + klaim tanpa hash = proses lama mati sebelum
        # broadcast; boleh klaim ulang dan mint.
        result = bot_for(cfg, rpc).run()
        self.assertEqual(result["status"], "success")
        self.assertEqual(len(rpc.sent), 1)

    def test_execution_id_fingerprint_mismatch_rejected(self):
        cfg = self.cfg(execution_id="eksekusi-1")
        rpc = IdemRpc()
        self.assertEqual(bot_for(cfg, rpc).run()["status"], "success")
        cfg2 = self.cfg(execution_id="eksekusi-1", args=[2])
        with self.assertRaises(MintError) as ctx:
            bot_for(cfg2, rpc).run()
        self.assertEqual(ctx.exception.kind, "idempotency")
        self.assertEqual(len(rpc.sent), 1)

    def test_corrupt_or_symlink_state_fail_closed(self):
        cfg = self.cfg()
        with open(self.state_file, "w") as fh:
            fh.write("{rusak")
        os.chmod(self.state_file, 0o600)
        rpc = IdemRpc()
        with self.assertRaises(MintError) as ctx:
            bot_for(cfg, rpc).run()
        self.assertEqual(ctx.exception.kind, "idempotency")
        self.assertEqual(rpc.sent, [])

        os.unlink(self.state_file)
        target = os.path.join(self.tmp.name, "target.json")
        with open(target, "w") as fh:
            json.dump({"version": 1, "records": {}}, fh)
        os.symlink(target, self.state_file)
        with self.assertRaises(MintError):
            bot_for(cfg, rpc).run()
        self.assertEqual(rpc.sent, [])

    def test_config_validation_state_and_execution_id(self):
        with self.assertRaises(ConfigError):
            generic_cfg(state_file="")
        with self.assertRaises(ConfigError):
            generic_cfg(execution_id="ada spasi")
        with self.assertRaises(ConfigError):
            generic_cfg(execution_id="x" * 129)

    def test_multi_unknown_status_not_error(self):
        cfg = self.cfg(receipt_timeout_seconds=0.2,
                       pending_timeout_seconds=100,
                       poll_interval_seconds=0.01)
        rpc = IdemRpc(receipts=[None] * 100)
        results = run_multi(cfg, lambda: rpc, [TEST_KEY],
                            log=lambda m: None)
        self.assertEqual(results[0]["status"], "unknown")
        self.assertEqual(len(rpc.sent), 1)

    def test_two_processes_only_one_broadcasts(self):
        count_file = os.path.join(self.tmp.name, "sent.txt")
        repo = os.path.abspath(os.path.join(
            os.path.dirname(__file__), ".."))
        script = (
            "import sys\n"
            "sys.path.insert(0, %r)\n"
            "sys.path.insert(0, %r)\n"
            "from test_all import MockRpc, generic_cfg, TEST_KEY\n"
            "from fcfs_mint.bot import MintBot, MintError\n"
            "class Rpc(MockRpc):\n"
            "    def call(self, method, params=None):\n"
            "        if method == 'eth_sendRawTransaction':\n"
            "            with open(%r, 'a') as fh:\n"
            "                fh.write('sent\\n')\n"
            "        return super().call(method, params)\n"
            "cfg = generic_cfg(state_file=%r, "
            "receipt_timeout_seconds=0.3, "
            "pending_timeout_seconds=100, "
            "poll_interval_seconds=0.01)\n"
            "rpc = Rpc(receipts=[None] * 100)\n"
            "bot = MintBot(cfg, rpc, TEST_KEY, log=lambda *a: None)\n"
            "try:\n"
            "    print(bot.run()['status'])\n"
            "except MintError as err:\n"
            "    print('error', err.kind, err.idempotency_status)\n"
        ) % (repo, os.path.join(repo, "tests"), count_file,
             self.state_file)
        procs = [subprocess.Popen(
            [sys.executable, "-c", script],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True) for _ in range(2)]
        outputs = []
        for proc in procs:
            out, err = proc.communicate(timeout=60)
            self.assertEqual(proc.returncode, 0, err)
            outputs.append(out.strip())
        with open(count_file) as fh:
            sent = fh.read().strip().splitlines()
        self.assertEqual(len(sent), 1, outputs)
        self.assertEqual(
            sorted(outputs),
            ["error idempotency claimed", "error unknown unknown"])


class ParentFolderSafety(unittest.TestCase):
    """Folder parent lama tidak boleh di-chmod diam-diam."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def mode(self, path):
        return stat.S_IMODE(os.stat(path).st_mode)

    def test_existing_loose_parent_rejected_unchanged(self):
        for loose in (0o755, 0o750, 0o777):
            parent = os.path.join(self.tmp.name, "lama-%o" % loose)
            os.mkdir(parent)
            os.chmod(parent, loose)
            state = os.path.join(parent, "state.json")
            with self.assertRaises(IdempotencyError):
                IdempotencyStore(state).get("kunci")
            # Izin folder lama persis seperti semula, tidak ada
            # state/lock yang dibuat di dalamnya.
            self.assertEqual(self.mode(parent), loose)
            self.assertEqual(os.listdir(parent), [])

    def test_existing_private_parent_used_unchanged(self):
        parent = os.path.join(self.tmp.name, "khusus")
        os.mkdir(parent)
        os.chmod(parent, 0o700)
        state = os.path.join(parent, "state.json")
        self.assertIsNone(IdempotencyStore(state).get("kunci"))
        self.assertEqual(self.mode(parent), 0o700)

    def test_missing_dedicated_parent_created_700_ancestor_kept(self):
        ancestor = os.path.join(self.tmp.name, "umum")
        os.mkdir(ancestor)
        os.chmod(ancestor, 0o755)
        parent = os.path.join(ancestor, "khusus", "state-dir")
        state = os.path.join(parent, "state.json")
        old_umask = os.umask(0o027)
        try:
            self.assertIsNone(IdempotencyStore(state).get("kunci"))
        finally:
            os.umask(old_umask)
        self.assertEqual(self.mode(ancestor), 0o755)
        self.assertEqual(
            self.mode(os.path.join(ancestor, "khusus")), 0o700)
        self.assertEqual(self.mode(parent), 0o700)

    def test_symlink_parent_rejected_target_unchanged(self):
        target = os.path.join(self.tmp.name, "target")
        os.mkdir(target)
        os.chmod(target, 0o700)
        parent = os.path.join(self.tmp.name, "tautan")
        os.symlink(target, parent)
        state = os.path.join(parent, "state.json")
        with self.assertRaises(IdempotencyError):
            IdempotencyStore(state).get("kunci")
        self.assertEqual(self.mode(target), 0o700)
        self.assertEqual(os.listdir(target), [])

    def test_foreign_owner_parent_rejected_unchanged(self):
        if not hasattr(os, "getuid"):
            self.skipTest("butuh POSIX getuid")
        parent = os.path.join(self.tmp.name, "milik-orang")
        os.mkdir(parent)
        os.chmod(parent, 0o700)
        state = os.path.join(parent, "state.json")
        with mock.patch.object(
                os, "getuid",
                return_value=os.stat(parent).st_uid + 1):
            with self.assertRaises(IdempotencyError):
                IdempotencyStore(state).get("kunci")
        self.assertEqual(self.mode(parent), 0o700)
        self.assertEqual(os.listdir(parent), [])


if __name__ == "__main__":
    unittest.main()
