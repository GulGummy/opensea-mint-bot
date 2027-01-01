"""Regresi serangan symlink RadarState v1.7.7 -> 1.7.9.

State/lock/temp/parent symlink yang ditanam duluan tidak boleh
diikuti atau menimpa file target; pola file sama dengan state
idempotency (semua komponen path parent divalidasi lstat +
dir_fd O_NOFOLLOW per level + fstat inode/owner/mode, symlink
tengah/ancestor/akhir ditolak, parent khusus 700 tanpa chmod
folder lama, lock/state O_NOFOLLOW + fstat, baca fd
terverifikasi, temp unik O_EXCL|O_NOFOLLOW + fsync + replace).
"""
import json
import os
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fcfs_mint import secure_state
from fcfs_mint.idempotency import (IdempotencyError,
                                   IdempotencyStore, execution_key)
from fcfs_mint.radar import RadarError, RadarState


def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


class RadarStateSymlink(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.parent = os.path.join(self.tmp.name, "khusus")
        os.mkdir(self.parent)
        os.chmod(self.parent, 0o700)
        self.state_file = os.path.join(self.parent, "state.json")
        self.victim = os.path.join(self.tmp.name, "korban.txt")
        with open(self.victim, "w", encoding="utf-8") as fh:
            fh.write("jangan ditimpa\n")

    def victim_text(self):
        with open(self.victim, encoding="utf-8") as fh:
            return fh.read()

    def test_state_symlink_load_and_save_rejected_target_kept(self):
        os.symlink(self.victim, self.state_file)
        state = RadarState(self.state_file)
        with self.assertRaises(RadarError):
            state.load()
        with self.assertRaises(RadarError):
            state.save()
        self.assertTrue(os.path.islink(self.state_file))
        self.assertEqual(self.victim_text(), "jangan ditimpa\n")

    def test_lock_symlink_rejected_target_kept(self):
        os.symlink(self.victim, self.state_file + ".lock")
        with self.assertRaises(RadarError):
            RadarState(self.state_file).acquire_lock()
        self.assertTrue(os.path.islink(self.state_file + ".lock"))
        self.assertEqual(self.victim_text(), "jangan ditimpa\n")
        self.assertFalse(os.path.exists(self.state_file))

    def test_parent_symlink_rejected_target_unchanged(self):
        target = os.path.join(self.tmp.name, "target")
        os.mkdir(target)
        os.chmod(target, 0o700)
        parent = os.path.join(self.tmp.name, "tautan")
        os.symlink(target, parent)
        state = RadarState(os.path.join(parent, "state.json"))
        for action in (state.acquire_lock, state.load, state.save):
            with self.assertRaises(RadarError):
                action()
        self.assertEqual(mode(target), 0o700)
        self.assertEqual(os.listdir(target), [])

    def test_middle_symlink_component_rejected_target_kept(self):
        # Symlink di komponen tengah: parent akhir di target
        # memang folder asli 700, tapi jalur ke sana melewati
        # symlink ancestor -> wajib ditolak semua aksi.
        target = os.path.join(self.tmp.name, "target")
        khusus = os.path.join(target, "khusus")
        os.makedirs(khusus)
        os.chmod(target, 0o755)
        os.chmod(khusus, 0o700)
        link = os.path.join(self.tmp.name, "tautan-tengah")
        os.symlink(target, link)
        state = RadarState(
            os.path.join(link, "khusus", "state.json"))
        for action in (state.acquire_lock, state.load, state.save):
            with self.assertRaises(RadarError):
                action()
        self.assertTrue(os.path.islink(link))
        self.assertEqual(mode(target), 0o755)
        self.assertEqual(mode(khusus), 0o700)
        self.assertEqual(os.listdir(khusus), [])
        self.assertEqual(self.victim_text(), "jangan ditimpa\n")

    def test_ancestor_symlink_missing_parent_not_created(self):
        # Parent belum ada di balik symlink ancestor: folder
        # khusus tidak boleh dibuat di dalam target symlink.
        target = os.path.join(self.tmp.name, "target-ancestor")
        os.mkdir(target)
        os.chmod(target, 0o755)
        umum = os.path.join(self.tmp.name, "umum")
        os.mkdir(umum)
        os.chmod(umum, 0o755)
        link = os.path.join(umum, "tautan")
        os.symlink(target, link)
        state = RadarState(
            os.path.join(link, "khusus", "state.json"))
        for action in (state.acquire_lock, state.load, state.save):
            with self.assertRaises(RadarError):
                action()
        self.assertTrue(os.path.islink(link))
        self.assertEqual(os.listdir(target), [])
        self.assertEqual(mode(target), 0o755)

    def test_middle_symlink_idempotency_same_pattern(self):
        target = os.path.join(self.tmp.name, "target-idem")
        khusus = os.path.join(target, "khusus")
        os.makedirs(khusus)
        os.chmod(target, 0o755)
        os.chmod(khusus, 0o700)
        link = os.path.join(self.tmp.name, "tautan-idem")
        os.symlink(target, link)
        store = IdempotencyStore(
            os.path.join(link, "khusus", "fcfs.json"))
        with self.assertRaises(IdempotencyError):
            store.get("kunci")
        self.assertEqual(os.listdir(khusus), [])

    def test_dotdot_component_rejected(self):
        # Komponen '..' tidak boleh melompati validasi per level.
        state_path = os.path.join(
            self.tmp.name, "umum", "..", "khusus", "state.json")
        with self.assertRaises(RadarError):
            with secure_state.parent_dir_fd(
                    state_path, "state radar", RadarError):
                pass

    def test_existing_loose_parent_rejected_without_chmod(self):
        for loose in (0o755, 0o750, 0o777):
            parent = os.path.join(self.tmp.name, "lama-%o" % loose)
            os.mkdir(parent)
            os.chmod(parent, loose)
            state = RadarState(os.path.join(parent, "state.json"))
            for action in (state.acquire_lock, state.load,
                           state.save):
                with self.assertRaises(RadarError):
                    action()
            self.assertEqual(mode(parent), loose)
            self.assertEqual(os.listdir(parent), [])

    def test_missing_parent_created_700_ancestor_kept(self):
        ancestor = os.path.join(self.tmp.name, "umum")
        os.mkdir(ancestor)
        os.chmod(ancestor, 0o755)
        parent = os.path.join(ancestor, "khusus", "state-dir")
        state = RadarState(os.path.join(parent, "state.json"))
        old_umask = os.umask(0o027)
        try:
            state.acquire_lock()
            try:
                state.save()
            finally:
                state.release_lock()
        finally:
            os.umask(old_umask)
        self.assertEqual(mode(ancestor), 0o755)
        self.assertEqual(mode(os.path.join(ancestor, "khusus")),
                         0o700)
        self.assertEqual(mode(parent), 0o700)
        self.assertEqual(mode(state.path), 0o600)
        self.assertEqual(mode(state.lock_path), 0o600)

    def test_planted_temp_symlink_not_followed_retry_unique(self):
        planted = os.path.join(
            self.parent,
            ".state.json.tmp.%d.ditanam" % os.getpid())
        os.symlink(self.victim, planted)
        state = RadarState(self.state_file)
        state.data["snapshots"]["contoh"] = {"supply": 1}
        with mock.patch.object(
                secure_state, "_temp_token",
                side_effect=["ditanam", "unik-aman"]):
            state.save()
        self.assertTrue(os.path.islink(planted))
        self.assertEqual(self.victim_text(), "jangan ditimpa\n")
        self.assertEqual(mode(self.state_file), 0o600)
        loaded = RadarState(self.state_file).load()
        self.assertEqual(loaded["snapshots"]["contoh"]["supply"], 1)
        # Temp yang dipakai sudah ter-replace, tidak tertinggal.
        self.assertEqual(
            sorted(os.listdir(self.parent)),
            sorted([os.path.basename(planted), "state.json"]))

    def test_all_temp_names_planted_fail_closed_target_kept(self):
        planted = os.path.join(
            self.parent,
            ".state.json.tmp.%d.ditanam" % os.getpid())
        os.symlink(self.victim, planted)
        with mock.patch.object(secure_state, "_temp_token",
                               return_value="ditanam"):
            with self.assertRaises(RadarError):
                RadarState(self.state_file).save()
        self.assertTrue(os.path.islink(planted))
        self.assertEqual(self.victim_text(), "jangan ditimpa\n")
        self.assertFalse(os.path.exists(self.state_file))

    def test_roundtrip_and_second_lock_rejected(self):
        state = RadarState(self.state_file)
        state.acquire_lock()
        try:
            with self.assertRaises(RadarError):
                RadarState(self.state_file).acquire_lock()
            state.data["daily"]["2027-01-01"] = {"spent_usd": "1"}
            state.save()
        finally:
            state.release_lock()
        loaded = RadarState(self.state_file).load()
        self.assertEqual(loaded["daily"]["2027-01-01"]["spent_usd"],
                         "1")
        with open(self.state_file, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["version"], 1)

    def test_idempotency_temp_symlink_same_pattern(self):
        # Helper bersama: temp idempotency yang ditanam juga tidak
        # diikuti, klaim tetap tersimpan lewat temp unik berikutnya.
        planted = os.path.join(
            self.parent,
            ".fcfs.json.tmp.%d.ditanam" % os.getpid())
        os.symlink(self.victim, planted)
        store = IdempotencyStore(
            os.path.join(self.parent, "fcfs.json"))
        key, fingerprint, payload = execution_key(
            1, "0x" + "11" * 20, "0x" + "22" * 20, b"\x01", 1)
        with mock.patch.object(
                secure_state, "_temp_token",
                side_effect=["ditanam", "unik-aman"]):
            record, claimed = store.claim(
                key, fingerprint, payload, 0)
        self.assertTrue(claimed)
        self.assertEqual(record["status"], "claimed")
        self.assertTrue(os.path.islink(planted))
        self.assertEqual(self.victim_text(), "jangan ditimpa\n")


if __name__ == "__main__":
    unittest.main()
