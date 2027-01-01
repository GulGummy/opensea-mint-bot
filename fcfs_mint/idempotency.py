"""Idempotency persisten FCFS utama: anti mint kedua sesudah unknown.

Satu eksekusi mint (chain + wallet + intent calldata, atau
execution_id eksplisit operator) diklaim di state JSON lokal SEBELUM
broadcast. Hash + nonce tx yang ditandatangani disimpan sebelum
``eth_sendRawTransaction`` dipanggil, jadi proses yang mati/timeout
sesudah broadcast meninggalkan bukti yang bisa dicek eksekusi
berikutnya: status claimed/broadcast/unknown/success tidak boleh
mint lagi sampai tx lama terbukti revert, terbukti tidak pernah
dibroadcast, atau nonce-nya terbukti belum terpakai dan eksekusi
baru memakai nonce yang sama (replacement, bukan mint kedua).

Lock ada dua lapis:
- lock file state (flock) hanya selama baca/tulis state, supaya
  multi-wallet paralel tidak ikut terserialisasi;
- lock file per eksekusi (flock non-blocking) dipegang selama satu
  eksekusi berjalan, supaya dua proses dengan intent sama tidak
  bisa jalan bersamaan. Lock ini lepas otomatis bila proses mati.

State wajib file lokal di mesin yang sama (flock tidak mengikat
mesin lain), izin 600, parent khusus 700, symlink ditolak, tulis
atomik + fsync. Folder parent yang sudah ada tidak pernah
di-chmod: bila owner/izinnya bukan 700 milik user saat ini,
berhenti fail closed; folder khusus hanya dibuat 700 bila belum
ada. State rusak = fail closed, tidak menebak riwayat mint.
Tidak ada private key/raw tx di state; hanya hash, nonce, status,
dan fingerprint intent.
"""
import contextlib
import fcntl
import hashlib
import json
import os
import threading
import time

from .secure_state import (open_lock_file, parent_dir_fd,
                           read_state_text, write_state_text)

DEFAULT_STATE_FILE = "~/.fcfs-mint-bot/fcfs-state.json"

# Status yang tidak boleh mint lagi tanpa cek tx lama dulu.
BLOCKING_STATUSES = ("claimed", "broadcast", "unknown", "success")
# Status terminal yang boleh diklaim ulang sesudah tx lama dicek.
RECLAIMABLE_STATUSES = ("failed", "reverted", "released")

_THREAD_LOCKS = {}
_THREAD_LOCKS_GUARD = threading.Lock()


class IdempotencyError(ValueError):
    """State idempotency tidak aman dipakai; berhenti fail closed."""


def _thread_lock(path):
    with _THREAD_LOCKS_GUARD:
        return _THREAD_LOCKS.setdefault(path, threading.Lock())


def intent_fingerprint(chain_id, sender, to, data: bytes, quantity):
    """Fingerprint intent mint tanpa value (harga bisa berubah saat
    retry sesudah revert; calldata+quantity adalah intent-nya)."""
    payload = {
        "chain_id": int(chain_id),
        "sender": str(sender).lower(),
        "to": str(to).lower(),
        "data_hash": "0x" + hashlib.sha256(bytes(data)).hexdigest(),
        "quantity": int(quantity),
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True).encode()).hexdigest(), payload


def execution_key(chain_id, sender, to, data: bytes, quantity,
                  execution_id=""):
    """Kunci eksekusi + fingerprint intent.

    Dengan execution_id eksplisit, kunci = chain+wallet+execution_id
    (retry wajib memakai ID sama; ID sama untuk intent beda ditolak
    lewat fingerprint). Tanpa ID, kunci diturunkan dari intent
    calldata itu sendiri, jadi run ulang target/quantity sama
    tertahan, sedangkan mint kedua yang disengaja wajib memakai
    execution_id baru yang eksplisit.
    """
    fingerprint, payload = intent_fingerprint(
        chain_id, sender, to, data, quantity)
    if execution_id:
        key_payload = {"chain_id": int(chain_id),
                       "sender": str(sender).lower(),
                       "execution_id": str(execution_id)}
    else:
        key_payload = {"intent": fingerprint}
    key = hashlib.sha256(
        json.dumps(key_payload, sort_keys=True).encode()).hexdigest()
    return key, fingerprint, payload


class IdempotencyStore:
    """State JSON atomik izin 600 + flock lintas proses."""

    def __init__(self, path=None):
        self.path = os.path.abspath(os.path.expanduser(
            path or DEFAULT_STATE_FILE))
        self.lock_path = self.path + ".lock"
        self._thread_lock = _thread_lock(self.path)

    # --- file aman ------------------------------------------------------
    # Pola bersama secure_state (sama dengan RadarState): parent
    # khusus 700 diverifikasi tanpa chmod folder lama, lock/state
    # O_NOFOLLOW + fstat lewat descriptor parent, baca dari fd
    # terverifikasi, temp unik O_EXCL|O_NOFOLLOW + fsync + replace.
    LABEL = "state idempotency"

    def _ensure_parent(self):
        with parent_dir_fd(self.path, self.LABEL,
                           IdempotencyError) as (_fd, parent):
            return parent

    def _open_lock_file(self, lock_path):
        return open_lock_file(lock_path, self.LABEL,
                              IdempotencyError)

    @contextlib.contextmanager
    def _locked(self):
        """Lock state lintas proses selama baca/tulis saja."""
        with self._thread_lock:
            fd = self._open_lock_file(self.lock_path)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)

    @contextlib.contextmanager
    def execution_lock(self, key):
        """Lock satu eksekusi selama run berjalan (non-blocking).

        Return True bila lock didapat; False bila proses/thread lain
        sedang menjalankan eksekusi yang sama persis. Wallet/intent
        lain memakai file lock berbeda, jadi multi-wallet paralel
        tidak terserialisasi.
        """
        lock_path = "%s.%s.lock" % (self.path, key)
        # Thread lock per eksekusi: flock antar-thread dalam proses
        # yang sama berperilaku beda antar platform, jadi kunci
        # thread dulu baru flock lintas proses.
        thread_lock = _thread_lock(lock_path)
        if not thread_lock.acquire(blocking=False):
            yield False
            return
        fd = None
        try:
            fd = self._open_lock_file(lock_path)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                yield False
                return
            yield True
        finally:
            if fd is not None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                os.close(fd)
            thread_lock.release()

    def _load_locked(self):
        text = read_state_text(self.path, self.LABEL,
                               IdempotencyError)
        if text is None:
            return {"version": 1, "records": {}}
        try:
            raw = json.loads(text)
        except ValueError as err:
            raise IdempotencyError(
                "state idempotency %s rusak/tidak terbaca (%s); "
                "berhenti, tidak menebak riwayat mint"
                % (self.path, err)) from err
        if not isinstance(raw, dict) \
                or not isinstance(raw.get("records", {}), dict):
            raise IdempotencyError(
                "state idempotency %s bentuknya tidak valid; "
                "berhenti" % self.path)
        records = raw.get("records") or {}
        for rec_key, record in records.items():
            if not isinstance(record, dict) \
                    or record.get("key") != rec_key \
                    or not isinstance(record.get("status"), str):
                raise IdempotencyError(
                    "state idempotency %s record %s tidak valid; "
                    "berhenti" % (self.path, rec_key))
        return {"version": 1, "records": records}

    def _save_locked(self, data):
        write_state_text(
            self.path,
            json.dumps(data, indent=2, sort_keys=True) + "\n",
            self.LABEL, IdempotencyError)

    # --- record ---------------------------------------------------------
    def get(self, key):
        with self._locked():
            record = self._load_locked()["records"].get(key)
            return dict(record) if record else None

    def claim(self, key, fingerprint, payload, value_wei,
              execution_id="", now=None, reclaim=False):
        """Klaim eksekusi sebelum broadcast.

        Return (record, claimed_baru). Bila record lama ada dan
        reclaim=False, record lama dikembalikan apa adanya
        (claimed_baru=False) supaya pemanggil mengecek tx lama dulu
        sebelum klaim dilepas -- termasuk status reverted/failed.
        reclaim=True hanya boleh sesudah pemanggil
        membuktikan tx lama revert/tidak pernah dibroadcast/nonce
        belum terpakai; riwayat hash lama dipertahankan.
        """
        now = time.time() if now is None else now
        with self._locked():
            data = self._load_locked()
            existing = data["records"].get(key)
            if existing is not None:
                if existing.get("fingerprint") != fingerprint:
                    raise IdempotencyError(
                        "execution_id/state yang sama sudah dipakai "
                        "intent mint berbeda (fingerprint tidak "
                        "cocok); ditolak, pakai execution_id baru "
                        "untuk mint lain")
                if not reclaim:
                    return dict(existing), False
            attempts = int((existing or {}).get("attempts") or 0) + 1
            previous_hashes = list(
                (existing or {}).get("previous_hashes") or [])
            for old_hash in (existing or {}).get("hashes") or []:
                if old_hash not in previous_hashes:
                    previous_hashes.append(old_hash)
            record = {
                "key": key,
                "fingerprint": fingerprint,
                "execution_id": str(execution_id or ""),
                "chain_id": payload["chain_id"],
                "sender": payload["sender"],
                "to": payload["to"],
                "data_hash": payload["data_hash"],
                "quantity": payload["quantity"],
                "value_wei": int(value_wei),
                "status": "claimed",
                "phase": "claimed",
                "attempts": attempts,
                "nonce": None,
                "tx_hash": None,
                "hashes": [],
                "previous_hashes": previous_hashes,
                "replacements": [],
                "broadcast_attempted": False,
                "claimed_at": now,
                "updated_at": now,
                "last_error": "",
            }
            data["records"][key] = record
            self._save_locked(data)
            return dict(record), True

    def update(self, key, now=None, **fields):
        """Update record di bawah lock state; return record baru."""
        now = time.time() if now is None else now
        with self._locked():
            data = self._load_locked()
            record = data["records"].get(key)
            if record is None:
                raise IdempotencyError(
                    "record idempotency %s hilang saat update; "
                    "berhenti" % key)
            record.update(fields)
            record["updated_at"] = now
            self._save_locked(data)
            return dict(record)

    def mark_signed(self, key, nonce, tx_hash, replacement_of=None,
                    now=None):
        """Simpan nonce+hash SEBELUM broadcast/replacement dikirim.

        Replacement speed-up memakai nonce yang sama persis; hash
        barunya dicatat sebagai replacement dari hash sebelumnya,
        bukan eksekusi/mint baru.
        """
        now = time.time() if now is None else now
        with self._locked():
            data = self._load_locked()
            record = data["records"].get(key)
            if record is None:
                raise IdempotencyError(
                    "record idempotency %s hilang sebelum broadcast; "
                    "berhenti" % key)
            if record.get("nonce") is not None \
                    and int(record["nonce"]) != int(nonce) \
                    and replacement_of:
                raise IdempotencyError(
                    "replacement nonce %s tidak sama nonce klaim %s; "
                    "ditolak" % (nonce, record.get("nonce")))
            hashes = list(record.get("hashes") or [])
            if tx_hash not in hashes:
                hashes.append(tx_hash)
            replacements = list(record.get("replacements") or [])
            if replacement_of and replacement_of != tx_hash:
                entry = {"nonce": int(nonce), "from_hash": replacement_of,
                         "to_hash": tx_hash, "signed_at": now}
                if entry not in replacements:
                    replacements.append(entry)
            record.update(
                status="claimed", phase="signed", nonce=int(nonce),
                tx_hash=tx_hash, hashes=hashes,
                replacements=replacements, updated_at=now)
            self._save_locked(data)
            return dict(record)
