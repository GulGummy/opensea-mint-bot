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
import stat
import threading
import time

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
    def _verify_existing_parent(self, parent):
        """Folder parent lama: verifikasi saja, JANGAN di-chmod.

        Parent state adalah folder khusus (mis. ~/.fcfs-mint-bot),
        bukan folder umum seperti home. Bila folder yang sudah ada
        bukan direktori asli milik user saat ini dengan izin persis
        700, berhenti fail closed dan biarkan izinnya apa adanya --
        operator yang memindahkan state_file ke folder khusus,
        bukan bot yang mengubah izin folder lama diam-diam.
        """
        try:
            st = os.lstat(parent)
        except OSError as err:
            raise IdempotencyError(
                "folder parent state idempotency %s tidak bisa "
                "diverifikasi (%s); ditolak" % (parent, err)) from err
        if stat.S_ISLNK(st.st_mode):
            raise IdempotencyError(
                "folder parent state idempotency %s adalah symlink; "
                "ditolak, pakai folder khusus asli izin 700"
                % parent)
        if not stat.S_ISDIR(st.st_mode):
            raise IdempotencyError(
                "folder parent state idempotency %s bukan direktori; "
                "ditolak" % parent)
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise IdempotencyError(
                "folder parent state idempotency %s bukan milik "
                "user saat ini; ditolak tanpa mengubah izinnya"
                % parent)
        mode = stat.S_IMODE(st.st_mode)
        if mode != 0o700:
            raise IdempotencyError(
                "folder parent state idempotency %s izinnya %o, "
                "wajib persis 700; folder lama tidak di-chmod "
                "otomatis, pindahkan state_file ke folder khusus "
                "700" % (parent, mode))
        # Buka lewat descriptor O_NOFOLLOW dan verifikasi ulang
        # identitasnya, supaya folder yang tertukar di tengah cek
        # (race symlink) tidak lolos.
        flags = os.O_RDONLY
        if hasattr(os, "O_DIRECTORY"):
            flags |= os.O_DIRECTORY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(parent, flags)
        except OSError as err:
            raise IdempotencyError(
                "folder parent state idempotency %s tidak bisa "
                "dibuka aman (%s); ditolak" % (parent, err)) from err
        try:
            fst = os.fstat(fd)
        finally:
            os.close(fd)
        if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino) \
                or not stat.S_ISDIR(fst.st_mode) \
                or (hasattr(os, "getuid")
                    and fst.st_uid != os.getuid()) \
                or stat.S_IMODE(fst.st_mode) != 0o700:
            raise IdempotencyError(
                "folder parent state idempotency %s berubah saat "
                "diverifikasi; ditolak" % parent)
        return parent

    def _verify_existing_ancestor(self, ancestor):
        """Ancestor lama di atas folder khusus: tidak di-chmod.

        Hanya memastikan komponen yang sudah ada adalah direktori
        milik user saat ini/root dan tidak bisa ditulis semua user
        tanpa sticky bit, sebelum folder khusus dibuat di bawahnya.
        """
        try:
            st = os.stat(ancestor)
        except OSError as err:
            raise IdempotencyError(
                "folder induk state idempotency %s tidak bisa "
                "diverifikasi (%s); ditolak"
                % (ancestor, err)) from err
        if not stat.S_ISDIR(st.st_mode):
            raise IdempotencyError(
                "folder induk state idempotency %s bukan direktori; "
                "ditolak" % ancestor)
        if hasattr(os, "getuid") \
                and st.st_uid not in (os.getuid(), 0):
            raise IdempotencyError(
                "folder induk state idempotency %s milik user "
                "lain; ditolak tanpa mengubah izinnya" % ancestor)
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o002 and not mode & 0o1000:
            raise IdempotencyError(
                "folder induk state idempotency %s bisa ditulis "
                "semua user; ditolak, pakai folder khusus 700 di "
                "bawah folder yang aman" % ancestor)
        return ancestor

    def _create_dedicated_parent(self, parent):
        """Buat folder khusus yang belum ada, izin persis 700.

        Komponen lama di atasnya hanya diverifikasi, tidak pernah
        di-chmod. Hanya folder yang baru dibuat proses ini yang
        boleh di-fchmod ke 700 (melawan umask/setgid warisan).
        """
        missing = []
        cursor = parent
        while True:
            try:
                os.lstat(cursor)
                break
            except FileNotFoundError:
                missing.append(cursor)
                upper = os.path.dirname(cursor)
                if upper == cursor:
                    break
                cursor = upper
            except OSError as err:
                raise IdempotencyError(
                    "folder parent state idempotency %s tidak bisa "
                    "diperiksa (%s); ditolak"
                    % (parent, err)) from err
        self._verify_existing_ancestor(cursor)
        for path in reversed(missing):
            try:
                os.mkdir(path, 0o700)
            except FileExistsError:
                # Proses lain membuat duluan: itu folder existing,
                # verifikasi saja tanpa chmod.
                self._verify_existing_parent(path)
                continue
            except OSError as err:
                raise IdempotencyError(
                    "folder khusus state idempotency %s tidak bisa "
                    "dibuat (%s); ditolak" % (path, err)) from err
            flags = os.O_RDONLY
            if hasattr(os, "O_DIRECTORY"):
                flags |= os.O_DIRECTORY
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                fd = os.open(path, flags)
            except OSError as err:
                raise IdempotencyError(
                    "folder khusus state idempotency %s tidak bisa "
                    "dibuka aman (%s); ditolak"
                    % (path, err)) from err
            try:
                fst = os.fstat(fd)
                if not stat.S_ISDIR(fst.st_mode) \
                        or (hasattr(os, "getuid")
                            and fst.st_uid != os.getuid()):
                    raise IdempotencyError(
                        "folder khusus state idempotency %s bukan "
                        "direktori milik user saat ini; ditolak"
                        % path)
                # Folder ini baru dibuat proses ini: rapikan ke
                # persis 700 lewat descriptor, bukan chmod path.
                os.fchmod(fd, 0o700)
                fst = os.fstat(fd)
                if stat.S_IMODE(fst.st_mode) != 0o700:
                    raise IdempotencyError(
                        "folder khusus state idempotency %s izinnya "
                        "%o sesudah dibuat, wajib persis 700; "
                        "ditolak"
                        % (path, stat.S_IMODE(fst.st_mode)))
            finally:
                os.close(fd)
        return self._verify_existing_parent(parent)

    def _ensure_parent(self):
        parent = os.path.dirname(self.path)
        if not parent:
            return parent
        try:
            os.lstat(parent)
        except FileNotFoundError:
            return self._create_dedicated_parent(parent)
        except OSError as err:
            raise IdempotencyError(
                "folder parent state idempotency %s tidak bisa "
                "diperiksa (%s); ditolak" % (parent, err)) from err
        return self._verify_existing_parent(parent)

    def _open_lock_file(self, lock_path):
        self._ensure_parent()
        try:
            st = os.lstat(lock_path)
        except FileNotFoundError:
            st = None
        if st is not None and stat.S_ISLNK(st.st_mode):
            raise IdempotencyError(
                "file lock idempotency %s adalah symlink; ditolak"
                % lock_path)
        flags = os.O_CREAT | os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(lock_path, flags, 0o600)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise IdempotencyError(
                    "file lock idempotency %s bukan file reguler; "
                    "ditolak" % lock_path)
            if hasattr(os, "getuid") and fst.st_uid != os.getuid():
                raise IdempotencyError(
                    "file lock idempotency %s bukan milik user saat "
                    "ini; ditolak" % lock_path)
            if stat.S_IMODE(fst.st_mode) != 0o600:
                os.fchmod(fd, 0o600)
        except BaseException:
            os.close(fd)
            raise
        return fd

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
        try:
            st = os.lstat(self.path)
        except FileNotFoundError:
            return {"version": 1, "records": {}}
        if stat.S_ISLNK(st.st_mode):
            raise IdempotencyError(
                "state idempotency %s adalah symlink; ditolak, "
                "tidak menebak riwayat mint" % self.path)
        if not stat.S_ISREG(st.st_mode):
            raise IdempotencyError(
                "state idempotency %s bukan file reguler; ditolak"
                % self.path)
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise IdempotencyError(
                "state idempotency %s bukan milik user saat ini; "
                "ditolak" % self.path)
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(self.path, flags)
        try:
            fst = os.fstat(fd)
            if stat.S_IMODE(fst.st_mode) != 0o600:
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "r", encoding="utf-8") as fh:
                fd = None
                raw = json.load(fh)
        except IdempotencyError:
            raise
        except (ValueError, OSError) as err:
            raise IdempotencyError(
                "state idempotency %s rusak/tidak terbaca (%s); "
                "berhenti, tidak menebak riwayat mint"
                % (self.path, err)) from err
        finally:
            if fd is not None:
                os.close(fd)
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
        parent = self._ensure_parent()
        tmp = "%s.tmp.%d.%d" % (self.path, os.getpid(),
                                threading.get_ident())
        flags = os.O_CREAT | os.O_WRONLY | os.O_TRUNC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(tmp, flags, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fd = None
                json.dump(data, fh, indent=2, sort_keys=True)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
            os.chmod(self.path, 0o600)
            if parent:
                dir_fd = os.open(parent, os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
        finally:
            if fd is not None:
                os.close(fd)
            if os.path.exists(tmp):
                os.unlink(tmp)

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
