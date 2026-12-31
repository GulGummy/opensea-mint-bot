"""Baca private key dari env atau file lokal berizin ketat.

Key tidak pernah dicetak, tidak masuk log, tidak masuk config JSON.
Pakai wallet burner saldo kecil khusus mint.

File rahasia (private key / API key) wajib: bukan symlink, file
reguler, pemilik = user saat ini, izin persis 600 (posix).
"""
import os
import stat

from .secp256k1 import parse_private_key

ENV_NAME = "FCFS_PRIVATE_KEY"


def check_secret_file(path: str, label: str = "key") -> str:
    """Validasi file rahasia; return path ter-expand (~ di-expand)."""
    expanded = os.path.expanduser(path)
    st = os.lstat(expanded)  # lstat: symlink terlihat, tidak diikuti
    if stat.S_ISLNK(st.st_mode):
        raise PermissionError(
            "file %s %s adalah symlink; ditolak, pakai file aslinya "
            "(izin 600)" % (label, expanded))
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError(
            "file %s %s bukan file reguler; ditolak" % (label, expanded))
    if os.name == "posix":
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise PermissionError(
                "file %s %s bukan milik user saat ini; ditolak"
                % (label, expanded))
        mode = stat.S_IMODE(st.st_mode)
        if mode != 0o600:
            raise PermissionError(
                "file %s %s izinnya %o, wajib persis 600; jalankan: "
                "chmod 600 %s" % (label, expanded, mode, expanded))
    return expanded


def read_secret_file(path: str, label: str = "key") -> str:
    """Baca file rahasia setelah cek; O_NOFOLLOW anti tukar-symlink."""
    expanded = check_secret_file(path, label)
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(expanded, flags)
    try:
        st = os.fstat(fd)
        if os.name == "posix" and (
                stat.S_IMODE(st.st_mode) != 0o600
                or (hasattr(os, "getuid") and st.st_uid != os.getuid())):
            raise PermissionError(
                "file %s %s berubah saat dibuka; ditolak"
                % (label, expanded))
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = None
            return fh.read()
    finally:
        if fd is not None:
            os.close(fd)


def load_private_key(key_file: str = "") -> int:
    if key_file:
        return parse_private_key(read_secret_file(key_file, "key"))
    raw = os.environ.get(ENV_NAME, "")
    if raw:
        return parse_private_key(raw)
    raise ValueError(
        "private key tidak ditemukan: set env %s atau pakai --key-file "
        "(file izin 600 berisi key wallet burner)" % ENV_NAME)


def reject_duplicate_keys(private_keys, context: str = "multi-wallet"):
    """Key sama dari file berbeda ditolak (wallet sama mint dua kali /
    nonce tabrakan). Pesan tidak memuat key."""
    seen = set()
    for key in private_keys:
        if key in seen:
            raise ValueError(
                "%s: private key yang sama muncul lebih dari sekali "
                "(file berbeda, isi sama); ditolak" % context)
        seen.add(key)
    return private_keys
