"""Baca private key dari env atau file lokal berizin ketat.

Key tidak pernah dicetak, tidak masuk log, tidak masuk config JSON.
Pakai wallet burner saldo kecil khusus mint.
"""
import os
import stat

from .secp256k1 import parse_private_key

ENV_NAME = "FCFS_PRIVATE_KEY"


def load_private_key(key_file: str = "") -> int:
    if key_file:
        st = os.stat(key_file)
        mode = stat.S_IMODE(st.st_mode)
        if os.name == "posix" and mode & 0o077:
            raise PermissionError(
                "file key %s izinnya %o, terlalu terbuka; jalankan: "
                "chmod 600 %s" % (key_file, mode, key_file))
        with open(key_file, "r", encoding="utf-8") as fh:
            return parse_private_key(fh.read())
    raw = os.environ.get(ENV_NAME, "")
    if raw:
        return parse_private_key(raw)
    raise ValueError(
        "private key tidak ditemukan: set env %s atau pakai --key-file "
        "(file izin 600 berisi key wallet burner)" % ENV_NAME)
