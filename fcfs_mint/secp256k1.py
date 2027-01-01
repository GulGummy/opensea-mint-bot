"""secp256k1 ECDSA: native libsecp256k1 (coincurve) secara bawaan.

Jalur utama memakai coincurve (binding CFFI terawat ke
libsecp256k1 Bitcoin Core, constant-time) yang dipin di
requirements.txt: sign RFC 6979 low-s + recovery id, public key,
dan verifikasi. Bot TIDAK lagi zero-dependency: install dulu
`pip install -r requirements.txt` (satu paket, wheel tersedia
untuk platform umum).

Implementasi Python murni lama dipertahankan hanya sebagai
fallback eksplisit: tanpa coincurve, sign/address MENOLAK jalan
kecuali operator menyalakan FCFS_ALLOW_VARIABLE_TIME_ECDSA=1,
yang mencetak peringatan keras sekali. Fallback itu TIDAK
constant-time (scalar multiplication bercabang mengikuti bit
scalar, big-int Python variable-time) -- hanya untuk wallet
burner saldo kecil di mesin tepercaya penuh, jangan wallet utama
atau nilai tinggi. Untuk nilai lebih besar pakai signer
WalletConnect (ethers/native) atau install coincurve.
"""
import hashlib
import hmac as hmac_mod
import os
import sys

try:
    import coincurve as _coincurve
except Exception:  # ImportError atau wheel rusak: fail closed di bawah
    _coincurve = None

from .keccak import keccak256

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1) * pow(2 * y1, P - 2, P) % P
    else:
        lam = (y2 - y1) * pow((x2 - x1) % P, P - 2, P) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def _mul(k, point=G):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        k >>= 1
    return result


def parse_private_key(raw) -> int:
    if isinstance(raw, int):
        key = raw
    else:
        s = str(raw).strip()
        if s.startswith(("0x", "0X")):
            s = s[2:]
        key = int(s, 16)
    if not (1 <= key < N):
        raise ValueError("private key di luar rentang valid")
    return key


def _pure_private_to_address(key: int) -> str:
    x, y = _mul(_check_key(key))
    digest = keccak256(x.to_bytes(32, "big") + y.to_bytes(32, "big"))
    return "0x" + digest[-20:].hex()


def _check_key(key) -> int:
    if isinstance(key, bool) or not isinstance(key, int) \
            or not (1 <= key < N):
        raise ValueError("private key di luar rentang valid")
    return key


def _check_hash(msg_hash) -> bytes:
    if not isinstance(msg_hash, (bytes, bytearray)) \
            or len(msg_hash) != 32:
        raise ValueError("msg_hash wajib tepat 32 byte")
    return bytes(msg_hash)


def _pure_public_key(key: int):
    """Titik public key (x, y) untuk private key valid."""
    return _mul(_check_key(key))


def _pure_verify_hash(point, msg_hash: bytes, r: int, s: int) -> bool:
    """Verifikasi ECDSA secp256k1. Signature high-s ditolak (EIP-2)."""
    msg_hash = _check_hash(msg_hash)
    if not isinstance(r, int) or isinstance(r, bool) \
            or not isinstance(s, int) or isinstance(s, bool):
        return False
    if not (1 <= r < N and 1 <= s <= N // 2):
        return False
    try:
        x, y = point
    except (TypeError, ValueError):
        return False
    if not (isinstance(x, int) and isinstance(y, int)
            and 0 <= x < P and 0 <= y < P
            and (y * y - x * x * x - 7) % P == 0):
        return False
    z = int.from_bytes(msg_hash, "big") % N
    w = pow(s, N - 2, N)
    pt = _add(_mul(z * w % N), _mul(r * w % N, (x, y)))
    return pt is not None and pt[0] % N == r


def _rfc6979_candidates(key: int, msg_hash: bytes):
    """Generator kandidat k RFC 6979 (urutan deterministik)."""
    bx = key.to_bytes(32, "big")
    bh = (int.from_bytes(msg_hash, "big") % N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac_mod.new(k, v + b"\x00" + bx + bh, hashlib.sha256).digest()
    v = hmac_mod.new(k, v, hashlib.sha256).digest()
    k = hmac_mod.new(k, v + b"\x01" + bx + bh, hashlib.sha256).digest()
    v = hmac_mod.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac_mod.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < N:
            yield candidate
        k = hmac_mod.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac_mod.new(k, v, hashlib.sha256).digest()


def _rfc6979_k(key: int, msg_hash: bytes) -> int:
    bx = key.to_bytes(32, "big")
    bh = (int.from_bytes(msg_hash, "big") % N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac_mod.new(k, v + b"\x00" + bx + bh, hashlib.sha256).digest()
    v = hmac_mod.new(k, v, hashlib.sha256).digest()
    k = hmac_mod.new(k, v + b"\x01" + bx + bh, hashlib.sha256).digest()
    v = hmac_mod.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac_mod.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < N:
            return candidate
        k = hmac_mod.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac_mod.new(k, v, hashlib.sha256).digest()


def _pure_sign_hash(key: int, msg_hash: bytes):
    """Return (r, s, recovery_id) dengan s rendah (EIP-2).

    Deterministik RFC 6979: key+hash sama selalu signature sama.
    Kandidat k berikutnya dipakai bila r/s nol (tidak pernah
    mengembalikan signature tidak valid).
    """
    key = _check_key(key)
    msg_hash = _check_hash(msg_hash)
    z = int.from_bytes(msg_hash, "big")
    for k in _rfc6979_candidates(key, msg_hash):
        x, y = _mul(k)
        r = x % N
        if r == 0:
            continue
        rec = (y & 1) | (2 if x >= N else 0)
        s = (pow(k, N - 2, N) * (z + r * key)) % N
        if s == 0:
            continue
        if s > N // 2:
            s = N - s
            rec ^= 1
        return r, s, rec


# --- Jalur publik: native dulu, fallback hanya opt-in eksplisit ---
_warned_fallback = False


def native_available() -> bool:
    return _coincurve is not None


def _require_native_or_opt_in():
    """True bila native tersedia. Tanpa native: hanya jalan bila
    operator eksplisit menerima risiko variable-time lewat env,
    dengan peringatan keras; selain itu tolak (fail closed)."""
    global _warned_fallback
    if _coincurve is not None:
        return True
    if os.environ.get("FCFS_ALLOW_VARIABLE_TIME_ECDSA") != "1":
        raise RuntimeError(
            "coincurve (libsecp256k1 native) tidak terpasang; "
            "install: pip install -r requirements.txt. Fallback "
            "Python murni tidak constant-time dan hanya boleh "
            "dengan FCFS_ALLOW_VARIABLE_TIME_ECDSA=1 untuk burner "
            "saldo kecil.")
    if not _warned_fallback:
        _warned_fallback = True
        print("PERINGATAN KERAS: ECDSA Python murni variable-time "
              "dipakai (FCFS_ALLOW_VARIABLE_TIME_ECDSA=1). Hanya "
              "burner saldo kecil, mesin tepercaya; jangan wallet "
              "utama/nilai tinggi.", file=sys.stderr)
    return False


def _native_private_key(key: int):
    return _coincurve.PrivateKey(_check_key(key).to_bytes(32, "big"))


def public_key(key: int):
    """Titik public key (x, y) untuk private key valid."""
    if _require_native_or_opt_in():
        raw = _native_private_key(key).public_key.format(
            compressed=False)
        return (int.from_bytes(raw[1:33], "big"),
                int.from_bytes(raw[33:65], "big"))
    return _pure_public_key(key)


def private_to_address(key: int) -> str:
    x, y = public_key(key)
    digest = keccak256(x.to_bytes(32, "big") + y.to_bytes(32, "big"))
    return "0x" + digest[-20:].hex()


def _der_int(v: int) -> bytes:
    raw = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def verify_hash(point, msg_hash: bytes, r: int, s: int) -> bool:
    """Verifikasi ECDSA secp256k1. Signature high-s ditolak (EIP-2)."""
    msg_hash = _check_hash(msg_hash)
    if not isinstance(r, int) or isinstance(r, bool) \
            or not isinstance(s, int) or isinstance(s, bool):
        return False
    if not (1 <= r < N and 1 <= s <= N // 2):
        return False
    try:
        x, y = point
    except (TypeError, ValueError):
        return False
    if not (isinstance(x, int) and isinstance(y, int)
            and 0 <= x < P and 0 <= y < P
            and (y * y - x * x * x - 7) % P == 0):
        return False
    if _require_native_or_opt_in():
        der_body = _der_int(r) + _der_int(s)
        der = b"\x30" + bytes([len(der_body)]) + der_body
        pub = b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")
        try:
            return bool(_coincurve.verify_signature(
                der, msg_hash, pub, hasher=None))
        except Exception:
            return False
    return _pure_verify_hash(point, msg_hash, r, s)


def sign_hash(key: int, msg_hash: bytes):
    """Return (r, s, recovery_id) low-s, deterministik RFC 6979.

    Native libsecp256k1 bila coincurve terpasang; fallback Python
    murni hanya dengan opt-in eksplisit (lihat header modul).
    """
    key = _check_key(key)
    msg_hash = _check_hash(msg_hash)
    if _require_native_or_opt_in():
        sig = _native_private_key(key).sign_recoverable(
            msg_hash, hasher=None)
        if len(sig) != 65:
            raise RuntimeError("signature native tidak valid")
        r = int.from_bytes(sig[:32], "big")
        s = int.from_bytes(sig[32:64], "big")
        rec = sig[64]
        if not (1 <= r < N and 1 <= s <= N // 2 and rec in (0, 1, 2, 3)):
            raise RuntimeError("signature native di luar rentang")
        return r, s, rec
    return _pure_sign_hash(key, msg_hash)
