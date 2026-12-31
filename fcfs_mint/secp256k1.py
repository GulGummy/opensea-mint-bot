"""secp256k1 ECDSA murni: sign RFC 6979, low-s, recovery id, alamat."""
import hashlib
import hmac as hmac_mod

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


def private_to_address(key: int) -> str:
    x, y = _mul(key)
    digest = keccak256(x.to_bytes(32, "big") + y.to_bytes(32, "big"))
    return "0x" + digest[-20:].hex()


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


def sign_hash(key: int, msg_hash: bytes):
    """Return (r, s, recovery_id) dengan s rendah (EIP-2)."""
    z = int.from_bytes(msg_hash, "big")
    k = _rfc6979_k(key, msg_hash)
    x, y = _mul(k)
    r = x % N
    rec = (y & 1) | (2 if x >= N else 0)
    s = (pow(k, N - 2, N) * (z + r * key)) % N
    if s > N // 2:
        s = N - s
        rec ^= 1
    return r, s, rec
