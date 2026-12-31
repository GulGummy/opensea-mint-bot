"""ABI encoding minimal: uint/int, address, bool, bytesN, bytes, string, array 1D."""
import re

from .keccak import keccak256

_SIG_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\((.*)\)$")


def parse_signature(signature: str):
    m = _SIG_RE.match(signature.strip())
    if not m:
        raise ValueError("function signature tidak valid: %r" % signature)
    name, inner = m.group(1), m.group(2).strip()
    types = [] if not inner else [t.strip() for t in _split_types(inner)]
    return name, types


def _split_types(inner: str):
    parts, depth, cur = [], 0, ""
    for ch in inner:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur)
    return parts


def canonical_type(t: str) -> str:
    t = t.strip()
    if t == "uint":
        return "uint256"
    if t == "int":
        return "int256"
    if t.endswith("[]"):
        return canonical_type(t[:-2]) + "[]"
    return t


def canonical_signature(signature: str) -> str:
    name, types = parse_signature(signature)
    return "%s(%s)" % (name, ",".join(canonical_type(t) for t in types))


def selector(signature: str) -> bytes:
    return keccak256(canonical_signature(signature).encode())[:4]


def is_dynamic(t: str) -> bool:
    return t in ("bytes", "string") or t.endswith("[]")


def _word(value: int) -> bytes:
    return (value % (1 << 256)).to_bytes(32, "big")


def encode_value(t: str, value) -> bytes:
    t = canonical_type(t)
    if t.endswith("[]"):
        elem = t[:-2]
        items = list(value)
        if is_dynamic(elem):
            heads, tails, offset = [], [], 32 * len(items)
            for item in items:
                enc = encode_value(elem, item)
                heads.append(_word(offset))
                tails.append(enc)
                offset += len(enc)
            return _word(len(items)) + b"".join(heads) + b"".join(tails)
        return _word(len(items)) + b"".join(encode_value(elem, i) for i in items)
    if t.startswith("uint"):
        bits = int(t[4:])
        v = int(value)
        if not (0 <= v < (1 << bits)):
            raise ValueError("nilai %s di luar rentang" % t)
        return _word(v)
    if t.startswith("int"):
        bits = int(t[3:])
        v = int(value)
        if not (-(1 << (bits - 1)) <= v < (1 << (bits - 1))):
            raise ValueError("nilai %s di luar rentang" % t)
        return _word(v)
    if t == "address":
        s = str(value).strip().lower()
        if s.startswith("0x"):
            s = s[2:]
        if len(s) != 40:
            raise ValueError("address tidak valid")
        return b"\x00" * 12 + bytes.fromhex(s)
    if t == "bool":
        return _word(1 if value else 0)
    if t.startswith("bytes") and t != "bytes":
        size = int(t[5:])
        data = _to_bytes(value)
        if len(data) != size:
            raise ValueError("panjang %s harus %d byte" % (t, size))
        return data + b"\x00" * (32 - size)
    if t == "bytes":
        data = _to_bytes(value)
        pad = (-len(data)) % 32
        return _word(len(data)) + data + b"\x00" * pad
    if t == "string":
        data = str(value).encode()
        pad = (-len(data)) % 32
        return _word(len(data)) + data + b"\x00" * pad
    raise ValueError("tipe ABI tidak didukung: %s" % t)


def _to_bytes(value) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    s = str(value).strip()
    if s.startswith(("0x", "0X")):
        s = s[2:]
    if len(s) % 2:
        s = "0" + s
    return bytes.fromhex(s) if s else b""


def encode_call(signature: str, args) -> bytes:
    _, types = parse_signature(signature)
    types = [canonical_type(t) for t in types]
    if len(args) != len(types):
        raise ValueError("jumlah args %d tidak cocok dengan signature (%d)"
                         % (len(args), len(types)))
    heads, tails = [], []
    offset = 32 * len(types)
    for t, value in zip(types, args):
        enc = encode_value(t, value)
        if is_dynamic(t):
            heads.append(_word(offset))
            tails.append(enc)
            offset += len(enc)
        else:
            heads.append(enc)
    return selector(signature) + b"".join(heads) + b"".join(tails)


def decode_words(data: bytes):
    return [int.from_bytes(data[i:i + 32], "big")
            for i in range(0, len(data) - 31, 32)]


def decode_address_word(word: int) -> str:
    return "0x%040x" % (word & ((1 << 160) - 1))
