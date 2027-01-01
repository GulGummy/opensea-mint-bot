"""ABI encoding ketat: uint/int, address, bool, bytesN, bytes, string,
array (dinamis, tetap, bersarang), tuple bersarang.

Validasi tipe/nilai keras, fail closed:
- bool hanya menerima bool Python atau int 0/1 eksplisit; string
  "false"/"true" ditolak (truthiness tidak pernah dipakai).
- uintN/intN: N wajib 8..256 kelipatan 8; nilai wajib int (bool
  ditolak) atau string desimal/hex eksplisit, dalam rentang.
- bytesN: N wajib 1..32, panjang data wajib persis N.
- address wajib string 0x + 40 hex.
- string wajib str; bytes wajib bytes/bytearray atau hex string.
- Tipe tidak dikenal/tidak didukung ditolak, tidak ada calldata
  parsial dan tidak ada konversi tipe diam-diam.
"""
import re

from .keccak import keccak256

_SIG_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\((.*)\)$", re.S)
_UINT_RE = re.compile(r"^uint([0-9]*)$")
_INT_RE = re.compile(r"^int([0-9]*)$")
_BYTES_RE = re.compile(r"^bytes([0-9]*)$")
_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_ARRAY_RE = re.compile(r"^(.*)\[([0-9]*)\]$", re.S)


def parse_signature(signature: str):
    m = _SIG_RE.match(signature.strip())
    if not m:
        raise ValueError("function signature tidak valid: %r" % signature)
    name, inner = m.group(1), m.group(2).strip()
    types = [] if not inner else [t.strip() for t in _split_types(inner)]
    for t in types:
        canonical_type(t)  # validasi awal: tipe rusak ditolak di sini
    return name, types


def _split_types(inner: str):
    parts, depth, cur = [], 0, ""
    for ch in inner:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                raise ValueError("kurung tipe ABI tidak seimbang: %r" % inner)
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    if depth != 0:
        raise ValueError("kurung tipe ABI tidak seimbang: %r" % inner)
    if cur.strip():
        parts.append(cur)
    if any(not p.strip() for p in parts):
        raise ValueError("tipe ABI kosong dalam signature")
    return parts


def _int_bits(kind: str, digits: str) -> int:
    if digits == "":
        return 256
    bits = int(digits)
    if bits < 8 or bits > 256 or bits % 8:
        raise ValueError(
            "lebar %s%s tidak valid: wajib 8..256 kelipatan 8"
            % (kind, digits))
    return bits


def canonical_type(t: str) -> str:
    """Bentuk kanonik + validasi tipe. Tipe tak dikenal ditolak."""
    if not isinstance(t, str):
        raise ValueError("tipe ABI bukan string: %r" % (t,))
    t = t.strip()
    # Array (termasuk array tuple "(uint256,bool)[]"): elemen wajib
    # kurung-seimbang supaya potongan tuple tidak salah dikenali.
    m = _ARRAY_RE.match(t)
    if m and m.group(1).count("(") == m.group(1).count(")"):
        elem, size = m.group(1), m.group(2)
        if size != "" and int(size) == 0:
            raise ValueError("ukuran array tetap ABI tidak boleh 0: %s" % t)
        return canonical_type(elem) + "[" + size + "]"
    if t.startswith("("):
        if not t.endswith(")"):
            raise ValueError("tipe tuple ABI tidak valid: %s" % t)
        inner = t[1:-1].strip()
        if not inner:
            raise ValueError("tuple ABI kosong tidak didukung")
        return "(" + ",".join(
            canonical_type(x) for x in _split_types(inner)) + ")"
    mu = _UINT_RE.match(t)
    if mu:
        return "uint%d" % _int_bits("uint", mu.group(1))
    mi = _INT_RE.match(t)
    if mi:
        return "int%d" % _int_bits("int", mi.group(1))
    mb = _BYTES_RE.match(t)
    if mb:
        if mb.group(1) == "":
            return "bytes"
        size = int(mb.group(1))
        if not 1 <= size <= 32:
            raise ValueError(
                "bytes%d tidak valid: wajib bytes1..bytes32" % size)
        return "bytes%d" % size
    if t in ("address", "bool", "string"):
        return t
    raise ValueError("tipe ABI tidak didukung: %s" % t)


def canonical_signature(signature: str) -> str:
    name, types = parse_signature(signature)
    return "%s(%s)" % (name, ",".join(canonical_type(t) for t in types))


def selector(signature: str) -> bytes:
    return keccak256(canonical_signature(signature).encode())[:4]


def _array_parts(t: str):
    """(elem, size_or_None) bila t array, selain itu None."""
    m = _ARRAY_RE.match(t)
    if not m:
        return None
    elem = m.group(1)
    # Pastikan kurung tuple elemen seimbang (bukan potongan tuple).
    if elem.count("(") != elem.count(")"):
        return None
    return elem, (None if m.group(2) == "" else int(m.group(2)))


def is_dynamic(t: str) -> bool:
    t = canonical_type(t)
    if t in ("bytes", "string"):
        return True
    arr = _array_parts(t)
    if arr:
        elem, size = arr
        return size is None or is_dynamic(elem)
    if t.startswith("("):
        return any(is_dynamic(x)
                   for x in _split_types(t[1:-1]))
    return False


def _word(value: int) -> bytes:
    return (value % (1 << 256)).to_bytes(32, "big")


def _parse_int_value(t: str, value) -> int:
    if isinstance(value, bool):
        raise ValueError("nilai %s tidak boleh bool" % t)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        s = value.strip()
        try:
            if s.lower().startswith(("0x", "-0x")):
                return int(s, 16)
            if re.fullmatch(r"-?[0-9]+", s):
                return int(s, 10)
        except ValueError:
            pass
    raise ValueError(
        "nilai %s wajib int atau string angka eksplisit, dapat %r"
        % (t, value))


def _encode_tuple(types, values) -> bytes:
    if not isinstance(values, (list, tuple)):
        raise ValueError("nilai tuple ABI wajib list/tuple")
    if len(values) != len(types):
        raise ValueError(
            "jumlah nilai tuple %d tidak cocok (%d)"
            % (len(values), len(types)))
    heads, tails = [], []
    offset = 0
    encoded = []
    for t, value in zip(types, values):
        enc = encode_value(t, value)
        encoded.append((t, enc))
        offset += 32 if is_dynamic(t) else len(enc)
    tail_offset = offset
    for t, enc in encoded:
        if is_dynamic(t):
            heads.append(_word(tail_offset))
            tails.append(enc)
            tail_offset += len(enc)
        else:
            heads.append(enc)
    return b"".join(heads) + b"".join(tails)


def encode_value(t: str, value) -> bytes:
    t = canonical_type(t)
    arr = _array_parts(t)
    if arr:
        elem, size = arr
        if isinstance(value, (str, bytes, bytearray)) or \
                not isinstance(value, (list, tuple)):
            raise ValueError("nilai %s wajib list/tuple" % t)
        items = list(value)
        if size is not None and len(items) != size:
            raise ValueError(
                "array %s wajib %d elemen, dapat %d" % (t, size, len(items)))
        body = _encode_tuple([elem] * len(items), items)
        return (_word(len(items)) + body) if size is None else body
    if t.startswith("("):
        return _encode_tuple(_split_types(t[1:-1]), value)
    if t.startswith("uint"):
        bits = int(t[4:])
        v = _parse_int_value(t, value)
        if not (0 <= v < (1 << bits)):
            raise ValueError("nilai %s di luar rentang" % t)
        return _word(v)
    if t.startswith("int"):
        bits = int(t[3:])
        v = _parse_int_value(t, value)
        if not (-(1 << (bits - 1)) <= v < (1 << (bits - 1))):
            raise ValueError("nilai %s di luar rentang" % t)
        return _word(v)
    if t == "address":
        if not isinstance(value, str) or not _ADDR_RE.match(value.strip()):
            raise ValueError("address tidak valid: %r" % (value,))
        return b"\x00" * 12 + bytes.fromhex(value.strip()[2:])
    if t == "bool":
        if isinstance(value, bool):
            return _word(1 if value else 0)
        if isinstance(value, int) and value in (0, 1):
            return _word(value)
        raise ValueError(
            "nilai bool wajib bool atau int 0/1 eksplisit, dapat %r"
            % (value,))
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
        if not isinstance(value, str):
            raise ValueError("nilai string wajib str, dapat %r" % (value,))
        data = value.encode()
        pad = (-len(data)) % 32
        return _word(len(data)) + data + b"\x00" * pad
    raise ValueError("tipe ABI tidak didukung: %s" % t)


def _to_bytes(value) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        s = value.strip()
        if s.startswith(("0x", "0X")):
            s = s[2:]
        if len(s) % 2:
            raise ValueError("hex bytes wajib genap: %r" % value)
        try:
            return bytes.fromhex(s) if s else b""
        except ValueError:
            raise ValueError("hex bytes tidak valid: %r" % value)
    raise ValueError("nilai bytes wajib bytes atau hex string, dapat %r"
                     % (value,))


def encode_call(signature: str, args) -> bytes:
    _, types = parse_signature(signature)
    types = [canonical_type(t) for t in types]
    if not isinstance(args, (list, tuple)):
        raise ValueError("args wajib list/tuple")
    if len(args) != len(types):
        raise ValueError("jumlah args %d tidak cocok dengan signature (%d)"
                         % (len(args), len(types)))
    return selector(signature) + _encode_tuple(types, list(args))


def decode_words(data: bytes):
    return [int.from_bytes(data[i:i + 32], "big")
            for i in range(0, len(data) - 31, 32)]


def decode_address_word(word: int) -> str:
    return "0x%040x" % (word & ((1 << 160) - 1))
