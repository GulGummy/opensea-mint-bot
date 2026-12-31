"""Bangun + tanda tangani transaksi EIP-1559 (type 2) dan legacy EIP-155."""
from . import rlp
from .keccak import keccak256
from .secp256k1 import sign_hash


def _addr_bytes(address: str) -> bytes:
    s = address.strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    if len(s) != 40:
        raise ValueError("address tujuan tidak valid")
    return bytes.fromhex(s)


def sign_eip1559(key, chain_id, nonce, max_priority_fee, max_fee, gas_limit,
                 to, value, data: bytes) -> bytes:
    unsigned = [chain_id, nonce, max_priority_fee, max_fee, gas_limit,
                _addr_bytes(to), value, data, []]
    sighash = keccak256(b"\x02" + rlp.encode(unsigned))
    r, s, rec = sign_hash(key, sighash)
    return b"\x02" + rlp.encode(unsigned + [rec & 1, r, s])


def sign_legacy(key, chain_id, nonce, gas_price, gas_limit, to, value,
                data: bytes) -> bytes:
    unsigned = [nonce, gas_price, gas_limit, _addr_bytes(to), value, data,
                chain_id, 0, 0]
    sighash = keccak256(rlp.encode(unsigned))
    r, s, rec = sign_hash(key, sighash)
    v = chain_id * 2 + 35 + (rec & 1)
    return rlp.encode([nonce, gas_price, gas_limit, _addr_bytes(to), value,
                       data, v, r, s])


def tx_hash(raw: bytes) -> str:
    return "0x" + keccak256(raw).hex()
