"""Mode OpenSea SeaDrop: baca public drop, deteksi allowlist, siapkan mint.

SeaDrop adalah kontrak mint publik OpenSea. Bot ini hanya memakai jalur
publik resmi (mintPublic). Kalau koleksi hanya allowlist / signed mint,
bot berhenti dengan penjelasan dan tidak mencoba mengakali apa pun.
"""
import json
import os
import re
import urllib.request
from dataclasses import dataclass

from .abi import decode_address_word, decode_words, encode_call
from .config import SafetyError, check_calldata_safety
from .rpc import RpcError

ZERO_ADDR = "0x" + "0" * 40


class SeaDropError(ValueError):
    pass


@dataclass
class PublicDrop:
    mint_price_wei: int
    start_time: int
    end_time: int
    max_per_wallet: int
    fee_bps: int
    restrict_fee_recipients: bool

    @property
    def configured(self) -> bool:
        return self.start_time > 0 and self.end_time > self.start_time


def _eth_call(rpc, to, data: bytes, sender=None, value=0):
    tx = {"to": to, "data": "0x" + data.hex(), "value": hex(value)}
    if sender:
        tx["from"] = sender
    result = rpc.call("eth_call", [tx, "latest"])
    if not result or result == "0x":
        return b""
    return bytes.fromhex(result[2:])


def get_public_drop(rpc, seadrop: str, nft_contract: str) -> PublicDrop:
    data = encode_call("getPublicDrop(address)", [nft_contract])
    raw = _eth_call(rpc, seadrop, data)
    words = decode_words(raw)
    if len(words) < 6:
        raise SeaDropError("getPublicDrop mengembalikan data tidak lengkap")
    return PublicDrop(
        mint_price_wei=words[0] & ((1 << 80) - 1),
        start_time=words[1] & ((1 << 48) - 1),
        end_time=words[2] & ((1 << 48) - 1),
        max_per_wallet=words[3] & ((1 << 16) - 1),
        fee_bps=words[4] & ((1 << 16) - 1),
        restrict_fee_recipients=bool(words[5]),
    )


def get_allowlist_root(rpc, seadrop: str, nft_contract: str) -> bytes:
    data = encode_call("getAllowListMerkleRoot(address)", [nft_contract])
    try:
        raw = _eth_call(rpc, seadrop, data)
    except RpcError:
        return b"\x00" * 32
    return raw[:32].ljust(32, b"\x00")


def get_allowed_fee_recipients(rpc, seadrop: str, nft_contract: str):
    data = encode_call("getAllowedFeeRecipients(address)", [nft_contract])
    try:
        raw = _eth_call(rpc, seadrop, data)
    except RpcError:
        return []
    words = decode_words(raw)
    if len(words) < 2:
        return []
    length = words[1]
    return [decode_address_word(w) for w in words[2:2 + length]]


_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def normalize_collection_input(value: str) -> str:
    """Terima slug, URL koleksi OpenSea, atau alamat kontrak langsung.

    Return alamat kontrak kalau input memang alamat, selain itu slug
    bersih. Ini membuat fallback tanpa API key semulus mungkin:
    pengguna cukup tempel alamat kontrak dari halaman koleksi.
    """
    text = (value or "").strip()
    if _ADDR_RE.match(text):
        return text
    m = re.search(r"opensea\.io/collection/([A-Za-z0-9_-]+)", text)
    if m:
        return m.group(1)
    return text.strip("/")


def resolve_slug(slug: str, api_key_env: str, fetcher=None) -> str:
    """Slug -> alamat kontrak NFT via OpenSea API v2 (butuh API key).

    Jujur: OpenSea API v2 mewajibkan API key untuk endpoint koleksi;
    tidak ada jalur publik resmi tanpa key, dan bot ini tidak
    scraping/bypass. Tanpa key, isi field contract dengan alamat
    kontrak NFT (terlihat di halaman koleksi OpenSea bagian detail,
    atau di explorer) — itu jalur yang sama persis hasilnya.
    """
    slug = normalize_collection_input(slug)
    if _ADDR_RE.match(slug):
        return slug
    api_key = os.environ.get(api_key_env, "")
    if not api_key:
        raise SeaDropError(
            "collection_slug butuh OpenSea API key di env %s (API v2 "
            "OpenSea memang mewajibkan key; tidak ada jalur resmi "
            "tanpa key). Alternatif tanpa key: isi field contract "
            "dengan alamat kontrak NFT dari halaman koleksi OpenSea "
            "(bagian detail kontrak) atau tempel alamatnya ke "
            "collection_slug" % api_key_env)
    url = "https://api.opensea.io/api/v2/collections/%s" % slug
    if fetcher is None:
        def fetcher(u, key):
            req = urllib.request.Request(
                u, headers={"X-API-KEY": key, "Accept": "application/json",
                            "User-Agent": "fcfs-mint-bot/1.0"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read().decode())
    payload = fetcher(url, api_key)
    contracts = payload.get("contracts") or []
    if not contracts or not contracts[0].get("address"):
        raise SeaDropError("kontrak untuk slug %r tidak ditemukan" % slug)
    return contracts[0]["address"]


def prepare_seadrop_mint(cfg, rpc, sender: str, log=print, fetcher=None):
    """Return (to, data, value_wei, open_timestamp_or_None, drop)."""
    nft = cfg.contract or resolve_slug(cfg.collection_slug,
                                       cfg.opensea_api_key_env, fetcher)
    drop = get_public_drop(rpc, cfg.seadrop_contract, nft)
    root = get_allowlist_root(rpc, cfg.seadrop_contract, nft)
    has_allowlist = root != b"\x00" * 32

    if not drop.configured:
        if has_allowlist:
            raise SeaDropError(
                "koleksi ini memakai allowlist (merkle root terpasang) dan "
                "tidak ada public drop; bot berhenti, tidak mengakali "
                "allowlist/signed mint")
        raise SeaDropError(
            "tidak ada public drop SeaDrop untuk kontrak ini (mungkin "
            "signed mint / mint lewat halaman lain); bot berhenti")

    if has_allowlist:
        log("catatan: koleksi juga punya allowlist, tapi public drop ada; "
            "bot memakai jalur publik saja")
    if drop.max_per_wallet and cfg.quantity > drop.max_per_wallet:
        raise SeaDropError(
            "quantity %d melebihi batas per wallet %d"
            % (cfg.quantity, drop.max_per_wallet))
    if drop.restrict_fee_recipients:
        allowed = [a.lower() for a in get_allowed_fee_recipients(
            rpc, cfg.seadrop_contract, nft)]
        if allowed and cfg.fee_recipient.lower() not in allowed:
            raise SeaDropError(
                "fee_recipient tidak ada di daftar yang diizinkan koleksi: "
                "%s" % ", ".join(allowed))

    value = drop.mint_price_wei * cfg.quantity
    if value > cfg.max_value_wei:
        raise SafetyError(
            "total harga %d wei melebihi max_value_wei %d; ditolak"
            % (value, cfg.max_value_wei))
    data = encode_call(
        "mintPublic(address,address,address,uint256)",
        [nft, cfg.fee_recipient, ZERO_ADDR, cfg.quantity])
    check_calldata_safety(data, value, cfg.max_value_wei)
    log("public drop: harga %d wei/item, fee %d bps, maks %d/wallet, "
        "mulai %d, selesai %d" % (drop.mint_price_wei, drop.fee_bps,
                                  drop.max_per_wallet, drop.start_time,
                                  drop.end_time))
    open_ts = cfg.open_timestamp
    if open_ts is None:
        open_ts = float(drop.start_time)
    return cfg.seadrop_contract, data, value, open_ts, drop


def drop_snapshot(drop: PublicDrop) -> dict:
    """Snapshot drop yang bisa dibandingkan watcher / dicetak JSON."""
    return {
        "mint_price_wei": drop.mint_price_wei,
        "start_time": drop.start_time,
        "end_time": drop.end_time,
        "max_per_wallet": drop.max_per_wallet,
        "fee_bps": drop.fee_bps,
        "restrict_fee_recipients": drop.restrict_fee_recipients,
        "configured": drop.configured,
    }


def probe_drop(cfg, rpc, nft_contract: str = "", fetcher=None) -> dict:
    """Read-only: baca public drop + allowlist root, tanpa key/sign/kirim.

    Dipakai mode --probe dan watcher. Return dict siap JSON.
    """
    nft = nft_contract or cfg.contract or resolve_slug(
        cfg.collection_slug, cfg.opensea_api_key_env, fetcher)
    drop = get_public_drop(rpc, cfg.seadrop_contract, nft)
    root = get_allowlist_root(rpc, cfg.seadrop_contract, nft)
    result = {
        "nft_contract": nft,
        "seadrop_contract": cfg.seadrop_contract,
        "public_drop": drop_snapshot(drop),
        "has_allowlist": root != b"\x00" * 32,
    }
    if drop.restrict_fee_recipients:
        result["allowed_fee_recipients"] = get_allowed_fee_recipients(
            rpc, cfg.seadrop_contract, nft)
    return result
