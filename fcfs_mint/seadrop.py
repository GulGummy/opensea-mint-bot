"""Mode OpenSea SeaDrop: baca public drop, deteksi allowlist, siapkan mint.

SeaDrop adalah kontrak mint publik OpenSea. Bot ini hanya memakai jalur
publik resmi (mintPublic). Kalau koleksi hanya allowlist / signed mint,
bot berhenti dengan penjelasan dan tidak mencoba mengakali apa pun.

Keamanan tujuan value: kontrak SeaDrop dan fee recipient wajib cocok
daftar dikenal di bawah ini; alamat lain ditolak secara bawaan dan
hanya boleh bila pengguna menyalakan flag allow_unverified_* eksplisit
di config (dan alamatnya tampil di ringkasan konfirmasi). Kontrak NFT
dan SeaDrop wajib punya code (eth_getCode), drop wajib belum berakhir,
dan jumlah yang sudah dimint wallet dicek via getMintStats bila
kontrak menjawab — kalau tidak bisa dicek, itu dinyatakan di log
ringkasan, bukan diam-diam dianggap aman.
"""
import json
import os
import re
import time
from dataclasses import dataclass
from urllib.parse import quote

from .abi import decode_address_word, decode_words, encode_call
from .chains import (CHAIN_ID_BY_NAME, ChainError,
                     normalize_chain_name, parse_opensea_link,
                     resolve_chain as _resolve_chain_registry)
from .config import (ALLOWED_OPENSEA_API_KEY_ENVS, SafetyError,
                     check_calldata_safety, validate_slug)
from .pinned_http import pinned_request
from .rpc import RpcError

ZERO_ADDR = "0x" + "0" * 40

# Nama chain API OpenSea -> chain_id: satu registry di chains.py,
# dipakai bot/quick/hide/watcher/radar supaya chain target selalu
# mengikuti link/API, tidak terkunci ke satu chain.


def select_deployment(contracts, chain="", contract="", chain_id=None):
    """Pilih deployment koleksi secara eksplisit, tidak diam-diam [0].

    Satu deployment = langsung. Banyak deployment wajib dipersempit
    --chain/--contract/chain_id config sampai tepat satu; kalau masih
    ambigu, error menampilkan semua pilihan chain+alamat.
    """
    items = []
    for c in contracts or []:
        if not isinstance(c, dict):
            continue
        addr = c.get("address") or ""
        if not _ADDR_RE.match(addr):
            continue
        items.append({"address": addr,
                      "chain": normalize_chain_name(c.get("chain"))})
    if not items:
        raise SeaDropError("tidak ada deployment kontrak valid dari API")
    chosen = items
    if contract:
        if not _ADDR_RE.match(contract):
            raise SeaDropError("alamat kontrak pilihan tidak valid: %r"
                               % contract)
        chosen = [c for c in chosen
                  if c["address"].lower() == contract.lower()]
        if not chosen:
            raise SeaDropError(
                "kontrak pilihan %s tidak ada di deployment koleksi: %s"
                % (contract, _deployment_list(items)))
    want_chain = normalize_chain_name(chain)
    if want_chain:
        chosen = [c for c in chosen if c["chain"] == want_chain]
        if not chosen:
            raise SeaDropError(
                "chain pilihan %r tidak ada di deployment koleksi: %s"
                % (chain, _deployment_list(items)))
    if chain_id is not None:
        by_id = [c for c in chosen
                 if CHAIN_ID_BY_NAME.get(c["chain"]) == int(chain_id)]
        # Deployment tanpa nama chain dikenal tidak bisa dicocokkan
        # ke chain_id config: hanya lolos bila memang satu-satunya
        # dan tidak ada pilihan lain yang cocok.
        if by_id:
            chosen = by_id
        elif len(chosen) > 1 or CHAIN_ID_BY_NAME.get(chosen[0]["chain"]):
            raise SeaDropError(
                "tidak ada deployment untuk chain_id config %d: %s"
                % (int(chain_id), _deployment_list(items)))
    if len(chosen) != 1:
        raise SeaDropError(
            "koleksi punya %d deployment, pilih eksplisit "
            "--chain/--contract: %s"
            % (len(chosen), _deployment_list(chosen)))
    return chosen[0], items


def _deployment_list(items):
    return "; ".join("%s %s" % (c["chain"] or "?", c["address"])
                     for c in items)

# Alamat deployment SeaDrop resmi per chain, diverifikasi dari
# ProjectOpenSea/seadrop docs/Deployments.md (sumber resmi OpenSea).
# Chain "Standard" memakai alamat yang sama persis; Somnia/MegaETH/
# GUNZ memakai alamat beda. Chain di luar peta ini = belum dikenal,
# tetap manual (flag allow_unverified eksplisit), tidak ditebak.
_SEADROP_STANDARD = "0x00005ea00ac477b1030ce78506496e8c2de24bf5"
_SEADROP_ALT = "0x00005ea12886e54be34e2cc57d095c25e492f8ca"
KNOWN_SEADROP_BY_CHAIN_ID = {
    1: _SEADROP_STANDARD,        # Ethereum
    10: _SEADROP_STANDARD,       # Optimism
    130: _SEADROP_STANDARD,      # Unichain
    137: _SEADROP_STANDARD,      # Polygon
    143: _SEADROP_STANDARD,      # Monad
    360: _SEADROP_STANDARD,      # Shape
    747: _SEADROP_STANDARD,      # Flow
    999: _SEADROP_STANDARD,      # HyperEVM
    1329: _SEADROP_STANDARD,     # Sei
    1868: _SEADROP_STANDARD,     # Soneium
    2020: _SEADROP_STANDARD,     # Ronin
    2741: _SEADROP_STANDARD,     # Abstract
    4663: _SEADROP_STANDARD,     # Robinhood Chain
    8453: _SEADROP_STANDARD,     # Base
    33139: _SEADROP_STANDARD,    # ApeChain
    42161: _SEADROP_STANDARD,    # Arbitrum
    43114: _SEADROP_STANDARD,    # Avalanche
    57073: _SEADROP_STANDARD,    # Ink
    69000: _SEADROP_STANDARD,    # AnimeChain
    80094: _SEADROP_STANDARD,    # Berachain
    7777777: _SEADROP_STANDARD,  # Zora
    11155111: _SEADROP_STANDARD,  # Sepolia (testnet standard)
    5031: _SEADROP_ALT,          # Somnia
    4326: _SEADROP_ALT,          # MegaETH
    43419: _SEADROP_ALT,         # GUNZ
}
KNOWN_SEADROP_CONTRACTS = frozenset(KNOWN_SEADROP_BY_CHAIN_ID.values())
# Fee recipient OpenSea resmi (sama semua chain menurut changelog
# docs OpenSea). Tetap: bila drop restrictFeeRecipients, daftar
# onchain getAllowedFeeRecipients yang menentukan (dicek di
# prepare_seadrop_mint), hardcode ini hanya daftar dikenal.
KNOWN_FEE_RECIPIENTS = frozenset({
    "0x0000a26b00c1f0df003000390027140000faa719",
})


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


def seadrop_target_status(cfg) -> dict:
    """Status terverifikasi tujuan value (untuk ringkasan/probe).

    Dikenal hanya bila chain_id ada di peta resmi DAN alamat cocok
    alamat resmi chain itu. Chain tak dikenal tidak otomatis dikenal
    walau alamatnya alamat standard chain lain."""
    expected = KNOWN_SEADROP_BY_CHAIN_ID.get(getattr(cfg, "chain_id", 0))
    return {
        "seadrop_contract": cfg.seadrop_contract,
        "seadrop_chain_id": getattr(cfg, "chain_id", None),
        "seadrop_expected_for_chain": expected,
        "seadrop_known": bool(expected) and
        (cfg.seadrop_contract or "").lower() == expected,
        "fee_recipient": cfg.fee_recipient,
        "fee_recipient_known": (cfg.fee_recipient or "").lower()
        in KNOWN_FEE_RECIPIENTS,
        "allow_unverified_seadrop_contract": bool(
            getattr(cfg, "allow_unverified_seadrop_contract", False)),
        "allow_unverified_fee_recipient": bool(
            getattr(cfg, "allow_unverified_fee_recipient", False)),
    }


def require_known_seadrop_targets(cfg):
    """Tolak kontrak SeaDrop / fee recipient palsu secara bawaan."""
    status = seadrop_target_status(cfg)
    if not status["seadrop_known"] \
            and not status["allow_unverified_seadrop_contract"]:
        raise SafetyError(
            "seadrop_contract %s bukan alamat SeaDrop resmi chain_id "
            "%s (resmi: %s); ditolak. Chain tak dikenal tetap manual: "
            "set allow_unverified_seadrop_contract=true di config "
            "setelah memverifikasi alamatnya sendiri dari sumber "
            "resmi OpenSea"
            % (cfg.seadrop_contract, status["seadrop_chain_id"],
               status["seadrop_expected_for_chain"] or
               "chain belum ada di peta resmi bot"))
    if not status["fee_recipient_known"] \
            and not status["allow_unverified_fee_recipient"]:
        raise SafetyError(
            "fee_recipient %s tidak ada di daftar dikenal %s; "
            "ditolak. Kalau memang benar, set "
            "allow_unverified_fee_recipient=true di config setelah "
            "memverifikasi alamatnya sendiri"
            % (cfg.fee_recipient, sorted(KNOWN_FEE_RECIPIENTS)))
    return status


def _eth_call(rpc, to, data: bytes, sender=None, value=0):
    tx = {"to": to, "data": "0x" + data.hex(), "value": hex(value)}
    if sender:
        tx["from"] = sender
    result = rpc.call("eth_call", [tx, "latest"])
    if not result or result == "0x":
        return b""
    if not isinstance(result, str) or not result.startswith("0x"):
        raise SeaDropError("respons eth_call tidak valid")
    try:
        return bytes.fromhex(result[2:])
    except ValueError as err:
        raise SeaDropError("respons eth_call bukan hex valid") from err


def contract_has_code(rpc, address: str):
    """True/False dari eth_getCode, None bila RPC tidak bisa menjawab."""
    try:
        code = rpc.call("eth_getCode", [address, "latest"])
    except Exception:
        return None
    if not isinstance(code, str):
        return None
    return bool(code and code != "0x" and code != "0x0")


def require_contract_code(rpc, address: str, label: str):
    has = contract_has_code(rpc, address)
    if has is not True:
        raise SeaDropError(
            "%s %s tidak terbukti punya code di chain ini "
            "(eth_getCode %s); ditolak"
            % (label, address,
               "kosong" if has is False else "tidak bisa dicek"))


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
    if length > 1024:
        return []
    return [decode_address_word(w) for w in words[2:2 + length]]


def get_mint_stats(rpc, seadrop: str, nft_contract: str, sender: str):
    """(sudah_dimint_wallet, total_supply, max_supply) via
    getMintStats(address,address), atau None bila tidak bisa dicek."""
    data = encode_call("getMintStats(address,address)",
                       [nft_contract, sender])
    try:
        raw = _eth_call(rpc, seadrop, data)
    except Exception:
        return None
    words = decode_words(raw)
    if len(words) < 3:
        return None
    return words[0], words[1], words[2]


_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def normalize_collection_input(value: str) -> str:
    """Terima slug, URL koleksi OpenSea, atau alamat kontrak langsung.

    Return alamat kontrak kalau input memang alamat, selain itu slug
    bersih yang lolos pola aman. Slug seperti '../' atau 'a/b'
    ditolak keras (SafetyError), tidak pernah diteruskan ke URL API.
    """
    text = (value or "").strip()
    if _ADDR_RE.match(text):
        return text
    m = re.search(r"opensea\.io/collection/([A-Za-z0-9_-]+)", text)
    if m:
        return validate_slug(m.group(1))
    return validate_slug(text)


def fetch_collection_payload(slug: str, api_key_env: str,
                             fetcher=None) -> dict:
    """Payload koleksi OpenSea API v2 untuk slug (butuh API key).

    Nama env dikunci daftar resmi: config jahat tidak bisa menunjuk
    FCFS_PRIVATE_KEY sebagai "API key" lalu mengirimnya ke API.
    Slug divalidasi pola aman dan di-quote sebelum masuk URL.
    """
    if api_key_env not in ALLOWED_OPENSEA_API_KEY_ENVS:
        raise SafetyError(
            "opensea_api_key_env %r ditolak; hanya nama resmi %s "
            "yang diizinkan" % (api_key_env,
                                sorted(ALLOWED_OPENSEA_API_KEY_ENVS)))
    slug = normalize_collection_input(slug)
    if _ADDR_RE.match(slug):
        raise SeaDropError(
            "alamat kontrak polos tidak membawa chain; tempel link "
            "item OpenSea (chain+kontrak) atau link/slug koleksi "
            "supaya chain di-resolve dari API")
    api_key = os.environ.get(api_key_env, "")
    if not api_key and fetcher is None:
        raise SeaDropError(
            "collection_slug butuh OpenSea API key di env %s (API v2 "
            "OpenSea memang mewajibkan key; tidak ada jalur resmi "
            "tanpa key). Alternatif tanpa key: tempel link item "
            "OpenSea (chain+kontrak dari link) atau isi --chain + "
            "contract eksplisit" % api_key_env)
    url = "https://api.opensea.io/api/v2/collections/%s" \
        % quote(slug, safe="-_")
    if fetcher is None:
        def fetcher(u, key):
            status, _h, raw = pinned_request(
                u, timeout=15, kind="opensea-api",
                headers={"X-API-KEY": key, "Accept": "application/json",
                         "User-Agent": "fcfs-mint-bot/1.0"},
                max_bytes=1024 * 1024)
            if status != 200:
                raise SeaDropError(
                    "API OpenSea membalas HTTP %d" % status)
            return json.loads(raw.decode())
    payload = fetcher(url, api_key)
    if not isinstance(payload, dict):
        raise SeaDropError("respons API koleksi bukan object")
    return payload


def resolve_slug_deployment(slug: str, api_key_env: str, fetcher=None,
                            chain="", chain_id=None, contract=""):
    """Slug -> deployment terpilih {address, chain} dari API.

    Chain mengikuti deployment target: satu deployment langsung
    dipakai; banyak deployment wajib dipersempit chain/contract/
    chain_id eksplisit sampai tepat satu (tidak dipilih diam-diam,
    tidak jatuh ke chain bawaan)."""
    payload = fetch_collection_payload(slug, api_key_env, fetcher)
    try:
        chosen, _items = select_deployment(
            payload.get("contracts") or [], chain=chain,
            contract=contract, chain_id=chain_id)
    except SeaDropError as err:
        raise SeaDropError("slug %r: %s" % (slug, err)) from err
    return chosen


def resolve_slug(slug: str, api_key_env: str, fetcher=None,
                 chain_id=None, contract="") -> str:
    """Slug -> alamat kontrak NFT via OpenSea API v2 (butuh API key)."""
    slug = normalize_collection_input(slug)
    if _ADDR_RE.match(slug):
        return slug
    return resolve_slug_deployment(
        slug, api_key_env, fetcher, chain_id=chain_id,
        contract=contract)["address"]


def apply_chain_target(cfg, chain_name="", chain_id=None, contract="",
                       rpc_url=""):
    """Terapkan chain target hasil resolve link/API ke config.

    Mengisi chain_id + rpc_url (RPC operator menang, selain itu RPC
    bawaan registry chain itu) + kontrak NFT, dan SeaDrop resmi
    chain itu (alamat alt Somnia/MegaETH/GUNZ ikut, bukan standard
    chain lain). Kontrak SeaDrop custom hanya dipertahankan bila
    flag allow_unverified eksplisit menyala. Chain yang SeaDrop
    resminya belum dikenal tetap ditolak require_known_* nanti,
    kecuali flag unverified eksplisit sesudah verifikasi manual.
    Return nama chain kanonis ('' bila hanya chain_id dikenal)."""
    name = normalize_chain_name(chain_name)
    try:
        cid, rpc = _resolve_chain_registry(
            name or chain_id, rpc_url or getattr(cfg, "rpc_url", ""))
    except ChainError as err:
        raise SeaDropError(str(err)) from err
    if chain_id is not None and int(chain_id) != cid:
        raise SeaDropError(
            "chain target tidak cocok: link/API chain_id %d vs "
            "pilihan %d; berhenti" % (cid, int(chain_id)))
    cfg.chain_id = cid
    cfg.rpc_url = rpc
    if contract:
        cfg.contract = contract
    expected = KNOWN_SEADROP_BY_CHAIN_ID.get(cid)
    if expected and not (
            getattr(cfg, "allow_unverified_seadrop_contract", False)
            and (cfg.seadrop_contract or "").lower()
            != _SEADROP_STANDARD):
        cfg.seadrop_contract = expected
    return name


def resolve_config_target(cfg, fetcher=None, chain="", contract="",
                          rpc_url=""):
    """Resolve chain+kontrak target config seadrop dari link/API.

    Urutan sumber, tanpa menebak chain:
    1. target_link item/assets: chain+kontrak langsung dari link
       (pilihan eksplisit chain/contract wajib cocok bila diisi);
    2. target_link koleksi/drop atau collection_slug: deployment
       dari OpenSea API, dipersempit chain/contract/chain_id config
       yang sudah terisi bila ada;
    3. contract + chain/chain_id eksplisit config: pakai itu.
    Return nama chain kanonis hasil resolve (bisa '' bila config
    hanya membawa chain_id numerik tak dikenal registry).
    """
    parsed = {"slug": "", "chain": "", "contract": ""}
    if getattr(cfg, "target_link", ""):
        try:
            parsed = parse_opensea_link(cfg.target_link)
        except ChainError as err:
            raise SeaDropError(str(err)) from err
    slug = parsed.get("slug") or cfg.collection_slug
    if slug and _ADDR_RE.match(slug):
        contract = contract or slug
        slug = ""
    want_chain = normalize_chain_name(chain or parsed.get("chain"))
    want_contract = contract or parsed.get("contract") or cfg.contract
    if slug and want_chain and want_contract:
        # Chain+kontrak sudah eksplisit dari link item/pilihan
        # operator: tidak perlu API hanya untuk menebak ulang.
        cfg.collection_slug = slug
        return apply_chain_target(
            cfg, want_chain, chain_id=cfg.chain_id or None,
            contract=want_contract, rpc_url=rpc_url)
    if slug:
        # Slug koleksi: API yang menentukan deployment chain+kontrak.
        # chain_id config yang sudah terisi hanya mempersempit,
        # bukan mengunci diam-diam ke chain lain.
        chosen = resolve_slug_deployment(
            slug, cfg.opensea_api_key_env, fetcher,
            chain=want_chain,
            chain_id=cfg.chain_id or None,
            contract=want_contract)
        cfg.collection_slug = slug
        return apply_chain_target(
            cfg, chosen["chain"], chain_id=cfg.chain_id or None,
            contract=chosen["address"], rpc_url=rpc_url)
    if want_chain or cfg.chain_id:
        return apply_chain_target(
            cfg, want_chain, chain_id=cfg.chain_id or None,
            contract=want_contract, rpc_url=rpc_url)
    raise SeaDropError(
        "chain target tidak bisa ditentukan: tempel link item "
        "OpenSea (chain+kontrak), link/slug koleksi + API key "
        "(chain dari API), atau isi chain/chain_id + contract "
        "eksplisit; bot tidak menebak chain bawaan")


def prepare_seadrop_mint(cfg, rpc, sender: str, log=print, fetcher=None,
                         now=None):
    """Return (to, data, value_wei, open_timestamp_or_None, drop)."""
    now = time.time() if now is None else now
    if not cfg.chain_id:
        resolve_config_target(cfg, fetcher=fetcher)
    require_known_seadrop_targets(cfg)
    nft = cfg.contract or resolve_slug(
        cfg.collection_slug, cfg.opensea_api_key_env, fetcher,
        chain_id=cfg.chain_id)
    if not _ADDR_RE.match(nft or ""):
        raise SeaDropError("kontrak NFT tidak valid: %r" % nft)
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
    if now > drop.end_time:
        raise SeaDropError(
            "public drop sudah berakhir (endTime %d, sekarang %d); "
            "berhenti" % (drop.end_time, int(now)))
    open_ts = cfg.open_timestamp
    if open_ts is not None and open_ts > drop.end_time:
        raise SeaDropError(
            "jam buka config (%d) lewat endTime drop (%d); berhenti"
            % (int(open_ts), drop.end_time))

    if has_allowlist:
        log("catatan: koleksi juga punya allowlist, tapi public drop ada; "
            "bot memakai jalur publik saja")
    if drop.max_per_wallet and cfg.quantity > drop.max_per_wallet:
        raise SeaDropError(
            "quantity %d melebihi batas per wallet %d"
            % (cfg.quantity, drop.max_per_wallet))
    value = drop.mint_price_wei * cfg.quantity
    if value > cfg.max_value_wei:
        raise SafetyError(
            "total harga %d wei melebihi max_value_wei %d; ditolak"
            % (value, cfg.max_value_wei))
    # Tujuan value wajib kontrak beneran sebelum calldata dibangun.
    require_contract_code(rpc, nft, "kontrak NFT")
    require_contract_code(rpc, cfg.seadrop_contract, "kontrak SeaDrop")
    stats = get_mint_stats(rpc, cfg.seadrop_contract, nft, sender)
    if stats is None:
        log("catatan ringkasan: jumlah yang sudah dimint wallet %s "
            "TIDAK BISA dicek via getMintStats kontrak ini; batas "
            "per wallet (%d) hanya dicek terhadap quantity %d, "
            "cek manual riwayat mint wallet ini"
            % (sender, drop.max_per_wallet, cfg.quantity))
    else:
        minted, total_supply, max_supply = stats
        log("mint stats wallet: sudah mint %d, total supply %d, "
            "max supply %d" % (minted, total_supply, max_supply))
        if drop.max_per_wallet \
                and minted + cfg.quantity > drop.max_per_wallet:
            raise SeaDropError(
                "wallet sudah mint %d + quantity %d melebihi batas "
                "per wallet %d; berhenti"
                % (minted, cfg.quantity, drop.max_per_wallet))
        if max_supply and total_supply + cfg.quantity > max_supply:
            raise SeaDropError(
                "supply hampir habis (%d/%d) untuk quantity %d; "
                "berhenti" % (total_supply, max_supply, cfg.quantity))
    if drop.restrict_fee_recipients:
        allowed = [a.lower() for a in get_allowed_fee_recipients(
            rpc, cfg.seadrop_contract, nft)]
        if not allowed:
            raise SeaDropError(
                "drop membatasi fee recipient tapi daftar yang "
                "diizinkan tidak bisa dibaca/kosong; berhenti "
                "(tidak bisa verifikasi fee_recipient)")
        if cfg.fee_recipient.lower() not in allowed:
            raise SeaDropError(
                "fee_recipient tidak ada di daftar yang diizinkan koleksi: "
                "%s" % ", ".join(allowed))

    data = encode_call(
        "mintPublic(address,address,address,uint256)",
        [nft, cfg.fee_recipient, ZERO_ADDR, cfg.quantity])
    check_calldata_safety(data, value, cfg.max_value_wei)
    status = seadrop_target_status(cfg)
    log("public drop: harga %d wei/item, fee %d bps, maks %d/wallet, "
        "mulai %d, selesai %d" % (drop.mint_price_wei, drop.fee_bps,
                                  drop.max_per_wallet, drop.start_time,
                                  drop.end_time))
    log("tujuan value: SeaDrop %s (%s), NFT %s, fee_recipient %s (%s)"
        % (cfg.seadrop_contract,
           "dikenal" if status["seadrop_known"] else
           "TIDAK dikenal, diizinkan flag eksplisit",
           nft, cfg.fee_recipient,
           "dikenal" if status["fee_recipient_known"] else
           "TIDAK dikenal, diizinkan flag eksplisit"))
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

    Dipakai mode --probe dan watcher. Return dict siap JSON, termasuk
    status dikenal/tidaknya SeaDrop+fee recipient dan ada/tidaknya
    code kontrak (None = tidak bisa dicek). Probe tidak menolak
    kontrak tak dikenal — penolakan keras ada di jalur mint
    (prepare_seadrop_mint) dan rencana watcher.
    """
    if not cfg.chain_id:
        resolve_config_target(cfg, fetcher=fetcher,
                              contract=nft_contract)
    nft = nft_contract or cfg.contract or resolve_slug(
        cfg.collection_slug, cfg.opensea_api_key_env, fetcher,
        chain_id=cfg.chain_id or None)
    drop = get_public_drop(rpc, cfg.seadrop_contract, nft)
    root = get_allowlist_root(rpc, cfg.seadrop_contract, nft)
    result = {
        "nft_contract": nft,
        "seadrop_contract": cfg.seadrop_contract,
        "public_drop": drop_snapshot(drop),
        "has_allowlist": root != b"\x00" * 32,
        "nft_has_code": contract_has_code(rpc, nft),
        "seadrop_has_code": contract_has_code(rpc, cfg.seadrop_contract),
        "minted_check": "tidak dicek di probe (tanpa wallet); "
                        "dicek saat prepare mint per wallet",
    }
    result.update(seadrop_target_status(cfg))
    if drop.restrict_fee_recipients:
        result["allowed_fee_recipients"] = get_allowed_fee_recipients(
            rpc, cfg.seadrop_contract, nft)
    return result
