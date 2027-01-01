"""Mode hide OpenSea: tanpa browser, langsung API v2 + kontrak.

  # slug -> kontrak + chain + fee (baca saja)
  python3 -m fcfs_mint.hide resolve https://opensea.io/collection/<slug>

  # probe public drop SeaDrop dari slug (baca saja)
  python3 -m fcfs_mint.hide probe <slug>

  # mint FCFS terjadwal dari slug (dry-run kecuali --broadcast --yes)
  python3 -m fcfs_mint.hide mint <slug> --open "12:00 WIB" \
      --key-file ~/burner.key --broadcast --yes

  # listing Seaport via API (dry-run kecuali --post --yes)
  python3 -m fcfs_mint.hide list <slug> --token-id 123 \
      --price-eth 0.00004199 --duration-min 15 \
      --key-file ~/burner.key --post --yes

API key dibaca dari --api-key-file (bawaan
~/.fcfs-mint-bot/opensea-api-key.txt, izin 600) atau env
OPENSEA_API_KEY. Key tidak pernah dicetak/commit. Tanpa flag
--broadcast/--post + --yes tidak ada transaksi/listing sungguhan;
dry-run listing hanya membangun parameter order dan mengecek
kepemilikan + approval conduit on-chain; TIDAK menandatangani order
dan tidak POST. Listing menegakkan cap harga min/max, durasi maksimum,
--contract wajib cocok kontrak slug, dan approval conduit
(isApprovedForAll ke operator conduit) wajib sudah ada — bot tidak
mengirim setApprovalForAll sendiri.
"""
import argparse
import json
import os
import secrets
import re
import sys
import time
from decimal import Decimal
from urllib.parse import quote

from . import schedule as schedule_mod
from .abi import decode_address_word, decode_words, encode_call
from .config import Config, SafetyError, validate_slug
from .keccak import keccak256
from .keys import load_private_key, read_secret_file
from .chains import CHAINS, normalize_chain_name
from .quick import parse_opensea_link, resolve_chain
from .pinned_http import PinnedHttpError, pinned_request
from .rpc import RpcClient, RpcError
from .seadrop import (KNOWN_SEADROP_BY_CHAIN_ID, SeaDropError,
                      probe_drop, select_deployment)
from .secp256k1 import private_to_address, sign_hash

API_BASE = "https://api.opensea.io/api/v2"
SEAPORT = "0x0000000000000068F116a894984e2DB1123eB395"  # Seaport 1.6
# Conduit key OpenSea standar; operator conduit-nya yang di-approve
# sekali per koleksi (setApprovalForAll). Bisa diganti --conduit-key.
OPENSEA_CONDUIT_KEY = ("0x0000007b02230091a7ed01230072f7006a004d60a8"
                       "d4e71d599b8104250f0000")
# Operator conduit OpenSea untuk conduit key standar di atas; untuk
# conduit key lain operator dibaca dari ConduitController on-chain.
OPENSEA_CONDUIT_OPERATOR = "0x1E0049783F008A0085193E00003D00cd54003c71"
CONDUIT_CONTROLLER = "0x00000000F9490004C11Cef243f5400493c00Ad63"
# Batas keras listing: durasi maksimum absolut 30 hari; harga maksimum
# bawaan 1 ETH (naikkan eksplisit --max-price-wei bila memang perlu).
MAX_LISTING_DURATION_MIN = 30 * 24 * 60
DEFAULT_MAX_PRICE_WEI = 10 ** 18
_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_CHAIN_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ZERO = "0x" + "0" * 40
ZERO32 = "0x" + "0" * 64
DEFAULT_API_KEY_FILE = "~/.fcfs-mint-bot/opensea-api-key.txt"


class HideError(ValueError):
    pass


def load_api_key(path=""):
    """Env OPENSEA_API_KEY dulu, lalu file (bukan symlink, milik user
    saat ini, izin persis 600; isi tidak pernah dicetak)."""
    env = os.environ.get("OPENSEA_API_KEY", "").strip()
    if env:
        return env
    expanded = os.path.expanduser(path or DEFAULT_API_KEY_FILE)
    try:
        key = read_secret_file(expanded, "API key").strip()
    except FileNotFoundError:
        raise HideError("API key tidak ditemukan: set env OPENSEA_API_KEY "
                        "atau simpan di %s (chmod 600)" % expanded)
    except PermissionError as err:
        raise HideError(str(err)) from err
    if not key:
        raise HideError("file API key %s kosong" % expanded)
    return key


class OpenSeaClient:
    """Klien API v2 minimal; fetcher bisa di-mock untuk tes offline.

    fetcher(method, url, headers, body_dict_or_None) -> (status, dict)
    """

    def __init__(self, api_key, fetcher=None):
        self._key = api_key
        self._fetcher = fetcher or self._http

    def _http(self, method, url, headers, body):
        # DNS pinning + TLS hostname asli; redirect tidak diikuti
        # (status 3xx diteruskan ke pemanggil sebagai error).
        data = json.dumps(body).encode() if body is not None else None
        try:
            status, _h, raw = pinned_request(
                url, method=method, headers=headers, body=data,
                timeout=20, kind="opensea-api",
                max_bytes=1024 * 1024)
        except PinnedHttpError as err:
            return 0, {"errors": [str(err)[:200]]}
        try:
            return status, json.loads(raw.decode() or "{}")
        except ValueError:
            return status, {"errors": [raw.decode(errors="replace")[:200]]}

    def call(self, method, path, body=None):
        # User-Agent wajib: tanpa itu API membalas 403.
        headers = {"X-API-KEY": self._key, "Accept": "application/json",
                   "User-Agent": "fcfs-mint-bot/1.0"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        status, payload = self._fetcher(method, API_BASE + path,
                                        headers, body)
        if status >= 400:
            errs = payload.get("errors") or [payload]
            raise HideError("OpenSea API %s %s -> HTTP %d: %s"
                            % (method, path, status, errs))
        return payload

    def get_collection(self, slug):
        slug = validate_slug(slug)
        return self.call("GET", "/collections/%s" % quote(slug, safe="-_"))

    def post_listing(self, chain, body):
        if not _CHAIN_RE.match(chain or ""):
            raise HideError("nama chain tidak valid: %r" % chain)
        return self.call("POST", "/orders/%s/seaport/listings"
                         % quote(chain, safe="-"), body)


def resolve_collection(client, slug, chain="", contract=""):
    """Link/slug -> {slug, contract, chain, chain_id, fees}.

    Chain mengikuti target: link item membawa chain+kontrak untuk
    mempersempit deployment API; link koleksi/slug chain+kontraknya
    dari deployment API. Pilihan eksplisit chain/contract wajib
    cocok dengan link bila dua-duanya diisi."""
    try:
        parsed = parse_opensea_link(slug)
    except SafetyError as err:
        raise HideError(str(err)) from err
    slug = parsed.get("slug") or ""
    if not slug:
        raise HideError(
            "link koleksi/slug wajib untuk resolve fee via API; "
            "link item saja tidak membawa slug koleksi")
    slug = validate_slug(slug)
    link_chain = normalize_chain_name(parsed.get("chain"))
    want_chain = normalize_chain_name(chain)
    if want_chain and link_chain and want_chain != link_chain:
        raise HideError(
            "chain pilihan %r tidak cocok chain link %r; berhenti"
            % (want_chain, link_chain))
    want_contract = contract or parsed.get("contract") or ""
    if contract and parsed.get("contract") and contract.lower() \
            != parsed["contract"].lower():
        raise HideError(
            "contract pilihan %s tidak cocok kontrak link %s; "
            "berhenti" % (contract, parsed["contract"]))
    payload = client.get_collection(slug)
    try:
        chosen, deployments = select_deployment(
            payload.get("contracts") or [],
            chain=want_chain or link_chain, contract=want_contract)
    except SeaDropError as err:
        raise HideError("slug %r: %s" % (slug, err)) from err
    chain = normalize_chain_name(chosen["chain"])
    if chain not in CHAINS:
        raise HideError("chain %r dari API tidak dikenal bot ini "
                        "(pilihan: %s)" % (chain, ", ".join(sorted(CHAINS))))
    fees = []
    for fee in payload.get("fees") or []:
        # API: fee dalam persen (1.0 = 1%); simpan basis points bulat.
        bps = int(round(float(fee.get("fee", 0)) * 100))
        recipient = fee.get("recipient", "")
        if not (0 <= bps <= 10000):
            raise HideError("fee API di luar rentang: %d bps" % bps)
        if bps and fee.get("required") and not _ADDR_RE.match(
                recipient or ""):
            raise HideError("recipient fee wajib dari API tidak valid")
        fees.append({"bps": bps, "recipient": recipient,
                     "required": bool(fee.get("required"))})
    if sum(f["bps"] for f in fees if f["required"]) >= 10000:
        raise HideError("total fee wajib API >= 100% harga; ditolak")
    return {"slug": payload.get("collection") or slug,
            "name": payload.get("name") or "",
            "contract": chosen["address"],
            "chain": chain, "chain_id": CHAINS[chain][0], "fees": fees,
            "deployments": deployments}


# --- EIP-712 Seaport OrderComponents -------------------------------------

_OFFER_TYPE = ("OfferItem(uint8 itemType,address token,"
               "uint256 identifierOrCriteria,uint256 startAmount,"
               "uint256 endAmount)")
_CONS_TYPE = ("ConsiderationItem(uint8 itemType,address token,"
              "uint256 identifierOrCriteria,uint256 startAmount,"
              "uint256 endAmount,address recipient)")
_ORDER_TYPE = ("OrderComponents(address offerer,address zone,"
               "OfferItem[] offer,ConsiderationItem[] consideration,"
               "uint8 orderType,uint256 startTime,uint256 endTime,"
               "bytes32 zoneHash,uint256 salt,bytes32 conduitKey,"
               "uint256 counter)" + _CONS_TYPE + _OFFER_TYPE)
_DOMAIN_TYPE = ("EIP712Domain(string name,string version,uint256 chainId,"
                "address verifyingContract)")


def _word(value):
    return int(value).to_bytes(32, "big")


def _addr_word(address):
    return b"\x00" * 12 + bytes.fromhex(address.lower().replace("0x", ""))


def _bytes32(value):
    raw = bytes.fromhex(str(value).lower().replace("0x", ""))
    if len(raw) != 32:
        raise HideError("bytes32 tidak valid: %s" % value)
    return raw


def _hash_offer(item):
    return keccak256(keccak256(_OFFER_TYPE.encode())
                     + _word(item["itemType"]) + _addr_word(item["token"])
                     + _word(int(item["identifierOrCriteria"]))
                     + _word(int(item["startAmount"]))
                     + _word(int(item["endAmount"])))


def _hash_consideration(item):
    return keccak256(keccak256(_CONS_TYPE.encode())
                     + _word(item["itemType"]) + _addr_word(item["token"])
                     + _word(int(item["identifierOrCriteria"]))
                     + _word(int(item["startAmount"]))
                     + _word(int(item["endAmount"]))
                     + _addr_word(item["recipient"]))


def order_digest(params, chain_id, seaport=SEAPORT):
    """Digest EIP-712 OrderComponents domain Seaport 1.6."""
    domain = keccak256(keccak256(_DOMAIN_TYPE.encode())
                       + keccak256(b"Seaport") + keccak256(b"1.6")
                       + _word(chain_id) + _addr_word(seaport))
    struct = keccak256(
        keccak256(_ORDER_TYPE.encode())
        + _addr_word(params["offerer"]) + _addr_word(params["zone"])
        + keccak256(b"".join(_hash_offer(i) for i in params["offer"]))
        + keccak256(b"".join(_hash_consideration(i)
                             for i in params["consideration"]))
        + _word(params["orderType"]) + _word(int(params["startTime"]))
        + _word(int(params["endTime"])) + _bytes32(params["zoneHash"])
        + _word(int(params["salt"])) + _bytes32(params["conduitKey"])
        + _word(int(params["counter"])))
    return keccak256(b"\x19\x01" + domain + struct)


def build_listing_params(offerer, nft_contract, token_id, price_wei, fees,
                         start_time, end_time, counter,
                         conduit_key=OPENSEA_CONDUIT_KEY, salt=None,
                         item_type=2):
    """Parameter order listing: NFT ditawarkan, harga dibagi fee wajib
    + sisa ke penjual. Total consideration selalu = price_wei."""
    if price_wei <= 0:
        raise HideError("harga listing harus > 0 wei")
    if not _ADDR_RE.match(offerer or "") or not _ADDR_RE.match(
            nft_contract or ""):
        raise HideError("alamat offerer/kontrak NFT tidak valid")
    if end_time <= start_time:
        raise HideError("durasi listing harus positif")
    if end_time - start_time > MAX_LISTING_DURATION_MIN * 60:
        raise HideError(
            "durasi listing melebihi maksimum %d menit (30 hari); "
            "ditolak" % MAX_LISTING_DURATION_MIN)
    consideration, fee_total = [], 0
    for fee in fees:
        if not fee.get("required"):
            continue
        if not _ADDR_RE.match(fee.get("recipient") or ""):
            raise HideError("recipient fee listing tidak valid")
        amount = price_wei * int(fee["bps"]) // 10000
        if amount:
            consideration.append({
                "itemType": 0, "token": ZERO, "identifierOrCriteria": "0",
                "startAmount": str(amount), "endAmount": str(amount),
                "recipient": fee["recipient"]})
            fee_total += amount
    seller_amount = price_wei - fee_total
    if seller_amount <= 0:
        raise HideError("fee memakan seluruh harga listing")
    consideration.insert(0, {
        "itemType": 0, "token": ZERO, "identifierOrCriteria": "0",
        "startAmount": str(seller_amount), "endAmount": str(seller_amount),
        "recipient": offerer})
    return {
        "offerer": offerer, "zone": ZERO,
        "offer": [{"itemType": item_type, "token": nft_contract,
                   "identifierOrCriteria": str(token_id),
                   "startAmount": "1", "endAmount": "1"}],
        "consideration": consideration,
        "orderType": 0, "startTime": str(int(start_time)),
        "endTime": str(int(end_time)), "zoneHash": ZERO32,
        "salt": str(secrets.randbits(128) if salt is None else salt),
        "conduitKey": conduit_key, "counter": str(int(counter)),
        "totalOriginalConsiderationItems": len(consideration),
    }


def sign_listing(params, chain_id, private_key, seaport=SEAPORT):
    digest = order_digest(params, chain_id, seaport)
    r, s, rec = sign_hash(private_key, digest)
    signature = "0x" + r.to_bytes(32, "big").hex() \
        + s.to_bytes(32, "big").hex() + bytes([27 + rec]).hex()
    return signature, "0x" + digest.hex()


# --- cek on-chain ---------------------------------------------------------

def _eth_call(rpc, to, data):
    raw = rpc.call("eth_call", [{"to": to, "data": "0x" + data.hex()},
                                "latest"])
    return bytes.fromhex(raw[2:]) if raw and raw != "0x" else b""


def nft_owner(rpc, nft_contract, token_id):
    raw = _eth_call(rpc, nft_contract,
                    encode_call("ownerOf(uint256)", [int(token_id)]))
    words = decode_words(raw)
    return decode_address_word(words[0]) if words else ""


def seaport_counter(rpc, offerer, seaport=SEAPORT):
    raw = _eth_call(rpc, seaport,
                    encode_call("getCounter(address)", [offerer]))
    words = decode_words(raw)
    if not words:
        raise HideError("getCounter Seaport tidak menjawab")
    return words[0]


def is_approved_for_all(rpc, nft_contract, owner, operator):
    raw = _eth_call(rpc, nft_contract, encode_call(
        "isApprovedForAll(address,address)", [owner, operator]))
    words = decode_words(raw)
    return bool(words and words[0])


def conduit_operator(rpc, conduit_key=OPENSEA_CONDUIT_KEY):
    """Alamat operator conduit untuk conduit key ini.

    Key standar OpenSea -> operator dikenal. Key lain -> dibaca dari
    ConduitController.getConduit(bytes32); gagal/tidak ada = tolak,
    bukan menebak alamat yang di-approve."""
    if (conduit_key or "").lower() == OPENSEA_CONDUIT_KEY.lower():
        return OPENSEA_CONDUIT_OPERATOR
    raw_key = _bytes32(conduit_key)
    # encode_call tidak mendukung bytes32 dari bytes mentah lewat hex:
    data = encode_call("getConduit(bytes32)", ["0x" + raw_key.hex()])
    raw = _eth_call(rpc, CONDUIT_CONTROLLER, data)
    words = decode_words(raw)
    if len(words) < 2 or not words[1]:
        raise HideError("conduit key tidak terdaftar di "
                        "ConduitController; ditolak")
    operator = decode_address_word(words[0])
    if operator == ZERO:
        raise HideError("operator conduit nol; ditolak")
    return operator


def check_conduit_approval(rpc, nft_contract, owner,
                           conduit_key=OPENSEA_CONDUIT_KEY):
    """Return operator bila isApprovedForAll benar-benar True.

    Ini cek yang wajib dipanggil sebelum listing ditandatangani/POST;
    bot tidak mengirim setApprovalForAll sendiri."""
    operator = conduit_operator(rpc, conduit_key)
    try:
        approved = is_approved_for_all(rpc, nft_contract, owner, operator)
    except Exception as err:
        raise HideError("cek isApprovedForAll conduit gagal: %s; "
                        "berhenti" % err) from err
    if not approved:
        raise HideError(
            "approval conduit belum ada: isApprovedForAll(%s, %s) "
            "pada %s = false. Approve koleksi ini ke operator conduit "
            "OpenSea lewat UI OpenSea dulu; bot tidak mengirim "
            "setApprovalForAll sendiri" % (owner, operator, nft_contract))
    return operator


# --- CLI ------------------------------------------------------------------

def _client(args, fetcher=None):
    return OpenSeaClient(load_api_key(args.api_key_file), fetcher=fetcher)


def _add_common(p):
    p.add_argument("--api-key-file", default="",
                   help="file API key (bawaan %s)" % DEFAULT_API_KEY_FILE)
    p.add_argument("--chain", default="",
                   help="pilih deployment chain ini bila koleksi "
                        "multi-chain (wajib bila ambigu)")
    p.add_argument("--contract", default="",
                   help="pilih deployment kontrak ini bila koleksi "
                        "punya banyak deployment")


def main(argv=None, fetcher=None, rpc_factory=None, now=time.time) -> int:
    p = argparse.ArgumentParser(
        prog="fcfs-hide",
        description="Mode hide OpenSea: slug->kontrak via API, probe, "
                    "mint terjadwal, listing Seaport via API")
    sub = p.add_subparsers(dest="cmd", required=True)

    pr = sub.add_parser("resolve", help="slug/link -> kontrak+chain+fee")
    pr.add_argument("link")
    _add_common(pr)

    pp = sub.add_parser("probe", help="resolve + probe public drop")
    pp.add_argument("link")
    pp.add_argument("--rpc-url", default="")
    _add_common(pp)

    pm = sub.add_parser("mint", help="mint FCFS terjadwal dari slug")
    pm.add_argument("link")
    pm.add_argument("--open", default="")
    pm.add_argument("--quantity", type=int, default=1)
    pm.add_argument("--max-value-wei", type=int,
                    default=schedule_mod.DEFAULT_MAX_VALUE_WEI)
    pm.add_argument("--max-fee-gwei", type=float, default=5,
                    help="batas AWAL fee gwei; boleh naik sesuai "
                         "--fee-flex-percent")
    pm.add_argument("--fee-flex-percent", type=float, default=100.0,
                    help="fee fleksibel maks persen di atas batas "
                         "awal (bawaan 100 = 2x; cap total keras)")
    pm.add_argument("--max-total-fee-wei", type=int, default=None,
                    help="cap keras total fee wei (bawaan 0,01 ETH)")
    pm.add_argument("--max-total-cost-wei", type=int, default=0,
                    help="cap keras total mint+gas wei (0 = cap "
                         "harga + cap total fee)")
    pm.add_argument("--key-file", default="")
    pm.add_argument("--rpc-url", default="")
    pm.add_argument("--broadcast", action="store_true")
    pm.add_argument("--yes", action="store_true")
    pm.add_argument("--state-file", default="",
                    help="state idempotency lokal (izin 600)")
    pm.add_argument("--execution-id", default="",
                    help="ID eksekusi; retry sama, mint kedua ID baru")
    pm.add_argument("--log-file", default="")
    _add_common(pm)

    pl = sub.add_parser("list", help="listing Seaport via API")
    pl.add_argument("link", help="link koleksi/slug (fee+chain dari API)")
    pl.add_argument("--token-id", required=True)
    pl.add_argument("--price-wei", type=int, default=0)
    pl.add_argument("--price-eth", default="",
                    help="alternatif harga, mis. 0.00004199")
    pl.add_argument("--duration-min", type=int, default=15)
    pl.add_argument("--min-price-wei", type=int, default=1,
                    help="harga listing minimum (cap bawah)")
    pl.add_argument("--max-price-wei", type=int,
                    default=DEFAULT_MAX_PRICE_WEI,
                    help="harga listing maksimum (cap atas, bawaan "
                         "1 ETH; naikkan eksplisit bila perlu)")
    pl.add_argument("--max-duration-min", type=int,
                    default=MAX_LISTING_DURATION_MIN,
                    help="durasi listing maksimum menit (tidak bisa "
                         "melewati 30 hari)")
    pl.add_argument("--key-file", default="",
                    help="file key wallet pemilik NFT (izin 600)")
    pl.add_argument("--conduit-key", default=OPENSEA_CONDUIT_KEY)
    pl.add_argument("--rpc-url", default="")
    pl.add_argument("--post", action="store_true",
                    help="POST listing sungguhan (butuh --yes juga)")
    pl.add_argument("--yes", action="store_true")
    _add_common(pl)

    args = p.parse_args(argv)
    try:
        client = _client(args, fetcher=fetcher)
        info = resolve_collection(client, args.link,
                                  chain=args.chain,
                                  contract=args.contract)
    except HideError as err:
        print("berhenti: %s" % err, file=sys.stderr)
        return 1

    if args.cmd == "resolve":
        print(json.dumps(info, indent=2, sort_keys=True))
        return 0

    if args.cmd == "probe":
        try:
            chain_id, rpc_url = resolve_chain(info["chain"], args.rpc_url)
            cfg = Config(
                rpc_url=rpc_url, chain_id=chain_id, mode="seadrop",
                contract=info["contract"],
                collection_slug=info["slug"],
                seadrop_contract=KNOWN_SEADROP_BY_CHAIN_ID.get(
                    chain_id,
                    "0x00005EA00Ac477B1030CE78506496e8C2dE24bf5"),
                max_value_wei=schedule_mod.DEFAULT_MAX_VALUE_WEI,
                max_fee_per_gas_wei=5_000_000_000,
                fee_flex_percent=100.0).validate()
        except (SeaDropError, SafetyError, ValueError) as err:
            print("berhenti: %s" % err, file=sys.stderr)
            return 2
        rpc = (rpc_factory or (lambda: RpcClient(rpc_url)))()
        try:
            probe = probe_drop(cfg, rpc)
        except (SeaDropError, SafetyError, RpcError) as err:
            print(json.dumps({"resolve": info}, indent=2, sort_keys=True))
            print("probe drop: %s" % err, file=sys.stderr)
            return 1
        print(json.dumps({"resolve": info, "probe": probe},
                         indent=2, sort_keys=True))
        return 0

    if args.cmd == "mint":
        if args.broadcast and not args.yes:
            print("berhenti: --broadcast butuh --yes", file=sys.stderr)
            return 2
        sched_argv = [info["slug"], "--contract", info["contract"],
                      "--chain", info["chain"],
                      "--quantity", str(args.quantity),
                      "--max-value-wei", str(args.max_value_wei),
                      "--max-fee-gwei", str(args.max_fee_gwei),
                      "--fee-flex-percent",
                      str(args.fee_flex_percent),
                      "--max-total-cost-wei",
                      str(args.max_total_cost_wei)]
        if args.max_total_fee_wei is not None:
            sched_argv += ["--max-total-fee-wei",
                           str(args.max_total_fee_wei)]
        if args.open:
            sched_argv += ["--open", args.open]
        if args.key_file:
            sched_argv += ["--key-file", args.key_file]
        if args.rpc_url:
            sched_argv += ["--rpc-url", args.rpc_url]
        if args.state_file:
            sched_argv += ["--state-file", args.state_file]
        if args.execution_id:
            sched_argv += ["--execution-id", args.execution_id]
        if args.log_file:
            sched_argv += ["--log-file", args.log_file]
        if args.broadcast:
            sched_argv += ["--broadcast", "--yes"]
        print("resolve: %s -> %s (%s)" % (info["slug"], info["contract"],
                                          info["chain"]))
        return schedule_mod.main(sched_argv, rpc_factory=rpc_factory)

    # list
    if args.post and not args.yes:
        print("berhenti: --post butuh --yes", file=sys.stderr)
        return 2
    # --contract sudah dipakai memilih deployment di resolve; cek
    # ulang di sini sebagai pertahanan berlapis.
    if args.contract and args.contract.lower() != info["contract"].lower():
        print("berhenti: --contract %s tidak cocok kontrak slug %s "
              "(%s); ditolak" % (args.contract, info["slug"],
                                 info["contract"]), file=sys.stderr)
        return 2
    try:
        price_wei = args.price_wei or int(
            Decimal(args.price_eth or "0") * Decimal(10) ** 18)
    except Exception:
        print("berhenti: --price-eth tidak valid", file=sys.stderr)
        return 2
    if args.min_price_wei < 0 or args.max_price_wei <= 0 \
            or args.min_price_wei > args.max_price_wei:
        print("berhenti: cap harga min/max tidak valid", file=sys.stderr)
        return 2
    if price_wei < args.min_price_wei:
        print("berhenti: harga %d wei di bawah cap minimum %d wei"
              % (price_wei, args.min_price_wei), file=sys.stderr)
        return 2
    if price_wei > args.max_price_wei:
        print("berhenti: harga %d wei di atas cap maksimum %d wei "
              "(naikkan --max-price-wei eksplisit bila memang disengaja)"
              % (price_wei, args.max_price_wei), file=sys.stderr)
        return 2
    if args.duration_min <= 0:
        print("berhenti: --duration-min harus > 0", file=sys.stderr)
        return 2
    max_duration = min(args.max_duration_min, MAX_LISTING_DURATION_MIN)
    if max_duration <= 0 or args.duration_min > max_duration:
        print("berhenti: durasi %d menit melebihi maksimum %d menit"
              % (args.duration_min, max_duration), file=sys.stderr)
        return 2
    if not str(args.token_id).isdigit():
        print("berhenti: --token-id harus angka", file=sys.stderr)
        return 2
    try:
        key = load_private_key(args.key_file)
    except (ValueError, PermissionError, OSError) as err:
        print("berhenti: %s" % err, file=sys.stderr)
        return 2
    offerer = private_to_address(key)
    nft = info["contract"]
    try:
        chain_id, rpc_url = resolve_chain(info["chain"], args.rpc_url)
        rpc = (rpc_factory or (lambda: RpcClient(rpc_url)))()
    except (SeaDropError, SafetyError, ValueError) as err:
        print("berhenti: %s" % err, file=sys.stderr)
        return 2
    try:
        owner = nft_owner(rpc, nft, args.token_id)
        counter = seaport_counter(rpc, offerer)
        # Approval conduit benar-benar dicek (isApprovedForAll),
        # sebelum order dibangun/ditandatangani/di-POST.
        operator = check_conduit_approval(rpc, nft, offerer,
                                          args.conduit_key)
    except (HideError, RpcError) as err:
        print("berhenti: cek on-chain gagal: %s" % err, file=sys.stderr)
        return 1
    if owner.lower() != offerer.lower():
        print("berhenti: token %s milik %s, bukan wallet key %s"
              % (args.token_id, owner, offerer), file=sys.stderr)
        return 1
    start = int(now())
    try:
        params = build_listing_params(
            offerer, nft, args.token_id, price_wei, info["fees"],
            start, start + args.duration_min * 60, counter,
            conduit_key=args.conduit_key)
    except HideError as err:
        print("berhenti: %s" % err, file=sys.stderr)
        return 1
    digest = "0x" + order_digest(params, chain_id).hex()
    summary = {"slug": info["slug"], "chain": info["chain"],
               "chain_id": chain_id,
               "nft_contract": nft, "token_id": str(args.token_id),
               "offerer": offerer, "price_wei": price_wei,
               "min_price_wei": args.min_price_wei,
               "max_price_wei": args.max_price_wei,
               "duration_min": args.duration_min,
               "max_duration_min": max_duration,
               "counter": counter,
               "conduit_operator": operator,
               "conduit_approved_for_all": True,
               "consideration": params["consideration"],
               "order_digest": digest, "signed": False,
               "posted": False}
    # Ringkasan tujuan/harga/cap selalu tampil sebelum sign/POST.
    print(json.dumps(summary, indent=2, sort_keys=True))
    if not args.post:
        print("dry-run: parameter order dibangun + kepemilikan dan "
              "approval conduit dicek; order TIDAK ditandatangani "
              "dan tidak di-POST")
        return 0
    signature, digest = sign_listing(params, chain_id, key)
    summary["signed"] = True
    summary["order_digest"] = digest
    body = {"parameters": params, "signature": signature,
            "protocol_address": SEAPORT}
    try:
        result = client.post_listing(info["chain"], body)
    except HideError as err:
        print("berhenti: %s" % err, file=sys.stderr)
        return 1
    summary["posted"] = True
    summary["order_hash"] = (result.get("order") or {}).get("order_hash") \
        or result.get("order_hash", "")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
