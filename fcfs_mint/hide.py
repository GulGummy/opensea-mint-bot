"""Mode hide OpenSea: tanpa browser, langsung API v2 + kontrak.

  # slug -> kontrak + chain + fee (baca saja)
  python3 -m fcfs_mint.hide resolve https://opensea.io/collection/<slug>

  # probe public drop SeaDrop dari slug (baca saja)
  python3 -m fcfs_mint.hide probe <slug>

  # mint FCFS terjadwal dari slug (dry-run kecuali --broadcast --yes)
  python3 -m fcfs_mint.hide mint <slug> --open "12:00 WIB" \
      --key-file ~/.fcfs-key --broadcast --yes

  # listing Seaport via API (dry-run kecuali --post --yes)
  python3 -m fcfs_mint.hide list <slug> --token-id 5500 \
      --price-eth 0.00004199 --duration-min 15 \
      --key-file ~/.fcfs-key --post --yes

API key dibaca dari --api-key-file (bawaan
~/.fcfs-mint-bot/opensea-api-key.txt, izin 600) atau env
OPENSEA_API_KEY. Key tidak pernah dicetak/commit. Tanpa flag
--broadcast/--post + --yes tidak ada transaksi/listing sungguhan;
dry-run listing hanya membangun + menandatangani typed-data lokal
(tanda tangan penuh tidak dicetak) dan mengecek kepemilikan on-chain.
"""
import argparse
import json
import os
import secrets
import stat
import sys
import time
import urllib.error
import urllib.request
from decimal import Decimal

from . import schedule as schedule_mod
from .abi import decode_address_word, decode_words, encode_call
from .config import Config, SafetyError
from .keccak import keccak256
from .keys import load_private_key
from .quick import CHAINS, parse_opensea_link, resolve_chain
from .rpc import RpcClient, RpcError
from .seadrop import SeaDropError, probe_drop
from .secp256k1 import private_to_address, sign_hash

API_BASE = "https://api.opensea.io/api/v2"
SEAPORT = "0x0000000000000068F116a894984e2DB1123eB395"  # Seaport 1.6
# Conduit key OpenSea standar; operator conduit-nya yang di-approve
# sekali per koleksi (setApprovalForAll). Bisa diganti --conduit-key.
OPENSEA_CONDUIT_KEY = ("0x0000007b02230091a7ed01230072f7006a004d60a8"
                       "d4e71d599b8104250f0000")
ZERO = "0x" + "0" * 40
ZERO32 = "0x" + "0" * 64
DEFAULT_API_KEY_FILE = "~/.fcfs-mint-bot/opensea-api-key.txt"


class HideError(ValueError):
    pass


def load_api_key(path=""):
    """Env OPENSEA_API_KEY dulu, lalu file (izin ketat, isi tidak dicetak)."""
    env = os.environ.get("OPENSEA_API_KEY", "").strip()
    if env:
        return env
    path = os.path.expanduser(path or DEFAULT_API_KEY_FILE)
    try:
        st = os.stat(path)
    except OSError:
        raise HideError("API key tidak ditemukan: set env OPENSEA_API_KEY "
                        "atau simpan di %s (chmod 600)" % path)
    if os.name == "posix" and stat.S_IMODE(st.st_mode) & 0o077:
        raise HideError("file API key %s izinnya terlalu terbuka; "
                        "chmod 600 dulu" % path)
    with open(path, encoding="utf-8") as fh:
        key = fh.read().strip()
    if not key:
        raise HideError("file API key %s kosong" % path)
    return key


class OpenSeaClient:
    """Klien API v2 minimal; fetcher bisa di-mock untuk tes offline.

    fetcher(method, url, headers, body_dict_or_None) -> (status, dict)
    """

    def __init__(self, api_key, fetcher=None):
        self._key = api_key
        self._fetcher = fetcher or self._http

    def _http(self, method, url, headers, body):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method,
                                     headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return resp.status, json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as err:
            raw = err.read().decode(errors="replace")
            try:
                return err.code, json.loads(raw or "{}")
            except ValueError:
                return err.code, {"errors": [raw[:200]]}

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
        return self.call("GET", "/collections/%s" % slug)

    def post_listing(self, chain, body):
        return self.call("POST", "/orders/%s/seaport/listings" % chain, body)


def resolve_collection(client, slug):
    """Slug -> {slug, contract, chain, chain_id, fees:[{bps,recipient,required}]}"""
    slug = parse_opensea_link(slug).get("slug") or slug.strip("/")
    if not slug:
        raise HideError("slug kosong")
    payload = client.get_collection(slug)
    contracts = payload.get("contracts") or []
    if not contracts or not contracts[0].get("address"):
        raise HideError("kontrak untuk slug %r tidak ditemukan di API" % slug)
    chain = (contracts[0].get("chain") or "").lower()
    if chain not in CHAINS:
        raise HideError("chain %r dari API tidak dikenal bot ini "
                        "(pilihan: %s)" % (chain, ", ".join(sorted(CHAINS))))
    fees = []
    for fee in payload.get("fees") or []:
        # API: fee dalam persen (1.0 = 1%); simpan basis points bulat.
        fees.append({"bps": int(round(float(fee.get("fee", 0)) * 100)),
                     "recipient": fee.get("recipient", ""),
                     "required": bool(fee.get("required"))})
    return {"slug": payload.get("collection") or slug,
            "name": payload.get("name") or "",
            "contract": contracts[0]["address"],
            "chain": chain, "chain_id": CHAINS[chain][0], "fees": fees}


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
    consideration, fee_total = [], 0
    for fee in fees:
        if not fee.get("required"):
            continue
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


# --- CLI ------------------------------------------------------------------

def _client(args, fetcher=None):
    return OpenSeaClient(load_api_key(args.api_key_file), fetcher=fetcher)


def _add_common(p):
    p.add_argument("--api-key-file", default="",
                   help="file API key (bawaan %s)" % DEFAULT_API_KEY_FILE)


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
                    default=schedule_mod.CAP_POLICY_WEI)
    pm.add_argument("--max-fee-gwei", type=float, default=5)
    pm.add_argument("--key-file", default="")
    pm.add_argument("--rpc-url", default="")
    pm.add_argument("--broadcast", action="store_true")
    pm.add_argument("--yes", action="store_true")
    pm.add_argument("--log-file", default="")
    _add_common(pm)

    pl = sub.add_parser("list", help="listing Seaport via API")
    pl.add_argument("link", help="link koleksi/slug (fee+chain dari API)")
    pl.add_argument("--contract", default="",
                    help="kontrak NFT (bawaan: dari API slug)")
    pl.add_argument("--token-id", required=True)
    pl.add_argument("--price-wei", type=int, default=0)
    pl.add_argument("--price-eth", default="",
                    help="alternatif harga, mis. 0.00004199")
    pl.add_argument("--duration-min", type=int, default=15)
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
        info = resolve_collection(client, args.link)
    except HideError as err:
        print("berhenti: %s" % err, file=sys.stderr)
        return 1

    if args.cmd == "resolve":
        print(json.dumps(info, indent=2, sort_keys=True))
        return 0

    if args.cmd == "probe":
        chain_id, rpc_url = resolve_chain(info["chain"], args.rpc_url)
        cfg = Config(rpc_url=rpc_url, chain_id=chain_id, mode="seadrop",
                     contract=info["contract"],
                     collection_slug=info["slug"],
                     max_value_wei=schedule_mod.CAP_POLICY_WEI,
                     max_fee_per_gas_wei=5_000_000_000).validate()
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
                      "--max-fee-gwei", str(args.max_fee_gwei)]
        if args.open:
            sched_argv += ["--open", args.open]
        if args.key_file:
            sched_argv += ["--key-file", args.key_file]
        if args.rpc_url:
            sched_argv += ["--rpc-url", args.rpc_url]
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
    price_wei = args.price_wei or int(
        Decimal(args.price_eth or "0") * Decimal(10) ** 18)
    if price_wei <= 0:
        print("berhenti: isi --price-wei atau --price-eth",
              file=sys.stderr)
        return 2
    try:
        key = load_private_key(args.key_file)
    except (ValueError, PermissionError, OSError) as err:
        print("berhenti: %s" % err, file=sys.stderr)
        return 2
    offerer = private_to_address(key)
    nft = args.contract or info["contract"]
    chain_id, rpc_url = resolve_chain(info["chain"], args.rpc_url)
    rpc = (rpc_factory or (lambda: RpcClient(rpc_url)))()
    try:
        owner = nft_owner(rpc, nft, args.token_id)
        counter = seaport_counter(rpc, offerer)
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
    signature, digest = sign_listing(params, chain_id, key)
    summary = {"slug": info["slug"], "chain": info["chain"],
               "nft_contract": nft, "token_id": str(args.token_id),
               "offerer": offerer, "price_wei": price_wei,
               "duration_min": args.duration_min, "counter": counter,
               "consideration": params["consideration"],
               "order_digest": digest, "posted": False}
    if not args.post:
        print(json.dumps(summary, indent=2, sort_keys=True))
        print("dry-run: order dibangun + ditandatangani lokal, "
              "tidak di-POST (tanda tangan tidak dicetak)")
        return 0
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
