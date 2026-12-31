"""Jalur cepat satu perintah dari link OpenSea.

Contoh (probe + preflight, tanpa key, tanpa transaksi):
  python3 -m fcfs_mint.quick https://opensea.io/collection/<slug> \
      --contract 0x... --chain ink --address 0x... \
      --max-value-wei 200000000000000 --max-fee-gwei 5

Broadcast hanya bila --broadcast DAN --yes DAN cap harga+fee
(per-gas dan total) terisi; ringkasan rencana dicetak sebelum itu.
Default selalu dry-run. Tidak ada sign/tx tanpa flag eksplisit itu.
"""
import argparse
import json
import os
import re
import sys

from .abi import selector
from .bot import MintBot, MintError
from .config import DEFAULT_MAX_TOTAL_FEE_WEI, Config, SafetyError
from .keys import load_private_key
from .preflight import run_preflight
from .rpc import RpcClient, RpcError
from .seadrop import SeaDropError, normalize_collection_input, probe_drop
from .secp256k1 import private_to_address

# chain dikenal: nama -> (chain_id, RPC publik bawaan)
CHAINS = {
    "ethereum": (1, "https://ethereum-rpc.publicnode.com"),
    "base": (8453, "https://mainnet.base.org"),
    "ink": (57073, "https://rpc-gel.inkonchain.com"),
    "polygon": (137, "https://polygon-rpc.com"),
    "arbitrum": (42161, "https://arb1.arbitrum.io/rpc"),
    "optimism": (10, "https://mainnet.optimism.io"),
    "zora": (7777777, "https://rpc.zora.energy"),
    "blast": (81457, "https://rpc.blast.io"),
    "sepolia": (11155111, "https://ethereum-sepolia-rpc.publicnode.com"),
    "ink-sepolia": (763373, "https://rpc-gel-sepolia.inkonchain.com"),
}
_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def parse_opensea_link(link: str) -> dict:
    """Link OpenSea -> {slug, chain, contract, token_id} (yang ketemu)."""
    text = (link or "").strip()
    out = {"slug": "", "chain": "", "contract": "", "token_id": ""}
    if _ADDR_RE.match(text):
        out["contract"] = text
        return out
    m = re.search(r"opensea\.io/collection/([A-Za-z0-9_-]+)", text)
    if m:
        out["slug"] = m.group(1)
    m = re.search(r"opensea\.io/(?:assets|item)/([a-z0-9_-]+)/"
                  r"(0x[0-9a-fA-F]{40})(?:/(\d+))?", text)
    if m:
        out["chain"] = m.group(1)
        out["contract"] = m.group(2)
        out["token_id"] = m.group(3) or ""
    if not out["slug"] and not out["contract"]:
        # Slug polos wajib pola aman; '../' dsb ditolak keras di sini.
        out["slug"] = normalize_collection_input(text)
    return out


def resolve_chain(name_or_id, rpc_url=""):
    """Nama chain / chain_id -> (chain_id, rpc_url)."""
    key = str(name_or_id or "").strip().lower()
    if key in CHAINS:
        cid, rpc = CHAINS[key]
        return cid, rpc_url or rpc
    if key.isdigit():
        cid = int(key)
        for known_id, rpc in CHAINS.values():
            if known_id == cid:
                return cid, rpc_url or rpc
        if rpc_url:
            return cid, rpc_url
        raise SeaDropError("chain_id %d tidak dikenal, isi --rpc-url" % cid)
    raise SeaDropError("chain %r tidak dikenal; pilihan: %s"
                       % (name_or_id, ", ".join(sorted(CHAINS))))


def build_config(parsed, chain_name, contract, rpc_url, quantity,
                 max_value_wei, max_fee_per_gas_wei,
                 max_total_fee_wei=None):
    if max_value_wei is None or max_value_wei < 0:
        raise SafetyError("cap harga wajib: isi --max-value-wei "
                          "(0 untuk free mint)")
    if not max_fee_per_gas_wei or max_fee_per_gas_wei <= 0:
        raise SafetyError("cap gas wajib: isi --max-fee-gwei")
    if max_total_fee_wei is None:
        max_total_fee_wei = DEFAULT_MAX_TOTAL_FEE_WEI
    if max_total_fee_wei <= 0:
        raise SafetyError("cap total fee wajib > 0: isi "
                          "--max-total-fee-wei")
    chain_id, rpc = resolve_chain(chain_name or parsed.get("chain")
                                  or "ethereum", rpc_url)
    cfg = Config(
        rpc_url=rpc, chain_id=chain_id, mode="seadrop",
        contract=contract or parsed.get("contract", ""),
        collection_slug=parsed.get("slug", ""), quantity=quantity,
        max_value_wei=max_value_wei,
        max_fee_per_gas_wei=max_fee_per_gas_wei,
        max_total_fee_wei=max_total_fee_wei)
    return cfg.validate()


def plan_summary(cfg, probe):
    drop = probe["public_drop"]
    return {
        "chain_id": cfg.chain_id,
        "rpc_host": cfg.rpc_url.split("/")[2] if "://" in cfg.rpc_url else "",
        "nft_contract": probe["nft_contract"],
        "slug": cfg.collection_slug, "quantity": cfg.quantity,
        "harga_per_item_wei": drop["mint_price_wei"],
        "total_harga_wei": drop["mint_price_wei"] * cfg.quantity,
        "cap_harga_wei": cfg.max_value_wei,
        "cap_fee_gwei": cfg.max_fee_per_gas_wei / 1e9,
        "cap_fee_per_gas_wei": cfg.max_fee_per_gas_wei,
        "cap_total_fee_wei": cfg.max_total_fee_wei,
        "pengeluaran_terburuk_wei": drop["mint_price_wei"]
        * cfg.quantity + cfg.max_total_fee_wei,
        "kontrak_tujuan_seadrop": cfg.seadrop_contract,
        "seadrop_dikenal": probe.get("seadrop_known"),
        "fee_recipient": cfg.fee_recipient,
        "fee_recipient_dikenal": probe.get("fee_recipient_known"),
        "nft_punya_code": probe.get("nft_has_code"),
        "fungsi": "mintPublic(address,address,address,uint256)",
        "selector": "0x" + selector(
            "mintPublic(address,address,address,uint256)").hex(),
        "drop_terkonfigurasi": drop["configured"],
        "ada_allowlist": probe["has_allowlist"],
        "mulai": drop["start_time"], "selesai": drop["end_time"],
        "maks_per_wallet": drop["max_per_wallet"],
    }


def main(argv=None, rpc_factory=None, fetcher=None) -> int:
    p = argparse.ArgumentParser(
        prog="fcfs-quick",
        description="Satu perintah dari link OpenSea: probe + preflight "
                    "+ (opsional) mint SeaDrop publik")
    p.add_argument("link", help="link koleksi/drop/item OpenSea, slug, "
                                "atau alamat kontrak")
    p.add_argument("--contract", default="",
                   help="alamat kontrak NFT (wajib tanpa API key)")
    p.add_argument("--chain", default="",
                   help="nama chain: %s" % ", ".join(sorted(CHAINS)))
    p.add_argument("--rpc-url", default="")
    p.add_argument("--quantity", type=int, default=1)
    p.add_argument("--max-value-wei", type=int, default=None,
                   help="cap total harga wei (wajib; 0 = free mint saja)")
    p.add_argument("--max-fee-gwei", type=float, default=0,
                   help="cap fee per gas dalam gwei (wajib)")
    p.add_argument("--max-total-fee-wei", type=int, default=None,
                   help="cap total fee wei gas_limit*maxFeePerGas "
                        "(bawaan 0,01 ETH)")
    p.add_argument("--address", default="",
                   help="alamat wallet untuk cek saldo (tanpa key)")
    p.add_argument("--key-file", default="",
                   help="file private key (izin 600) untuk simulasi/mint")
    p.add_argument("--heartbeat", default="",
                   help="path heartbeat signer (bawaan ~/.fcfs-mint-bot)")
    p.add_argument("--need-signer", action="store_true",
                   help="preflight gagal kalau signer daemon tidak hidup")
    p.add_argument("--broadcast", action="store_true",
                   help="kirim transaksi sungguhan (butuh --yes juga)")
    p.add_argument("--yes", action="store_true",
                   help="konfirmasi eksplisit broadcast")
    p.add_argument("--config-out", default="",
                   help="tulis config JSON hasil resolve ke file ini")
    args = p.parse_args(argv)

    if args.broadcast and not args.yes:
        print("berhenti: --broadcast butuh --yes (approval eksplisit)",
              file=sys.stderr)
        return 2
    try:
        parsed = parse_opensea_link(args.link)
        cfg = build_config(parsed, args.chain, args.contract,
                           args.rpc_url, args.quantity,
                           args.max_value_wei,
                           int(args.max_fee_gwei * 1e9),
                           max_total_fee_wei=args.max_total_fee_wei)
    except (SeaDropError, SafetyError, ValueError) as err:
        print("berhenti: %s" % err, file=sys.stderr)
        return 2
    rpc = (rpc_factory or (lambda: RpcClient(cfg.rpc_url)))()
    try:
        probe = probe_drop(cfg, rpc, fetcher=fetcher)
    except (SeaDropError, SafetyError, RpcError) as err:
        print("probe gagal: %s" % err, file=sys.stderr)
        return 1
    plan = plan_summary(cfg, probe)
    print(json.dumps(plan, indent=2, sort_keys=True))
    if plan["total_harga_wei"] > cfg.max_value_wei:
        print("berhenti: total harga %d wei di atas cap %d wei"
              % (plan["total_harga_wei"], cfg.max_value_wei),
              file=sys.stderr)
        return 1
    if args.config_out:
        data = {k: getattr(cfg, k) for k in cfg.__dataclass_fields__}
        with open(os.path.expanduser(args.config_out), "w",
                  encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
        print("config ditulis: %s" % args.config_out)

    key = None
    address = args.address
    if args.key_file or os.environ.get("FCFS_PRIVATE_KEY"):
        try:
            key = load_private_key(args.key_file)
            address = private_to_address(key)
        except (ValueError, PermissionError, OSError) as err:
            print("berhenti: %s" % err, file=sys.stderr)
            return 2
    ok, lines, _detail = run_preflight(
        cfg, rpc, address=address, heartbeat_path=args.heartbeat,
        need_signer=args.need_signer)
    for line in lines:
        print(line)
    if not ok:
        print("preflight gagal, berhenti sebelum transaksi apa pun",
              file=sys.stderr)
        return 1
    if key is None:
        print("selesai probe+preflight (tanpa key, tidak ada transaksi)")
        return 0
    bot = MintBot(cfg, rpc, key, fetcher=fetcher)
    try:
        result = bot.run(dry_run=not args.broadcast)
    except (MintError, SeaDropError, SafetyError, RpcError) as err:
        print("berhenti: %s" % err, file=sys.stderr)
        return 1
    print("hasil: %s" % result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
