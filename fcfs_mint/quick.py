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
from .chains import CHAINS, ChainError, normalize_chain_name
from .chains import parse_opensea_link as _parse_link_registry
from .chains import resolve_chain as _resolve_chain_registry
from .config import DEFAULT_MAX_TOTAL_FEE_WEI, Config, SafetyError
from .keys import load_private_key
from .preflight import run_preflight
from .rpc import RpcClient, RpcError
from .seadrop import (KNOWN_SEADROP_BY_CHAIN_ID, SeaDropError,
                      normalize_collection_input, probe_drop,
                      resolve_config_target)
from .secp256k1 import private_to_address

_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def parse_opensea_link(link: str) -> dict:
    """Link OpenSea -> {slug, chain, contract, token_id} (yang ketemu).

    Slug polos tidak valid ditolak sebagai SafetyError (kompatibel
    pemanggil lama); link koleksi hanya membawa slug, chain-nya
    di-resolve dari API, tidak ditebak."""
    try:
        return _parse_link_registry(link)
    except ChainError as err:
        # Slug polos: normalisasi lama memberi pesan pola aman.
        try:
            slug = normalize_collection_input((link or "").strip())
        except SafetyError:
            raise SafetyError(str(err)) from err
        if _ADDR_RE.match(slug):
            return {"slug": "", "chain": "", "contract": slug,
                    "token_id": ""}
        return {"slug": slug, "chain": "", "contract": "",
                "token_id": ""}


def resolve_chain(name_or_id, rpc_url=""):
    """Nama chain / chain_id -> (chain_id, rpc_url)."""
    try:
        return _resolve_chain_registry(name_or_id, rpc_url)
    except ChainError as err:
        raise SeaDropError(str(err)) from err


def build_config(parsed, chain_name, contract, rpc_url, quantity,
                 max_value_wei, max_fee_per_gas_wei,
                 max_total_fee_wei=None, fee_flex_percent=100.0,
                 max_total_cost_wei=0, fetcher=None,
                 state_file="", execution_id=""):
    """Config SeaDrop dari link target: chain mengikuti link/API.

    - Link item/assets: chain+kontrak dari link.
    - Link/slug koleksi: deployment chain+kontrak di-resolve dari
      OpenSea API (butuh API key/fetcher), dipersempit --chain/
      --contract eksplisit bila diisi. Tidak ada chain bawaan:
      tanpa sumber chain yang jelas, berhenti.
    - max_fee_per_gas_wei = batas AWAL fee/gwei; fee_flex_percent
      (bawaan 100) mengizinkan naik maks 2x. Cap total fee dan cap
      total mint+gas tetap keras.
    """
    if max_value_wei is None or max_value_wei < 0:
        raise SafetyError("cap harga wajib: isi --max-value-wei "
                          "(0 untuk free mint)")
    if not max_fee_per_gas_wei or max_fee_per_gas_wei <= 0:
        raise SafetyError("batas awal fee wajib: isi --max-fee-gwei")
    if max_total_fee_wei is None:
        max_total_fee_wei = DEFAULT_MAX_TOTAL_FEE_WEI
    if max_total_fee_wei <= 0:
        raise SafetyError("cap total fee wajib > 0: isi "
                          "--max-total-fee-wei")
    parsed = dict(parsed or {})
    want_chain = normalize_chain_name(chain_name or parsed.get("chain"))
    want_contract = contract or parsed.get("contract", "")
    slug = parsed.get("slug", "")
    # Config sementara chain otomatis; resolve_config_target yang
    # mengisi chain_id/rpc/kontrak/SeaDrop resmi chain target.
    cfg = Config(
        rpc_url=rpc_url, chain_id=0, mode="seadrop",
        contract=want_contract, collection_slug=slug,
        quantity=quantity, max_value_wei=max_value_wei,
        max_fee_per_gas_wei=max_fee_per_gas_wei,
        fee_flex_percent=fee_flex_percent,
        max_total_fee_wei=max_total_fee_wei,
        max_total_cost_wei=max_total_cost_wei or 0,
        state_file=state_file or "~/.fcfs-mint-bot/fcfs-state.json",
        execution_id=execution_id or "")
    if slug or want_chain:
        resolve_config_target(cfg, fetcher=fetcher, chain=want_chain,
                              contract=want_contract, rpc_url=rpc_url)
    elif want_contract:
        raise SeaDropError(
            "alamat kontrak polos tidak membawa chain; tempel link "
            "item OpenSea (chain+kontrak), link/slug koleksi + API "
            "key (chain dari API), atau isi --chain eksplisit")
    else:
        raise SeaDropError(
            "target mint kosong: tempel link OpenSea atau slug "
            "koleksi; chain di-resolve dari link/API, tidak ditebak")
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
        "batas_awal_fee_gwei": cfg.max_fee_per_gas_wei / 1e9,
        "cap_fee_gwei": cfg.max_fee_per_gas_wei / 1e9,
        "cap_fee_per_gas_wei": cfg.max_fee_per_gas_wei,
        "fee_flex_percent": cfg.fee_flex_percent,
        "batas_efektif_fee_gwei":
            cfg.effective_max_fee_per_gas_wei() / 1e9,
        "batas_efektif_fee_per_gas_wei":
            cfg.effective_max_fee_per_gas_wei(),
        "cap_total_fee_wei": cfg.max_total_fee_wei,
        "cap_total_mint_gas_wei": cfg.effective_max_total_cost_wei(),
        "pengeluaran_terburuk_wei": min(
            drop["mint_price_wei"] * cfg.quantity
            + cfg.max_total_fee_wei,
            cfg.effective_max_total_cost_wei()),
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
                   help="chain eksplisit hanya untuk mempersempit "
                        "deployment multi-chain / kontrak polos; "
                        "bawaan mengikuti link/API target. Pilihan: "
                        "%s" % ", ".join(sorted(CHAINS)))
    p.add_argument("--rpc-url", default="")
    p.add_argument("--quantity", type=int, default=1)
    p.add_argument("--max-value-wei", type=int, default=None,
                   help="cap total harga wei (wajib; 0 = free mint saja)")
    p.add_argument("--max-fee-gwei", type=float, default=0,
                   help="batas AWAL fee per gas dalam gwei (wajib); "
                        "boleh naik sesuai --fee-flex-percent")
    p.add_argument("--fee-flex-percent", type=float, default=100.0,
                   help="fee fleksibel: batas fee/gwei boleh naik "
                        "sampai persen ini di atas batas awal "
                        "(bawaan 100 = maks 2x; cap total mint+gas "
                        "tetap keras)")
    p.add_argument("--max-total-fee-wei", type=int, default=None,
                   help="cap keras total fee wei "
                        "gas_limit*maxFeePerGas (bawaan 0,01 ETH)")
    p.add_argument("--max-total-cost-wei", type=int, default=0,
                   help="cap keras total mint+gas wei (0 = cap "
                        "harga + cap total fee)")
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
    p.add_argument("--state-file", default="",
                   help="state idempotency lokal (izin 600)")
    p.add_argument("--execution-id", default="",
                   help="ID eksekusi; retry sama, mint kedua ID baru")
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
                           max_total_fee_wei=args.max_total_fee_wei,
                           fee_flex_percent=args.fee_flex_percent,
                           max_total_cost_wei=args.max_total_cost_wei,
                           fetcher=fetcher,
                           state_file=args.state_file,
                           execution_id=args.execution_id)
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
