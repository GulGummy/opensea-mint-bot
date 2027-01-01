"""CLI: python3 -m fcfs_mint --config config.json [--dry-run] [--yes]
       python3 -m fcfs_mint --config config.json --probe
       python3 -m fcfs_mint --config config.json --watch [--watch-rounds N]
"""
import argparse
import json
import sys

from urllib.parse import urlsplit

from .abi import selector
from .bot import MintBot, MintError
from .config import ConfigError, SafetyError, load_config
from .keys import MAX_WALLETS, load_private_key, load_private_keys
from .multi import run_multi
from .rpc import RpcClient, RpcError, hex_to_int
from .seadrop import (SeaDropError, probe_drop,
                      resolve_config_target, seadrop_target_status)
from .secp256k1 import private_to_address
from .watcher import Watcher


def _load_keys(cfg, key_file_args, all_wallets=False,
               wallet_count=0):
    """Daftar private key dari --key-file (bisa diulang), config
    key_files, atau env. Return [] kalau tidak ada (mode probe/watch
    laporan saja).

    --all-wallets = pakai SEMUA wallet dari key_files/--key-file
    (maks 10) mint barengan paralel untuk link target config.
    --wallet-count N = pakai N wallet pertama (1-10). Tanpa flag,
    daftar key yang ada tetap dipakai semua seperti sebelumnya."""
    if wallet_count and not 1 <= wallet_count <= MAX_WALLETS:
        raise ValueError(
            "--wallet-count harus 1-%d wallet" % MAX_WALLETS)
    paths = list(key_file_args) or list(cfg.key_files)
    if all_wallets and not paths:
        raise ValueError(
            "--all-wallets butuh key_files di config atau "
            "--key-file berulang (maks %d file key burner izin 600 "
            "di luar repo); env satu key bukan multi-wallet"
            % MAX_WALLETS)
    if paths:
        if wallet_count:
            if wallet_count > len(paths):
                raise ValueError(
                    "--wallet-count %d melebihi %d wallet yang "
                    "dikonfigurasi" % (wallet_count, len(paths)))
            paths = paths[:wallet_count]
        # Maks 10 + key sama dari file berbeda ditolak di sini juga.
        return load_private_keys(paths)
    if wallet_count and wallet_count != 1:
        raise ValueError(
            "--wallet-count %d butuh key_files/--key-file; env "
            "hanya satu wallet" % wallet_count)
    try:
        return [load_private_key("")]
    except ValueError:
        return []


def _cap_lines(cfg):
    return [
        "  cap value max_value_wei %d wei" % cfg.max_value_wei,
        "  batas awal fee per gas %s, flex %s%%, batas efektif %s "
        "(fee/gwei boleh naik sampai batas efektif)"
        % (("%d wei" % cfg.max_fee_per_gas_wei)
           if cfg.max_fee_per_gas_wei else "tidak diisi",
           getattr(cfg, "fee_flex_percent", 0),
           ("%d wei" % cfg.effective_max_fee_per_gas_wei())
           if cfg.max_fee_per_gas_wei else "tidak diisi"),
        "  cap keras total fee max_total_fee_wei %d wei "
        "(gas_limit * maxFeePerGas tidak boleh lewat; wajib > 0 "
        "untuk broadcast)" % cfg.max_total_fee_wei,
        "  cap keras total mint+gas %d wei (value + fee terburuk "
        "tidak boleh lewat, fee fleksibel tidak menaikkannya)"
        % cfg.effective_max_total_cost_wei(),
    ]


def confirmation_summary(cfg, keys, rpc_factory):
    """Ringkasan tujuan SEBELUM ketik MINT: kontrak, fungsi/selector,
    value, cap value+fee, chain. Bukan konfirmasi buta. Untuk SeaDrop
    value dibaca read-only dari public drop (probe); gagal probe =
    berhenti, bukan lanjut buta."""
    lines = [
        "ringkasan konfirmasi mint:",
        "  mode %s, chain %d, RPC host %s"
        % (cfg.mode, cfg.chain_id, urlsplit(cfg.rpc_url).hostname),
        "  wallet pengirim (%d/%d wallet, mint barengan paralel, "
        "cap+nonce sendiri-sendiri): %s"
        % (len(keys), MAX_WALLETS,
           ", ".join(private_to_address(k) for k in keys)),
    ]
    if cfg.mode == "generic":
        lines += [
            "  kontrak tujuan %s" % cfg.contract,
            "  fungsi %s selector 0x%s"
            % (cfg.function_signature,
               selector(cfg.function_signature).hex()),
            "  value %d wei per wallet" % cfg.value_wei,
        ]
    else:
        probe = probe_drop(cfg, rpc_factory())
        drop = probe["public_drop"]
        status = seadrop_target_status(cfg)
        lines += [
            "  kontrak tujuan (SeaDrop) %s (%s)"
            % (cfg.seadrop_contract,
               "dikenal" if status["seadrop_known"] else
               "TIDAK dikenal, flag allow_unverified eksplisit"),
            "  kontrak NFT %s (punya code: %s)"
            % (probe["nft_contract"], probe["nft_has_code"]),
            "  fungsi mintPublic(address,address,address,uint256) "
            "selector 0x%s" % selector(
                "mintPublic(address,address,address,uint256)").hex(),
            "  fee_recipient %s (%s)"
            % (cfg.fee_recipient,
               "dikenal" if status["fee_recipient_known"] else
               "TIDAK dikenal, flag allow_unverified eksplisit"),
            "  quantity %d/wallet, harga %d wei/item, value total "
            "%d wei per wallet"
            % (cfg.quantity, drop["mint_price_wei"],
               drop["mint_price_wei"] * cfg.quantity),
            "  drop mulai %d, selesai %d, maks %d/wallet, "
            "terkonfigurasi %s"
            % (drop["start_time"], drop["end_time"],
               drop["max_per_wallet"], drop["configured"]),
            "  jumlah sudah dimint wallet: dicek saat prepare per "
            "wallet (getMintStats); kalau tidak bisa dicek akan "
            "dinyatakan di log sebelum broadcast",
        ]
    lines += _cap_lines(cfg)
    return lines


def watch_confirmation_summary(cfg, keys):
    lines = [
        "ringkasan konfirmasi watcher auto-mint:",
        "  chain %d, RPC host %s, quantity %d/wallet"
        % (cfg.chain_id, urlsplit(cfg.rpc_url).hostname, cfg.quantity),
        "  wallet pengirim (%d/%d wallet, mint barengan paralel): %s"
        % (len(keys), MAX_WALLETS,
           ", ".join(private_to_address(k) for k in keys)
           or "(tidak ada)"),
        "  fungsi mintPublic(address,address,address,uint256) "
        "selector 0x%s" % selector(
            "mintPublic(address,address,address,uint256)").hex(),
        "  kontrak SeaDrop %s, fee_recipient %s"
        % (cfg.seadrop_contract, cfg.fee_recipient),
        "  watchlist: %s" % ", ".join(
            str(e.get("label") or e.get("contract")
                or e.get("collection_slug")) for e in cfg.watchlist),
        "  batas retry auto-mint per entri: %d percobaan"
        % cfg.watch_max_mint_attempts,
    ]
    lines += _cap_lines(cfg)
    return lines


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="fcfs-mint",
        description="Bot mint FCFS EVM (generik + OpenSea SeaDrop)")
    parser.add_argument("--config", required=True, help="path config JSON")
    parser.add_argument("--key-file", action="append", default=[],
                        help="file private key wallet burner (izin 600); "
                             "boleh diulang untuk multi-wallet maks "
                             "10, atau isi key_files di config, atau "
                             "env FCFS_PRIVATE_KEY")
    parser.add_argument("--all-wallets", action="store_true",
                        help="pakai semua wallet dari key_files/"
                             "--key-file (maks 10) mint barengan "
                             "paralel untuk link target config; "
                             "tiap wallet cap+nonce sendiri")
    parser.add_argument("--wallet-count", type=int, default=0,
                        help="pakai N wallet pertama dari key_files/"
                             "--key-file (1-10); 0 = semua yang "
                             "dikonfigurasi")
    parser.add_argument("--dry-run", action="store_true",
                        help="simulasi saja, tidak broadcast")
    parser.add_argument("--yes", action="store_true",
                        help="lewati konfirmasi ketik MINT")
    parser.add_argument("--skip-simulation-before-open", action="store_true",
                        help="kalau mint belum buka dan simulasi pasti "
                             "revert, tunda simulasi sampai jam buka")
    parser.add_argument("--probe", action="store_true",
                        help="read-only: baca public drop SeaDrop / cek "
                             "kontrak, tanpa key, tanpa sign/kirim")
    parser.add_argument("--watch", action="store_true",
                        help="mode watcher: pantau watchlist di config; "
                             "mint otomatis hanya kalau "
                             "watch_auto_mint=true")
    parser.add_argument("--state-file", default="",
                        help="override state_file idempotency config "
                             "(lokal, izin 600)")
    parser.add_argument("--execution-id", default="",
                        help="ID eksekusi mint ini; retry wajib ID "
                             "sama, mint kedua disengaja wajib ID baru")
    parser.add_argument("--watch-rounds", type=int, default=0,
                        help="batasi ronde watcher (0 = ikut config)")
    args = parser.parse_args(argv)

    try:
        cfg = load_config(args.config)
        if args.state_file:
            cfg.state_file = args.state_file
        if args.execution_id:
            cfg.execution_id = args.execution_id
        cfg.validate()
    except (ConfigError, SafetyError, ValueError, OSError) as err:
        print("gagal: %s" % err, file=sys.stderr)
        return 2

    # Chain fleksibel: config seadrop chain otomatis (chain_id 0)
    # di-resolve dari target_link/collection_slug via API sebelum
    # probe/konfirmasi. Watcher menyelesaikan tiap entri sendiri.
    if cfg.mode == "seadrop" and not cfg.chain_id and not args.watch:
        try:
            resolve_config_target(cfg)
            cfg.validate()
        except (SeaDropError, SafetyError, ValueError) as err:
            print("gagal resolve chain target: %s" % err,
                  file=sys.stderr)
            return 2

    def rpc_factory(entry_cfg=None):
        return RpcClient((entry_cfg or cfg).rpc_url)

    if args.probe:
        try:
            rpc = rpc_factory()
            chain = hex_to_int(rpc.call("eth_chainId", []))
            if cfg.mode == "seadrop":
                result = probe_drop(cfg, rpc)
            else:
                code = rpc.call("eth_getCode", [cfg.contract, "latest"])
                result = {"contract": cfg.contract,
                          "has_code": bool(code and code != "0x"),
                          "function_signature": cfg.function_signature,
                          "selector": "0x" + selector(
                              cfg.function_signature).hex(),
                          "value_wei": cfg.value_wei,
                          "max_value_wei": cfg.max_value_wei,
                          "max_fee_per_gas_wei":
                              cfg.max_fee_per_gas_wei,
                          "max_total_fee_wei": cfg.max_total_fee_wei}
            result["chain_id_rpc"] = chain
            result["chain_id_config"] = cfg.chain_id
        except (SeaDropError, SafetyError, RpcError) as err:
            print("probe gagal: %s" % err, file=sys.stderr)
            return 1
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0

    try:
        keys = _load_keys(cfg, args.key_file,
                          all_wallets=args.all_wallets,
                          wallet_count=args.wallet_count)
    except (ValueError, PermissionError, OSError) as err:
        print("gagal: %s" % err, file=sys.stderr)
        return 2

    if args.watch:
        if not cfg.watchlist:
            print("gagal: watchlist di config kosong", file=sys.stderr)
            return 2
        if cfg.watch_auto_mint and not args.dry_run:
            for line in watch_confirmation_summary(cfg, keys):
                print(line)
        if cfg.watch_auto_mint and not args.dry_run and not args.yes:
            answer = input("watch_auto_mint aktif. Ketik MINT untuk "
                           "mengizinkan mint otomatis: ")
            if answer.strip() != "MINT":
                print("dibatalkan")
                return 1
        watcher = Watcher(cfg, rpc_factory, private_keys=keys,
                          dry_run=args.dry_run)
        watcher.run(max_rounds=args.watch_rounds or None)
        return 0

    if not keys:
        print("gagal: private key tidak ditemukan (set env "
              "FCFS_PRIVATE_KEY, --key-file, atau key_files di config)",
              file=sys.stderr)
        return 2
    print("mode %s, chain %d, %d/%d wallet%s"
          % (cfg.mode, cfg.chain_id, len(keys), MAX_WALLETS,
             " (semua wallet, mint barengan paralel)"
             if len(keys) > 1 else ""))
    try:
        for line in confirmation_summary(cfg, keys, rpc_factory):
            print(line)
    except (SeaDropError, SafetyError, RpcError, ValueError) as err:
        print("berhenti: ringkasan konfirmasi gagal dibaca (%s); "
              "tidak lanjut konfirmasi buta" % err, file=sys.stderr)
        return 1
    if not args.dry_run and not args.yes:
        answer = input("Ketik MINT untuk broadcast saat jam buka: ")
        if answer.strip() != "MINT":
            print("dibatalkan")
            return 1
    try:
        if len(keys) == 1:
            bot = MintBot(cfg, rpc_factory(), keys[0])
            print("pengirim %s" % bot.sender)
            result = bot.run(
                dry_run=args.dry_run,
                skip_simulation_before_open=(
                    args.skip_simulation_before_open))
            print("hasil: %s" % result)
            return 0
        results = run_multi(
            cfg, rpc_factory, keys, dry_run=args.dry_run,
            skip_simulation_before_open=args.skip_simulation_before_open)
    except (MintError, SeaDropError, SafetyError, RpcError) as err:
        print("berhenti: %s" % err, file=sys.stderr)
        return 1
    print("hasil per wallet: %s" % json.dumps(results, sort_keys=True))
    return 0 if all(r["status"] in ("success", "dry-run")
                    for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
