"""CLI: python3 -m fcfs_mint --config config.json [--dry-run] [--yes]
       python3 -m fcfs_mint --config config.json --probe
       python3 -m fcfs_mint --config config.json --watch [--watch-rounds N]
"""
import argparse
import json
import sys

from .bot import MintBot, MintError
from .config import ConfigError, SafetyError, load_config
from .keys import load_private_key
from .multi import run_multi
from .rpc import RpcClient, RpcError, hex_to_int
from .seadrop import SeaDropError, probe_drop
from .watcher import Watcher


def _load_keys(cfg, key_file_args):
    """Daftar private key dari --key-file (bisa diulang), config
    key_files, atau env. Return [] kalau tidak ada (mode probe/watch
    laporan saja)."""
    paths = list(key_file_args) or list(cfg.key_files)
    if paths:
        return [load_private_key(p) for p in paths]
    try:
        return [load_private_key("")]
    except ValueError:
        return []


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="fcfs-mint",
        description="Bot mint FCFS EVM (generik + OpenSea SeaDrop)")
    parser.add_argument("--config", required=True, help="path config JSON")
    parser.add_argument("--key-file", action="append", default=[],
                        help="file private key wallet burner (izin 600); "
                             "boleh diulang untuk multi-wallet, atau "
                             "isi key_files di config, atau env "
                             "FCFS_PRIVATE_KEY")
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
    parser.add_argument("--watch-rounds", type=int, default=0,
                        help="batasi ronde watcher (0 = ikut config)")
    args = parser.parse_args(argv)

    try:
        cfg = load_config(args.config)
    except (ConfigError, SafetyError, ValueError, OSError) as err:
        print("gagal: %s" % err, file=sys.stderr)
        return 2

    rpc_factory = lambda: RpcClient(cfg.rpc_url)  # noqa: E731

    if args.probe:
        try:
            rpc = rpc_factory()
            chain = hex_to_int(rpc.call("eth_chainId", []))
            if cfg.mode == "seadrop":
                result = probe_drop(cfg, rpc)
            else:
                code = rpc.call("eth_getCode", [cfg.contract, "latest"])
                result = {"contract": cfg.contract,
                          "has_code": bool(code and code != "0x")}
            result["chain_id_rpc"] = chain
            result["chain_id_config"] = cfg.chain_id
        except (SeaDropError, SafetyError, RpcError) as err:
            print("probe gagal: %s" % err, file=sys.stderr)
            return 1
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0

    try:
        keys = _load_keys(cfg, args.key_file)
    except (ValueError, PermissionError, OSError) as err:
        print("gagal: %s" % err, file=sys.stderr)
        return 2

    if args.watch:
        if not cfg.watchlist:
            print("gagal: watchlist di config kosong", file=sys.stderr)
            return 2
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
    print("mode %s, chain %d, %d wallet" % (cfg.mode, cfg.chain_id,
                                            len(keys)))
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
