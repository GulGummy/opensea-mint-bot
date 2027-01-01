"""Jalur FCFS terjadwal: link OpenSea + jam public -> watcher menunggu
jam buka -> broadcast mintPublic tepat waktu.

Satu perintah:
  python3 -m fcfs_mint.schedule https://opensea.io/collection/<slug> \
      --contract 0x... --chain ink --open "2027-01-01 12:00 WIB" \
      --key-file ~/burner.key --broadcast --yes

Tanpa --open, jam buka dibaca dari public drop SeaDrop (start_time).
Cap bawaan 0,0017 ETH total harga; --max-value-wei untuk
mengubah. Default dry-run: watcher + preflight + rencana, tanpa kirim.
Broadcast hanya --broadcast DAN --yes sekaligus.

Berhenti (tanpa kirim) kalau: harga di atas cap, allowlist-only /
tidak ada public drop, sold out (totalSupply >= maxSupply bila kontrak
menyediakannya, atau simulasi revert di jam buka), drop sudah selesai,
preflight gagal.
"""
import argparse
import json
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone

from .abi import encode_call
from .bot import MintBot, MintError
from .config import SafetyError
from .keys import load_private_key
from .preflight import run_preflight
from .quick import CHAINS, build_config, parse_opensea_link, plan_summary
from .rpc import RpcClient, RpcError, hex_to_int
from .seadrop import SeaDropError, probe_drop
from .secp256k1 import private_to_address

DEFAULT_MAX_VALUE_WEI = 1_700_000_000_000_000  # cap bawaan konservatif
WIB = timezone(timedelta(hours=7))
_TZ = {"WIB": 7, "WITA": 8, "WIT": 9, "UTC": 0, "GMT": 0}


def parse_open_time(text, now=None):
    """'2027-01-01 12:00 WIB' | '12:00 WIB' | ISO | epoch -> timestamp.

    Jam saja (HH:MM) = hari ini zona itu, atau besok kalau sudah lewat.
    """
    now = time.time() if now is None else now
    s = (text or "").strip()
    if not s:
        return None
    if re.fullmatch(r"\d{10}(\.\d+)?", s):
        return float(s)
    m = re.fullmatch(r"(\d{1,2}):(\d{2})(?::(\d{2}))?\s*([A-Za-z]{3,4})?", s)
    if m:
        tz = timezone(timedelta(hours=_TZ.get((m.group(4) or "WIB").upper(), 7)))
        base = datetime.fromtimestamp(now, tz)
        dt = base.replace(hour=int(m.group(1)), minute=int(m.group(2)),
                          second=int(m.group(3) or 0), microsecond=0)
        if dt.timestamp() <= now:
            dt += timedelta(days=1)
        return dt.timestamp()
    m = re.fullmatch(r"(.+?)\s+(WIB|WITA|WIT|UTC|GMT)", s, re.I)
    if m:
        tz = timezone(timedelta(hours=_TZ[m.group(2).upper()]))
        dt = datetime.fromisoformat(m.group(1).replace(" ", "T"))
        return dt.replace(tzinfo=tz).timestamp()
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=WIB)
    return dt.timestamp()


def supply_state(rpc, nft):
    """(total, max) bila kontrak punya totalSupply/maxSupply, else None."""
    out = []
    for fn in ("totalSupply()", "maxSupply()"):
        try:
            raw = rpc.call("eth_call", [{"to": nft,
                            "data": "0x" + encode_call(fn, []).hex()},
                            "latest"])
            out.append(hex_to_int(raw) if raw and raw != "0x" else None)
        except Exception:
            out.append(None)
    return tuple(out)


def check_drop(plan, probe, cfg, now, rpc=None):
    """Return alasan berhenti (str) atau None kalau boleh lanjut."""
    drop = probe["public_drop"]
    if not drop["configured"]:
        return ("allowlist-only / tidak ada public drop; berhenti, "
                "tidak mengakali allowlist" if probe["has_allowlist"]
                else "tidak ada public drop SeaDrop; berhenti")
    if plan["total_harga_wei"] > cfg.max_value_wei:
        return ("total harga %d wei di atas cap %d wei; berhenti"
                % (plan["total_harga_wei"], cfg.max_value_wei))
    if drop["end_time"] and now > drop["end_time"]:
        return "drop sudah selesai; berhenti"
    if probe.get("nft_has_code") is False:
        return "kontrak NFT tidak punya code; berhenti"
    if probe.get("seadrop_known") is False and not probe.get(
            "allow_unverified_seadrop_contract"):
        return "seadrop_contract tidak dikenal; berhenti"
    if probe.get("fee_recipient_known") is False and not probe.get(
            "allow_unverified_fee_recipient"):
        return "fee_recipient tidak dikenal; berhenti"
    if rpc is not None:
        total, max_supply = supply_state(rpc, probe["nft_contract"])
        if total is not None and max_supply and total >= max_supply:
            return "sold out (%d/%d); berhenti" % (total, max_supply)
    return None


def wait_until(open_ts, now=time.time, sleep=time.sleep, log=print,
               heartbeat=30):
    """Watcher: tidur adaptif sampai jam buka (rapat di detik akhir)."""
    last = 0
    while True:
        remaining = open_ts - now()
        if remaining <= 0:
            return
        if remaining > heartbeat and now() - last >= heartbeat:
            log("menunggu jam buka: %.0f detik lagi (%s WIB)" % (
                remaining, datetime.fromtimestamp(open_ts, WIB)
                .strftime("%Y-%m-%d %H:%M:%S")))
            last = now()
        sleep(min(remaining, 5 if remaining > 10 else
                  0.5 if remaining > 2 else 0.05))


def log_result(path, result):
    line = json.dumps(result, sort_keys=True)
    print("hasil-json: %s" % line)
    if path:
        with open(os.path.expanduser(path), "a", encoding="utf-8") as fh:
            fh.write(line + "\n")


def main(argv=None, rpc_factory=None, fetcher=None, now=time.time,
         sleep=time.sleep) -> int:
    p = argparse.ArgumentParser(
        prog="fcfs-schedule",
        description="FCFS terjadwal: link OpenSea + jam public -> "
                    "watcher -> mintPublic tepat jam buka")
    p.add_argument("link")
    p.add_argument("--contract", default="")
    p.add_argument("--chain", default="")
    p.add_argument("--rpc-url", default="")
    p.add_argument("--open", default="",
                   help='jam public: "2027-01-01 12:00 WIB", "12:00 WIB", '
                        "ISO, atau epoch; kosong = dari drop")
    p.add_argument("--quantity", type=int, default=1)
    p.add_argument("--max-value-wei", type=int, default=DEFAULT_MAX_VALUE_WEI,
                   help="cap total harga (bawaan 0,0017 ETH)")
    p.add_argument("--max-fee-gwei", type=float, default=5,
                   help="batas AWAL fee gwei; boleh naik sesuai "
                        "--fee-flex-percent")
    p.add_argument("--fee-flex-percent", type=float, default=100.0,
                   help="fee fleksibel maks persen di atas batas "
                        "awal (bawaan 100 = 2x; cap total keras)")
    p.add_argument("--max-total-fee-wei", type=int, default=None,
                   help="cap keras total fee wei (bawaan 0,01 ETH)")
    p.add_argument("--max-total-cost-wei", type=int, default=0,
                   help="cap keras total mint+gas wei (0 = cap "
                        "harga + cap total fee)")
    p.add_argument("--address", default="")
    p.add_argument("--key-file", default="")
    p.add_argument("--heartbeat", default="")
    p.add_argument("--need-signer", action="store_true")
    p.add_argument("--broadcast", action="store_true")
    p.add_argument("--yes", action="store_true")
    p.add_argument("--state-file", default="",
                   help="state idempotency lokal (izin 600)")
    p.add_argument("--execution-id", default="",
                   help="ID eksekusi; retry sama, mint kedua ID baru")
    p.add_argument("--log-file", default="",
                   help="append hasil JSONL (termasuk tx hash) ke file")
    args = p.parse_args(argv)
    if args.broadcast and not args.yes:
        print("berhenti: --broadcast butuh --yes", file=sys.stderr)
        return 2
    try:
        parsed = parse_opensea_link(args.link)
        cfg = build_config(parsed, args.chain, args.contract, args.rpc_url,
                           args.quantity, args.max_value_wei,
                           int(args.max_fee_gwei * 1e9),
                           max_total_fee_wei=args.max_total_fee_wei,
                           fee_flex_percent=args.fee_flex_percent,
                           max_total_cost_wei=args.max_total_cost_wei,
                           fetcher=fetcher,
                           state_file=args.state_file,
                           execution_id=args.execution_id)
        open_ts = parse_open_time(args.open, now=now())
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
    if open_ts is None:
        open_ts = float(probe["public_drop"]["start_time"] or 0) or None
    plan["jam_buka_epoch"] = open_ts
    plan["jam_buka_wib"] = (datetime.fromtimestamp(open_ts, WIB)
                            .isoformat() if open_ts else None)
    print(json.dumps(plan, indent=2, sort_keys=True))
    stop = check_drop(plan, probe, cfg, now(), rpc=rpc)
    if stop:
        print("berhenti: %s" % stop, file=sys.stderr)
        log_result(args.log_file, {"status": "stopped", "alasan": stop,
                                   "plan": plan})
        return 1

    key, address = None, args.address
    if args.key_file or os.environ.get("FCFS_PRIVATE_KEY"):
        try:
            key = load_private_key(args.key_file)
            address = private_to_address(key)
        except (ValueError, PermissionError, OSError) as err:
            print("berhenti: %s" % err, file=sys.stderr)
            return 2
    ok, lines, detail = run_preflight(cfg, rpc, address=address,
                                      heartbeat_path=args.heartbeat,
                                      need_signer=args.need_signer)
    for line in lines:
        print(line)
    balance = detail.get("balance_wei")
    if balance is not None and balance < plan["total_harga_wei"]:
        ok = False
        print("✗ saldo di bawah total harga mint")
    if not ok:
        print("preflight gagal, berhenti", file=sys.stderr)
        return 1
    if key is None:
        print("selesai probe+preflight terjadwal (tanpa key, "
              "tidak ada transaksi)")
        log_result(args.log_file, {"status": "dry-run", "plan": plan})
        return 0

    # watcher sampai jam buka, lalu cek ulang drop (harga/supply bisa
    # berubah) sebelum broadcast; MintBot pre-sign + simulasi di jam buka
    if open_ts and now() < open_ts:
        if not args.broadcast:
            print("dry-run: watcher akan menunggu sampai %s WIB; "
                  "tidak menunggu beneran, tidak ada transaksi"
                  % plan["jam_buka_wib"])
            log_result(args.log_file, {"status": "dry-run",
                                       "plan": plan})
            return 0
        wait_until(open_ts, now=now, sleep=sleep)
        try:
            probe = probe_drop(cfg, rpc, fetcher=fetcher)
        except (SeaDropError, SafetyError, RpcError) as err:
            print("berhenti: probe ulang gagal: %s" % err, file=sys.stderr)
            return 1
        plan = plan_summary(cfg, probe)
        stop = check_drop(plan, probe, cfg, now(), rpc=rpc)
        if stop:
            print("berhenti: %s" % stop, file=sys.stderr)
            log_result(args.log_file, {"status": "stopped",
                                       "alasan": stop, "plan": plan})
            return 1
    cfg.open_time = (datetime.fromtimestamp(open_ts, timezone.utc)
                     .isoformat() if open_ts else "")
    bot = MintBot(cfg, rpc, key, fetcher=fetcher, now=now, sleep=sleep)
    try:
        result = bot.run(dry_run=not args.broadcast,
                         skip_simulation_before_open=True)
    except (MintError, SeaDropError, SafetyError, RpcError) as err:
        print("berhenti: %s" % err, file=sys.stderr)
        log_result(args.log_file, {"status": "failed",
                                   "alasan": str(err), "plan": plan})
        return 1
    result = dict(result, plan=plan)
    log_result(args.log_file, result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
