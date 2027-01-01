"""Preflight check sebelum mint/beli: RPC sehat, chain cocok, saldo,
fee vs cap, sesi signer hidup. Output ringkas bahasa Indonesia.
Read-only: tidak sign, tidak kirim transaksi."""
import json
import os
import time

from .gas import GasError, estimate_fees
from .rpc import RpcError, hex_to_int


def signer_status(heartbeat_path="", max_age_seconds=90, now=None):
    """Cek heartbeat signer daemon. Return dict status."""
    path = os.path.expanduser(heartbeat_path) if heartbeat_path \
        else os.path.expanduser(
            "~/.fcfs-mint-bot/wc-signer.heartbeat.json")
    now = time.time() if now is None else now
    try:
        with open(path, "r", encoding="utf-8") as fh:
            hb = json.load(fh)
    except (OSError, ValueError):
        return {"hidup": False, "alasan": "heartbeat tidak ada (%s)" % path,
                "sesi": 0, "umur_detik": None}
    ts = hb.get("ts") or 0
    if isinstance(ts, str):
        from datetime import datetime
        try:
            ts = datetime.fromisoformat(
                ts.replace("Z", "+00:00")).timestamp()
        except ValueError:
            ts = 0
    if ts > 10 ** 12:  # milidetik
        ts = ts / 1000.0
    age = now - ts
    sessions = hb.get("sessions") or []
    return {"hidup": age <= max_age_seconds,
            "alasan": "" if age <= max_age_seconds else
            "heartbeat basi %.0f detik" % age,
            "sesi": len(sessions), "umur_detik": round(age, 1)}


def run_preflight(cfg, rpc, address="", heartbeat_path="",
                  need_signer=False, now=None):
    """Return (ok, baris_output, detail). Semua read-only."""
    lines = []
    detail = {}
    ok = True
    try:
        chain = hex_to_int(rpc.call("eth_chainId", []))
        block = hex_to_int(rpc.call("eth_blockNumber", []))
        detail["chain_id"] = chain
        detail["block"] = block
        if chain == cfg.chain_id:
            lines.append("✓ RPC sehat, chain %d cocok, blok %d"
                         % (chain, block))
        else:
            ok = False
            lines.append("✗ chain RPC %d != config %d"
                         % (chain, cfg.chain_id))
    except (RpcError, Exception) as err:  # RPC mati = berhenti
        return False, ["✗ RPC tidak sehat: %s" % err], detail
    if address:
        try:
            balance = hex_to_int(rpc.call(
                "eth_getBalance", [address, "latest"]))
            detail["balance_wei"] = balance
            lines.append("✓ saldo %s: %.6f ETH"
                         % (address, balance / 1e18))
            if balance <= 0:
                ok = False
                lines.append("✗ saldo kosong, tidak bisa bayar gas")
        except Exception as err:
            ok = False
            lines.append("✗ cek saldo gagal: %s" % err)
    try:
        priority, max_fee = estimate_fees(rpc, cfg)
        detail["max_fee_per_gas_wei"] = max_fee
        detail["priority_fee_wei"] = priority
        cap = cfg.effective_max_fee_per_gas_wei() \
            if hasattr(cfg, "effective_max_fee_per_gas_wei") \
            else cfg.max_fee_per_gas_wei
        detail["initial_max_fee_per_gas_wei"] = cfg.max_fee_per_gas_wei
        detail["effective_max_fee_per_gas_wei"] = cap
        detail["fee_flex_percent"] = getattr(
            cfg, "fee_flex_percent", 0)
        total_cap = getattr(cfg, "max_total_fee_wei", 0)
        detail["max_total_fee_wei"] = total_cap
        if not total_cap or total_cap <= 0:
            ok = False
            lines.append("✗ cap total fee max_total_fee_wei belum "
                         "diisi (>0 wajib untuk broadcast)")
        elif cfg.gas_limit and cfg.gas_limit * max_fee > total_cap:
            ok = False
            lines.append("✗ total fee terburuk %d wei di atas cap "
                         "total %d wei"
                         % (cfg.gas_limit * max_fee, total_cap))
        else:
            lines.append("✓ cap total fee %d wei" % total_cap)
        if cap and max_fee > cap:
            ok = False
            lines.append(
                "✗ fee jaringan %.3f gwei di atas batas efektif "
                "%.3f gwei (awal %.3f + flex %s%%)"
                % (max_fee / 1e9, cap / 1e9,
                   cfg.max_fee_per_gas_wei / 1e9,
                   getattr(cfg, "fee_flex_percent", 0)))
        else:
            lines.append(
                "✓ fee jaringan ~%.3f gwei%s"
                % (max_fee / 1e9,
                   " (batas awal %.3f, flex %s%%, efektif %.3f)"
                   % (cfg.max_fee_per_gas_wei / 1e9,
                      getattr(cfg, "fee_flex_percent", 0),
                      cap / 1e9) if cap else ""))
    except (GasError, Exception) as err:
        ok = False
        lines.append("✗ estimasi fee gagal: %s" % err)
    st = signer_status(heartbeat_path, now=now)
    detail["signer"] = st
    if st["hidup"]:
        lines.append("✓ signer hidup, %d sesi WalletConnect" % st["sesi"])
    elif need_signer:
        ok = False
        lines.append("✗ signer tidak hidup: %s" % st["alasan"])
    else:
        lines.append("• signer tidak hidup (%s); jalur direct tidak "
                     "butuh signer" % st["alasan"])
    return ok, lines, detail
