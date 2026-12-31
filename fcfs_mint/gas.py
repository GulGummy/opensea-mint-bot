"""Estimasi fee EIP-1559 otomatis dengan cap keras.

Urutan sumber estimasi:
1. eth_feeHistory (baseFee blok berikutnya + reward persentil pilihan)
2. baseFeePerGas blok terakhir + eth_maxPriorityFeePerGas
3. eth_gasPrice (chain lama / RPC terbatas) sebagai maxFee sekaligus

Cap: max_fee_per_gas_wei di config adalah batas keras per gas, dan
max_total_fee_wei adalah batas keras TOTAL fee
(gas_limit * maxFeePerGas), wajib > 0 untuk broadcast. Fee hasil
estimasi tidak pernah melewati cap per-gas; kalau base fee jaringan
saja sudah di atas cap, bot berhenti. RPC yang berbohong dengan fee
atau estimasi gas raksasa tertangkap cap total sebelum sign
(check_total_fee_cap dipanggil bot tepat sebelum menandatangani,
termasuk speed-up). Speed-up (bump) juga tidak melewati cap.
"""
from .rpc import RpcError, hex_to_int


class GasError(ValueError):
    pass


def check_total_fee_cap(cfg, gas_limit: int, max_fee_per_gas: int) -> int:
    """Tegakkan cap total fee sebelum sign. Return total fee terburuk.

    gas_limit * maxFeePerGas wajib <= max_total_fee_wei, dan cap wajib
    > 0. Ini yang menolak RPC berbohong fee/gas raksasa walau cap
    per-gas kosong."""
    cap = getattr(cfg, "max_total_fee_wei", 0)
    if not cap or cap <= 0:
        raise GasError(
            "max_total_fee_wei wajib > 0 untuk broadcast (cap total "
            "fee); isi di config, mis. 10000000000000000 (0,01 ETH)")
    if gas_limit <= 0:
        raise GasError("gas_limit tidak valid (%d); berhenti" % gas_limit)
    if max_fee_per_gas <= 0:
        raise GasError(
            "maxFeePerGas tidak valid (%d wei); berhenti" % max_fee_per_gas)
    total = gas_limit * max_fee_per_gas
    if total > cap:
        raise GasError(
            "total fee terburuk gas_limit %d * maxFeePerGas %d wei = "
            "%d wei melebihi cap max_total_fee_wei %d wei; ditolak "
            "sebelum sign" % (gas_limit, max_fee_per_gas, total, cap))
    return total


def _fee_history_estimate(rpc, percentile):
    """Return (base_fee_next, priority_fee) atau None kalau tidak bisa."""
    try:
        hist = rpc.call("eth_feeHistory", [5, "latest", [percentile]])
    except Exception:  # RPC lama bisa menolak method ini
        return None
    if not hist:
        return None
    base_fees = [hex_to_int(x) for x in hist.get("baseFeePerGas") or []]
    rewards = []
    for row in hist.get("reward") or []:
        if row:
            rewards.append(hex_to_int(row[0]))
    if not base_fees:
        return None
    # elemen terakhir baseFeePerGas = base fee blok berikutnya
    base_next = base_fees[-1]
    priority = sorted(rewards)[len(rewards) // 2] if rewards else 0
    return base_next, priority


def estimate_fees(rpc, cfg, bump: float = 1.0, previous=None):
    """Return (max_priority_fee, max_fee_per_gas) dalam wei.

    previous: (priority, max_fee) tx sebelumnya saat speed-up, untuk
    memastikan replacement naik cukup; None untuk tx pertama.
    """
    est = _fee_history_estimate(rpc, cfg.priority_percentile)
    if est is not None:
        base_fee, priority = est
    else:
        block = rpc.call("eth_getBlockByNumber", ["latest", False]) or {}
        base_fee = hex_to_int(block.get("baseFeePerGas"))
        try:
            priority = hex_to_int(rpc.call("eth_maxPriorityFeePerGas", []))
        except Exception:
            priority = 0
        if base_fee == 0 and priority == 0:
            # chain/RPC tanpa EIP-1559: pakai gasPrice lama
            gas_price = hex_to_int(rpc.call("eth_gasPrice", []))
            if gas_price == 0:
                raise GasError("tidak bisa estimasi fee dari RPC ini")
            base_fee, priority = gas_price, 0

    if cfg.max_priority_fee_wei:
        priority = cfg.max_priority_fee_wei
    # maxFee: cukup untuk base fee naik beberapa blok + priority
    max_fee = base_fee * 2 + priority
    priority = int(priority * cfg.fee_multiplier * bump)
    max_fee = int(max_fee * cfg.fee_multiplier * bump)
    if max_fee < priority:
        max_fee = priority

    cap = cfg.max_fee_per_gas_wei
    if cap:
        if base_fee > cap:
            raise GasError(
                "base fee jaringan %d wei sudah di atas cap "
                "max_fee_per_gas_wei %d wei; berhenti" % (base_fee, cap))
        if max_fee > cap:
            max_fee = cap
        if priority > cap:
            priority = cap
    if previous is not None:
        prev_priority, prev_max = previous
        need_priority = int(prev_priority * 1.125) + 1
        need_max = int(prev_max * 1.125) + 1
        if priority < need_priority:
            priority = need_priority
        if max_fee < need_max:
            max_fee = need_max
        if cap and (max_fee > cap or priority > cap):
            raise GasError(
                "speed-up butuh fee di atas cap max_fee_per_gas_wei "
                "(%d wei); berhenti, tx lama masih pending" % cap)
        if max_fee < priority:
            max_fee = priority
    return priority, max_fee
