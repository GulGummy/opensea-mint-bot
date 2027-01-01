"""Estimasi fee EIP-1559 otomatis dengan cap keras.

Urutan sumber estimasi:
1. eth_feeHistory (baseFee blok berikutnya + reward persentil pilihan)
2. baseFeePerGas blok terakhir + eth_maxPriorityFeePerGas
3. eth_gasPrice (chain lama / RPC terbatas) sebagai maxFee sekaligus

Cap: max_fee_per_gas_wei di config adalah batas AWAL fee per gas.
Fee fleksibel fee_flex_percent (bawaan 100%) mengizinkan batas
fee/gwei naik sampai maks 2x batas awal, supaya gwei bisa lebih
besar saat FCFS/speed-up. Yang TIDAK ikut naik: max_total_fee_wei
(cap keras TOTAL fee gas_limit * maxFeePerGas, wajib > 0 untuk
broadcast) dan cap total mint+gas (max_total_cost_wei, atau turunan
max_value_wei + max_total_fee_wei). Fee hasil estimasi tidak pernah
melewati batas efektif 2x; kalau base fee jaringan saja sudah di
atas batas efektif, bot berhenti. RPC yang berbohong dengan fee
atau estimasi gas raksasa tertangkap cap total sebelum sign
(check_total_fee_cap dipanggil bot tepat sebelum menandatangani,
termasuk speed-up). Speed-up (bump) juga tidak melewati batas
efektif maupun cap total.
"""
from .rpc import RpcError, hex_to_int


class GasError(ValueError):
    pass


def effective_fee_cap(cfg) -> int:
    """Batas fee per gas sesudah flex (0 = tanpa cap per-gas)."""
    fn = getattr(cfg, "effective_max_fee_per_gas_wei", None)
    if callable(fn):
        return fn()
    return getattr(cfg, "max_fee_per_gas_wei", 0) or 0


def check_total_fee_cap(cfg, gas_limit: int, max_fee_per_gas: int,
                        value_wei: int = 0) -> int:
    """Tegakkan cap total fee + cap mint+gas sebelum sign.

    Return total fee terburuk. gas_limit * maxFeePerGas wajib
    <= max_total_fee_wei (cap wajib > 0), dan value_wei + total fee
    wajib <= cap total mint+gas. Fee fleksibel 2x tidak pernah
    melonggarkan dua cap total ini. Ini yang menolak RPC berbohong
    fee/gas raksasa walau cap per-gas kosong."""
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
            "sebelum sign (fee fleksibel tidak menaikkan cap total)"
            % (gas_limit, max_fee_per_gas, total, cap))
    total_cap_fn = getattr(cfg, "effective_max_total_cost_wei", None)
    total_cost_cap = total_cap_fn() if callable(total_cap_fn) else 0
    if total_cost_cap and value_wei + total > total_cost_cap:
        raise GasError(
            "total mint+gas terburuk value %d + fee %d = %d wei "
            "melebihi cap total mint+gas %d wei; ditolak sebelum "
            "sign (fee fleksibel 2x tetap tidak boleh melewati cap "
            "total)" % (value_wei, total, value_wei + total,
                        total_cost_cap))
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

    initial_cap = cfg.max_fee_per_gas_wei
    cap = effective_fee_cap(cfg)
    if cap:
        if base_fee > cap:
            raise GasError(
                "base fee jaringan %d wei sudah di atas batas fee "
                "efektif %d wei (batas awal max_fee_per_gas_wei %d "
                "wei + flex %s%%); berhenti"
                % (base_fee, cap, initial_cap,
                   getattr(cfg, "fee_flex_percent", 0)))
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
                "speed-up butuh fee di atas batas fee efektif "
                "%d wei (batas awal %d wei + flex %s%%); berhenti, "
                "tx lama masih pending"
                % (cap, initial_cap,
                   getattr(cfg, "fee_flex_percent", 0)))
        if max_fee < priority:
            max_fee = priority
    return priority, max_fee
