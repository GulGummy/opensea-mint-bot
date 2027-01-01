"""Multi-wallet maks 10: tiap wallet burner mint sendiri, paralel.

Quantity, cap value/fee/total mint+gas, nonce, dan batas per wallet
dari drop (SeaDrop maxTotalMintableByWallet) berlaku untuk tiap
wallet di jalur prepare yang sama. Satu wallet gagal tidak
menghentikan wallet lain; hasil dilaporkan per wallet. Tiap wallet
memakai koneksi RPC sendiri (rpc_factory) supaya thread tidak
berbagi state. Lebih dari 10 wallet ditolak keras.
"""
import threading
from concurrent.futures import ThreadPoolExecutor

from .bot import MintBot
from .keys import MAX_WALLETS, validate_wallet_keys
from .notify import notify_result, safe_error
from .secp256k1 import private_to_address


def run_multi(cfg, rpc_factory, private_keys, dry_run=False,
              skip_simulation_before_open=False, log=print,
              fetcher=None, poster=None):
    """Jalankan mint semua wallet paralel; return hasil per wallet."""
    private_keys = validate_wallet_keys(private_keys)
    if not private_keys:
        raise ValueError("multi-wallet butuh minimal satu private key")
    lock = threading.Lock()

    def safe_log(message):
        with lock:
            try:
                log(message)
            except Exception:
                pass  # log rusak tidak menjatuhkan hasil wallet

    def one(index_key):
        index, key = index_key
        wallet = ""
        # SEMUA init di dalam try: private_to_address, rpc_factory,
        # dan MintBot. Satu wallet gagal init (mis. rpc_factory
        # raise) jadi status error wallet itu saja; pool.map tidak
        # boleh menjatuhkan hasil wallet lain yang sukses.
        try:
            wallet = private_to_address(key)
            bot = MintBot(
                cfg, rpc_factory(), key,
                log=lambda m: safe_log("[wallet %d %s] %s"
                                       % (index + 1, wallet, m)),
                fetcher=fetcher, poster=poster)
            result = bot.run(
                dry_run=dry_run,
                skip_simulation_before_open=skip_simulation_before_open)
        except Exception as err:  # per wallet: catat, jangan jatuhkan lain
            if getattr(err, "idempotency_status", "") == "success":
                result = {"status": "success", "wallet": wallet,
                          "tx_hash": getattr(err, "tx_hash", "")}
            else:
                unknown = getattr(err, "kind", "") in (
                    "unknown", "idempotency")
                result = {"status": "unknown" if unknown else "error",
                          "wallet": wallet,
                          "error": safe_error(err, secrets=(key,))}
            # Notify best-effort + teredaksi: kegagalan notify dan
            # error yang menggemakan key tidak bocor/tidak raise.
            notify_result(cfg, result, log=safe_log, poster=poster)
        result = dict(result)
        result.setdefault("wallet", wallet)
        if result.get("error"):
            result["error"] = safe_error(result["error"],
                                         secrets=(key,))
        result["wallet_index"] = index + 1
        result["wallet_count"] = len(private_keys)
        return result

    with ThreadPoolExecutor(max_workers=min(MAX_WALLETS,
                                           len(private_keys))) as pool:
        results = list(pool.map(one, enumerate(private_keys)))
    ok = sum(1 for r in results if r["status"] in ("success", "dry-run"))
    safe_log("multi-wallet selesai: %d/%d wallet berhasil"
             % (ok, len(results)))
    return results
