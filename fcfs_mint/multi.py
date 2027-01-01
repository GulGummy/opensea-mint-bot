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
from .notify import notify_result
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
            log(message)

    def one(index_key):
        index, key = index_key
        wallet = private_to_address(key)
        bot = MintBot(cfg, rpc_factory(), key,
                      log=lambda m: safe_log("[wallet %d %s] %s"
                                             % (index + 1, wallet, m)),
                      fetcher=fetcher, poster=poster)
        try:
            result = bot.run(
                dry_run=dry_run,
                skip_simulation_before_open=skip_simulation_before_open)
        except Exception as err:  # per wallet: catat, jangan jatuhkan lain
            result = {"status": "error", "wallet": wallet,
                      "error": str(err)}
            notify_result(cfg, result, log=safe_log, poster=poster)
        result = dict(result)
        result.setdefault("wallet", wallet)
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
