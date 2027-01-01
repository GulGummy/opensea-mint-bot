"""Watcher: pantau daftar kontrak/slug, deteksi drop publik baru/berubah.

Tiap ronde, watcher membaca public drop tiap entri watchlist secara
read-only, membandingkannya dengan snapshot sebelumnya, dan melaporkan
perubahan (drop baru terkonfigurasi, harga/jam/batas berubah). Untuk
drop yang terkonfigurasi, watcher menyusun rencana mint (harga total,
quantity, jam buka, lolos cap atau tidak).

Mint otomatis HANYA berjalan kalau config watch_auto_mint=True secara
eksplisit DAN private key diberikan; jalur mint-nya tetap jalur bot
biasa (simulasi wajib, cap value+total fee, cek calldata berbahaya,
deteksi allowlist, tujuan SeaDrop dikenal). Default-nya watcher hanya
melaporkan. Multi-wallet maks 10 mint barengan paralel, tiap wallet
nonce/cap sendiri, satu gagal tidak menghentikan lain, hasil per
wallet. Entri yang gagal TIDAK ditandai selesai: dicoba lagi ronde
berikutnya sampai watch_max_mint_attempts hanya untuk wallet yang
belum berhasil; wallet sukses dan wallet unknown (outcome tx belum
pasti) tidak di-mint ulang saat retry.
"""
import copy
import hashlib
import inspect
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from .bot import MintBot
from .chains import parse_opensea_link
from .keys import MAX_WALLETS, validate_wallet_keys
from .notify import notify_result, safe_error
from .rpc import RpcClient
from .seadrop import SeaDropError, probe_drop, resolve_config_target
from .secp256k1 import private_to_address


def plan_for_entry(cfg, entry, probe, now=None):
    """Rencana mint dari snapshot drop, atau None + alasan."""
    drop = probe["public_drop"]
    label = entry.get("label") or probe["nft_contract"]
    if probe.get("nft_has_code") is False:
        return None, "kontrak NFT tidak punya code (eth_getCode kosong)"
    if probe.get("seadrop_has_code") is False:
        return None, "kontrak SeaDrop tidak punya code (eth_getCode kosong)"
    if probe.get("seadrop_known") is False and not probe.get(
            "allow_unverified_seadrop_contract"):
        return None, ("seadrop_contract tidak dikenal; ditolak "
                      "(kontrak palsu penerima value)")
    if probe.get("fee_recipient_known") is False and not probe.get(
            "allow_unverified_fee_recipient"):
        return None, ("fee_recipient tidak dikenal; ditolak "
                      "(penerima fee palsu)")
    if now is not None and drop.get("end_time") and now > drop["end_time"]:
        return None, "drop sudah berakhir (endTime lewat)"
    if not drop["configured"]:
        reason = ("allowlist/signed saja, tidak ada public drop"
                  if probe["has_allowlist"] else "belum ada public drop")
        return None, reason
    if drop["max_per_wallet"] and cfg.quantity > drop["max_per_wallet"]:
        return None, ("quantity %d melebihi batas per wallet %d"
                      % (cfg.quantity, drop["max_per_wallet"]))
    total = drop["mint_price_wei"] * cfg.quantity
    if total > cfg.max_value_wei:
        return None, ("total harga %d wei melebihi max_value_wei %d"
                      % (total, cfg.max_value_wei))
    total_cost_cap = cfg.effective_max_total_cost_wei() \
        if hasattr(cfg, "effective_max_total_cost_wei") else 0
    if total_cost_cap and total >= total_cost_cap:
        return None, ("total harga %d wei menelan cap total "
                      "mint+gas %d wei; tidak ada ruang gas, "
                      "fee fleksibel tidak menaikkan cap total"
                      % (total, total_cost_cap))
    return {
        "label": label,
        "chain_id": getattr(cfg, "chain_id", None),
        "nft_contract": probe["nft_contract"],
        "quantity": cfg.quantity,
        "mint_price_wei": drop["mint_price_wei"],
        "total_value_wei": total,
        "start_time": drop["start_time"],
        "end_time": drop["end_time"],
        "max_per_wallet": drop["max_per_wallet"],
    }, ""


def diff_snapshots(old, new):
    """Daftar perubahan antar snapshot drop (kosong = tidak berubah)."""
    if old is None:
        return ["snapshot pertama"]
    changes = []
    for key in ("configured", "mint_price_wei", "start_time", "end_time",
                "max_per_wallet", "fee_bps"):
        if old.get(key) != new.get(key):
            changes.append("%s: %s -> %s" % (key, old.get(key),
                                             new.get(key)))
    return changes


class Watcher:
    def __init__(self, cfg, rpc_factory, private_keys=None, log=print,
                 now=time.time, sleep=time.sleep, fetcher=None,
                 poster=None, dry_run=False):
        self.cfg = cfg
        self.rpc_factory = rpc_factory
        self.private_keys = validate_wallet_keys(
            list(private_keys or []), context="watcher")
        self.log = log
        self.now = now
        self.sleep = sleep
        self.fetcher = fetcher
        self.poster = poster
        self.dry_run = dry_run
        self.snapshots = {}     # kunci entri -> snapshot drop terakhir
        self.minted = set()     # entri selesai (semua wallet berhasil)
        self.attempts = {}      # kunci entri -> jumlah percobaan auto-mint
        self.exhausted = set()  # entri habis batas retry (belum selesai)
        self._wallet_done = {}  # kunci entri -> {alamat wallet berhasil}
        self._wallet_unknown = {}  # entri -> {wallet outcome belum pasti}
        self._log_lock = threading.Lock()

    def _entry_key(self, entry):
        return entry.get("link") or entry.get("contract") \
            or entry.get("collection_slug")

    def _rpc_for(self, entry_cfg):
        """RPC untuk chain entri ini. rpc_factory lama tanpa argumen
        tetap didukung; factory baru menerima entry_cfg."""
        try:
            params = inspect.signature(self.rpc_factory).parameters
            takes_arg = any(
                p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD,
                           p.VAR_POSITIONAL)
                for p in params.values())
        except (TypeError, ValueError):
            takes_arg = False
        if takes_arg:
            return self.rpc_factory(entry_cfg)
        # Factory lama terikat config dasar: hanya aman bila chain
        # entri sama dengan chain dasar; selain itu buat RPC dari
        # rpc_url entri sendiri supaya tidak salah chain diam-diam.
        if entry_cfg.chain_id == self.cfg.chain_id \
                and entry_cfg.rpc_url == self.cfg.rpc_url:
            return self.rpc_factory()
        return RpcClient(entry_cfg.rpc_url)

    def _entry_cfg(self, entry):
        """Config per entri: chain mengikuti link/slug/chain entri.

        Entri contract polos tanpa chain mewarisi chain config dasar
        (kompatibel lama). Entri link/slug di-resolve deployment
        chain+kontraknya dari API; entri chain eksplisit memakai
        chain itu + SeaDrop resmi chain itu."""
        entry_cfg = copy.copy(self.cfg)
        entry_cfg.mode = "seadrop"
        entry_cfg.contract = entry.get("contract", "")
        entry_cfg.collection_slug = entry.get("collection_slug", "")
        entry_cfg.target_link = entry.get("link", "")
        entry_cfg.watchlist = []
        if getattr(entry_cfg, "execution_id", ""):
            # execution_id config dasar diturunkan per entri supaya
            # dua drop beda tidak tabrakan fingerprint, retry entri
            # yang sama tetap ID yang sama persis.
            entry_key = entry.get("link") or entry.get("contract") \
                or entry.get("collection_slug") or ""
            entry_cfg.execution_id = "%s:%s" % (
                entry_cfg.execution_id,
                hashlib.sha256(entry_key.encode()).hexdigest()[:16])
        parsed = parse_opensea_link(entry_cfg.target_link) \
            if entry_cfg.target_link else {}
        want_chain = entry.get("chain") or parsed.get("chain") or ""
        want_contract = entry.get("contract") \
            or parsed.get("contract") or ""
        slug = parsed.get("slug") or entry_cfg.collection_slug
        if slug or want_chain:
            # Chain dasar hanya mempersempit bila entri tidak
            # membawa chain/link sendiri dan slug-nya legacy.
            if not want_chain and not entry_cfg.target_link:
                pass  # chain_id dasar mempersempit deployment slug
            else:
                entry_cfg.chain_id = 0
                entry_cfg.rpc_url = entry.get("rpc_url", "")
            resolve_config_target(
                entry_cfg, fetcher=self.fetcher, chain=want_chain,
                contract=want_contract,
                rpc_url=entry.get("rpc_url", ""))
        elif want_contract:
            if not entry_cfg.chain_id:
                raise SeaDropError(
                    "entri watchlist kontrak polos tanpa chain dan "
                    "config dasar chain otomatis; isi chain/link "
                    "entri atau chain_id config")
            if entry.get("rpc_url"):
                entry_cfg.rpc_url = entry["rpc_url"]
        return entry_cfg.validate()

    def poll_once(self):
        """Satu ronde pantau; return daftar event."""
        events = []
        for entry in self.cfg.watchlist:
            key = self._entry_key(entry)
            label = entry.get("label") or key
            try:
                entry_cfg = self._entry_cfg(entry)
                probe = probe_drop(entry_cfg, self._rpc_for(entry_cfg),
                                   fetcher=self.fetcher)
            except Exception as err:
                event = {"label": label, "status": "probe-error",
                         "error": str(err)}
                events.append(event)
                self.log("[watch %s] gagal baca drop: %s" % (label, err))
                continue
            snapshot = probe["public_drop"]
            changes = diff_snapshots(self.snapshots.get(key), snapshot)
            first = key not in self.snapshots
            self.snapshots[key] = snapshot
            plan, reason = plan_for_entry(entry_cfg, entry, probe,
                                          now=self.now())
            event = {"label": label, "status": "ok", "probe": probe,
                     "changes": changes, "plan": plan, "reason": reason}
            events.append(event)
            if first or changes:
                self.log("[watch %s] %s" % (label, "; ".join(changes)))
                if plan:
                    self.log(
                        "[watch %s] rencana mint: %d item, total %d wei, "
                        "buka %d, tutup %d"
                        % (label, plan["quantity"],
                           plan["total_value_wei"], plan["start_time"],
                           plan["end_time"]))
                else:
                    self.log("[watch %s] belum bisa mint: %s"
                             % (label, reason))
                notify_result(
                    self.cfg,
                    {"status": "watch-update", "label": label,
                     "to": probe["nft_contract"],
                     "value_wei": plan["total_value_wei"] if plan else 0,
                     "error": "" if plan else reason},
                    log=self.log, poster=self.poster)
            if plan:
                self._maybe_auto_mint(entry, entry_cfg, plan, event)
        return events

    def _maybe_auto_mint(self, entry, entry_cfg, plan, event):
        key = self._entry_key(entry)
        if not self.cfg.watch_auto_mint:
            event["auto_mint"] = "mati (watch_auto_mint=false)"
            return
        if key in self.minted:
            event["auto_mint"] = "sudah selesai auto-mint, dilewati"
            return
        if key in self.exhausted:
            event["auto_mint"] = (
                "batas retry %d percobaan habis, entri belum selesai "
                "dan tidak dicoba lagi" % self.cfg.watch_max_mint_attempts)
            return
        if not self.private_keys:
            event["auto_mint"] = "tidak ada key, hanya laporan"
            return
        if self.now() > plan["end_time"]:
            event["auto_mint"] = "drop sudah tutup"
            return
        done_wallets = self._wallet_done.setdefault(key, set())
        unknown_wallets = self._wallet_unknown.setdefault(key, set())
        pending_keys = []
        for index, private_key in enumerate(self.private_keys):
            try:
                wallet = private_to_address(private_key)
            except Exception:
                # Init wallet ini gagal: tetap masuk antrean supaya
                # one() melaporkan status error per wallet, bukan
                # menjatuhkan ronde/wallet lain di sini.
                wallet = ""
            if wallet not in done_wallets \
                    and wallet not in unknown_wallets:
                pending_keys.append((index, private_key))
        if not pending_keys:
            if len(done_wallets) >= len(self.private_keys):
                self.minted.add(key)
                event["auto_mint"] = "semua wallet sudah berhasil"
            else:
                event["auto_mint"] = (
                    "wallet tersisa outcome-nya unknown; tidak "
                    "dicoba ulang otomatis (anti dobel)")
                event["auto_mint_status"] = "unknown, cek manual"
            return
        self.attempts[key] = self.attempts.get(key, 0) + 1

        def safe_log(message):
            with self._log_lock:
                try:
                    self.log(message)
                except Exception:
                    pass  # log rusak tidak menjatuhkan hasil

        def one(index_key):
            index, private_key = index_key
            wallet = ""
            # SEMUA init di dalam try: private_to_address,
            # rpc_factory (_rpc_for), dan MintBot. Satu wallet
            # gagal init jadi status error wallet itu saja.
            try:
                wallet = private_to_address(private_key)
                bot = MintBot(
                    entry_cfg, self._rpc_for(entry_cfg), private_key,
                    log=lambda m: safe_log("[wallet %d %s] %s"
                                           % (index + 1, wallet, m)),
                    now=self.now, sleep=self.sleep,
                    fetcher=self.fetcher, poster=self.poster,
                    label=plan["label"])
                wallet = bot.sender
                result = bot.run(dry_run=self.dry_run)
            except Exception as err:
                if getattr(err, "idempotency_status", "") == "success":
                    result = {"status": "success", "wallet": wallet,
                              "label": plan["label"],
                              "tx_hash": getattr(err, "tx_hash", "")}
                    notify_result(self.cfg, result, log=safe_log,
                                  poster=self.poster)
                    result = dict(result)
                    result["wallet_index"] = index + 1
                    result["wallet_count"] = len(self.private_keys)
                    return result
                unknown = getattr(err, "kind", "") in (
                        "unknown", "idempotency") or \
                    "cek manual" in str(err) or \
                    "receipt tidak muncul" in str(err) or \
                    "broadcast gagal" in str(err)
                result = {"status": "unknown" if unknown else "error",
                          "wallet": wallet,
                          "label": plan["label"],
                          "error": safe_error(err,
                                              secrets=(private_key,))}
                notify_result(self.cfg, result, log=safe_log,
                              poster=self.poster)
            result = dict(result)
            result.setdefault("wallet", wallet)
            if result.get("error"):
                result["error"] = safe_error(
                    result["error"], secrets=(private_key,))
            result["wallet_index"] = index + 1
            result["wallet_count"] = len(self.private_keys)
            return result

        # Maks 10 wallet mint barengan paralel; satu gagal/unknown
        # tidak menghentikan wallet lain ronde ini.
        with ThreadPoolExecutor(
                max_workers=min(MAX_WALLETS, len(pending_keys))) as pool:
            results = list(pool.map(one, pending_keys))
        for result in results:
            if result.get("status") in ("success", "dry-run") \
                    and result.get("wallet"):
                done_wallets.add(result["wallet"])
            elif result.get("status") == "unknown" \
                    and result.get("wallet"):
                unknown_wallets.add(result["wallet"])
        event["auto_mint"] = results
        event["auto_mint_attempt"] = self.attempts[key]
        if len(done_wallets) >= len(self.private_keys):
            self.minted.add(key)
            event["auto_mint_status"] = "selesai"
            return
        if len(done_wallets) + len(unknown_wallets) \
                >= len(self.private_keys):
            event["auto_mint_status"] = (
                "sebagian unknown, tidak dicoba ulang otomatis "
                "(%d/%d wallet berhasil, %d unknown cek manual)"
                % (len(done_wallets), len(self.private_keys),
                   len(unknown_wallets)))
            return
        # Gagal sebagian/semua: TIDAK ditandai selesai. Retry ronde
        # berikutnya hanya untuk wallet yang belum berhasil, sampai
        # batas watch_max_mint_attempts.
        if self.attempts[key] >= self.cfg.watch_max_mint_attempts:
            self.exhausted.add(key)
            event["auto_mint_status"] = (
                "gagal, batas retry %d habis (%d/%d wallet berhasil)"
                % (self.cfg.watch_max_mint_attempts, len(done_wallets),
                   len(self.private_keys)))
            self.log("[watch %s] auto-mint gagal, batas retry habis; "
                     "entri tidak ditandai selesai" % plan["label"])
        else:
            event["auto_mint_status"] = (
                "gagal sebagian/semua, akan retry ronde berikutnya "
                "(percobaan %d/%d, %d/%d wallet berhasil)"
                % (self.attempts[key], self.cfg.watch_max_mint_attempts,
                   len(done_wallets), len(self.private_keys)))
            self.log("[watch %s] auto-mint belum selesai, retry ronde "
                     "berikutnya (%d/%d)"
                     % (plan["label"], self.attempts[key],
                        self.cfg.watch_max_mint_attempts))

    def run(self, max_rounds=None):
        rounds = max_rounds
        if rounds is None:
            rounds = self.cfg.watch_max_rounds
        done = 0
        all_events = []
        while True:
            all_events.extend(self.poll_once())
            done += 1
            if rounds and done >= rounds:
                break
            self.sleep(self.cfg.watch_interval_seconds)
        self.log("watcher selesai: %d ronde" % done)
        return all_events
