"""Watcher: pantau daftar kontrak/slug, deteksi drop publik baru/berubah.

Tiap ronde, watcher membaca public drop tiap entri watchlist secara
read-only, membandingkannya dengan snapshot sebelumnya, dan melaporkan
perubahan (drop baru terkonfigurasi, harga/jam/batas berubah). Untuk
drop yang terkonfigurasi, watcher menyusun rencana mint (harga total,
quantity, jam buka, lolos cap atau tidak).

Mint otomatis HANYA berjalan kalau config watch_auto_mint=True secara
eksplisit DAN private key diberikan; jalur mint-nya tetap jalur bot
biasa (simulasi wajib, cap value, cek calldata berbahaya, deteksi
allowlist). Default-nya watcher hanya melaporkan.
"""
import copy
import time

from .bot import MintBot
from .notify import notify_result
from .seadrop import SeaDropError, probe_drop


def plan_for_entry(cfg, entry, probe):
    """Rencana mint dari snapshot drop, atau None + alasan."""
    drop = probe["public_drop"]
    label = entry.get("label") or probe["nft_contract"]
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
    return {
        "label": label,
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
        self.private_keys = private_keys or []
        self.log = log
        self.now = now
        self.sleep = sleep
        self.fetcher = fetcher
        self.poster = poster
        self.dry_run = dry_run
        self.snapshots = {}     # kunci entri -> snapshot drop terakhir
        self.minted = set()     # entri yang sudah auto-mint (sekali saja)

    def _entry_key(self, entry):
        return entry.get("contract") or entry.get("collection_slug")

    def poll_once(self):
        """Satu ronde pantau; return daftar event."""
        events = []
        for entry in self.cfg.watchlist:
            key = self._entry_key(entry)
            label = entry.get("label") or key
            entry_cfg = copy.copy(self.cfg)
            entry_cfg.mode = "seadrop"
            entry_cfg.contract = entry.get("contract", "")
            entry_cfg.collection_slug = entry.get("collection_slug", "")
            try:
                probe = probe_drop(entry_cfg, self.rpc_factory(),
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
            plan, reason = plan_for_entry(self.cfg, entry, probe)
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
            event["auto_mint"] = "sudah pernah auto-mint, dilewati"
            return
        if not self.private_keys:
            event["auto_mint"] = "tidak ada key, hanya laporan"
            return
        if self.now() > plan["end_time"]:
            event["auto_mint"] = "drop sudah tutup"
            return
        # Jalur bot biasa: simulasi wajib, cap, cek bahaya, allowlist.
        results = []
        for private_key in self.private_keys:
            bot = MintBot(entry_cfg, self.rpc_factory(), private_key,
                          log=self.log, now=self.now, sleep=self.sleep,
                          fetcher=self.fetcher, poster=self.poster,
                          label=plan["label"])
            try:
                results.append(bot.run(dry_run=self.dry_run))
            except Exception as err:
                result = {"status": "error", "wallet": bot.sender,
                          "label": plan["label"], "error": str(err)}
                notify_result(self.cfg, result, log=self.log,
                              poster=self.poster)
                results.append(result)
        self.minted.add(key)
        event["auto_mint"] = results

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
