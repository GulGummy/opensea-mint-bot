"""Alur utama: klaim idempotency persisten -> simulasi wajib ->
pre-sign -> tunggu jam buka -> broadcast -> pantau receipt ->
speed-up kalau pending -> berhenti kalau revert.

Wallet wajib burner khusus mint ini: transaksi terjadwal ditandatangani
sebelum jam buka dengan nonce pending saat itu. Eksekusi diklaim di
state lokal sebelum broadcast dan hash+nonce disimpan sebelum kirim;
tx unknown/timeout pada run ulang ditolak sampai tx lama dicek
(receipt/tx/nonce) dan terbukti revert, tidak pernah dibroadcast,
atau nonce-nya belum terpakai (eksekusi baru memakai nonce sama =
replacement, bukan mint kedua). Lock file per eksekusi mengikat
proses lain di mesin yang sama; lock nonce per wallet tetap
mengkoordinasikan bot dalam proses yang sama.
"""
import threading
import time

from .config import build_generic_calldata, check_calldata_safety
from .gas import GasError, check_total_fee_cap, estimate_fees
from .idempotency import (IdempotencyError, IdempotencyStore,
                          execution_key)
from .notify import notify_result, safe_error
from .rpc import RpcError, hex_to_int
from .seadrop import prepare_seadrop_mint
from .secp256k1 import private_to_address
from .tx import sign_eip1559, tx_hash


class MintError(Exception):
    def __init__(self, message, kind="", tx_hash="",
                 idempotency_status=""):
        super().__init__(message)
        self.kind = kind
        self.tx_hash = tx_hash
        self.idempotency_status = idempotency_status


# Lock nonce per (chain, wallet) dalam proses ini: dua MintBot wallet
# sama tidak sign/broadcast bersamaan dengan nonce yang sama.
_NONCE_LOCKS = {}
_NONCE_LOCKS_GUARD = threading.Lock()


def _nonce_lock(chain_id, sender):
    key = (chain_id, sender.lower())
    with _NONCE_LOCKS_GUARD:
        return _NONCE_LOCKS.setdefault(key, threading.Lock())


def decode_revert(err: RpcError) -> str:
    data = err.data
    if isinstance(data, dict):
        data = data.get("data") or data.get("result")
    if isinstance(data, str) and data.startswith("0x08c379a0"):
        raw = bytes.fromhex(data[10:])
        if len(raw) >= 64:
            length = int.from_bytes(raw[32:64], "big")
            return raw[64:64 + length].decode("utf-8", "replace")
    return str(err)


class MintBot:
    def __init__(self, cfg, rpc, private_key: int, log=print,
                 now=time.time, sleep=time.sleep, fetcher=None,
                 poster=None, label=""):
        self.cfg = cfg
        self.rpc = rpc
        self.key = private_key
        self.sender = private_to_address(private_key)
        self.log = log
        self.now = now
        self.sleep = sleep
        self.fetcher = fetcher
        self.poster = poster
        self.label = label
        self._last_fees = None
        self._idem_store = None
        self._idem_key = ""
        self._idem_broadcast_attempted = False
        self._idem_terminal_status = ""

    # --- persiapan -----------------------------------------------------
    def prepare(self):
        cfg = self.cfg
        if cfg.mode == "seadrop":
            to, data, value, open_ts, _drop = prepare_seadrop_mint(
                cfg, self.rpc, self.sender, log=self.log,
                fetcher=self.fetcher, now=self.now())
            return to, data, value, open_ts
        data = build_generic_calldata(cfg)
        return cfg.contract, data, cfg.value_wei, cfg.open_timestamp

    def simulate(self, to, data, value):
        """eth_call wajib. Revert di sini = berhenti sebelum kirim apa pun.

        Catatan jujur: sebelum jam buka, simulasi mint yang belum dibuka
        memang bisa revert (mis. "not started"). Itu dilaporkan apa adanya;
        pakai --skip-simulation-before-open hanya kalau sadar risikonya.
        """
        tx = {"from": self.sender, "to": to, "data": "0x" + data.hex(),
              "value": hex(value)}
        try:
            self.rpc.call("eth_call", [tx, "latest"])
        except RpcError as err:
            raise MintError("simulasi revert: %s" % decode_revert(err)) from err
        self.log("simulasi eth_call OK")

    def estimate_gas(self, to, data, value) -> int:
        if self.cfg.gas_limit:
            return self.cfg.gas_limit
        tx = {"from": self.sender, "to": to, "data": "0x" + data.hex(),
              "value": hex(value)}
        try:
            est = hex_to_int(self.rpc.call("eth_estimateGas", [tx]))
        except RpcError as err:
            raise MintError("estimasi gas gagal: %s"
                            % decode_revert(err)) from err
        if est <= 0:
            raise MintError("estimasi gas dari RPC tidak valid (%d); "
                            "berhenti" % est)
        # Estimasi raksasa dari RPC berbohong tertangkap cap total fee
        # di sign()/run() sebelum tanda tangan apa pun dibuat.
        return int(est * 1.2) + 5000  # margin 20% + buffer

    def fees(self, bump: float = 1.0):
        """Fee otomatis (feeHistory/baseFee/gasPrice) dengan cap keras."""
        try:
            fees = estimate_fees(
                self.rpc, self.cfg, bump=bump,
                previous=self._last_fees if bump > 1.0 else None)
        except GasError as err:
            raise MintError(str(err)) from err
        self._last_fees = fees
        return fees

    def sign(self, to, data, value, nonce, gas_limit, bump=1.0) -> bytes:
        # Gerbang terakhir sebelum tanda tangan: calldata aman, value
        # dalam cap, dan gas_limit * maxFeePerGas dalam cap total fee.
        check_calldata_safety(data, value, self.cfg.max_value_wei)
        priority, max_fee = self.fees(bump)
        try:
            check_total_fee_cap(self.cfg, gas_limit, max_fee,
                                value_wei=value)
        except GasError as err:
            raise MintError(str(err)) from err
        return sign_eip1559(self.key, self.cfg.chain_id, nonce, priority,
                            max_fee, gas_limit, to, value, data)

    def summary_lines(self, to, data, value, gas_limit, max_fee):
        """Ringkasan tujuan sebelum sign/broadcast (bukan buta)."""
        cfg = self.cfg
        function = (cfg.function_signature if cfg.mode == "generic"
                    else "mintPublic(address,address,address,uint256)")
        total_fee = gas_limit * max_fee
        lines = [
            "ringkasan mint: chain %d, mode %s" % (cfg.chain_id, cfg.mode),
            "  pengirim %s" % self.sender,
            "  kontrak tujuan %s" % to,
            "  fungsi %s selector 0x%s"
            % (function, data[:4].hex() if len(data) >= 4 else "-"),
            "  value %d wei (cap max_value_wei %d wei)"
            % (value, cfg.max_value_wei),
            "  gas_limit %d, maxFeePerGas %d wei (batas awal %s, "
            "flex %s%%, batas efektif %s)"
            % (gas_limit, max_fee,
               ("%d wei" % cfg.max_fee_per_gas_wei)
               if cfg.max_fee_per_gas_wei else "tidak diisi",
               getattr(cfg, "fee_flex_percent", 0),
               ("%d wei" % cfg.effective_max_fee_per_gas_wei())
               if cfg.max_fee_per_gas_wei else "tidak diisi"),
            "  total fee terburuk %d wei (cap keras "
            "max_total_fee_wei %d wei)"
            % (total_fee, cfg.max_total_fee_wei),
            "  pengeluaran terburuk value+fee %d wei (cap keras "
            "total mint+gas %d wei)"
            % (value + total_fee,
               cfg.effective_max_total_cost_wei()),
        ]
        if cfg.mode == "seadrop":
            lines.append(
                "  NFT %s, quantity %d/wallet, fee_recipient %s"
                % (cfg.contract or cfg.collection_slug, cfg.quantity,
                   cfg.fee_recipient))
        return lines

    # --- idempotency ---------------------------------------------------
    def _idem_update(self, status, phase, error="", strict=True,
                     **fields):
        """Update state klaim; strict sebelum broadcast, best-effort
        sesudah broadcast (tx sudah terkirim, state claimed+hash
        tetap cukup untuk recovery run berikutnya)."""
        if not self._idem_store or not self._idem_key:
            return None
        if status in ("success", "reverted", "failed"):
            self._idem_terminal_status = status
        try:
            return self._idem_store.update(
                self._idem_key, now=self.now(), status=status,
                phase=phase,
                last_error=safe_error(error, secrets=(self.key,))[:300]
                if error else "",
                **fields)
        except Exception as err:
            if strict:
                raise MintError(
                    "state idempotency gagal disimpan sebelum "
                    "broadcast (%s); berhenti, tidak kirim tx"
                    % safe_error(err, secrets=(self.key,)),
                    kind="idempotency") from err
            self.log("peringatan: state idempotency gagal diupdate "
                     "sesudah broadcast (%s); klaim+hash lama tetap "
                     "tersimpan untuk recovery" % err)
            return None

    def _receipt_proof(self, receipt, expected_hash):
        """(status, block) receipt valid, atau (None, None)."""
        if not isinstance(receipt, dict):
            return None, None
        receipt_hash = receipt.get("transactionHash")
        if receipt_hash is not None and str(receipt_hash).lower() \
                != str(expected_hash).lower():
            return None, None
        if receipt.get("status") is None:
            return None, None
        try:
            status = hex_to_int(receipt.get("status"))
            block = hex_to_int(receipt.get("blockNumber"))
        except RpcError:
            return None, None
        if status not in (0, 1):
            return None, None
        return status, block

    def _check_old_tx(self, record):
        """Cek tx lama sebelum klaim boleh dilepas/diklaim ulang.

        Return (action, detail): action "reclaim" hanya bila tx lama
        terbukti revert, terbukti tidak pernah dibroadcast, atau
        hash/nonce-nya terbukti belum terpakai di chain (eksekusi
        baru dipaksa nonce sama). Selain itu "success"/"unknown":
        eksekusi baru ditolak, tidak mint kedua.
        """
        status = record.get("status")
        hashes = [h for h in (record.get("hashes") or [])
                  if isinstance(h, str)]
        if record.get("tx_hash") and record["tx_hash"] not in hashes:
            hashes.append(record["tx_hash"])
        nonce = record.get("nonce")
        if status == "failed" and not record.get(
                "broadcast_attempted"):
            return "reclaim", {"reason": "gagal sebelum broadcast",
                               "forced_nonce": None}
        if status == "claimed" and not hashes and nonce is None:
            # Lock eksekusi berhasil didapat pemanggil, jadi proses
            # lama sudah mati. Broadcast hanya terjadi sesudah
            # hash+nonce disimpan, jadi klaim tanpa hash terbukti
            # belum pernah dibroadcast.
            return "reclaim", {"reason": "klaim lama tanpa hash, "
                               "proses lama mati sebelum broadcast",
                               "forced_nonce": None}
        if not hashes or not isinstance(nonce, int) \
                or isinstance(nonce, bool) or nonce < 0:
            return "unknown", {"reason": "record klaim tanpa "
                               "hash/nonce valid"}
        for tx_hash_old in hashes:
            if len(tx_hash_old) != 66 \
                    or not tx_hash_old.startswith("0x"):
                return "unknown", {"reason": "hash tx lama tidak "
                                   "valid di state"}
            try:
                int(tx_hash_old[2:], 16)
            except ValueError:
                return "unknown", {"reason": "hash tx lama bukan "
                                   "hex di state"}
        # 1) Receipt semua hash (termasuk replacement nonce sama):
        #    satu sukses = mint sudah terjadi; satu revert = nonce
        #    terpakai tx revert itu, hash lain nonce sama tidak
        #    bisa mined lagi.
        reverted_hash = ""
        for tx_hash_old in hashes:
            try:
                receipt = self.rpc.call(
                    "eth_getTransactionReceipt", [tx_hash_old])
            except RpcError as err:
                return "unknown", {
                    "reason": "receipt tx lama tidak bisa dicek "
                              "(%s)" % err, "tx_hash": tx_hash_old}
            if receipt:
                proof, block = self._receipt_proof(
                    receipt, tx_hash_old)
                if proof == 1:
                    return "success", {"tx_hash": tx_hash_old,
                                       "block": block}
                if proof == 0:
                    reverted_hash = tx_hash_old
                    continue
                return "unknown", {
                    "reason": "receipt tx lama belum terbukti "
                              "sukses/revert", "tx_hash": tx_hash_old}
        if reverted_hash:
            return "reclaim", {"reason": "tx lama revert di chain",
                               "tx_hash": reverted_hash,
                               "forced_nonce": None}
        if status == "success":
            # Sukses sudah terbukti saat dicatat; RPC yang sekarang
            # tidak menemukan receipt tidak boleh melepas klaim.
            return "success", {"tx_hash": hashes[-1], "block": None}
        if status == "reverted":
            return "unknown", {
                "reason": "state mencatat revert tetapi receipt "
                          "revert tidak terkonfirmasi ulang",
                "tx_hash": hashes[-1]}
        # 2) Tx object: pending/mined tanpa receipt = unknown.
        for tx_hash_old in hashes:
            try:
                tx = self.rpc.call("eth_getTransactionByHash",
                                   [tx_hash_old])
            except RpcError as err:
                return "unknown", {
                    "reason": "tx lama tidak bisa dicek (%s)" % err,
                    "tx_hash": tx_hash_old}
            if tx is None:
                continue
            if not isinstance(tx, dict):
                return "unknown", {"reason": "tx lama bentuknya "
                                   "tidak valid",
                                   "tx_hash": tx_hash_old}
            try:
                tx_nonce = hex_to_int(tx.get("nonce"))
                tx_value = hex_to_int(tx.get("value"))
            except RpcError:
                return "unknown", {"reason": "tx lama nonce/value "
                                   "tidak valid",
                                   "tx_hash": tx_hash_old}
            tx_input = str(tx.get("input") or tx.get("data") or "")
            import hashlib as _hashlib
            input_hash = ""
            if tx_input.startswith("0x"):
                try:
                    input_hash = "0x" + _hashlib.sha256(
                        bytes.fromhex(tx_input[2:])).hexdigest()
                except ValueError:
                    input_hash = ""
            if str(tx.get("hash") or tx_hash_old).lower() \
                    != tx_hash_old.lower() \
                    or str(tx.get("from") or "").lower() \
                    != self.sender.lower() \
                    or str(tx.get("to") or "").lower() \
                    != str(record.get("to") or "").lower() \
                    or tx_value != int(record.get("value_wei") or 0) \
                    or input_hash != record.get("data_hash"):
                return "unknown", {
                    "reason": "tx lama di RPC tidak cocok intent "
                              "klaim; cek manual",
                    "tx_hash": tx_hash_old}
            # Replacement sah hanya nonce sama persis. Hash lama
            # hasil refresh nonce sebelum broadcast boleh nonce
            # lebih kecil; yang menentukan nonce klaim terakhir.
            if tx_nonce > nonce:
                return "unknown", {
                    "reason": "tx lama nonce %d di atas nonce klaim "
                              "%d; cek manual" % (tx_nonce, nonce),
                    "tx_hash": tx_hash_old}
            return "unknown", {
                "reason": "tx lama masih pending/mined tanpa "
                          "receipt final", "tx_hash": tx_hash_old}
        # 3) Nonce chain: terpakai/pending = unknown; belum terpakai
        #    = klaim ulang dipaksa nonce sama, jadi tx lama yang
        #    mungkin masih beredar di mempool lain hanya bisa jadi
        #    replacement nonce sama, bukan mint kedua.
        try:
            latest = hex_to_int(self.rpc.call(
                "eth_getTransactionCount", [self.sender, "latest"]))
            pending = hex_to_int(self.rpc.call(
                "eth_getTransactionCount", [self.sender, "pending"]))
        except RpcError as err:
            return "unknown", {"reason": "nonce wallet tidak bisa "
                               "dicek (%s)" % err,
                               "tx_hash": hashes[-1]}
        if latest > nonce:
            return "unknown", {
                "reason": "nonce %d sudah terpakai di chain tetapi "
                          "receipt hash klaim tidak ketemu "
                          "(replacement lain?); cek manual" % nonce,
                "tx_hash": hashes[-1]}
        if pending > nonce:
            return "unknown", {
                "reason": "nonce %d masih pending di RPC; tx lama "
                          "belum final" % nonce,
                "tx_hash": hashes[-1]}
        if pending < nonce:
            return "unknown", {
                "reason": "nonce pending RPC %d mundur dari nonce "
                          "klaim %d; RPC tidak konsisten"
                          % (pending, nonce), "tx_hash": hashes[-1]}
        return "reclaim", {"reason": "tx lama tidak ketemu dan "
                           "nonce %d belum terpakai" % nonce,
                           "tx_hash": hashes[-1],
                           "forced_nonce": nonce}

    # --- eksekusi ------------------------------------------------------
    def _check_before_broadcast(self, to, data, value, open_ts,
                                skip_simulation_before_open,
                                dry_run=False):
        cfg = self.cfg
        before_open = open_ts is not None and self.now() < open_ts
        if before_open and skip_simulation_before_open:
            self.log("simulasi dilewati sebelum jam buka (pilihan pengguna); "
                     "tetap simulasi ulang tepat sebelum broadcast")
        else:
            self.simulate(to, data, value)
        gas_limit = self.estimate_gas(to, data, value) \
            if not (before_open and skip_simulation_before_open) \
            else (cfg.gas_limit or 300000)
        _priority, max_fee = self.fees()
        for line in self.summary_lines(to, data, value, gas_limit,
                                       max_fee):
            self.log(line)
        try:
            check_total_fee_cap(cfg, gas_limit, max_fee,
                                value_wei=value)
        except GasError as err:
            if not dry_run:
                raise MintError(str(err)) from err
            self.log("peringatan dry-run: %s (broadcast akan ditolak)"
                     % err)
        return gas_limit, before_open

    def run(self, dry_run=False, skip_simulation_before_open=False):
        cfg = self.cfg
        if not cfg.chain_id or not cfg.rpc_url:
            raise MintError(
                "chain target belum di-resolve dari link/API "
                "(chain_id/rpc_url kosong); resolve dulu, bot tidak "
                "menebak chain")
        chain = hex_to_int(self.rpc.call("eth_chainId", []))
        if chain != cfg.chain_id:
            raise MintError("chain_id RPC %d != config %d; berhenti"
                            % (chain, cfg.chain_id))
        to, data, value, open_ts = self.prepare()
        check_calldata_safety(data, value, cfg.max_value_wei)
        self.log("pengirim %s -> %s value %d wei" % (self.sender, to, value))

        if dry_run:
            gas_limit, _before_open = self._check_before_broadcast(
                to, data, value, open_ts,
                skip_simulation_before_open, dry_run=True)
            self.log("dry-run selesai: tidak ada transaksi dikirim")
            result = {"status": "dry-run", "wallet": self.sender,
                      "to": to, "value_wei": value,
                      "quantity": cfg.quantity, "gas_limit": gas_limit}
            if self.label:
                result["label"] = self.label
            notify_result(cfg, result, log=self.log, poster=self.poster)
            return result

        # Klaim idempotency SEBELUM simulasi/broadcast: run ulang
        # sesudah unknown/timeout/restart berhenti di sini sampai
        # tx lama dicek, bukan mint kedua.
        execution_id = getattr(cfg, "execution_id", "") or ""
        key, fingerprint, payload = execution_key(
            cfg.chain_id, self.sender, to, data, cfg.quantity,
            execution_id=execution_id)
        store = IdempotencyStore(
            getattr(cfg, "state_file", "") or None)
        self._idem_store = store
        self._idem_key = key
        self._idem_broadcast_attempted = False
        self._idem_terminal_status = ""
        try:
            with store.execution_lock(key) as acquired:
                if not acquired:
                    raise MintError(
                        "eksekusi mint yang sama sedang berjalan di "
                        "proses lain (klaim idempotency aktif); "
                        "ditolak, tidak mint dobel",
                        kind="idempotency",
                        idempotency_status="claimed")
                record, claimed_new = store.claim(
                    key, fingerprint, payload, value,
                    execution_id=execution_id, now=self.now())
                forced_nonce = None
                if not claimed_new:
                    action, detail = self._check_old_tx(record)
                    old_hash = detail.get("tx_hash") or \
                        record.get("tx_hash") or ""
                    if action == "success":
                        self._idem_update(
                            "success", "recovered-success",
                            strict=False, tx_hash=old_hash)
                        raise MintError(
                            "mint eksekusi ini sudah berhasil "
                            "sebelumnya (tx %s); ditolak, tidak "
                            "mint kedua. Mint lain yang disengaja "
                            "wajib execution_id baru" % old_hash,
                            kind="idempotency", tx_hash=old_hash,
                            idempotency_status="success")
                    if action != "reclaim":
                        self._idem_update(
                            "unknown", "recovery-blocked",
                            error=detail.get("reason", ""),
                            strict=False, tx_hash=old_hash or None)
                        raise MintError(
                            "tx eksekusi sebelumnya status %s belum "
                            "final (%s; tx %s); ditolak, cek manual, "
                            "tidak mint kedua"
                            % (record.get("status"),
                               detail.get("reason", "unknown"),
                               old_hash or "-"),
                            kind="idempotency", tx_hash=old_hash,
                            idempotency_status="unknown")
                    self.log(
                        "klaim lama dilepas sesudah cek tx lama: %s"
                        % detail.get("reason", "reclaim"))
                    forced_nonce = detail.get("forced_nonce")
                    record, _claimed = store.claim(
                        key, fingerprint, payload, value,
                        execution_id=execution_id, now=self.now(),
                        reclaim=True)
                try:
                    return self._run_claimed(
                        to, data, value, open_ts,
                        skip_simulation_before_open,
                        forced_nonce=forced_nonce)
                except BaseException as err:
                    if not self._idem_terminal_status:
                        unknown = self._idem_broadcast_attempted or \
                            getattr(err, "kind", "") in (
                                "unknown", "idempotency")
                        self._idem_update(
                            "unknown" if unknown else "failed",
                            "unknown" if unknown
                            else "failed-before-broadcast",
                            error=str(err), strict=False,
                            broadcast_attempted=(
                                self._idem_broadcast_attempted))
                    raise
        except IdempotencyError as err:
            raise MintError(str(err), kind="idempotency",
                            idempotency_status="unknown") from err

    def _run_claimed(self, to, data, value, open_ts,
                     skip_simulation_before_open, forced_nonce=None):
        cfg = self.cfg
        gas_limit, before_open = self._check_before_broadcast(
            to, data, value, open_ts, skip_simulation_before_open)
        with _nonce_lock(cfg.chain_id, self.sender):
            pending = hex_to_int(self.rpc.call(
                "eth_getTransactionCount", [self.sender, "pending"]))
            if forced_nonce is not None and pending != forced_nonce:
                raise MintError(
                    "nonce pending RPC %d tidak sama nonce klaim "
                    "lama %d sesudah recovery; berhenti cek manual, "
                    "tidak mint kedua" % (pending, forced_nonce),
                    kind="unknown")
            nonce = pending
            raw = self.sign(to, data, value, nonce, gas_limit)
            # Hash+nonce persisten SEBELUM tunggu/broadcast.
            self._idem_store.mark_signed(
                self._idem_key, nonce, tx_hash(raw), now=self.now())
            self.log("tx sudah ditandatangani (nonce %d), menunggu jam buka"
                     % nonce)

            if open_ts is not None:
                while self.now() < open_ts:
                    remaining = open_ts - self.now()
                    self.sleep(min(cfg.poll_interval_seconds,
                                   max(remaining, 0)))
            if before_open and skip_simulation_before_open:
                self.simulate(to, data, value)
            if before_open:
                raw, nonce = self._refresh_nonce(
                    raw, to, data, value, nonce, gas_limit)
            return self._broadcast_and_watch(
                raw, to, data, value, nonce, gas_limit)

    def _refresh_nonce(self, raw, to, data, value, nonce, gas_limit):
        """Cek nonce pending sebelum broadcast tx terjadwal.

        Sama = pakai tx pre-signed. Naik (tx lain wallet ini masuk
        selama menunggu) = simulasi ulang + sign ulang nonce baru
        dengan cap yang sama. Turun = RPC tidak konsisten, berhenti.
        """
        pending = hex_to_int(self.rpc.call(
            "eth_getTransactionCount", [self.sender, "pending"]))
        if pending == nonce:
            return raw, nonce
        if pending < nonce:
            raise MintError(
                "nonce pending RPC %d mundur dari nonce terjadwal %d; "
                "berhenti, tidak broadcast" % (pending, nonce))
        self.log("nonce berubah selama menunggu (%d -> %d); simulasi "
                 "ulang + sign ulang" % (nonce, pending))
        self.simulate(to, data, value)
        raw = self.sign(to, data, value, pending, gas_limit)
        # Tx lama nonce lebih kecil belum pernah dibroadcast;
        # hash/nonce baru disimpan sebelum broadcast.
        if self._idem_store and self._idem_key:
            self._idem_store.mark_signed(
                self._idem_key, pending, tx_hash(raw), now=self.now())
        return raw, pending

    def _receipt_status(self, receipt, current_hash):
        """Return 0/1, atau None bila receipt belum bisa dipercaya.

        Receipt tanpa status (node lama/parsial) TIDAK boleh dibaca
        sebagai revert (hex_to_int(None)=0) atau sukses. Hash yang
        tidak cocok dan status selain 0/1 juga ditolak sebagai bukti;
        pemanggil terus polling sampai timeout lalu minta cek manual.
        """
        if not isinstance(receipt, dict):
            self.log("receipt bukan object; polling lanjut")
            return None
        tx_hash = receipt.get("transactionHash")
        if tx_hash is not None and str(tx_hash).lower() != \
                str(current_hash).lower():
            self.log("receipt hash tidak cocok; polling lanjut")
            return None
        if "status" not in receipt or receipt.get("status") is None:
            self.log("receipt tanpa status; belum dianggap sukses/"
                     "revert, polling lanjut")
            return None
        try:
            status = hex_to_int(receipt.get("status"))
            hex_to_int(receipt.get("blockNumber"))
        except RpcError:
            self.log("receipt status/blockNumber tidak valid; "
                     "polling lanjut")
            return None
        if status not in (0, 1):
            self.log("receipt status %d tidak dikenal; polling lanjut"
                     % status)
            return None
        return status

    def _broadcast_and_watch(self, raw, to, data, value, nonce, gas_limit):
        cfg = self.cfg
        bump = 1.0
        attempts = 0
        current_hash = self._send_recorded(raw, nonce)
        self.log("broadcast: %s" % current_hash)
        deadline = self.now() + cfg.receipt_timeout_seconds
        pending_since = self.now()
        while self.now() < deadline:
            try:
                receipt = self.rpc.call("eth_getTransactionReceipt",
                                        [current_hash])
            except RpcError as err:
                # Error RPC sesaat saat polling bukan bukti tx gagal:
                # jangan berhenti, jangan broadcast ulang. Tunggu dan
                # polling lagi sampai deadline receipt.
                self.log("polling receipt error sesaat (%s); retry "
                         "polling, tx tidak dikirim ulang" % err)
                self.sleep(cfg.poll_interval_seconds)
                continue
            if receipt:
                status = self._receipt_status(receipt, current_hash)
                if status == 1:
                    self.log("mint berhasil, tx %s block %s"
                             % (current_hash,
                                hex_to_int(receipt.get("blockNumber"))))
                    result = {"status": "success", "wallet": self.sender,
                              "to": to, "value_wei": value,
                              "quantity": cfg.quantity,
                              "tx_hash": current_hash,
                              "block": hex_to_int(
                                  receipt.get("blockNumber"))}
                    if self.label:
                        result["label"] = self.label
                    self._idem_update(
                        "success", "receipt-success", strict=False,
                        tx_hash=current_hash,
                        block=hex_to_int(receipt.get("blockNumber")))
                    notify_result(cfg, result, log=self.log,
                                  poster=self.poster)
                    return result
                if status == 0:
                    self._idem_update(
                        "reverted", "receipt-reverted", strict=False,
                        tx_hash=current_hash,
                        block=hex_to_int(receipt.get("blockNumber")))
                    raise MintError(
                        "transaksi revert di chain (tx %s); berhenti, "
                        "tidak retry membabi buta" % current_hash,
                        kind="reverted", tx_hash=current_hash,
                        idempotency_status="reverted")
                # status None: receipt belum terbukti, polling lanjut.
            if (self.now() - pending_since >= cfg.pending_timeout_seconds
                    and attempts < cfg.max_retries):
                attempts += 1
                # Replacement bisa ditolak underpriced bila fee tx
                # pending lama lebih tinggi dari perkiraan. Naikkan
                # bump lebih agresif dan coba lagi terbatas; cap fee
                # di sign() tetap gerbang keras.
                for retry in range(4):
                    bump *= 1.25  # syarat replacement >= +10-12.5%
                    try:
                        raw = self.sign(to, data, value, nonce,
                                        gas_limit, bump)
                    except MintError as err:
                        # Gagal sign speed-up (mis. bump menembus cap
                        # fee): tx awal masih pending, outcome belum
                        # pasti, bukan gagal final.
                        raise MintError(
                            "speed-up gagal sign (%s); tx awal %s "
                            "masih pending, cek manual, outcome "
                            "belum pasti" % (err, current_hash),
                            kind="unknown") from err
                    try:
                        current_hash = self._send_recorded(
                            raw, nonce, replacement_of=current_hash)
                        break
                    except MintError as err:
                        if err.kind == "underpriced" and retry < 3:
                            self.log("replacement underpriced; bump "
                                     "fee lagi")
                            continue
                        if err.kind == "nonce_too_low":
                            raise MintError(
                                "nonce %d sudah terpakai saat speed-up; "
                                "tx lama mungkin sudah mined/diganti "
                                "proses lain. Berhenti, cek manual tx "
                                "%s, tidak mint ulang membabi buta"
                                % (nonce, current_hash),
                                kind="unknown") from err
                        # Speed-up gagal (termasuk underpriced sesudah
                        # retry habis): tx awal masih pending dan
                        # outcome-nya belum pasti. Bukan gagal final;
                        # pemanggil wajib menahan budget/slot dan
                        # tidak mint ulang membabi buta.
                        raise MintError(
                            "speed-up gagal (%s); tx awal %s masih "
                            "pending, cek manual, outcome belum pasti"
                            % (err, current_hash),
                            kind="unknown") from err
                pending_since = self.now()
                self.log("pending terlalu lama, speed-up #%d: %s"
                         % (attempts, current_hash))
            self.sleep(cfg.poll_interval_seconds)
        self._idem_update(
            "unknown", "receipt-timeout", strict=False,
            tx_hash=current_hash,
            error="receipt tidak muncul sampai timeout")
        raise MintError("receipt tidak muncul sampai timeout; cek manual "
                        "tx %s" % current_hash, kind="unknown",
                        tx_hash=current_hash,
                        idempotency_status="unknown")

    def _send_recorded(self, raw, nonce, replacement_of=None):
        """Simpan hash/nonce sebelum kirim, lalu catat outcome.

        Replacement speed-up wajib nonce sama persis dengan klaim;
        hash replacement dicatat sebelum dikirim supaya timeout
        sesudahnya tetap bisa dicek recovery. Replacement yang
        ditolak underpriced tidak mengganti hash diterima terakhir.
        """
        local_hash = tx_hash(raw)
        if self._idem_store and self._idem_key:
            self._idem_store.mark_signed(
                self._idem_key, nonce, local_hash,
                replacement_of=replacement_of, now=self.now())
            self._idem_update(
                "claimed", "broadcast-attempted",
                broadcast_attempted=True,
                attempted_hash=local_hash)
        self._idem_broadcast_attempted = True
        try:
            sent_hash = self._send(raw)
        except MintError as err:
            if replacement_of and err.kind == "underpriced":
                # Tx lama masih pending; hash diterima terakhir
                # tetap tx lama, replacement ini hanya percobaan.
                self._idem_update(
                    "broadcast", "replacement-underpriced",
                    error=str(err), strict=False,
                    tx_hash=replacement_of,
                    attempted_hash=local_hash)
            else:
                self._idem_update(
                    "unknown", "broadcast-unknown", error=str(err),
                    strict=False, tx_hash=local_hash,
                    attempted_hash=local_hash)
            raise
        self._idem_update(
            "broadcast", "broadcast", strict=False,
            tx_hash=sent_hash, accepted_hash=sent_hash,
            attempted_hash=local_hash, broadcast_at=self.now())
        return sent_hash

    def _send(self, raw: bytes) -> str:
        try:
            sent_hash = self.rpc.call("eth_sendRawTransaction",
                                      ["0x" + raw.hex()])
        except RpcError as err:
            msg = str(err).lower()
            if "already known" in msg or "already imported" in msg:
                return tx_hash(raw)
            if "replacement transaction underpriced" in msg or \
                    "transaction underpriced" in msg or \
                    "fee too low" in msg or "max fee per gas less" in msg:
                raise MintError("broadcast underpriced: %s" % err,
                                kind="underpriced") from err
            if "nonce too low" in msg or "nonce has already been used" \
                    in msg or "already mined" in msg:
                raise MintError("broadcast nonce sudah terpakai: %s"
                                % err, kind="nonce_too_low") from err
            raise MintError("broadcast gagal: %s" % err,
                            kind="unknown") from err
        if not isinstance(sent_hash, str) or len(sent_hash) != 66 or \
                not sent_hash.startswith("0x"):
            raise MintError(
                "RPC broadcast tidak mengembalikan tx hash valid; "
                "cek manual hash lokal %s" % tx_hash(raw),
                kind="unknown")
        try:
            int(sent_hash[2:], 16)
        except ValueError as err:
            raise MintError(
                "RPC broadcast tx hash bukan hex; cek manual hash "
                "lokal %s" % tx_hash(raw), kind="unknown") from err
        if sent_hash.lower() != tx_hash(raw).lower():
            raise MintError(
                "RPC broadcast hash %s tidak cocok hash lokal %s; "
                "berhenti cek manual" % (sent_hash, tx_hash(raw)),
                kind="unknown")
        return sent_hash
