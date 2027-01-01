"""Alur utama: simulasi wajib -> pre-sign -> tunggu jam buka -> broadcast
-> pantau receipt -> speed-up kalau pending -> berhenti kalau revert.

Wallet wajib burner khusus mint ini: transaksi terjadwal ditandatangani
sebelum jam buka dengan nonce pending saat itu. Lock nonce per wallet
mengkoordinasikan bot dalam proses yang sama, dan nonce dicek ulang
tepat sebelum broadcast (berubah = simulasi ulang + sign ulang nonce
baru, bukan broadcast membabi buta). Lock lokal tidak mengikat proses
lain yang memakai wallet sama -- itu sebabnya burner khusus wajib.
"""
import threading
import time

from .config import build_generic_calldata, check_calldata_safety
from .gas import GasError, check_total_fee_cap, estimate_fees
from .notify import notify_result
from .rpc import RpcError, hex_to_int
from .seadrop import prepare_seadrop_mint
from .secp256k1 import private_to_address
from .tx import sign_eip1559, tx_hash


class MintError(Exception):
    pass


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
            check_total_fee_cap(self.cfg, gas_limit, max_fee)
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
            "  gas_limit %d, maxFeePerGas %d wei (cap per-gas %s)"
            % (gas_limit, max_fee,
               ("%d wei" % cfg.max_fee_per_gas_wei)
               if cfg.max_fee_per_gas_wei else "tidak diisi"),
            "  total fee terburuk %d wei (cap max_total_fee_wei %d wei)"
            % (total_fee, cfg.max_total_fee_wei),
            "  pengeluaran terburuk value+fee %d wei"
            % (value + total_fee),
        ]
        if cfg.mode == "seadrop":
            lines.append(
                "  NFT %s, quantity %d/wallet, fee_recipient %s"
                % (cfg.contract or cfg.collection_slug, cfg.quantity,
                   cfg.fee_recipient))
        return lines

    # --- eksekusi ------------------------------------------------------
    def run(self, dry_run=False, skip_simulation_before_open=False):
        cfg = self.cfg
        chain = hex_to_int(self.rpc.call("eth_chainId", []))
        if chain != cfg.chain_id:
            raise MintError("chain_id RPC %d != config %d; berhenti"
                            % (chain, cfg.chain_id))
        to, data, value, open_ts = self.prepare()
        check_calldata_safety(data, value, cfg.max_value_wei)
        self.log("pengirim %s -> %s value %d wei" % (self.sender, to, value))

        before_open = open_ts is not None and self.now() < open_ts
        if before_open and skip_simulation_before_open:
            self.log("simulasi dilewati sebelum jam buka (pilihan pengguna); "
                     "tetap simulasi ulang tepat sebelum broadcast")
        else:
            self.simulate(to, data, value)
        gas_limit = self.estimate_gas(to, data, value) \
            if not (before_open and skip_simulation_before_open) \
            else (cfg.gas_limit or 300000)
        # Fee + cap total dicek dan diringkas sebelum sign; dry-run
        # pun melaporkan pelanggaran cap (tanpa menandatangani).
        _priority, max_fee = self.fees()
        for line in self.summary_lines(to, data, value, gas_limit,
                                       max_fee):
            self.log(line)
        try:
            check_total_fee_cap(cfg, gas_limit, max_fee)
        except GasError as err:
            if not dry_run:
                raise MintError(str(err)) from err
            self.log("peringatan dry-run: %s (broadcast akan ditolak)"
                     % err)
        if dry_run:
            self.log("dry-run selesai: tidak ada transaksi dikirim")
            result = {"status": "dry-run", "wallet": self.sender,
                      "to": to, "value_wei": value,
                      "quantity": cfg.quantity, "gas_limit": gas_limit}
            if self.label:
                result["label"] = self.label
            notify_result(cfg, result, log=self.log, poster=self.poster)
            return result

        with _nonce_lock(cfg.chain_id, self.sender):
            nonce = hex_to_int(self.rpc.call(
                "eth_getTransactionCount", [self.sender, "pending"]))
            raw = self.sign(to, data, value, nonce, gas_limit)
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
                # Wallet bisa saja mengirim tx lain selama menunggu:
                # nonce lama tidak dibroadcast membabi buta.
                raw, nonce = self._refresh_nonce(
                    raw, to, data, value, nonce, gas_limit)

            return self._broadcast_and_watch(raw, to, data, value, nonce,
                                             gas_limit)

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
        return self.sign(to, data, value, pending, gas_limit), pending

    def _broadcast_and_watch(self, raw, to, data, value, nonce, gas_limit):
        cfg = self.cfg
        bump = 1.0
        attempts = 0
        current_hash = self._send(raw)
        self.log("broadcast: %s" % current_hash)
        deadline = self.now() + cfg.receipt_timeout_seconds
        pending_since = self.now()
        while self.now() < deadline:
            receipt = self.rpc.call("eth_getTransactionReceipt",
                                    [current_hash])
            if receipt:
                status = hex_to_int(receipt.get("status"))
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
                    notify_result(cfg, result, log=self.log,
                                  poster=self.poster)
                    return result
                raise MintError(
                    "transaksi revert di chain (tx %s); berhenti, tidak "
                    "retry membabi buta" % current_hash)
            if (self.now() - pending_since >= cfg.pending_timeout_seconds
                    and attempts < cfg.max_retries):
                attempts += 1
                bump *= 1.25  # syarat replacement umumnya >= +10-12.5%
                raw = self.sign(to, data, value, nonce, gas_limit, bump)
                current_hash = self._send(raw)
                pending_since = self.now()
                self.log("pending terlalu lama, speed-up #%d: %s"
                         % (attempts, current_hash))
            self.sleep(cfg.poll_interval_seconds)
        raise MintError("receipt tidak muncul sampai timeout; cek manual "
                        "tx %s" % current_hash)

    def _send(self, raw: bytes) -> str:
        try:
            return self.rpc.call("eth_sendRawTransaction",
                                 ["0x" + raw.hex()])
        except RpcError as err:
            msg = str(err).lower()
            if "already known" in msg:
                return tx_hash(raw)
            raise MintError("broadcast gagal: %s" % err) from err
