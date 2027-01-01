"""JSON-RPC client stdlib. Tidak pernah mengirim private key.

URL RPC divalidasi (https wajib kecuali localhost eksplisit, host
internal/private/metadata dan userinfo ditolak), redirect tidak
diikuti, dan koneksi di-pin ke IP hasil resolusi yang sudah
divalidasi (pinned_http) supaya jawaban DNS kedua yang jahat
(rebinding) tidak bisa mengalihkan request ke host internal.
TLS tetap diverifikasi terhadap hostname asli.
"""
import json
import time
from .config import SafetyError, validate_url
from .pinned_http import (PinnedHttpError, pinned_request,
                          plan_route)

MAX_RPC_RESPONSE_BYTES = 5 * 1024 * 1024


class RpcError(Exception):
    def __init__(self, message, code=None, data=None):
        super().__init__(message)
        self.code = code
        self.data = data


class RpcClient:
    # Cek DNS anti-rebinding dilakukan saat client dibuat (fase
    # persiapan, bukan detik mint) dan diulang bila cache > 120 detik.
    DNS_CACHE_SECONDS = 120.0

    def __init__(self, url: str, timeout: float = 15.0, resolver=None):
        self.url = validate_url(url, "rpc")
        self.timeout = timeout
        self._id = 0
        self._resolver = resolver
        # Jalur ditentukan plan_route: FCFS_ALLOW_PROXY=1 memaksa
        # proxy, DNS fake-IP + proxy env VM otomatis proxy (proxy
        # me-resolve hostname RPC, DNS lokal tidak dipakai), DNS
        # publik direct terpin. TLS tetap hostname asli.
        try:
            proxy_url, ips, self._route_mode = plan_route(
                self.url, kind="rpc", resolver=resolver)
        except SafetyError as err:
            raise RpcError(str(err)) from err
        self._via_proxy = proxy_url is not None
        self._pinned_ips = [] if self._via_proxy else ips
        self._dns_checked_at = time.monotonic()

    def _refresh_dns(self, force=False):
        if getattr(self, "_via_proxy", False):
            return
        if not force and time.monotonic() - self._dns_checked_at \
                <= self.DNS_CACHE_SECONDS:
            return
        try:
            proxy_url, ips, self._route_mode = plan_route(
                self.url, kind="rpc", resolver=self._resolver)
        except SafetyError as err:
            raise RpcError(str(err)) from err
        self._via_proxy = proxy_url is not None
        self._pinned_ips = [] if self._via_proxy else ips
        self._dns_checked_at = time.monotonic()

    def _refresh_dns_if_stale(self):
        self._refresh_dns()

    def _request(self, body):
        return pinned_request(
            self.url, method="POST", body=body,
            headers={"Content-Type": "application/json",
                     "User-Agent": "fcfs-mint-bot/1.0"},
            timeout=self.timeout, kind="rpc",
            pinned_ips=self._pinned_ips or None,
            max_bytes=MAX_RPC_RESPONSE_BYTES)

    def call(self, method: str, params=None):
        self._refresh_dns_if_stale()
        self._id += 1
        request_id = self._id
        body = json.dumps({"jsonrpc": "2.0", "id": request_id,
                           "method": method, "params": params or []}).encode()
        try:
            status, _headers, raw = self._request(body)
        except PinnedHttpError as err:
            # IP terpin bisa mati sebelum TTL cache habis. Buang cache,
            # resolve+validasi ulang, coba SEKALI. TLS/too_large tetap
            # fail closed: jangan cari jalur lain untuk sertifikat salah.
            # Retry raw tx yang sama aman (already known/nonce sama);
            # request baca juga idempoten.
            if getattr(err, "kind", "connect") != "connect" \
                    or not self._pinned_ips:
                raise RpcError("RPC tidak terjangkau: %s" % err) from err
            old_ips = list(self._pinned_ips)
            self._pinned_ips = []
            try:
                self._refresh_dns(force=True)
                status, _headers, raw = self._request(body)
            except (RpcError, PinnedHttpError) as retry_err:
                if not self._pinned_ips:
                    self._pinned_ips = old_ips
                raise RpcError(
                    "RPC tidak terjangkau sesudah resolve ulang: %s"
                    % retry_err) from retry_err
        if 300 <= status < 400:
            raise RpcError(
                "RPC membalas redirect HTTP %d; ditolak "
                "(redirect ke host lain tidak diikuti)" % status)
        if status != 200:
            raise RpcError("RPC membalas HTTP %d" % status)
        try:
            payload = json.loads(raw.decode())
        except (ValueError, UnicodeDecodeError) as exc:
            raise RpcError("respons RPC bukan JSON valid") from exc
        if not isinstance(payload, dict):
            raise RpcError("respons RPC tidak berbentuk object")
        if payload.get("jsonrpc") != "2.0":
            raise RpcError("respons RPC jsonrpc bukan 2.0; ditolak")
        if payload.get("id") != request_id:
            raise RpcError(
                "respons RPC id %r tidak cocok dengan request %d; "
                "ditolak" % (payload.get("id"), request_id))
        has_result = "result" in payload
        has_error = "error" in payload and payload["error"] is not None
        if has_result == has_error:
            raise RpcError(
                "respons RPC wajib tepat satu dari result/error; "
                "ditolak")
        if has_error:
            err = payload["error"]
            if isinstance(err, dict):
                if not isinstance(err.get("message"), str):
                    raise RpcError("respons RPC error tanpa message; "
                                   "ditolak")
                raise RpcError(err["message"], err.get("code"),
                               err.get("data"))
            raise RpcError(str(err))
        return payload["result"]

def hex_to_int(value) -> int:
    if value is None:
        return 0
    if isinstance(value, bool):
        raise RpcError("nilai RPC boolean tidak valid sebagai angka")
    if isinstance(value, int):
        if value < 0:
            raise RpcError("nilai RPC negatif ditolak")
        return value
    if isinstance(value, str):
        text = value.strip()
        try:
            result = int(text, 16)
        except ValueError as err:
            raise RpcError("nilai RPC bukan hex valid: %r" % value) from err
        if result < 0:
            raise RpcError("nilai RPC negatif ditolak")
        return result
    raise RpcError("nilai RPC tidak valid: %r" % (value,))


def int_to_hex(value: int) -> str:
    if value < 0:
        raise ValueError("nilai negatif tidak bisa jadi hex quantity")
    return hex(value)
