"""JSON-RPC client stdlib (urllib). Tidak pernah mengirim private key.

URL RPC divalidasi (https wajib kecuali localhost eksplisit, host
internal/private/metadata dan userinfo ditolak) dan redirect tidak
diikuti, supaya RPC tidak bisa mengalihkan request ke host internal.
"""
import http.client
import json
import time
import urllib.error
import urllib.request

from .config import SafetyError, resolve_public_url, validate_url

MAX_RPC_RESPONSE_BYTES = 5 * 1024 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.URLError(
            "redirect ditolak (ke host lain tidak diikuti)")


def no_redirect_opener():
    return urllib.request.build_opener(_NoRedirect)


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
        self._opener = no_redirect_opener()
        self._resolver = resolver
        try:
            resolve_public_url(self.url, "rpc", resolver=resolver)
        except SafetyError as err:
            raise RpcError(str(err)) from err
        self._dns_checked_at = time.monotonic()

    def _refresh_dns_if_stale(self):
        if time.monotonic() - self._dns_checked_at \
                <= self.DNS_CACHE_SECONDS:
            return
        try:
            resolve_public_url(self.url, "rpc", resolver=self._resolver)
        except SafetyError as err:
            raise RpcError(str(err)) from err
        self._dns_checked_at = time.monotonic()

    def call(self, method: str, params=None):
        self._refresh_dns_if_stale()
        self._id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self._id,
                           "method": method, "params": params or []}).encode()
        req = urllib.request.Request(
            self.url, data=body,
            headers={"Content-Type": "application/json",
                     "User-Agent": "fcfs-mint-bot/1.0"})
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read(MAX_RPC_RESPONSE_BYTES + 1)
        except urllib.error.URLError as exc:
            raise RpcError("RPC tidak terjangkau: %s" % exc.reason) from exc
        except (OSError, http.client.HTTPException) as exc:
            raise RpcError("RPC tidak terjangkau: %s" % exc) from exc
        if len(raw) > MAX_RPC_RESPONSE_BYTES:
            raise RpcError("respons RPC terlalu besar; ditolak")
        try:
            payload = json.loads(raw.decode())
        except (ValueError, UnicodeDecodeError) as exc:
            raise RpcError("respons RPC bukan JSON valid") from exc
        if not isinstance(payload, dict):
            raise RpcError("respons RPC tidak berbentuk object")
        if "error" in payload and payload["error"]:
            err = payload["error"]
            if isinstance(err, dict):
                raise RpcError(str(err.get("message", err)),
                               err.get("code"), err.get("data"))
            raise RpcError(str(err))
        return payload.get("result")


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
