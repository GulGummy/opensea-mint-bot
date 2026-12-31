"""JSON-RPC client stdlib (urllib). Tidak pernah mengirim private key."""
import http.client
import json
import urllib.error
import urllib.request


class RpcError(Exception):
    def __init__(self, message, code=None, data=None):
        super().__init__(message)
        self.code = code
        self.data = data


class RpcClient:
    def __init__(self, url: str, timeout: float = 15.0):
        self.url = url
        self.timeout = timeout
        self._id = 0

    def call(self, method: str, params=None):
        self._id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self._id,
                           "method": method, "params": params or []}).encode()
        req = urllib.request.Request(
            self.url, data=body,
            headers={"Content-Type": "application/json",
                     "User-Agent": "fcfs-mint-bot/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                payload = json.loads(resp.read().decode())
        except urllib.error.URLError as exc:
            raise RpcError("RPC tidak terjangkau: %s" % exc.reason) from exc
        except (OSError, http.client.HTTPException) as exc:
            raise RpcError("RPC tidak terjangkau: %s" % exc) from exc
        if "error" in payload and payload["error"]:
            err = payload["error"]
            raise RpcError(str(err.get("message", err)), err.get("code"),
                           err.get("data"))
        return payload.get("result")


def hex_to_int(value) -> int:
    if value is None:
        return 0
    if isinstance(value, int):
        return value
    return int(value, 16)


def int_to_hex(value: int) -> str:
    return hex(value)
