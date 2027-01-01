"""HTTP(S) dengan DNS pinning: tutup jendela TOCTOU rebinding.

Alurnya: hostname di-resolve SEKALI lewat resolve_public_url
(semua IP wajib publik, fail closed), lalu koneksi TCP dibuka ke
IP hasil resolusi itu -- bukan resolve ulang oleh urllib yang bisa
diberi jawaban DNS berbeda (rebinding). TLS tetap diverifikasi
terhadap hostname asli (SNI + sertifikat), jadi pinning tidak
melemahkan TLS: IP penyerang tanpa sertifikat valid untuk hostname
itu tetap ditolak handshake.

Redirect tidak pernah diikuti: status 3xx dikembalikan apa adanya
ke pemanggil (yang menolaknya), bukan dikejar ke host lain.
"""
import http.client
import socket
import ssl
from urllib.parse import urlsplit

from .config import resolve_public_url, validate_url

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class PinnedHttpError(Exception):
    """kind: connect (boleh resolve ulang sekali), tls/too_large
    (fail closed, jangan coba jalur lain)."""

    def __init__(self, message, kind="connect"):
        super().__init__(message)
        self.kind = kind


def _default_connector(ip, port, timeout):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect((ip, port))
    return sock


def _host_header(host, port, scheme):
    shown = "[%s]" % host if ":" in host else host
    default = 443 if scheme == "https" else 80
    return shown if port == default else "%s:%d" % (shown, port)


def pinned_request(url, method="GET", headers=None, body=None,
                   timeout=15.0, kind="rpc", allow_local=False,
                   resolver=None, connector=None, tls_wrapper=None,
                   max_bytes=5 * 1024 * 1024, pinned_ips=None):
    """Satu request HTTP(S) ke IP terpin. Return (status, headers, body).

    pinned_ips: daftar IP yang sudah divalidasi pemanggil (cache RPC);
    bila None, resolve+validasi dilakukan di sini, sekali.
    connector/tls_wrapper hanya untuk tes offline.
    """
    validate_url(url, kind, allow_local=allow_local)
    parts = urlsplit(url.strip())
    scheme = parts.scheme
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query

    if pinned_ips is not None:
        ips = list(pinned_ips)
    elif host in _LOCAL_HOSTS:
        ips = ["::1" if host == "::1" else "127.0.0.1"]
    else:
        ips = resolve_public_url(url, kind, allow_local=allow_local,
                                 resolver=resolver)
    if not ips:
        raise PinnedHttpError(
            "tidak ada IP terpin untuk host %s; ditolak" % host,
            kind="dns")

    connect = connector or _default_connector
    last_err = None
    for ip in ips:
        try:
            sock = connect(ip, port, timeout)
        except OSError as err:
            last_err = err
            continue
        try:
            if scheme == "https":
                if tls_wrapper is not None:
                    sock = tls_wrapper(sock, host)
                else:
                    context = ssl.create_default_context()
                    # server_hostname = hostname asli: SNI + verifikasi
                    # sertifikat tetap terhadap nama, bukan IP terpin.
                    sock = context.wrap_socket(sock,
                                               server_hostname=host)
            conn = http.client.HTTPConnection(host, port,
                                              timeout=timeout)
            conn.sock = sock
            req_headers = dict(headers or {})
            req_headers.setdefault(
                "Host", _host_header(host, port, scheme))
            req_headers.setdefault("Connection", "close")
            if body is not None:
                req_headers.setdefault("Content-Length",
                                       str(len(body)))
            conn.request(method, path, body=body,
                         headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise PinnedHttpError(
                    "respons %s terlalu besar; ditolak" % kind,
                    kind="too_large")
            return resp.status, dict(resp.getheaders()), raw
        except ssl.SSLError as err:
            # Sertifikat tidak cocok untuk hostname ini: fail closed,
            # jangan coba IP berikutnya (bisa jadi IP penyerang).
            raise PinnedHttpError(
                "TLS %s untuk host %s gagal verifikasi: %s; ditolak"
                % (kind, host, err), kind="tls") from err
        except (OSError, http.client.HTTPException) as err:
            last_err = err
            continue
        finally:
            try:
                sock.close()
            except Exception:
                pass
    raise PinnedHttpError(
        "%s ke host %s tidak terjangkau: %s" % (kind, host, last_err))
