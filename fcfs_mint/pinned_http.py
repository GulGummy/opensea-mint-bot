"""HTTP(S) dengan DNS pinning: tutup jendela TOCTOU rebinding.

Alurnya: hostname di-resolve SEKALI lewat resolve_public_url
(semua IP wajib publik, fail closed), lalu koneksi TCP dibuka ke
IP hasil resolusi itu -- bukan resolve ulang oleh urllib yang bisa
diberi jawaban DNS berbeda (rebinding). TLS tetap diverifikasi
terhadap hostname asli (SNI + sertifikat), jadi pinning tidak
melemahkan TLS: IP penyerang tanpa sertifikat valid untuk hostname
itu tetap ditolak handshake.

Jalur proxy resmi (opt-in eksplisit FCFS_ALLOW_PROXY=1): di jaringan
yang DNS lokalnya fake-IP (198.18.0.0/15) dan egress wajib lewat
proxy HTTP mesin (http_proxy/https_proxy), koneksi direct ke IP
fake-IP bukan server TLS tujuan (WRONG_VERSION_NUMBER). Dengan
opt-in itu request HTTPS dibuka lewat HTTP CONNECT ke proxy env:
proxy yang me-resolve hostname publik tujuan, lalu TLS end-to-end
tetap SNI + verifikasi sertifikat hostname asli + ALPN http/1.1 di
dalam tunnel, jadi proxy tidak bisa membaca/mengubah isi request
(API key tetap di dalam TLS) dan sertifikat salah tetap ditolak.
Tanpa opt-in, proxy env diabaikan total dan jalur direct terpin
seperti semula (fake-IP tetap ditolak kecuali opt-in fake-IP
tersendiri). Proxy tidak valid/gagal = fail closed, TIDAK fallback
direct. NO_PROXY dihormati. Target http polos tidak pernah lewat
proxy (isi request tidak terenkripsi).

Redirect tidak pernah diikuti: status 3xx dikembalikan apa adanya
ke pemanggil (yang menolaknya), bukan dikejar ke host lain.
"""
import base64
import http.client
import ipaddress
import os
import socket
import ssl
from urllib.parse import unquote, urlsplit

from .config import resolve_public_url, validate_url

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_PROXY_ENV = ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy")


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


def _no_proxy_match(host, port):
    raw = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
    for entry in raw.split(","):
        entry = entry.strip().lower()
        if not entry:
            continue
        if entry == "*":
            return True
        name = entry
        if name.startswith("[") and "]" in name:
            name, _, rest = name[1:].partition("]")
            entry_port = rest[1:] if rest.startswith(":") else ""
        elif name.count(":") == 1:
            name, _, entry_port = name.partition(":")
        else:
            entry_port = ""
        if entry_port and entry_port != str(port):
            continue
        if name.startswith("."):
            if host == name[1:] or host.endswith(name):
                return True
        elif host == name:
            return True
    return False


def proxy_url_for(url):
    """URL proxy env yang berlaku untuk url, atau None.

    Hanya bila operator eksplisit FCFS_ALLOW_PROXY=1, target https,
    bukan host lokal, dan tidak kena NO_PROXY. Nilai proxy tidak
    pernah dicetak (bisa memuat kredensial)."""
    if os.environ.get("FCFS_ALLOW_PROXY") != "1":
        return None
    parts = urlsplit(str(url).strip())
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or not host or host in _LOCAL_HOSTS:
        return None
    port = parts.port or 443
    if _no_proxy_match(host, port):
        return None
    for name in _PROXY_ENV:
        value = os.environ.get(name)
        if value:
            return value
    return None


def _parse_proxy(proxy_url):
    try:
        parts = urlsplit(str(proxy_url).strip())
        port = parts.port
    except ValueError as err:
        raise PinnedHttpError("URL proxy env tidak valid; ditolak",
                              kind="proxy") from err
    host = (parts.hostname or "").lower()
    if (parts.scheme != "http" or not host or parts.fragment
            or parts.path not in ("", "/") or parts.query):
        raise PinnedHttpError(
            "proxy env wajib http://host:port polos; ditolak",
            kind="proxy")
    if port is not None and not (0 < port < 65536):
        raise PinnedHttpError("port proxy env tidak valid; ditolak",
                              kind="proxy")
    auth = None
    if parts.username is not None:
        cred = "%s:%s" % (unquote(parts.username),
                          unquote(parts.password or ""))
        auth = base64.b64encode(cred.encode()).decode()
    return host, port or 8080, auth


def _proxy_ips(proxy_host, proxy_port, proxy_resolver):
    try:
        ipaddress.ip_address(proxy_host)
        return [proxy_host]
    except ValueError:
        pass
    resolve = proxy_resolver or socket.getaddrinfo
    try:
        infos = resolve(proxy_host, proxy_port,
                        proto=socket.IPPROTO_TCP)
    except Exception as err:
        raise PinnedHttpError(
            "resolusi host proxy gagal (%s); ditolak" % err,
            kind="proxy") from err
    ips = []
    for info in infos or []:
        sockaddr = info[4] if len(info) > 4 else None
        if sockaddr and str(sockaddr[0]) not in ips:
            ips.append(str(sockaddr[0]).split("%")[0])
    if not ips:
        raise PinnedHttpError("resolusi host proxy kosong; ditolak",
                              kind="proxy")
    return ips


def _connect_via_proxy(proxy_url, host, port, timeout, connect,
                       proxy_resolver):
    """Buka tunnel CONNECT ke host:port. Return socket mentah yang
    siap di-TLS-kan end-to-end ke host asli."""
    proxy_host, proxy_port, auth = _parse_proxy(proxy_url)
    # CONNECT wajib authority host:port eksplisit, port default
    # 443 pun tidak boleh dihilangkan (proxy menutup koneksi).
    shown = "[%s]" % host if ":" in host else host
    authority = "%s:%d" % (shown, port)
    lines = ["CONNECT %s HTTP/1.1" % authority,
             "Host: %s" % authority,
             "Proxy-Connection: close"]
    if auth:
        lines.append("Proxy-Authorization: Basic %s" % auth)
    request = ("\r\n".join(lines) + "\r\n\r\n").encode()
    last_err = None
    for ip in _proxy_ips(proxy_host, proxy_port, proxy_resolver):
        sock = None
        try:
            sock = connect(ip, proxy_port, timeout)
            sock.settimeout(timeout)
            sock.sendall(request)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    raise PinnedHttpError(
                        "proxy menutup koneksi saat CONNECT",
                        kind="proxy")
                buf += chunk
                if len(buf) > 65536:
                    raise PinnedHttpError(
                        "respons CONNECT proxy terlalu besar; ditolak",
                        kind="proxy")
            head, _, leftover = buf.partition(b"\r\n\r\n")
            status_line = head.split(b"\r\n", 1)[0].decode(
                "latin-1", "replace")
            fields = status_line.split(" ", 2)
            if len(fields) < 2 or not fields[1].isdigit() \
                    or int(fields[1]) != 200:
                raise PinnedHttpError(
                    "proxy menolak CONNECT ke %s (%s); ditolak, "
                    "tidak fallback direct"
                    % (authority, status_line[:80]), kind="proxy")
            if leftover:
                # Byte sebelum ClientHello kita bukan bagian TLS
                # tujuan; jangan ditelan diam-diam.
                raise PinnedHttpError(
                    "proxy mengirim byte tak terduga sesudah CONNECT; "
                    "ditolak", kind="proxy")
            return sock
        except PinnedHttpError:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
            raise
        except OSError as err:
            last_err = err
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
            continue
    raise PinnedHttpError(
        "proxy tidak terjangkau (%s); ditolak, tidak fallback direct"
        % last_err, kind="proxy")


def pinned_request(url, method="GET", headers=None, body=None,
                   timeout=15.0, kind="rpc", allow_local=False,
                   resolver=None, connector=None, tls_wrapper=None,
                   max_bytes=5 * 1024 * 1024, pinned_ips=None,
                   proxy_resolver=None):
    """Satu request HTTP(S) ke IP terpin. Return (status, headers, body).

    pinned_ips: daftar IP yang sudah divalidasi pemanggil (cache RPC);
    bila None, resolve+validasi dilakukan di sini, sekali.
    connector/tls_wrapper hanya untuk tes offline.

    Bila FCFS_ALLOW_PROXY=1 dan proxy env berlaku (lihat
    proxy_url_for), target https dibuka lewat CONNECT proxy dan DNS
    lokal target tidak dipakai sama sekali; TLS tetap hostname asli.
    """
    validate_url(url, kind, allow_local=allow_local)
    parts = urlsplit(url.strip())
    scheme = parts.scheme
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query

    connect = connector or _default_connector
    proxy_url = proxy_url_for(url)
    if proxy_url is not None:
        # Satu jalur saja: tunnel proxy. Gagal = fail closed.
        attempts = [None]
    elif pinned_ips is not None:
        attempts = list(pinned_ips)
    elif host in _LOCAL_HOSTS:
        attempts = ["::1" if host == "::1" else "127.0.0.1"]
    else:
        attempts = resolve_public_url(url, kind, allow_local=allow_local,
                                      resolver=resolver)
    if not attempts:
        raise PinnedHttpError(
            "tidak ada IP terpin untuk host %s; ditolak" % host,
            kind="dns")

    last_err = None
    for ip in attempts:
        sock = None
        try:
            if proxy_url is not None:
                sock = _connect_via_proxy(
                    proxy_url, host, port, timeout, connect,
                    proxy_resolver)
            else:
                sock = connect(ip, port, timeout)
        except PinnedHttpError:
            raise
        except OSError as err:
            last_err = err
            continue
        try:
            if scheme == "https":
                if tls_wrapper is not None:
                    sock = tls_wrapper(sock, host)
                else:
                    context = ssl.create_default_context()
                    context.set_alpn_protocols(["http/1.1"])
                    # server_hostname = hostname asli: SNI + verifikasi
                    # sertifikat tetap terhadap nama, bukan IP terpin
                    # dan bukan host proxy.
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
            # jangan coba IP/jalur berikutnya (bisa jadi penyerang).
            raise PinnedHttpError(
                "TLS %s untuk host %s gagal verifikasi: %s; ditolak"
                % (kind, host, err), kind="tls") from err
        except (OSError, http.client.HTTPException) as err:
            last_err = err
            if proxy_url is not None:
                break
            continue
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
    raise PinnedHttpError(
        "%s ke host %s tidak terjangkau: %s" % (kind, host, last_err))
