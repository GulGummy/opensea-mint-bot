"""Notifikasi hasil: ringkasan terstruktur ke log + webhook generik.

Webhook adalah POST JSON ke URL dari env FCFS_WEBHOOK_URL (diutamakan)
atau field webhook_url di config. Nama env dikunci daftar resmi, URL
wajib https publik (localhost hanya bila allow_local_webhook eksplisit;
IP private/internal/metadata dan userinfo ditolak, redirect tidak
diikuti). Payload hanya berisi hasil mint (status, wallet pengirim
publik, hash tx, block, value) — tidak pernah private key/token, dan
URL webhook sendiri tidak dicetak (bisa bertoken). Kegagalan webhook
dicatat tapi tidak menggagalkan mint yang sudah terjadi.
"""
import json
import os
import re

from .config import ALLOWED_WEBHOOK_URL_ENVS, SafetyError, validate_url
from .pinned_http import pinned_request

_SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(private[_ -]?key|secret|api[_ -]?key|access[_ -]?token|"
    r"auth[_ -]?token|password|mnemo[n]ic|seed[_ -]?phras[e])"
    r"(\s*[:=]\s*)([^\s,;]+)")
_BEARER = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]+")
_HEX64 = re.compile(r"(?i)\b(?:0x)?[0-9a-f]{64}\b")
_URL_SECRET = re.compile(
    r"(?i)(https?://)(?:[^/@\s]+@)?([^/\s?#]+)(?:/[^\s?#]*)?"
    r"(?:\?[^\s#]*)?")


def _secret_forms(secret):
    """Bentuk teks rahasia yang wajib diredaksi dari error/log.

    Key uji kecil (mis. 1) tidak diredaksi sebagai angka polos:
    itu bukan identitas rahasia dan akan merusak pesan biasa.
    Bentuk hex 64 digit selalu tertangkap pola generik di bawah.
    """
    forms = set()
    if isinstance(secret, int):
        forms.add("%064x" % secret)
        forms.add("0x%064x" % secret)
        plain_hex = "%x" % secret
        if len(plain_hex) >= 32:
            forms.add(plain_hex)
            forms.add("0x" + plain_hex)
        decimal = str(secret)
        if len(decimal) >= 32:
            forms.add(decimal)
    elif isinstance(secret, (bytes, bytearray)):
        if len(secret) >= 16:
            forms.add(bytes(secret).hex())
            forms.add("0x" + bytes(secret).hex())
    elif secret:
        text = str(secret)
        if len(text) >= 12:
            forms.add(text)
    return sorted(forms, key=len, reverse=True)


def redact_secrets(text, secrets=()) -> str:
    """Redaksi private key/token dari teks error sebelum log/notify.

    Exception dari rpc_factory/init wallet bisa saja menggemakan
    key atau URL bertoken; hasil per wallet dan webhook tidak boleh
    meneruskannya. Hash tx di field tx_hash tidak disentuh fungsi
    ini -- yang diredaksi hanya teks bebas (error/label).
    """
    out = "" if text is None else str(text)
    if isinstance(secrets, (int, str, bytes, bytearray)):
        secrets = (secrets,)
    for secret in secrets or ():
        for form in _secret_forms(secret):
            out = re.sub(re.escape(form), "[REDACTED]", out,
                         flags=re.IGNORECASE)
    out = _SECRET_ASSIGNMENT.sub(r"\1\2[REDACTED]", out)
    out = _BEARER.sub(r"\1[REDACTED]", out)
    out = _HEX64.sub("[REDACTED]", out)
    # URL di error bisa membawa userinfo/query token (RPC/webhook):
    # sisakan skema+host saja.
    out = _URL_SECRET.sub(r"\1\2/[REDACTED]", out)
    return out


def safe_error(err, secrets=()) -> str:
    return redact_secrets(err, secrets=secrets)


def resolve_webhook_url(cfg) -> str:
    if cfg.webhook_url_env not in ALLOWED_WEBHOOK_URL_ENVS:
        raise SafetyError(
            "webhook_url_env %r ditolak; hanya nama resmi %s"
            % (cfg.webhook_url_env, sorted(ALLOWED_WEBHOOK_URL_ENVS)))
    env_url = os.environ.get(cfg.webhook_url_env, "")
    url = env_url or cfg.webhook_url or ""
    if url:
        validate_url(url, "webhook",
                     allow_local=bool(getattr(cfg, "allow_local_webhook",
                                              False)))
    return url


def summarize(result: dict) -> dict:
    """Ringkasan terstruktur yang aman dibagikan (tanpa rahasia)."""
    keys = ("status", "wallet", "to", "value_wei", "quantity",
            "tx_hash", "block", "error", "label")
    summary = {k: result[k] for k in keys if k in result}
    for field in ("error", "label"):
        if summary.get(field):
            summary[field] = redact_secrets(summary[field])
    return summary


def format_summary(result: dict) -> str:
    s = summarize(result)
    parts = ["hasil mint: %s" % s.get("status", "?")]
    if s.get("label"):
        parts.append("label=%s" % s["label"])
    if s.get("wallet"):
        parts.append("wallet=%s" % s["wallet"])
    if s.get("tx_hash"):
        parts.append("tx=%s" % s["tx_hash"])
    if s.get("block") is not None:
        parts.append("block=%s" % s["block"])
    if s.get("value_wei") is not None:
        try:
            parts.append("value=%d wei" % int(s["value_wei"]))
        except (TypeError, ValueError):
            pass
    if s.get("error"):
        parts.append("error=%s" % s["error"])
    return " ".join(parts)


def send_webhook(url: str, payload: dict, poster=None, timeout=10.0,
                 allow_local=False):
    """POST JSON; return True kalau terkirim. Tidak pernah raise dan
    tidak pernah mengirim ke URL internal/private/metadata."""
    if not url:
        return False
    try:
        validate_url(url, "webhook", allow_local=allow_local)
    except Exception:
        return False
    body = json.dumps(payload).encode()
    if poster is None:
        def poster(u, b):
            # DNS pinning: resolve+validasi sekali, koneksi ke IP
            # itu; redirect 3xx dikembalikan sebagai status (bukan
            # 2xx) dan tidak pernah diikuti.
            status, _h, _raw = pinned_request(
                u, method="POST", body=b, timeout=timeout,
                kind="webhook", allow_local=allow_local,
                headers={"Content-Type": "application/json",
                         "User-Agent": "fcfs-mint-bot/1.1"},
                max_bytes=65536)
            return status
    try:
        status = poster(url, body)
    except Exception:
        return False
    try:
        return 200 <= int(status) < 300
    except (TypeError, ValueError):
        return False


def notify_result(cfg, result: dict, log=print, poster=None) -> bool:
    """Tulis ringkasan ke log + kirim webhook kalau dikonfigurasi.

    Best-effort dan aman: error/label diredaksi dari key/token, dan
    kegagalan log/webhook tidak pernah raise -- notify tidak boleh
    menjatuhkan hasil mint/multi-wallet yang sudah terjadi.
    """
    def safe_log(message):
        try:
            log(message)
        except Exception:
            pass
    try:
        summary = summarize(result)
        safe_log(format_summary(result))
        safe_log("hasil-json: %s" % json.dumps(summary, sort_keys=True))
    except Exception:
        summary = {"status": str((result or {}).get("status", "error"))}
    try:
        url = resolve_webhook_url(cfg)
    except Exception as err:
        safe_log("webhook ditolak: %s" % redact_secrets(err))
        return False
    if not url:
        return False
    ok = send_webhook(url, {"event": "fcfs_mint_result", **summary},
                      poster=poster,
                      allow_local=bool(getattr(cfg, "allow_local_webhook",
                                               False)))
    safe_log("webhook notifikasi: %s"
             % ("terkirim" if ok else "gagal kirim"))
    return ok
