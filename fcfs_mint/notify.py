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
import urllib.request

from .config import (ALLOWED_WEBHOOK_URL_ENVS, SafetyError,
                     resolve_public_url, validate_url)
from .rpc import no_redirect_opener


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
    return {k: result[k] for k in keys if k in result}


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
        parts.append("value=%d wei" % s["value_wei"])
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
        try:
            resolve_public_url(url, "webhook", allow_local=allow_local)
        except Exception:
            return False
        opener = no_redirect_opener()

        def poster(u, b):
            req = urllib.request.Request(
                u, data=b, method="POST",
                headers={"Content-Type": "application/json",
                         "User-Agent": "fcfs-mint-bot/1.1"})
            with opener.open(req, timeout=timeout) as resp:
                resp.read(65536)
                return resp.status
    try:
        status = poster(url, body)
    except Exception:
        return False
    try:
        return 200 <= int(status) < 300
    except (TypeError, ValueError):
        return False


def notify_result(cfg, result: dict, log=print, poster=None) -> bool:
    """Tulis ringkasan ke log + kirim webhook kalau dikonfigurasi."""
    summary = summarize(result)
    log(format_summary(result))
    log("hasil-json: %s" % json.dumps(summary, sort_keys=True))
    try:
        url = resolve_webhook_url(cfg)
    except Exception as err:
        log("webhook ditolak: %s" % err)
        return False
    if not url:
        return False
    ok = send_webhook(url, {"event": "fcfs_mint_result", **summary},
                      poster=poster,
                      allow_local=bool(getattr(cfg, "allow_local_webhook",
                                               False)))
    log("webhook notifikasi: %s" % ("terkirim" if ok else "gagal kirim"))
    return ok
