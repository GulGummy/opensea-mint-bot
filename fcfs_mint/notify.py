"""Notifikasi hasil: ringkasan terstruktur ke log + webhook generik.

Webhook adalah POST JSON ke URL dari env FCFS_WEBHOOK_URL (diutamakan)
atau field webhook_url di config. Payload hanya berisi hasil mint
(status, wallet pengirim publik, hash tx, block, value) — tidak pernah
private key/token. Kegagalan webhook dicatat tapi tidak menggagalkan
mint yang sudah terjadi.
"""
import json
import os
import urllib.error
import urllib.request


def resolve_webhook_url(cfg) -> str:
    env_url = os.environ.get(cfg.webhook_url_env or "", "")
    return env_url or cfg.webhook_url or ""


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


def send_webhook(url: str, payload: dict, poster=None, timeout=10.0):
    """POST JSON; return True kalau terkirim. Tidak pernah raise."""
    if not url:
        return False
    body = json.dumps(payload).encode()
    if poster is None:
        def poster(u, b):
            req = urllib.request.Request(
                u, data=b, method="POST",
                headers={"Content-Type": "application/json",
                         "User-Agent": "fcfs-mint-bot/1.1"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status
    try:
        status = poster(url, body)
    except (urllib.error.URLError, OSError, ValueError):
        return False
    return 200 <= int(status) < 300


def notify_result(cfg, result: dict, log=print, poster=None) -> bool:
    """Tulis ringkasan ke log + kirim webhook kalau dikonfigurasi."""
    summary = summarize(result)
    log(format_summary(result))
    log("hasil-json: %s" % json.dumps(summary, sort_keys=True))
    url = resolve_webhook_url(cfg)
    if not url:
        return False
    ok = send_webhook(url, {"event": "fcfs_mint_result", **summary},
                      poster=poster)
    log("webhook notifikasi: %s" % ("terkirim" if ok else "gagal kirim"))
    return ok
