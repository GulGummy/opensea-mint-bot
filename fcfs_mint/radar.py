"""NFT Radar: pantau drop OpenSea resmi, saring, auto-mint di bawah cap.

Jalan sendiri tanpa token/agen AI: OpenSea API v2 (key dari env
OPENSEA_API_KEY atau file API key izin 600) untuk menemukan drop
featured/upcoming/recently_minted, lalu kebenaran mint dibaca ulang
on-chain dari SeaDrop resmi per chain. Kandidat wajib lolos semua
gerbang sebelum satu transaksi pun dibuat:

- stage public_sale saja (allowlist/signed tidak diakali);
- supply kecil, sisa cukup, harga native saja;
- momentum holder/mint naik dari snapshot antar-poll (atau drop
  featured yang mau buka, bila operator mengizinkan);
- anti-copycat: koleksi disabled/nsfw/spam, nama duplikat beda
  kontrak, klaim "official" tanpa verifikasi, dan kontrak API yang
  tidak cocok ditolak;
- SeaDrop + fee recipient hanya alamat resmi dikenal (tidak ada
  flag unverified di radar);
- chain mengikuti drop target dari API (chains config bawaan
  "all" = semua chain SeaDrop resmi dikenal; owner boleh
  mempersempit daftar chain yang dipantau), SeaDrop resmi chain
  itu yang divalidasi on-chain;
- total terburuk harga mint + gas <= cap USD config (bawaan $3),
  ditegakkan lagi oleh cap value + cap total fee + cap total
  mint+gas MintBot. Batas fee awal (initial_max_fee_usd, mis.
  $0,10) boleh naik sesuai fee_flex_percent (bawaan 100% = maks
  $0,20) supaya gwei lebih besar, tetapi tidak pernah melewati
  sisa ruang cap total mint+gas;
- multi-wallet maks 10 mint barengan paralel bila config
  ``key_files`` diisi (daftar file key burner izin 600 lokal di
  luar repo; ``key_file`` lama = satu wallet). Key sama ditolak,
  tiap wallet nonce/cap/budget/state sendiri, hasil per wallet,
  satu wallet gagal tidak menghentikan wallet lain;
- state persisten + lock proses: drop yang sudah diklaim/dimint
  per wallet tidak dimint ulang sesudah restart; klaim basi yang
  hasil tx-nya tidak diketahui TIDAK dicoba ulang otomatis
  (anti dobel);
- budget harian PER WALLET direservasi worst-case (harga mint +
  gas terburuk) plus satu slot mint SEBELUM broadcast dan disimpan
  persisten: tx unknown/timeout tetap memakan budget + slot wallet
  itu (lintas hari, sesudah restart) sampai outcome pasti sukses
  (reservasi jadi spent) atau gagal final (reservasi dilepas;
  revert mencatat worst-case sebagai spent karena gas terbakar).
  Kandidat lain ronde itu berhenti bila ada sukses/unknown.

Auto-mint mati secara bawaan. Mint sungguhan butuh config
``auto_mint: true`` DAN flag CLI ``--broadcast --yes`` sekaligus.
Tanpa itu radar hanya melaporkan kandidat/hasil dry-run. Key tidak
pernah dicetak; webhook/log hasil hanya berisi ringkasan publik.
"""
import argparse
import fcntl
import json
import os
import re
import signal
import socket
import threading
import sys
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from urllib.parse import quote, urlencode

from .bot import MintBot
from .config import (ALLOWED_OPENSEA_API_KEY_ENVS,
                     ALLOWED_WEBHOOK_URL_ENVS, Config, SafetyError,
                     validate_slug, validate_url)
from .hide import load_api_key
from .keys import (MAX_WALLETS, load_private_key,
                   load_private_keys, validate_wallet_keys)
from .notify import notify_result, safe_error
from .pinned_http import (PinnedHttpError, network_mode_note,
                          pinned_request)
from .chains import CHAINS, normalize_chain_name
from .rpc import RpcClient
from .seadrop import (KNOWN_FEE_RECIPIENTS, KNOWN_SEADROP_BY_CHAIN_ID,
                      get_mint_stats, probe_drop)
from .secp256k1 import private_to_address

API_BASE = "https://api.opensea.io/api/v2"
ZERO_ADDR = "0x" + "0" * 40
_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_DROP_TYPES = ("featured", "upcoming", "recently_minted")
_VERIFIED = frozenset({"verified", "approved"})
_SCAM_WORDS = ("copycat", "fake", "scam", "clone", "impersonat")


class RadarError(ValueError):
    pass


class WalletInitError(RadarError):
    """Init satu wallet gagal (alamat/rpc_factory/MintBot).

    Dipisah dari RadarError biasa supaya hasil wallet itu status
    "error", bukan "skipped", dan wallet lain tetap lanjut.
    """


def _decimal(value, label):
    try:
        out = Decimal(str(value))
    except (InvalidOperation, ValueError) as err:
        raise RadarError("%s harus angka desimal: %r" % (label, value)) \
            from err
    if not out.is_finite():
        raise RadarError("%s harus angka berhingga" % label)
    return out


@dataclass
class RadarConfig:
    # Chain fleksibel mengikuti drop target API. Bawaan ["all"] =
    # semua chain mainnet yang SeaDrop resminya dikenal bot; owner
    # boleh mempersempit, mis. ["base", "ink", "ethereum"].
    chains: list = field(default_factory=lambda: ["all"])
    rpc_urls: dict = field(default_factory=dict)
    poll_interval_seconds: float = 60.0
    drop_types: list = field(default_factory=lambda: list(_DROP_TYPES))
    limit_per_type: int = 50
    max_pages_per_type: int = 2
    max_candidates_per_round: int = 15
    api_delay_seconds: float = 0.25
    horizon_seconds: int = 7 * 24 * 3600
    upcoming_lead_seconds: int = 15 * 60
    quantity: int = 1
    # Cap total per transaksi: harga mint + gas terburuk, USD.
    max_total_usd: str = "3"
    # Batas AWAL fee/gas per transaksi, USD (mis. "0.10"). Kosong =
    # batas awal diturunkan separuh sisa ruang cap total, sehingga
    # flex 100% tepat mencapai sisa ruang itu. Fee boleh naik
    # sampai initial * (1 + fee_flex_percent/100), tetapi tidak
    # pernah melewati sisa ruang cap total mint+gas.
    initial_max_fee_usd: str = ""
    fee_flex_percent: float = 100.0
    # Harga native token per chain dalam USD, diisi operator dan
    # wajib diperbarui. Chain tanpa harga = auto-mint ditolak
    # (fail closed), bukan ditebak.
    native_usd_prices: dict = field(default_factory=dict)
    # Margin keamanan harga native: cap efektif = cap * (1-margin),
    # supaya harga native naik sedikit tidak menembus cap USD.
    price_safety_margin_percent: float = 5.0
    max_supply: int = 5000
    min_remaining: int = 5
    min_owners: int = 10
    min_owner_ratio: float = 0.05
    min_supply_growth: int = 3
    min_owner_growth: int = 2
    min_interval_sales: int = 3
    min_mint_velocity_per_hour: float = 10.0
    require_momentum: bool = True
    allow_featured_upcoming: bool = True
    require_social_link: bool = True
    gas_limit: int = 300000
    auto_mint: bool = False
    # Satu wallet lama (file key burner izin 600 lokal).
    key_file: str = ""
    # Multi-wallet: daftar file key burner izin 600 lokal di luar
    # repo, MAKS 10 wallet mint barengan paralel. Bila diisi,
    # key_file tidak boleh ikut diisi (sumber wallet ambigu).
    # Key tidak pernah masuk config JSON/GitHub, hanya path lokal.
    key_files: list = field(default_factory=list)
    max_mints_per_day: int = 3
    max_daily_usd: str = "9"
    max_attempts_per_drop: int = 2
    retry_backoff_seconds: float = 300.0
    state_file: str = "~/.fcfs-mint-bot/radar-state.json"
    log_file: str = ""
    opensea_api_key_env: str = "OPENSEA_API_KEY"
    api_key_file: str = ""
    webhook_url: str = ""
    webhook_url_env: str = "FCFS_WEBHOOK_URL"
    allow_local_webhook: bool = False
    denylist_slugs: list = field(default_factory=list)
    denylist_contracts: list = field(default_factory=list)

    @property
    def cap_usd(self):
        return _decimal(self.max_total_usd, "max_total_usd")

    @property
    def effective_cap_usd(self):
        return self.cap_usd * (
            Decimal(1) - Decimal(str(self.price_safety_margin_percent))
            / Decimal(100))

    @property
    def daily_cap_usd(self):
        return _decimal(self.max_daily_usd, "max_daily_usd")

    @property
    def initial_fee_usd(self):
        if self.initial_max_fee_usd in ("", None):
            return None
        return _decimal(self.initial_max_fee_usd,
                        "initial_max_fee_usd")

    def validate(self):
        if self.opensea_api_key_env not in ALLOWED_OPENSEA_API_KEY_ENVS:
            raise SafetyError(
                "opensea_api_key_env %r ditolak; hanya %s"
                % (self.opensea_api_key_env,
                   sorted(ALLOWED_OPENSEA_API_KEY_ENVS)))
        if self.webhook_url_env not in ALLOWED_WEBHOOK_URL_ENVS:
            raise SafetyError(
                "webhook_url_env %r ditolak; hanya %s"
                % (self.webhook_url_env,
                   sorted(ALLOWED_WEBHOOK_URL_ENVS)))
        if not isinstance(self.chains, list) or not self.chains:
            raise RadarError(
                "chains wajib daftar tidak kosong ([\"all\"] = "
                "semua chain SeaDrop resmi dikenal, mengikuti drop "
                "target API)")
        raw_chains = [normalize_chain_name(c) for c in self.chains]
        if "all" in raw_chains:
            expanded = [name for name, (cid, _rpc) in CHAINS.items()
                        if cid in KNOWN_SEADROP_BY_CHAIN_ID
                        and not name.endswith("sepolia")]
            raw_chains = expanded + [c for c in raw_chains
                                     if c != "all"]
        unknown = [c for c in raw_chains if c not in CHAINS]
        if unknown:
            raise RadarError("chain tidak dikenal %s; pilihan %s "
                             "atau \"all\"" % (unknown, sorted(CHAINS)))
        # Urutan registry dipertahankan, duplikat alias dibuang.
        self.chains = [c for c in CHAINS if c in set(raw_chains)]
        if not isinstance(self.rpc_urls, dict):
            raise RadarError("rpc_urls harus object chain->url")
        rpc_urls = {}
        for chain, url in self.rpc_urls.items():
            name = normalize_chain_name(chain)
            if name not in CHAINS:
                raise RadarError("rpc_urls chain tidak dikenal: %r"
                                 % chain)
            validate_url(url, "rpc")
            rpc_urls[name] = url
        self.rpc_urls = rpc_urls
        if not isinstance(self.drop_types, list) or not self.drop_types \
                or any(t not in _DROP_TYPES for t in self.drop_types):
            raise RadarError("drop_types hanya boleh %s"
                             % (list(_DROP_TYPES),))
        ints = ("limit_per_type", "max_pages_per_type",
                "max_candidates_per_round", "horizon_seconds",
                "upcoming_lead_seconds", "quantity", "max_supply",
                "min_remaining", "min_owners", "min_supply_growth",
                "min_owner_growth", "min_interval_sales", "gas_limit",
                "max_mints_per_day", "max_attempts_per_drop")
        for name in ints:
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int):
                raise RadarError("%s harus bilangan bulat" % name)
        if not 1 <= self.limit_per_type <= 100:
            raise RadarError("limit_per_type harus 1-100")
        if not 1 <= self.max_pages_per_type <= 5:
            raise RadarError("max_pages_per_type harus 1-5")
        if not 1 <= self.max_candidates_per_round <= 100:
            raise RadarError("max_candidates_per_round harus 1-100")
        if self.poll_interval_seconds < 5:
            raise RadarError("poll_interval_seconds minimal 5")
        if self.api_delay_seconds < 0:
            raise RadarError("api_delay_seconds tidak boleh negatif")
        if self.horizon_seconds <= 0 or self.upcoming_lead_seconds < 0:
            raise RadarError("horizon/lead tidak valid")
        if self.quantity <= 0 or self.max_supply <= 0 \
                or self.min_remaining < 0 or self.gas_limit <= 0:
            raise RadarError("quantity/supply/gas_limit tidak valid")
        if self.cap_usd <= 0 or self.daily_cap_usd <= 0:
            raise RadarError("cap USD harus > 0")
        if self.daily_cap_usd < self.cap_usd:
            raise RadarError("max_daily_usd tidak boleh di bawah "
                             "max_total_usd")
        if not isinstance(self.native_usd_prices, dict):
            raise RadarError("native_usd_prices harus object chain->USD")
        native_prices = {}
        for chain, price in self.native_usd_prices.items():
            name = normalize_chain_name(chain)
            if name not in CHAINS:
                raise RadarError("native_usd_prices chain tidak "
                                 "dikenal: %r" % chain)
            if _decimal(price, "native_usd_prices.%s" % chain) <= 0:
                raise RadarError("harga native %s harus > 0" % chain)
            native_prices[name] = price
        self.native_usd_prices = native_prices
        if isinstance(self.fee_flex_percent, bool) or not isinstance(
                self.fee_flex_percent, (int, float)) \
                or not 0 <= self.fee_flex_percent <= 100:
            raise RadarError(
                "fee_flex_percent harus 0-100 (100 = batas fee "
                "boleh naik maks 2x batas awal; cap total keras)")
        if self.initial_fee_usd is not None \
                and self.initial_fee_usd <= 0:
            raise RadarError("initial_max_fee_usd harus > 0 bila diisi")
        if not 0 <= self.price_safety_margin_percent < 50:
            raise RadarError("price_safety_margin_percent harus 0-<50")
        if not 0 <= self.min_owner_ratio <= 1:
            raise RadarError("min_owner_ratio harus 0-1")
        if self.max_mints_per_day <= 0 \
                or not 1 <= self.max_attempts_per_drop <= 5:
            raise RadarError("batas mint harian/attempt tidak valid")
        if self.retry_backoff_seconds < 0:
            raise RadarError("retry_backoff_seconds tidak boleh negatif")
        for slug in self.denylist_slugs:
            validate_slug(slug)
        for addr in self.denylist_contracts:
            if not _ADDR_RE.match(addr or ""):
                raise RadarError("denylist_contracts tidak valid: %r"
                                 % addr)
        if self.webhook_url:
            validate_url(self.webhook_url, "webhook",
                         allow_local=bool(self.allow_local_webhook))
        if not isinstance(self.key_files, list) or not all(
                isinstance(p, str) and p for p in self.key_files):
            raise RadarError("key_files harus daftar path string")
        self.key_files = [os.path.normpath(os.path.expanduser(p))
                          for p in self.key_files]
        if len(set(self.key_files)) != len(self.key_files):
            raise RadarError("key_files tidak boleh duplikat")
        if len(self.key_files) > MAX_WALLETS:
            raise RadarError(
                "key_files maks %d wallet mint barengan, config "
                "membawa %d; kurangi daftar wallet"
                % (MAX_WALLETS, len(self.key_files)))
        if self.key_files and self.key_file:
            raise RadarError(
                "isi key_files (multi-wallet maks %d) ATAU "
                "key_file (satu wallet), jangan dua-duanya"
                % MAX_WALLETS)
        return self


def load_radar_config(path):
    with open(os.path.expanduser(path), "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    if not isinstance(raw, dict):
        raise RadarError("config radar harus object JSON")
    known = {f for f in RadarConfig.__dataclass_fields__}
    unknown = set(raw) - known
    if unknown:
        raise RadarError("field config radar tidak dikenal: %s"
                         % sorted(unknown))
    return RadarConfig(**raw).validate()


# --- OpenSea API -----------------------------------------------------------

class RadarApi:
    """Klien Drops/Collections/Stats API v2 resmi.

    fetcher(method, path) -> dict bisa di-mock untuk tes offline.
    Key hanya masuk header X-API-KEY, tidak pernah dicetak.
    """

    def __init__(self, api_key, fetcher=None):
        if not api_key:
            raise RadarError(
                "OpenSea API key wajib: set env OPENSEA_API_KEY atau "
                "file API key izin 600")
        self._key = api_key
        self._fetcher = fetcher or self._http

    def _http(self, method, path):
        try:
            status, _h, raw = pinned_request(
                API_BASE + path, method=method, timeout=20,
                kind="opensea-api",
                headers={"X-API-KEY": self._key,
                         "Accept": "application/json",
                         "User-Agent": "fcfs-mint-bot-radar/1.0"},
                max_bytes=2 * 1024 * 1024)
        except (PinnedHttpError, SafetyError) as err:
            # SafetyError = DNS ditolak anti-rebinding (mis. fake-IP
            # tanpa opt-in); sampaikan sebagai RadarError rapi,
            # bukan traceback, supaya dry-run jelas sebabnya.
            raise RadarError("OpenSea API tidak terjangkau: %s" % err) \
                from err
        if status != 200:
            raise RadarError("OpenSea API %s -> HTTP %d"
                             % (path.split("?")[0], status))
        try:
            payload = json.loads(raw.decode())
        except ValueError as err:
            raise RadarError("respons OpenSea API bukan JSON valid") \
                from err
        if not isinstance(payload, dict):
            raise RadarError("respons OpenSea API tidak berbentuk object")
        return payload

    def get(self, path):
        payload = self._fetcher("GET", path)
        if not isinstance(payload, dict):
            raise RadarError("respons OpenSea API tidak berbentuk object")
        return payload

    def drops(self, drop_type, chains, limit, cursor=""):
        query = {"type": drop_type, "limit": int(limit),
                 "chains": ",".join(chains)}
        if cursor:
            query["next"] = cursor
        return self.get("/drops?" + urlencode(query))

    def drop(self, slug):
        return self.get("/drops/%s" % quote(validate_slug(slug),
                                             safe="-_"))

    def collection(self, slug):
        return self.get("/collections/%s" % quote(validate_slug(slug),
                                                   safe="-_"))

    def stats(self, slug):
        return self.get("/collections/%s/stats"
                        % quote(validate_slug(slug), safe="-_"))


# --- parsing defensif ------------------------------------------------------

def _get(obj, *names, default=None):
    if not isinstance(obj, dict):
        return default
    for name in names:
        if name in obj and obj[name] is not None:
            return obj[name]
    return default


def _int(value, default=None):
    if isinstance(value, bool):
        return default
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _time(value):
    if value is None:
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return int(value)
    text = str(value).strip()
    if text.isdigit():
        return int(text)
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def _price_wei(stage):
    price = _get(stage, "price", "mint_price", "price_wei")
    if isinstance(price, dict):
        currency = _get(price, "contract_address", "currency_address",
                        "token_address", default=ZERO_ADDR)
        if str(currency).lower() != ZERO_ADDR:
            return None
        price = _get(price, "amount", "value", "wei")
    currency = _get(stage, "price_currency_address",
                    "currency_address", "payment_token_address")
    if currency is not None and str(currency).lower() != ZERO_ADDR:
        return None
    return _int(price)


def public_stage(detail):
    """Stage public_sale dari detail drop, atau None."""
    stages = detail.get("stages") or []
    if not isinstance(stages, list):
        return None
    for stage in stages:
        if not isinstance(stage, dict):
            continue
        stage_type = str(_get(stage, "stage_type", "type",
                              default="")).lower()
        label = str(_get(stage, "label", "name", default="")).lower()
        if stage_type in ("public_sale", "public"):
            return stage
        if not stage_type and "public" in label:
            return stage
    active = detail.get("active_stage")
    if isinstance(active, dict):
        stage_type = str(_get(active, "stage_type", "type",
                              default="")).lower()
        if stage_type in ("public_sale", "public"):
            return active
    return None


def _norm_name(name):
    text = unicodedata.normalize("NFKD", str(name or ""))
    text = "".join(c for c in text if not unicodedata.combining(c))
    return re.sub(r"[^a-z0-9]+", "", text.lower())


def _social_link(collection):
    for name in ("twitter_username", "discord_url", "project_url",
                 "website", "telegram_url", "instagram_username"):
        value = collection.get(name)
        if isinstance(value, str) and value.strip():
            return True
    return False


def _stats_numbers(stats):
    total = stats.get("total") if isinstance(stats, dict) else None
    total = total if isinstance(total, dict) else {}
    intervals = stats.get("intervals") if isinstance(stats, dict) else []
    interval_sales = 0
    for row in intervals or []:
        if isinstance(row, dict):
            interval_sales = max(
                interval_sales,
                _int(_get(row, "sales", "total_sales"), 0) or 0)
    return {
        "num_owners": _int(_get(total, "num_owners", "owners",
                                "owner_count")),
        "sales": _int(_get(total, "sales", "total_sales")),
        "interval_sales": interval_sales,
        "floor_price": _get(total, "floor_price"),
    }


# --- state persisten --------------------------------------------------------

class RadarState:
    """State JSON atomik izin 600 + lock proses anti dobel."""

    def __init__(self, path):
        self.path = os.path.abspath(os.path.expanduser(path))
        self.lock_path = self.path + ".lock"
        self._lock_fd = None
        self.data = {"version": 1, "snapshots": {}, "drops": {},
                     "daily": {}}

    def acquire_lock(self):
        parent = os.path.dirname(self.path)
        os.makedirs(parent, mode=0o700, exist_ok=True)
        fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as err:
            os.close(fd)
            raise RadarError(
                "radar lain sudah jalan (lock %s); berhenti agar "
                "tidak mint dobel" % self.lock_path) from err
        self._lock_fd = fd
        return self

    def release_lock(self):
        if self._lock_fd is not None:
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(self._lock_fd)
                self._lock_fd = None

    def load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
        except FileNotFoundError:
            return self.data
        except (ValueError, OSError) as err:
            raise RadarError(
                "state radar %s rusak/tidak terbaca (%s); berhenti, "
                "tidak menebak riwayat mint" % (self.path, err)) from err
        if not isinstance(raw, dict) \
                or not isinstance(raw.get("snapshots", {}), dict) \
                or not isinstance(raw.get("drops", {}), dict) \
                or not isinstance(raw.get("daily", {}), dict):
            raise RadarError("state radar %s bentuknya tidak valid; "
                             "berhenti" % self.path)
        self.data = {"version": 1,
                     "snapshots": raw.get("snapshots") or {},
                     "drops": raw.get("drops") or {},
                     "daily": raw.get("daily") or {}}
        return self.data

    def save(self):
        parent = os.path.dirname(self.path)
        os.makedirs(parent, mode=0o700, exist_ok=True)
        tmp = "%s.tmp.%d" % (self.path, os.getpid())
        fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self.data, fh, indent=2, sort_keys=True)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
            os.chmod(self.path, 0o600)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)


# --- radar ------------------------------------------------------------------

class NftRadar:
    def __init__(self, cfg, api, rpc_factory=None, private_key=None,
                 private_keys=None, log=print, now=time.time,
                 sleep=time.sleep, poster=None, broadcast=False,
                 dry_run=False, verbose=False, state=None):
        self.cfg = cfg.validate()
        self.api = api
        self.rpc_factory = rpc_factory or self._default_rpc
        if private_keys is None:
            private_keys = [private_key] if private_key else []
        elif private_key:
            raise RadarError(
                "isi private_keys (multi-wallet) atau private_key "
                "(satu wallet), jangan dua-duanya")
        # Maks 10 + key sama ditolak; urutan config dipertahankan.
        self.private_keys = validate_wallet_keys(
            list(private_keys), context="radar multi-wallet")
        self.private_key = self.private_keys[0] \
            if self.private_keys else None
        self.senders = [private_to_address(k)
                        for k in self.private_keys]
        self.sender = self.senders[0] if self.senders else ""
        self._state_lock = threading.Lock()
        self._log_lock = threading.Lock()
        self.log = log
        self.now = now
        self.sleep = sleep
        self.poster = poster
        self.broadcast = bool(broadcast)
        self.dry_run = bool(dry_run)
        self.verbose = verbose
        self.state = state or RadarState(cfg.state_file)
        self._stop = False

    def _default_rpc(self, chain):
        _cid, default_url = CHAINS[chain]
        url = self.cfg.rpc_urls.get(chain) or default_url
        if not url:
            raise RadarError(
                "RPC chain %s belum diisi operator (tidak ada RPC "
                "publik bawaan); isi rpc_urls.%s" % (chain, chain))
        return RpcClient(url)

    def stop(self):
        self._stop = True

    def _sleep(self, seconds):
        remaining = float(seconds)
        while remaining > 0:
            if self._stop:
                raise RadarError("dihentikan operator")
            chunk = min(1.0, remaining)
            self.sleep(chunk)
            remaining -= chunk

    # -- kandidat ------------------------------------------------------
    def _list_candidates(self):
        found = {}
        for drop_type in self.cfg.drop_types:
            cursor = ""
            for _page in range(self.cfg.max_pages_per_type):
                payload = self.api.drops(drop_type, self.cfg.chains,
                                         self.cfg.limit_per_type,
                                         cursor)
                rows = payload.get("drops") or payload.get("data") or []
                if not isinstance(rows, list):
                    raise RadarError("daftar drops API tidak berbentuk "
                                     "array")
                for row in rows:
                    if not isinstance(row, dict):
                        continue
                    slug = _get(row, "collection_slug", "slug",
                                "collectionSlug")
                    try:
                        slug = validate_slug(str(slug or ""))
                    except SafetyError:
                        continue
                    item = found.setdefault(slug, {"slug": slug,
                                                   "types": set(),
                                                   "list_row": row})
                    item["types"].add(drop_type)
                cursor = payload.get("next") or payload.get("next_cursor") or ""
                if not cursor:
                    break
                self._api_pause()
            self._api_pause()
        return list(found.values())

    def _api_pause(self):
        if self.cfg.api_delay_seconds:
            self._sleep(self.cfg.api_delay_seconds)

    def _fetch_candidate(self, item):
        slug = item["slug"]
        detail = self.api.drop(slug)
        self._api_pause()
        collection = self.api.collection(slug)
        self._api_pause()
        stats = self.api.stats(slug)
        self._api_pause()
        return {**item, "detail": detail, "collection": collection,
                "stats": _stats_numbers(stats)}

    def _evaluate(self, cand, duplicate_names, now):
        """Return (plan_or_None, reasons). Plan belum tentu mint:
        momentum/upcoming/cap gas dicek terpisah sebelum klaim."""
        cfg = self.cfg
        slug = cand["slug"]
        detail, collection = cand["detail"], cand["collection"]
        reasons = []
        if slug in cfg.denylist_slugs:
            return None, ["slug di denylist"]
        chain = normalize_chain_name(
            _get(detail, "chain", "chain_slug", default=""))
        if not chain:
            contracts = collection.get("contracts") or []
            chains = [normalize_chain_name(c.get("chain"))
                      for c in contracts if isinstance(c, dict)]
            chains = [c for c in chains if c in cfg.chains]
            chain = chains[0] if len(set(chains)) == 1 else ""
        if chain not in cfg.chains:
            return None, ["chain %r tidak dipantau/tidak jelas" % chain]
        chain_id = CHAINS[chain][0]
        if chain_id not in KNOWN_SEADROP_BY_CHAIN_ID:
            return None, ["SeaDrop resmi chain %s belum dikenal" % chain]
        if not cfg.rpc_urls.get(chain) and not CHAINS[chain][1]:
            return None, ["RPC chain %s belum diisi operator "
                          "(rpc_urls.%s)" % (chain, chain)]
        contract = _get(detail, "contract_address", "contract",
                        "address")
        deployments = [c for c in (collection.get("contracts") or [])
                       if isinstance(c, dict)
                       and normalize_chain_name(c.get("chain")) == chain
                       and _ADDR_RE.match(c.get("address") or "")]
        if len(deployments) != 1:
            return None, ["deployment kontrak chain %s tidak tepat "
                          "satu (%d)" % (chain, len(deployments))]
        contract = deployments[0]["address"]
        drop_contract = _get(detail, "contract_address", "contract")
        if drop_contract and str(drop_contract).lower() \
                != contract.lower():
            return None, ["kontrak drop API tidak cocok kontrak "
                          "koleksi (copycat/mismatch)"]
        if contract.lower() in [a.lower()
                                 for a in cfg.denylist_contracts]:
            return None, ["kontrak di denylist"]
        stage = public_stage(detail)
        if stage is None:
            return None, ["tidak ada stage public_sale"]
        price_wei = _price_wei(stage)
        if price_wei is None or price_wei < 0:
            return None, ["harga stage bukan native token/ tidak "
                          "terbaca"]
        start = _time(_get(stage, "start_time", "startTime",
                           "starts_at"))
        end = _time(_get(stage, "end_time", "endTime", "ends_at"))
        if start is None or end is None or end <= start:
            return None, ["jadwal stage tidak terbaca"]
        if end <= now:
            return None, ["public drop sudah berakhir"]
        if start > now + cfg.horizon_seconds:
            return None, ["public drop di luar horizon pantau"]
        max_per_wallet = _int(_get(stage, "max_per_wallet",
                                   "maxPerWallet",
                                   "max_total_mintable_by_wallet"), 0)
        if max_per_wallet and cfg.quantity > max_per_wallet:
            return None, ["quantity melebihi batas per wallet"]
        total_supply = _int(_get(detail, "total_supply",
                                 "totalSupply"))
        max_supply = _int(_get(detail, "max_supply", "maxSupply"))
        if total_supply is None or not max_supply or max_supply <= 0:
            return None, ["supply drop tidak terbaca"]
        if max_supply > cfg.max_supply:
            return None, ["supply %d di atas batas kecil %d"
                          % (max_supply, cfg.max_supply)]
        remaining = max_supply - total_supply
        if remaining < max(cfg.quantity, cfg.min_remaining):
            return None, ["sisa supply %d terlalu sedikit" % remaining]
        # Anti-copycat.
        name = str(_get(collection, "name",
                        default=_get(detail, "collection_name",
                                     default="")) or "")
        safelist = str(_get(collection, "safelist_status",
                            "safelistStatus", default="") or "").lower()
        verified = safelist in _VERIFIED or bool(
            collection.get("verified"))
        for flag in ("is_disabled", "disabled", "nsfw", "is_nsfw",
                     "spam", "is_spam"):
            if collection.get(flag):
                return None, ["koleksi ditandai %s oleh API" % flag]
        haystack = (slug + " " + name).lower()
        if any(word in haystack for word in _SCAM_WORDS):
            return None, ["nama/slug mengandung penanda copycat/fake"]
        if "official" in haystack and not verified:
            return None, ["klaim official tanpa verifikasi OpenSea"]
        norm = _norm_name(name)
        if norm and norm in duplicate_names and not verified:
            return None, ["nama koleksi duplikat beda kontrak "
                          "(copycat ambigu)"]
        if cfg.require_social_link and not verified \
                and not _social_link(collection):
            return None, ["tidak ada tautan sosial/project dan belum "
                          "terverifikasi"]
        owner = _get(collection, "owner", "creator",
                     "creator_address")
        if isinstance(owner, dict):
            owner = _get(owner, "address")
        if not verified and not (isinstance(owner, str)
                                 and _ADDR_RE.match(owner)):
            return None, ["owner/creator koleksi tidak terbaca"]
        stats = cand["stats"]
        owners = stats.get("num_owners")
        if total_supply > 0:
            if owners is None:
                return None, ["jumlah holder tidak terbaca"]
            if owners < cfg.min_owners:
                return None, ["holder %d di bawah minimum %d"
                              % (owners, cfg.min_owners)]
            if owners / total_supply < cfg.min_owner_ratio:
                return None, ["rasio holder/supply terlalu rendah "
                              "(konsentrasi)"]
        native_price = cfg.native_usd_prices.get(chain)
        mint_usd = None
        if native_price is not None:
            mint_usd = (Decimal(price_wei * cfg.quantity)
                        / Decimal(10 ** 18)
                        * _decimal(native_price, "native_usd_prices"))
            if mint_usd > cfg.cap_usd:
                return None, ["harga mint saja $%s di atas cap $%s"
                              % (mint_usd, cfg.cap_usd)]
        plan = {
            "key": "%s:%s:%s" % (chain, contract.lower(), slug),
            "slug": slug, "name": name, "chain": chain,
            "chain_id": chain_id, "contract": contract,
            "types": sorted(cand["types"]),
            "featured": "featured" in cand["types"],
            "verified": verified, "price_wei": price_wei,
            "start_time": start, "end_time": end,
            "max_per_wallet": max_per_wallet or 0,
            "total_supply": total_supply, "max_supply": max_supply,
            "remaining": remaining, "num_owners": owners,
            "sales": stats.get("sales"),
            "interval_sales": stats.get("interval_sales") or 0,
            "mint_usd": str(mint_usd) if mint_usd is not None else None,
        }
        return plan, reasons

    def _momentum(self, plan, now):
        """(ok, score, detail) dari snapshot sebelumnya di state."""
        cfg = self.cfg
        prev = self.state.data["snapshots"].get(plan["key"])
        score = 20.0 if plan["featured"] else 0.0
        score += 10.0 if plan["verified"] else 0.0
        if plan["num_owners"]:
            score += min(20.0, plan["num_owners"] / 10.0)
        score += min(20.0, plan["interval_sales"] * 2.0)
        detail = {"supply_delta": None, "owner_delta": None,
                  "sales_delta": None, "velocity_per_hour": None}
        live = plan["start_time"] <= now < plan["end_time"]
        if prev:
            elapsed = max(1.0, now - float(prev.get("seen_at") or now))
            supply_delta = plan["total_supply"] \
                - int(prev.get("total_supply") or 0)
            owner_delta = None
            if plan["num_owners"] is not None \
                    and prev.get("num_owners") is not None:
                owner_delta = plan["num_owners"] \
                    - int(prev["num_owners"])
            sales_delta = None
            if plan["sales"] is not None \
                    and prev.get("sales") is not None:
                sales_delta = plan["sales"] - int(prev["sales"])
            velocity = supply_delta / (elapsed / 3600.0)
            detail.update(supply_delta=supply_delta,
                          owner_delta=owner_delta,
                          sales_delta=sales_delta,
                          velocity_per_hour=round(velocity, 3))
            score += min(40.0, max(0, supply_delta) * 4.0)
            score += min(30.0, max(0, owner_delta or 0) * 6.0)
            rising = supply_delta >= cfg.min_supply_growth or (
                owner_delta is not None
                and owner_delta >= cfg.min_owner_growth)
            if rising:
                return True, score, detail
        if live and plan["total_supply"] > 0:
            age_hours = max((now - plan["start_time"]) / 3600.0,
                            1.0 / 60.0)
            velocity = plan["total_supply"] / age_hours
            detail["velocity_per_hour"] = round(velocity, 3)
            if age_hours <= 6 and velocity \
                    >= cfg.min_mint_velocity_per_hour \
                    and plan["interval_sales"] \
                    >= cfg.min_interval_sales:
                return True, score + 25.0, detail
        if not live and plan["featured"] \
                and cfg.allow_featured_upcoming:
            return True, score, detail
        if not cfg.require_momentum:
            return True, score, detail
        return False, score, detail

    def _record_snapshot(self, plan, now):
        self.state.data["snapshots"][plan["key"]] = {
            "seen_at": now, "slug": plan["slug"],
            "chain": plan["chain"], "contract": plan["contract"],
            "total_supply": plan["total_supply"],
            "max_supply": plan["max_supply"],
            "num_owners": plan["num_owners"],
            "sales": plan["sales"],
        }

    # -- mint ----------------------------------------------------------
    def _record_key(self, plan, sender):
        """Kunci state per drop PER WALLET (anti dobel sendiri)."""
        return "%s:%s" % (plan["key"], sender.lower())

    def _record_for(self, plan, sender, create=False):
        """Record drop wallet ini. Record lama satu-wallet (kunci
        tanpa wallet) hanya berlaku untuk wallet pemiliknya di
        field wallet; wallet lain tidak ikut terkunci record lama."""
        key = self._record_key(plan, sender)
        record = self.state.data["drops"].get(key)
        if record is None:
            legacy = self.state.data["drops"].get(plan["key"])
            if legacy is not None and str(
                    legacy.get("wallet") or "").lower() \
                    == sender.lower():
                # Migrasi record lama ke kunci per wallet.
                record = self.state.data["drops"].pop(plan["key"])
                self.state.data["drops"][key] = record
        if record is None and create:
            record = {}
            self.state.data["drops"][key] = record
        return key, record

    def _daily(self, now, sender=None):
        """Bucket harian PER WALLET + agregat hari untuk laporan.

        max_mints_per_day/max_daily_usd berlaku per wallet: 10
        wallet masing-masing punya budget/slot sendiri. Bucket
        lama tanpa wallets dianggap milik wallet pertama yang
        menyentuhnya hanya bila agregatnya belum terpetakan --
        demi keamanan budget lama tetap dihitung agregat dan
        dipetakan ke sender pemanggil pertama."""
        day = datetime.fromtimestamp(now, timezone.utc).strftime(
            "%Y-%m-%d")
        daily = self.state.data["daily"].setdefault(
            day, {"mints": 0, "spent_usd": "0", "wallets": {}})
        wallets = daily.setdefault("wallets", {})
        if sender:
            bucket = wallets.get(sender.lower())
            if bucket is None:
                bucket = {"mints": 0, "spent_usd": "0"}
                # Migrasi bucket lama satu-wallet: agregat lama
                # yang belum punya peta wallet dipindah ke wallet
                # ini supaya budget hari ini tidak reset diam-diam.
                if not wallets and (
                        int(daily.get("mints") or 0)
                        or _decimal(daily.get("spent_usd") or "0",
                                    "daily.spent") > 0):
                    bucket = {
                        "mints": int(daily.get("mints") or 0),
                        "spent_usd": str(daily.get("spent_usd") or "0")}
                wallets[sender.lower()] = bucket
            return day, bucket
        return day, daily

    def _daily_aggregate_add(self, now, mints_delta, spent_delta):
        _day, daily = self._daily(now)
        daily["mints"] = int(daily.get("mints") or 0) + mints_delta
        daily["spent_usd"] = str(
            _decimal(daily.get("spent_usd") or "0", "daily.spent")
            + spent_delta)

    def _active_reservations(self, sender=None):
        """(slot, USD) reservasi outcome belum pasti, per wallet
        bila sender diisi. Dari record persisten, bukan bucket
        harian: tx unknown kemarin tetap memakan budget + slot
        wallet itu hari ini sampai outcome pasti, sesudah restart
        juga. Wallet lain tidak ikut terkunci."""
        count = 0
        total = Decimal(0)
        for record in self.state.data["drops"].values():
            if not record.get("reservation_active"):
                continue
            if sender and str(record.get("wallet") or "").lower() \
                    != sender.lower():
                continue
            count += 1
            total += _decimal(record.get("reserved_usd") or "0",
                              "reserved_usd")
        return count, total

    @staticmethod
    def _close_reservation(record):
        record["reservation_active"] = False
        record["reservation_released"] = True

    def _mint_cfg(self, plan):
        cfg = self.cfg
        chain = plan["chain"]
        native_price = cfg.native_usd_prices.get(chain)
        if native_price is None:
            raise RadarError(
                "harga native USD chain %s belum diisi operator; "
                "auto-mint ditolak (cap $ tidak bisa ditegakkan)"
                % chain)
        price_usd = _decimal(native_price, "native_usd_prices")
        cap_native_wei = int(cfg.effective_cap_usd / price_usd * Decimal(10 ** 18))
        value = plan["price_wei"] * cfg.quantity
        if value > cap_native_wei:
            raise RadarError("harga mint melewati cap total efektif "
                             "$%s (cap $%s, margin harga %s%%)"
                             % (cfg.effective_cap_usd, cfg.cap_usd,
                                cfg.price_safety_margin_percent))
        fee_room_wei = cap_native_wei - value
        if fee_room_wei <= 0:
            raise RadarError("tidak ada ruang gas di dalam cap "
                             "efektif $%s" % cfg.effective_cap_usd)
        # Batas fee awal -> efektif flex, dipotong sisa ruang cap
        # total mint+gas. Contoh: awal $0,10 flex 100% boleh
        # $0,20 hanya bila mint+$0,20 masih <= cap total; bila sisa
        # ruang cuma $0,10, efektif tetap $0,10.
        if cfg.initial_fee_usd is not None:
            initial_fee_wei = int(
                cfg.initial_fee_usd / price_usd * Decimal(10 ** 18))
        else:
            initial_fee_wei = fee_room_wei // 2
        if initial_fee_wei <= 0:
            raise RadarError("batas awal fee hasil konversi nol")
        flex_multiplier = (Decimal(100)
                           + Decimal(str(cfg.fee_flex_percent))) \
            / Decimal(100)
        effective_fee_wei = int(Decimal(initial_fee_wei)
                                * flex_multiplier)
        max_total_fee = min(fee_room_wei, effective_fee_wei)
        max_fee_per_gas = initial_fee_wei // cfg.gas_limit
        if max_fee_per_gas <= 0:
            raise RadarError("batas awal fee per-gas hasil bagi nol")
        _cid, default_rpc = CHAINS[chain]
        rpc_url = cfg.rpc_urls.get(chain) or default_rpc
        if not rpc_url:
            raise RadarError(
                "RPC chain %s belum diisi operator (rpc_urls.%s)"
                % (chain, chain))
        mint_cfg = Config(
            rpc_url=rpc_url,
            chain_id=plan["chain_id"], mode="seadrop",
            contract=plan["contract"], collection_slug=plan["slug"],
            quantity=cfg.quantity,
            max_value_wei=value,
            gas_limit=cfg.gas_limit,
            max_fee_per_gas_wei=max_fee_per_gas,
            fee_flex_percent=cfg.fee_flex_percent,
            max_total_fee_wei=max_total_fee,
            max_total_cost_wei=cap_native_wei,
            seadrop_contract=KNOWN_SEADROP_BY_CHAIN_ID[plan["chain_id"]],
            fee_recipient=sorted(KNOWN_FEE_RECIPIENTS)[0],
            opensea_api_key_env=cfg.opensea_api_key_env,
            webhook_url=cfg.webhook_url,
            webhook_url_env=cfg.webhook_url_env,
            allow_local_webhook=cfg.allow_local_webhook,
        ).validate()
        return mint_cfg, cap_native_wei

    def _precheck_onchain(self, plan, mint_cfg, rpc, now, sender=None):
        probe = probe_drop(mint_cfg, rpc)
        drop = probe["public_drop"]
        if not probe.get("seadrop_known") \
                or not probe.get("fee_recipient_known"):
            raise RadarError("SeaDrop/fee recipient on-chain tidak "
                             "dikenal; ditolak")
        if probe.get("nft_has_code") is not True \
                or probe.get("seadrop_has_code") is not True:
            raise RadarError("kontrak NFT/SeaDrop tidak terbukti "
                             "punya code")
        if not drop["configured"]:
            raise RadarError("public drop on-chain tidak terkonfigurasi")
        if drop["mint_price_wei"] != plan["price_wei"]:
            raise RadarError(
                "harga on-chain %d wei beda harga API %d wei; "
                "berhenti" % (drop["mint_price_wei"], plan["price_wei"]))
        if drop["end_time"] <= now:
            raise RadarError("public drop on-chain sudah berakhir")
        sender = sender or self.sender
        if sender:
            stats = get_mint_stats(rpc, mint_cfg.seadrop_contract,
                                   plan["contract"], sender)
            if stats is None:
                raise RadarError(
                    "getMintStats tidak bisa dicek; radar tidak "
                    "mint buta")
            minted, total_supply, max_supply = stats
            if minted > 0:
                raise RadarError("wallet sudah mint %d dari drop ini"
                                 % minted)
            if max_supply and total_supply + self.cfg.quantity \
                    > max_supply:
                raise RadarError("supply on-chain hampir habis")
        return probe

    def _report_result(self, result):
        result = dict(result)
        if result.get("error"):
            result["error"] = safe_error(result["error"])
        label = result.get("label") or result.get("slug") or ""
        line = {"event": "nft_radar_result", **result}
        self.log("hasil radar: %s" % json.dumps(line, sort_keys=True))
        if self.cfg.log_file:
            path = os.path.abspath(os.path.expanduser(
                self.cfg.log_file))
            os.makedirs(os.path.dirname(path), mode=0o700,
                        exist_ok=True)
            fd = os.open(path, os.O_CREAT | os.O_APPEND | os.O_WRONLY,
                         0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(line, sort_keys=True) + "\n")
        # Webhook hanya hasil, memakai gerbang URL notify existing.
        notify_result(self.cfg, {**result, "label": label},
                      log=lambda _m: None, poster=self.poster)

    def _wallet_result(self, plan, sender, index, status, **extra):
        result = {"status": status, "slug": plan["slug"],
                  "label": plan["slug"], "chain": plan["chain"],
                  "contract": plan["contract"], "wallet": sender,
                  "wallet_index": index + 1,
                  "wallet_count": len(self.private_keys)}
        result.update(extra)
        return result

    def _prepare_attempt(self, plan, now, index, private_key):
        """Siapkan satu wallet (paralel aman): cek state/budget
        wallet ini, precheck on-chain, simulasi, estimasi worst-case.
        Return (context, result): tepat satu bukan None. State hanya
        dibaca di sini; klaim/reservasi ditulis berurutan sesudahnya
        supaya 10 wallet tidak balapan menulis state."""
        cfg = self.cfg
        try:
            sender = private_to_address(private_key)
        except Exception as err:
            raise WalletInitError(
                "init wallet gagal: %s"
                % safe_error(err, secrets=(private_key,))) from err
        _key, record = self._record_for(plan, sender)
        record = record or {}
        if record.get("status") in ("minted", "claimed", "unknown",
                                    "exhausted"):
            return None, self._wallet_result(
                plan, sender, index, "skipped-" + record["status"])
        attempts = int(record.get("attempts") or 0)
        if attempts >= cfg.max_attempts_per_drop:
            return None, self._wallet_result(
                plan, sender, index, "exhausted")
        if record.get("next_retry_at") \
                and now < float(record["next_retry_at"]):
            return None, self._wallet_result(
                plan, sender, index, "cooldown")
        _day, daily = self._daily(now, sender)
        reserved_slots, _reserved_usd = self._active_reservations(sender)
        if int(daily.get("mints") or 0) + reserved_slots \
                >= cfg.max_mints_per_day:
            return None, self._wallet_result(
                plan, sender, index, "daily-limit")
        mint_cfg, cap_native = self._mint_cfg(plan)
        try:
            rpc = self.rpc_factory(plan["chain"])
        except Exception as err:
            raise WalletInitError(
                "init rpc wallet gagal: %s"
                % safe_error(err, secrets=(private_key,))) from err
        self._precheck_onchain(plan, mint_cfg, rpc, now, sender=sender)

        def wallet_log(message):
            with self._log_lock:
                self.log("[wallet %d %s] %s"
                         % (index + 1, sender, message))

        try:
            bot = MintBot(mint_cfg, rpc, private_key, log=wallet_log,
                          now=self.now, sleep=self._sleep,
                          label=plan["slug"])
        except Exception as err:
            raise WalletInitError(
                "init bot wallet gagal: %s"
                % safe_error(err, secrets=(private_key,))) from err
        _to, _data, value, _open = bot.prepare()
        if plan["start_time"] <= now:
            bot.simulate(_to, _data, value)
            estimated = bot.estimate_gas(_to, _data, value)
            if estimated < mint_cfg.gas_limit:
                mint_cfg.gas_limit = estimated
                if cfg.initial_fee_usd is None:
                    mint_cfg.max_total_fee_wei = cap_native - value
                    mint_cfg.max_fee_per_gas_wei = (
                        mint_cfg.max_total_fee_wei // 2
                        // mint_cfg.gas_limit)
        _priority, max_fee = bot.fees()
        worst_native = value + mint_cfg.gas_limit * max_fee
        if worst_native > cap_native:
            raise RadarError(
                "total terburuk mint+gas melewati cap efektif $%s "
                "(cap $%s); dilewati"
                % (cfg.effective_cap_usd, cfg.cap_usd))
        try:
            balance = rpc.call("eth_getBalance", [sender, "latest"])
            balance = int(str(balance), 16) \
                if isinstance(balance, str) else int(balance)
        except Exception as err:
            raise RadarError("saldo wallet tidak bisa dicek; "
                             "tidak mint buta: %s" % err) from err
        if balance < worst_native:
            raise RadarError(
                "saldo wallet %d wei di bawah total terburuk %d wei"
                % (balance, worst_native))
        worst_usd = (Decimal(worst_native) / Decimal(10 ** 18)
                     * _decimal(cfg.native_usd_prices[plan["chain"]],
                                "native_usd_prices"))
        return {
            "index": index, "private_key": private_key,
            "sender": sender, "attempts": attempts, "bot": bot,
            "value": value, "worst_usd": worst_usd,
        }, None

    def _reserve_attempts(self, plan, now, contexts):
        """Klaim + reservasi budget/slot PER WALLET sebelum broadcast.

        Ditulis berurutan satu save: tiap wallet dicek budget
        hariannya sendiri (spent + reservasi unknown wallet itu +
        worst-case ini). Wallet yang kena limit/budget tidak
        menghentikan wallet lain. Return (siap_broadcast, hasil)."""
        cfg = self.cfg
        ready, results = [], []
        with self._state_lock:
            for ctx in contexts:
                sender = ctx["sender"]
                _key, record = self._record_for(plan, sender,
                                                create=True)
                if record.get("status") in (
                        "minted", "claimed", "unknown", "exhausted"):
                    results.append(self._wallet_result(
                        plan, sender, ctx["index"],
                        "skipped-" + record["status"]))
                    continue
                _day, daily = self._daily(now, sender)
                reserved_slots, reserved_usd = \
                    self._active_reservations(sender)
                if int(daily.get("mints") or 0) + reserved_slots \
                        >= cfg.max_mints_per_day:
                    results.append(self._wallet_result(
                        plan, sender, ctx["index"], "daily-limit"))
                    continue
                if _decimal(daily.get("spent_usd") or "0",
                            "daily.spent") + reserved_usd \
                        + ctx["worst_usd"] > cfg.daily_cap_usd:
                    results.append(self._wallet_result(
                        plan, sender, ctx["index"], "daily-budget"))
                    continue
                record.update(
                    status="claimed", attempts=ctx["attempts"] + 1,
                    claimed_at=now, updated_at=now, wallet=sender,
                    slug=plan["slug"], chain=plan["chain"],
                    contract=plan["contract"],
                    reservation_active=True,
                    reservation_released=False,
                    reserved_usd=str(ctx["worst_usd"]),
                    reserved_at=now)
                ctx["record"] = record
                ready.append(ctx)
            if ready:
                self.state.save()
        return ready, results

    def _execute_attempt(self, plan, now, ctx):
        """Broadcast satu wallet; finalisasi state di bawah lock.

        Unknown: reservasi budget+slot wallet ini TIDAK dilepas.
        Gagal final: reservasi dilepas (revert = worst-case spent).
        Sukses: reservasi jadi spent+slot hari outcome wallet ini."""
        cfg = self.cfg
        sender, worst_usd = ctx["sender"], ctx["worst_usd"]
        try:
            result = ctx["bot"].run(
                dry_run=False,
                skip_simulation_before_open=plan["start_time"] > now)
        except Exception as err:
            unknown = getattr(err, "kind", "") == "unknown" or \
                "cek manual" in str(err) or \
                "receipt tidak muncul" in str(err) or \
                "broadcast gagal" in str(err)
            reverted = "transaksi revert di chain" in str(err)
            with self._state_lock:
                record = ctx["record"]
                record.update(
                    status="unknown" if unknown else "failed",
                    updated_at=self.now(),
                    error=safe_error(err, secrets=(ctx.get("private_key"),))[:300],
                    next_retry_at=self.now()
                    + cfg.retry_backoff_seconds * (ctx["attempts"] + 1))
                if not unknown:
                    self._close_reservation(record)
                    if reverted:
                        _day, daily = self._daily(self.now(), sender)
                        daily["spent_usd"] = str(
                            _decimal(daily.get("spent_usd") or "0",
                                     "daily.spent") + worst_usd)
                        self._daily_aggregate_add(
                            self.now(), 0, worst_usd)
                        record["spent_usd"] = str(worst_usd)
                    if ctx["attempts"] + 1 >= cfg.max_attempts_per_drop:
                        record["status"] = "exhausted"
                self.state.save()
            result = self._wallet_result(
                plan, sender, ctx["index"],
                "unknown" if unknown else "error",
                error=safe_error(
                    err, secrets=(ctx.get("private_key"),))[:300])
            with self._log_lock:
                self._report_result(result)
            return result
        with self._state_lock:
            _day, daily = self._daily(self.now(), sender)
            daily["mints"] = int(daily.get("mints") or 0) + 1
            daily["spent_usd"] = str(
                _decimal(daily.get("spent_usd") or "0", "daily.spent")
                + worst_usd)
            self._daily_aggregate_add(self.now(), 1, worst_usd)
            record = ctx["record"]
            self._close_reservation(record)
            record.update(status="minted", updated_at=self.now(),
                          tx_hash=result.get("tx_hash", ""),
                          spent_usd=str(worst_usd))
            self.state.save()
        result = {**result, "slug": plan["slug"],
                  "label": plan["slug"], "chain": plan["chain"],
                  "contract": plan["contract"], "wallet": sender,
                  "wallet_index": ctx["index"] + 1,
                  "wallet_count": len(self.private_keys),
                  "estimated_total_usd": str(worst_usd)}
        with self._log_lock:
            self._report_result(result)
        return result

    def _attempt_plan(self, plan, now):
        """Mint satu drop dengan semua wallet (maks 10) barengan.

        Persiapan paralel, reservasi berurutan per wallet, broadcast
        paralel. Satu wallet gagal/unknown tidak menghentikan wallet
        lain. Return hasil per wallet urutan config."""
        if not self.private_keys:
            raise RadarError("private key wallet agent tidak tersedia")
        indexed = list(enumerate(self.private_keys))

        def prepare(item):
            index, private_key = item
            sender = ""
            # SEMUA init di dalam try (alamat di sini, rpc_factory
            # + MintBot di _prepare_attempt): satu wallet gagal
            # init jadi status error wallet itu saja, wallet lain
            # tetap lanjut dan hasil mereka tidak hilang.
            try:
                sender = private_to_address(private_key)
                ctx, result = self._prepare_attempt(
                    plan, now, index, private_key)
            except WalletInitError as err:
                result = self._wallet_result(
                    plan, sender, index, "error",
                    error=safe_error(
                        err, secrets=(private_key,))[:300])
                notify_result(self.cfg, result,
                              log=lambda _m: None,
                              poster=self.poster)
                return None, result
            except Exception as err:
                return None, self._wallet_result(
                    plan, sender, index, "skipped",
                    error=safe_error(
                        err, secrets=(private_key,))[:300])
            return ctx, result

        with ThreadPoolExecutor(
                max_workers=min(MAX_WALLETS, len(indexed))) as pool:
            prepared = list(pool.map(prepare, indexed))
        contexts = [ctx for ctx, _r in prepared if ctx is not None]
        results = [r for _ctx, r in prepared if r is not None]
        if self.dry_run or not self.broadcast \
                or not self.cfg.auto_mint:
            with self._state_lock:
                for ctx in contexts:
                    _key, record = self._record_for(
                        plan, ctx["sender"], create=True)
                    fingerprint = "%s:%s:%s" % (
                        plan["start_time"], plan["price_wei"],
                        ctx["value"])
                    if record.get("dry_run_fingerprint") == fingerprint:
                        results.append(self._wallet_result(
                            plan, ctx["sender"], ctx["index"],
                            "skipped-dry-run-reported"))
                        continue
                    record["dry_run_fingerprint"] = fingerprint
                    record.setdefault("wallet", ctx["sender"])
                    record.setdefault("slug", plan["slug"])
                    result = self._wallet_result(
                        plan, ctx["sender"], ctx["index"], "dry-run",
                        value_wei=ctx["value"],
                        quantity=self.cfg.quantity,
                        estimated_total_usd=str(ctx["worst_usd"]))
                    results.append(result)
                    self._report_result(result)
                if contexts:
                    self.state.save()
            return sorted(results, key=lambda r: r["wallet_index"])
        ready, reserve_results = self._reserve_attempts(
            plan, now, contexts)
        results.extend(reserve_results)
        if ready:
            with ThreadPoolExecutor(
                    max_workers=min(MAX_WALLETS, len(ready))) as pool:
                results.extend(pool.map(
                    lambda ctx: self._execute_attempt(plan, now, ctx),
                    ready))
        return sorted(results, key=lambda r: r["wallet_index"])

    def _attempt_mint(self, plan, now):
        """Kompatibilitas lama: hasil wallet pertama / satu wallet."""
        results = self._attempt_plan(plan, now)
        return results[0] if results else self._wallet_result(
            plan, self.sender, 0, "skipped")


    # -- ronde ---------------------------------------------------------
    def _recover_claims(self, now):
        changed = False
        for key, record in self.state.data["drops"].items():
            # Record lama (sebelum reservasi ada) yang claimed/
            # unknown: outcome belum pasti, jadi pasang reservasi
            # sebesar cap per transaksi + slot sampai ada outcome
            # pasti. Tanpa ini budget harian bisa dilewati tx lama
            # yang baru landing.
            if record.get("status") in ("claimed", "unknown") \
                    and not record.get("reservation_active") \
                    and not record.get("reservation_released"):
                record.update(reservation_active=True,
                              reserved_usd=str(self.cfg.cap_usd),
                              reserved_at=record.get("claimed_at")
                              or now)
                changed = True
            if record.get("status") == "claimed" \
                    and now - float(record.get("claimed_at") or now) \
                    > 3600:
                record.update(status="unknown", updated_at=now,
                              error="klaim basi sesudah restart; hasil "
                                    "tx tidak diketahui, tidak dicoba "
                                    "ulang otomatis")
                changed = True
                self._report_result({
                    "status": "unknown", "slug": record.get("slug", key),
                    "label": record.get("slug", key),
                    "chain": record.get("chain", ""),
                    "contract": record.get("contract", ""),
                    "wallet": record.get("wallet", ""),
                    "error": record["error"]})
        if changed:
            self.state.save()

    def poll_once(self):
        now = self.now()
        self._recover_claims(now)
        items = self._list_candidates()
        fetched = []
        for item in items[:self.cfg.max_candidates_per_round]:
            if item["slug"] in self.cfg.denylist_slugs:
                continue
            try:
                fetched.append(self._fetch_candidate(item))
            except Exception as err:
                if self.verbose:
                    self.log("[radar %s] detail gagal: %s"
                             % (item["slug"], err))
        names = {}
        for cand in fetched:
            name = _norm_name(_get(cand["collection"], "name",
                                   default=""))
            contracts = {str(c.get("address") or "").lower()
                         for c in cand["collection"].get("contracts")
                         or [] if isinstance(c, dict)}
            if name:
                names.setdefault(name, set()).update(contracts)
        duplicate_names = {name for name, contracts in names.items()
                           if len(contracts) > 1}
        plans = []
        for cand in fetched:
            plan, reasons = self._evaluate(cand, duplicate_names, now)
            if plan is None:
                if self.verbose:
                    self.log("[radar %s] skip: %s"
                             % (cand["slug"], "; ".join(reasons)))
                continue
            momentum_ok, score, detail = self._momentum(plan, now)
            plan["score"] = round(score, 3)
            plan["momentum"] = detail
            self._record_snapshot(plan, now)
            if not momentum_ok:
                if self.verbose:
                    self.log("[radar %s] skip: momentum belum naik %s"
                             % (plan["slug"], detail))
                continue
            plans.append(plan)
        cutoff = now - 30 * 24 * 3600
        self.state.data["snapshots"] = {
            k: v for k, v in self.state.data["snapshots"].items()
            if float(v.get("seen_at") or now) >= cutoff}
        self.state.save()
        plans.sort(key=lambda p: (-p["score"], p["start_time"]))
        results = []
        for plan in plans:
            if plan["start_time"] > now + self.cfg.upcoming_lead_seconds:
                if self.verbose:
                    self.log("[radar %s] kandidat upcoming, buka %d"
                             % (plan["slug"], plan["start_time"]))
                continue
            try:
                # Semua wallet (maks 10) mint drop ini barengan
                # paralel; hasil per wallet.
                plan_results = self._attempt_plan(plan, now)
            except Exception as err:
                plan_results = [{
                    "status": "skipped", "slug": plan["slug"],
                    "label": plan["slug"], "chain": plan["chain"],
                    "contract": plan["contract"],
                    "error": str(err)[:300]}]
                if self.verbose:
                    self.log("[radar %s] skip: %s"
                             % (plan["slug"], err))
            results.extend(plan_results)
            if any(r.get("status") in ("success", "unknown")
                   for r in plan_results):
                # Satu drop per ronde; sukses/unknown wallet mana
                # pun menghentikan kandidat lain ronde ini.
                # Reservasi unknown tetap mengunci budget+slot
                # wallet itu sampai outcome pasti.
                break
        self.log("radar ronde selesai: %d drop dilihat, %d kandidat "
                 "lolos filter" % (len(items), len(plans)))
        return {"seen": len(items), "candidates": plans,
                "results": results}

    def run(self, max_rounds=0):
        self.state.acquire_lock()
        try:
            self.state.load()
            rounds = 0
            failures = 0
            while not self._stop:
                try:
                    self.poll_once()
                    failures = 0
                except Exception as err:
                    failures += 1
                    if max_rounds == 1:
                        # Mode --once (uji install/dry-run): gagal
                        # wajib kelihatan sebagai gagal + sebab
                        # penuh berisi langkah perbaikan, bukan
                        # exit 0 diam-diam.
                        raise RadarError(
                            "ronde radar gagal: %s" % err) from err
                    self.log("radar ronde gagal (%s); retry backoff"
                             % str(err)[:1000])
                rounds += 1
                if max_rounds and rounds >= max_rounds:
                    break
                delay = self.cfg.poll_interval_seconds
                if failures:
                    delay = min(900.0, delay * (2 ** min(failures, 4)))
                waited = 0.0
                while waited < delay and not self._stop:
                    chunk = min(1.0, delay - waited)
                    self.sleep(chunk)
                    waited += chunk
            return rounds
        finally:
            self.state.release_lock()


# --- systemd watchdog -------------------------------------------------------

def sd_notify(message, socket_path=None):
    """Kirim sd_notify bila NOTIFY_SOCKET ada; diam bila tidak."""
    path = socket_path or os.environ.get("NOTIFY_SOCKET", "")
    if not path:
        return False
    addr = "\0" + path[1:] if path.startswith("@") else path
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.sendto(message.encode(), addr)
        return True
    except OSError:
        return False


def _watchdog_thread(stop_event, interval=30.0):
    sd_notify("READY=1")
    while not stop_event.wait(interval):
        sd_notify("WATCHDOG=1")


def main(argv=None, api=None, rpc_factory=None, now=time.time,
         sleep=time.sleep) -> int:
    parser = argparse.ArgumentParser(
        prog="fcfs-radar",
        description="NFT Radar OpenSea: pantau drop resmi, saring "
                    "momentum/copycat/supply, auto-mint di bawah cap")
    parser.add_argument("--config", required=True,
                        help="path config.radar.json")
    parser.add_argument("--once", action="store_true",
                        help="satu ronde saja lalu keluar")
    parser.add_argument("--max-rounds", type=int, default=0)
    parser.add_argument("--dry-run", action="store_true",
                        help="simulasi saja, tidak broadcast")
    parser.add_argument("--broadcast", action="store_true",
                        help="izinkan broadcast (butuh --yes + config "
                             "auto_mint=true)")
    parser.add_argument("--yes", action="store_true",
                        help="konfirmasi eksplisit auto-mint di bawah cap")
    parser.add_argument("--verbose", action="store_true",
                        help="tampilkan alasan skip kandidat")
    parser.add_argument("--state-file", default="",
                        help="override state_file config")
    args = parser.parse_args(argv)
    if args.broadcast and not args.yes:
        print("berhenti: --broadcast butuh --yes", file=sys.stderr)
        return 2
    real_api = api is None
    try:
        cfg = load_radar_config(args.config)
        if args.state_file:
            cfg.state_file = args.state_file
        if args.broadcast and not cfg.auto_mint:
            print("berhenti: config auto_mint=false; radar hanya "
                  "laporan/dry-run", file=sys.stderr)
            return 2
        if api is None:
            api_key = os.environ.get(cfg.opensea_api_key_env, "").strip() \
                or load_api_key(cfg.api_key_file)
            api = RadarApi(api_key)
        private_keys = []
        if cfg.auto_mint or args.dry_run:
            try:
                if cfg.key_files:
                    # Multi-wallet maks 10, file izin 600 lokal,
                    # key sama ditolak.
                    private_keys = load_private_keys(
                        cfg.key_files, context="radar multi-wallet")
                else:
                    private_keys = [load_private_key(cfg.key_file)]
            except (ValueError, PermissionError, OSError) as err:
                if args.broadcast:
                    print("berhenti: %s" % err, file=sys.stderr)
                    return 2
                print("catatan: tanpa key, radar hanya laporan (%s)"
                      % err)
    except Exception as err:
        print("berhenti: %s" % err, file=sys.stderr)
        return 2
    radar = NftRadar(cfg, api, rpc_factory=rpc_factory,
                     private_keys=private_keys, now=now, sleep=sleep,
                     broadcast=args.broadcast and not args.dry_run,
                     dry_run=args.dry_run, verbose=args.verbose)
    print("NFT Radar: %d chain dipantau (mengikuti drop target "
          "API), quantity %d/wallet, cap total $%s/tx/wallet, "
          "batas fee awal %s flex %s%%, maks %d mint/hari/wallet, "
          "budget harian $%s/wallet, auto_mint %s, %d/%d wallet "
          "mint barengan paralel: %s"
          % (len(cfg.chains), cfg.quantity, cfg.cap_usd,
             ("$%s" % cfg.initial_fee_usd)
             if cfg.initial_fee_usd is not None else "separuh sisa cap",
             cfg.fee_flex_percent, cfg.max_mints_per_day,
             cfg.daily_cap_usd,
             "NYALA" if args.broadcast and not args.dry_run else "mati",
             len(radar.senders), MAX_WALLETS,
             ", ".join(radar.senders) or "(tanpa key)"))
    if real_api:
        # Probe DNS saja (tidak konek, nilai proxy tidak dicetak):
        # VM fake-IP + proxy env terdeteksi otomatis, gagal probe
        # disebut + langkah perbaikannya di depan.
        print(network_mode_note(API_BASE, kind="opensea-api"))
    stop_event = threading.Event()
    watchdog = threading.Thread(target=_watchdog_thread,
                                args=(stop_event,), daemon=True)
    watchdog.start()

    def _signal(_signum, _frame):
        radar.stop()
        stop_event.set()

    signal.signal(signal.SIGTERM, _signal)
    signal.signal(signal.SIGINT, _signal)
    try:
        radar.run(max_rounds=1 if args.once else args.max_rounds)
    except RadarError as err:
        print("berhenti: %s" % err, file=sys.stderr)
        return 1
    finally:
        stop_event.set()
    return 0


if __name__ == "__main__":
    sys.exit(main())
