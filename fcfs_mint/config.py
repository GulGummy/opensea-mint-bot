"""Config JSON + validasi + cek keamanan calldata.

Aturan keras audit:
- Nama env di config dikunci ke daftar resmi. Config jahat tidak bisa
  menunjuk FCFS_PRIVATE_KEY (atau env rahasia lain) sebagai sumber API
  key / webhook.
- RPC wajib https (http hanya localhost/127.0.0.1/::1 eksplisit).
  Webhook wajib https publik; localhost hanya bila allow_local_webhook
  eksplisit True. IP private/internal/metadata dan URL userinfo ditolak.
- Calldata dibedah rekursif: multicall/aggregate/batch dan argumen
  bytes bersarang yang mengandung selector approve/transfer/permit
  ditolak, bukan hanya selector terluar.
"""
import ipaddress
import json
import os
import re
import socket
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .abi import (_array_parts, _split_types, canonical_type,
                  encode_call, parse_signature, selector)

# Selector yang tidak pernah boleh dikirim bot mint ini:
# approve, increaseAllowance, setApprovalForAll, transfer, transferFrom,
# safeTransferFrom (2 varian), permit (EIP-2612).
BLOCKED_SELECTORS = {
    bytes.fromhex(h): name for h, name in [
        ("095ea7b3", "approve"),
        ("39509351", "increaseAllowance"),
        ("a22cb465", "setApprovalForAll"),
        ("a9059cbb", "transfer"),
        ("23b872dd", "transferFrom"),
        ("42842e0e", "safeTransferFrom"),
        ("b88d4fde", "safeTransferFrom"),
        ("d505accf", "permit"),
    ]
}

# Fungsi batch/multicall dikenal: argumen bersarangnya wajib bisa
# dibedah; kalau struktur ABI-nya tidak terbaca, tolak (fail closed).
MULTICALL_SIGNATURES = (
    "multicall(bytes[])",
    "multicall(uint256,bytes[])",
    "aggregate((address,bytes)[])",
    "aggregate3((address,bool,bytes)[])",
    "aggregate3Value((address,bool,uint256,bytes)[])",
    "tryAggregate(bool,(address,bytes)[])",
    "tryBlockAndAggregate(bool,(address,bytes)[])",
    "blockAndAggregate((address,bytes)[])",
    "batch(bytes[])",
    "executeBatch(address[],uint256[],bytes[])",
)
MULTICALL_SELECTORS = {selector(s): s for s in MULTICALL_SIGNATURES}

_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")

# Daftar resmi nama env yang boleh dirujuk config. Selain ini ditolak
# keras, termasuk FCFS_PRIVATE_KEY.
ALLOWED_OPENSEA_API_KEY_ENVS = frozenset({"OPENSEA_API_KEY"})
ALLOWED_WEBHOOK_URL_ENVS = frozenset({"FCFS_WEBHOOK_URL"})

# Cap total fee bawaan (gas_limit * maxFeePerGas): 0,01 ETH. Broadcast
# menolak max_total_fee_wei <= 0; naikkan eksplisit di config bila perlu.
DEFAULT_MAX_TOTAL_FEE_WEI = 10 ** 16

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_INTERNAL_SUFFIXES = (".local", ".internal", ".intranet", ".lan",
                      ".home", ".corp", ".localhost")
_METADATA_HOSTS = frozenset({"metadata.google.internal", "metadata"})


class ConfigError(ValueError):
    pass


class SafetyError(ValueError):
    pass


def validate_slug(slug: str) -> str:
    """Slug koleksi aman: alnum, '-' dan '_' saja. '../' dsb ditolak."""
    if not isinstance(slug, str) or not _SLUG_RE.match(slug or ""):
        raise SafetyError(
            "slug tidak valid %r: hanya huruf/angka/'-'/'_' "
            "(maks 128), tanpa '/' atau '..'" % (slug,))
    return slug


def _host_is_internal(host: str) -> bool:
    """True untuk IP private/loopback/link-local/metadata & nama internal."""
    h = host.strip().lower().rstrip(".")
    if h in _METADATA_HOSTS or h.endswith(_INTERNAL_SUFFIXES):
        return True
    # Bentuk IP menyamar: desimal tunggal, hex, oktal berawalan 0.
    if re.fullmatch(r"0x[0-9a-f]+", h) or re.fullmatch(r"[0-9]+", h):
        return True
    if re.fullmatch(r"[0-9.]+", h):
        try:
            ip = ipaddress.ip_address(h)
        except ValueError:
            return True  # mis. 0177.0.0.1 / 999.1.1.1: bukan host publik sah
        return not ip.is_global
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False  # hostname biasa
    return not ip.is_global


def validate_url(url: str, kind: str = "rpc", allow_local: bool = False) -> str:
    """Validasi URL RPC/webhook. Return URL apa adanya bila lolos.

    kind="rpc": https wajib, kecuali http ke localhost/127.0.0.1/::1
    eksplisit (node lokal). Host internal/private/metadata selalu
    ditolak selain pengecualian loopback itu.
    kind="webhook": https publik saja; loopback hanya bila allow_local
    eksplisit True. IP private lain selalu ditolak.
    URL userinfo (user:pass@host) selalu ditolak.
    """
    if not isinstance(url, str) or not url.strip():
        raise ConfigError("URL %s kosong" % kind)
    url = url.strip()
    try:
        parts = urlsplit(url)
        port = parts.port  # ValueError bila port tidak valid
    except ValueError as err:
        raise ConfigError("URL %s tidak valid: %s" % (kind, err)) from err
    if parts.username is not None or parts.password is not None:
        raise SafetyError(
            "URL %s dengan userinfo (user:pass@) ditolak" % kind)
    if parts.fragment:
        raise ConfigError("URL %s tidak boleh berfragment" % kind)
    host = (parts.hostname or "").lower()
    if not host:
        raise ConfigError("URL %s tanpa host" % kind)
    if port is not None and not (0 < port < 65536):
        raise ConfigError("port URL %s tidak valid" % kind)
    is_local = host in _LOCAL_HOSTS
    if parts.scheme == "http":
        local_ok = is_local and (kind == "rpc" or allow_local)
        if not local_ok:
            raise SafetyError(
                "URL %s http ditolak (wajib https; http hanya untuk "
                "localhost eksplisit%s): host %s"
                % (kind,
                   "" if kind == "rpc" else
                   " dengan allow_local_webhook=true", host))
    elif parts.scheme == "https":
        if is_local and kind == "webhook" and not allow_local:
            raise SafetyError(
                "webhook ke localhost ditolak secara bawaan; set "
                "allow_local_webhook=true hanya bila memang disengaja")
    else:
        raise ConfigError("URL %s harus https://" % kind)
    if not is_local and _host_is_internal(host):
        raise SafetyError(
            "URL %s ke host internal/private/metadata ditolak: %s"
            % (kind, host))
    return url


FAKE_IP_NET = ipaddress.ip_network("198.18.0.0/15")


def fake_ip_fix_hint():
    """Langkah perbaikan jelas saat DNS fake-IP (VM/proxy lokal).

    Dua jalur sah, urut dari yang paling aman di VM ber-proxy:
    proxy env mesin (CONNECT, TLS hostname asli) atau opt-in
    fake-IP direct hanya untuk jaringan sendiri yang dipercaya."""
    return ("; ini range fake-IP 198.18.0.0/15 (DNS VM/proxy lokal). "
            "Perbaikan: (1) bila VM/mesin punya proxy env "
            "(https_proxy/HTTPS_PROXY), jalur proxy CONNECT dipakai "
            "otomatis saat DNS fake-IP -- pastikan proxy env itu "
            "terpasang di proses ini (systemd tidak mewarisi env "
            "shell: salin https_proxy ke file env service), atau "
            "set FCFS_ALLOW_PROXY=1 untuk memaksanya; "
            "(2) hanya bila jaringan fake-IP ini milik sendiri dan "
            "dipercaya DAN koneksi direct ke IP fake-IP memang "
            "bekerja, set FCFS_ALLOW_FAKE_IP_DNS=1. "
            "Jangan set keduanya membabi buta; IP privat lain "
            "tetap ditolak")


def resolve_public_url(url: str, kind: str = "rpc",
                       allow_local: bool = False, resolver=None,
                       allow_fake_ip_probe: bool = False) -> list:
    """Cek DNS sebelum fetch: hostname publik yang resolve ke IP
    private/loopback/link-local/metadata ditolak (anti DNS rebinding).

    Semua hasil resolusi wajib IP global; satu saja internal = tolak
    seluruhnya. DNS gagal/kosong = tolak (fail closed), bukan lanjut.
    Host localhost eksplisit yang memang diizinkan validate_url
    dilewati. Return daftar IP hasil resolusi (kosong untuk lokal).

    Return IP dipakai pemanggil untuk DNS pinning (pinned_http):
    koneksi dibuka ke IP ini, bukan resolve ulang, jadi jawaban DNS
    kedua yang jahat tidak bisa mengalihkan koneksi (TOCTOU tertutup
    untuk jalur HTTP bot ini).
    """
    validate_url(url, kind, allow_local=allow_local)
    parts = urlsplit(url.strip())
    host = (parts.hostname or "").lower()
    if host in _LOCAL_HOSTS:
        return []
    port = parts.port or (443 if parts.scheme == "https" else 80)
    resolve = resolver or socket.getaddrinfo
    try:
        infos = resolve(host, port, proto=socket.IPPROTO_TCP)
    except Exception as err:
        raise SafetyError(
            "resolusi DNS %s untuk host %s gagal (%s); ditolak "
            "(fail closed)" % (kind, host, err)) from err
    ips = []
    for info in infos or []:
        sockaddr = info[4] if len(info) > 4 else None
        if not sockaddr:
            continue
        ip_text = str(sockaddr[0]).split("%")[0]
        try:
            ip = ipaddress.ip_address(ip_text)
        except ValueError:
            raise SafetyError(
                "hasil DNS %s untuk host %s tidak valid: %r; ditolak"
                % (kind, host, ip_text))
        # 198.18.0.0/15 = range benchmarking yang dipakai proxy
        # fake-IP lokal. Default DITOLAK; hanya lolos bila operator
        # eksplisit set FCFS_ALLOW_FAKE_IP_DNS=1 (jaringan fake-IP
        # sendiri yang dipercaya). Range non-global lain selalu tolak.
        fake_ip_ok = os.environ.get("FCFS_ALLOW_FAKE_IP_DNS") == "1"
        in_fake_ip = ip in FAKE_IP_NET
        # allow_fake_ip_probe: pemanggil (pinned_http) hanya ingin
        # mengklasifikasi fake-IP untuk memilih jalur proxy otomatis;
        # IP privat lain tetap ditolak di sini juga.
        if not ip.is_global and not (
                in_fake_ip and (fake_ip_ok or allow_fake_ip_probe)):
            hint = ""
            if in_fake_ip and not fake_ip_ok:
                hint = fake_ip_fix_hint()
            raise SafetyError(
                "host %s (%s) resolve ke IP non-publik %s; ditolak "
                "(anti DNS rebinding ke internal)%s"
                % (host, kind, ip, hint))
        if ip_text not in ips:
            ips.append(ip_text)
    if not ips:
        raise SafetyError(
            "resolusi DNS %s untuk host %s kosong; ditolak "
            "(fail closed)" % (kind, host))
    return ips


@dataclass
class Config:
    # rpc_url/chain_id boleh kosong/0 HANYA untuk mode seadrop dengan
    # target_link/collection_slug/watchlist: chain target di-resolve
    # dari link/API sebelum mint (tidak dikunci ke satu chain).
    rpc_url: str = ""
    chain_id: int = 0
    target_link: str = ""               # link koleksi/item OpenSea
    mode: str = "generic"               # "generic" | "seadrop"
    contract: str = ""                  # generic: kontrak mint; seadrop: NFT
    function_signature: str = "mint(uint256)"
    args: list = field(default_factory=list)
    value_wei: int = 0
    max_value_wei: int = 0              # cap wajib; value tidak boleh lewat
    gas_limit: int = 0                  # 0 = estimasi otomatis + margin
    max_fee_per_gas_wei: int = 0        # batas AWAL fee per gas; 0 = tanpa cap per-gas
    # Fee fleksibel: batas fee/gwei boleh naik sampai
    # max_fee_per_gas_wei * (1 + fee_flex_percent/100). Bawaan 100%
    # = maks 2x batas awal (mis. fee awal $0,10 boleh $0,20) supaya
    # gwei bisa lebih besar saat FCFS/speed-up. Ini TIDAK menaikkan
    # cap total fee maupun cap total mint+gas di bawah: keduanya
    # tetap keras dan tidak boleh lewat berapa pun flex-nya.
    fee_flex_percent: float = 100.0
    # Cap keras TOTAL fee: gas_limit * maxFeePerGas tidak boleh lewat
    # ini. Wajib > 0 untuk broadcast (0 hanya untuk probe/dry-run dan
    # broadcast akan ditolak). Bawaan 0,01 ETH.
    max_total_fee_wei: int = DEFAULT_MAX_TOTAL_FEE_WEI
    # Cap keras TOTAL mint+gas (value + gas_limit*maxFeePerGas).
    # 0 = turunan max_value_wei + max_total_fee_wei. Bila diisi,
    # value+fee terburuk tidak boleh lewat angka ini walau fee
    # fleksibel 2x dan cap value/fee sendiri-sendiri masih muat.
    max_total_cost_wei: int = 0
    max_priority_fee_wei: int = 0       # 0 = estimasi dari jaringan
    fee_multiplier: float = 1.0         # pengali estimasi fee jaringan
    priority_percentile: int = 50       # persentil reward feeHistory (0-100)
    open_time: str = ""                 # ISO 8601; kosong = sekarang
    poll_interval_seconds: float = 0.5
    max_retries: int = 3                # retry speed-up saat pending
    pending_timeout_seconds: float = 20.0
    receipt_timeout_seconds: float = 300.0
    # Idempotency FCFS utama: state persisten lokal (izin 600) yang
    # mengklaim eksekusi sebelum broadcast. Tx unknown/timeout tidak
    # bisa mint kedua pada run ulang; eksekusi baru wajib cek tx lama
    # dulu. execution_id kosong = identitas diturunkan dari intent
    # calldata; mint kedua yang disengaja untuk target sama wajib
    # execution_id baru eksplisit. Retry eksekusi yang sama wajib
    # memakai execution_id yang sama persis.
    state_file: str = "~/.fcfs-mint-bot/fcfs-state.json"
    execution_id: str = ""
    # khusus seadrop
    collection_slug: str = ""
    seadrop_contract: str = "0x00005EA00Ac477B1030CE78506496e8C2dE24bf5"
    fee_recipient: str = "0x0000a26b00c1F0DF003000390027140000fAa719"
    # Kontrak SeaDrop / fee recipient di luar daftar dikenal ditolak
    # secara bawaan; flag ini = pengakuan eksplisit pengguna (tetap
    # ditampilkan di ringkasan konfirmasi sebelum MINT).
    allow_unverified_seadrop_contract: bool = False
    allow_unverified_fee_recipient: bool = False
    quantity: int = 1                   # per wallet (multi-wallet: tiap wallet)
    opensea_api_key_env: str = "OPENSEA_API_KEY"   # dikunci daftar resmi
    # multi-wallet: daftar file key burner (izin 600, MAKS 10 wallet
    # mint barengan paralel). Kosong = satu wallet dari --key-file /
    # env FCFS_PRIVATE_KEY. Key tetap file lokal di luar repo.
    key_files: list = field(default_factory=list)
    # notifikasi webhook generik (POST JSON). URL dari env lebih diutamakan
    # supaya tidak perlu menulis URL bertoken di config.
    webhook_url: str = ""
    webhook_url_env: str = "FCFS_WEBHOOK_URL"      # dikunci daftar resmi
    allow_local_webhook: bool = False   # webhook localhost hanya bila True
    # watcher: pantau daftar drop. Tiap entri dict:
    # {"contract": "0x...", "label": "nama bebas"} atau
    # {"collection_slug": "slug", "label": "..."} atau
    # {"link": "https://opensea.io/collection/<slug>", ...}.
    # Entri boleh membawa "chain"/"rpc_url" sendiri; slug/link
    # tanpa chain di-resolve deployment-nya dari OpenSea API,
    # jadi tiap entri mengikuti chain targetnya sendiri.
    watchlist: list = field(default_factory=list)
    watch_interval_seconds: float = 60.0
    watch_auto_mint: bool = False       # mint otomatis HANYA kalau True
    watch_max_rounds: int = 0           # 0 = pantau terus; >0 = berhenti
    watch_max_mint_attempts: int = 3    # batas retry auto-mint per entri

    @property
    def open_timestamp(self):
        if not self.open_time:
            return None
        dt = datetime.fromisoformat(self.open_time.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()

    def effective_max_fee_per_gas_wei(self) -> int:
        """Batas fee per gas sesudah flex (0 = tanpa cap per-gas)."""
        if not self.max_fee_per_gas_wei:
            return 0
        flex = getattr(self, "fee_flex_percent", 0) or 0
        if not flex:
            return self.max_fee_per_gas_wei
        # Aritmetika Decimal + ceil: flex 100% tepat 2x batas awal,
        # tanpa galat float untuk wei besar.
        from decimal import Decimal, ROUND_CEILING
        scaled = (Decimal(self.max_fee_per_gas_wei)
                  * (Decimal(100) + Decimal(str(flex))) / Decimal(100))
        return int(scaled.to_integral_value(rounding=ROUND_CEILING))

    def effective_max_total_cost_wei(self) -> int:
        """Cap keras mint+gas; 0 di config = max_value + cap total fee."""
        if getattr(self, "max_total_cost_wei", 0):
            return self.max_total_cost_wei
        return self.max_value_wei + self.max_total_fee_wei

    def _check_ints(self):
        for name in ("chain_id", "value_wei", "max_value_wei", "gas_limit",
                     "max_fee_per_gas_wei", "max_total_fee_wei",
                     "max_total_cost_wei",
                     "max_priority_fee_wei", "quantity", "max_retries",
                     "priority_percentile", "watch_max_rounds",
                     "watch_max_mint_attempts"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int):
                raise ConfigError("%s harus bilangan bulat" % name)

    def validate(self):
        self._check_ints()
        # Nama env dikunci: config tidak bisa menunjuk env rahasia lain.
        if self.opensea_api_key_env not in ALLOWED_OPENSEA_API_KEY_ENVS:
            raise SafetyError(
                "opensea_api_key_env %r ditolak; hanya nama resmi %s "
                "yang diizinkan" % (self.opensea_api_key_env,
                                    sorted(ALLOWED_OPENSEA_API_KEY_ENVS)))
        if self.webhook_url_env not in ALLOWED_WEBHOOK_URL_ENVS:
            raise SafetyError(
                "webhook_url_env %r ditolak; hanya nama resmi %s "
                "yang diizinkan" % (self.webhook_url_env,
                                    sorted(ALLOWED_WEBHOOK_URL_ENVS)))
        if self.mode not in ("generic", "seadrop"):
            raise ConfigError("mode harus 'generic' atau 'seadrop'")
        auto_chain = self.chain_id == 0
        if auto_chain:
            # Chain fleksibel: hanya seadrop yang targetnya bisa
            # di-resolve dari link/slug/watchlist via API. Generic
            # tidak punya sumber chain, jadi tetap wajib eksplisit.
            if self.mode != "seadrop" or not (
                    self.target_link or self.collection_slug
                    or self.watchlist):
                raise ConfigError(
                    "chain_id 0 (chain otomatis dari link/API) hanya "
                    "untuk mode seadrop dengan target_link, "
                    "collection_slug, atau watchlist; selain itu isi "
                    "chain_id + rpc_url eksplisit")
            if self.rpc_url:
                validate_url(self.rpc_url, "rpc")
        else:
            if self.chain_id < 0:
                raise ConfigError("chain_id harus positif atau 0 "
                                  "(otomatis dari link/API)")
            validate_url(self.rpc_url, "rpc")
        if self.mode == "generic" and not _ADDR_RE.match(self.contract or ""):
            raise ConfigError("contract harus address 0x + 40 hex")
        if self.collection_slug:
            _validate_slug_or_address(self.collection_slug)
        if self.mode == "seadrop":
            if self.contract and not _ADDR_RE.match(self.contract):
                raise ConfigError("contract (NFT) tidak valid")
            if not self.contract and not self.collection_slug \
                    and not self.target_link and not self.watchlist:
                raise ConfigError("seadrop butuh contract, "
                                  "collection_slug, target_link, "
                                  "atau watchlist")
            if not _ADDR_RE.match(self.seadrop_contract or ""):
                raise ConfigError("seadrop_contract tidak valid")
            if not _ADDR_RE.match(self.fee_recipient or ""):
                raise ConfigError("fee_recipient tidak valid")
            if self.quantity <= 0:
                raise ConfigError("quantity harus >= 1")
        if self.value_wei < 0 or self.max_value_wei < 0:
            raise ConfigError("value tidak boleh negatif")
        if self.value_wei > self.max_value_wei:
            raise SafetyError(
                "value_wei (%d) melebihi max_value_wei (%d); ditolak"
                % (self.value_wei, self.max_value_wei))
        if self.gas_limit < 0 or self.max_retries < 0:
            raise ConfigError("gas_limit/max_retries tidak boleh negatif")
        if self.poll_interval_seconds <= 0:
            raise ConfigError("poll_interval_seconds harus > 0")
        if not (0 < self.fee_multiplier <= 10):
            raise ConfigError("fee_multiplier harus > 0 dan <= 10")
        if not 0 <= self.priority_percentile <= 100:
            raise ConfigError("priority_percentile harus 0-100")
        if self.max_fee_per_gas_wei < 0 or self.max_priority_fee_wei < 0 \
                or self.max_total_fee_wei < 0 \
                or self.max_total_cost_wei < 0:
            raise ConfigError("fee/cap fee tidak boleh negatif")
        if isinstance(self.fee_flex_percent, bool) or not isinstance(
                self.fee_flex_percent, (int, float)) \
                or not 0 <= self.fee_flex_percent <= 100:
            raise ConfigError(
                "fee_flex_percent harus 0-100 (100 = batas fee boleh "
                "naik maks 2x batas awal; cap total tetap keras)")
        if self.max_total_cost_wei and self.max_total_cost_wei \
                < self.max_value_wei:
            raise ConfigError(
                "max_total_cost_wei (cap mint+gas) tidak boleh di "
                "bawah max_value_wei; tidak ada ruang gas")
        if not isinstance(self.key_files, list) or not all(
                isinstance(p, str) and p for p in self.key_files):
            raise ConfigError("key_files harus daftar path string")
        # Expand ~ dan normalisasi supaya duplikat via path berbeda
        # bentuk (~/x vs /home/user/x) ketahuan di sini; key sama dari
        # file berbeda ketahuan saat key dimuat (cli/multi/watcher).
        self.key_files = [os.path.normpath(os.path.expanduser(p))
                          for p in self.key_files]
        if len(set(self.key_files)) != len(self.key_files):
            raise ConfigError("key_files tidak boleh duplikat")
        if len(self.key_files) > 10:
            raise ConfigError(
                "key_files maks 10 wallet mint barengan, config "
                "membawa %d; kurangi daftar wallet" % len(self.key_files))
        if self.webhook_url:
            validate_url(self.webhook_url, "webhook",
                         allow_local=bool(self.allow_local_webhook))
        if not isinstance(self.state_file, str) \
                or not self.state_file.strip():
            raise ConfigError(
                "state_file idempotency wajib path lokal non-kosong")
        self.state_file = os.path.normpath(
            os.path.expanduser(self.state_file.strip()))
        if not isinstance(self.execution_id, str) \
                or len(self.execution_id) > 128 \
                or (self.execution_id and not re.fullmatch(
                    r"[A-Za-z0-9][A-Za-z0-9._:-]*",
                    self.execution_id)):
            raise ConfigError(
                "execution_id harus 1-128 karakter "
                "[A-Za-z0-9._:-] (tanpa spasi/rahasia)")
        if self.watch_interval_seconds <= 0:
            raise ConfigError("watch_interval_seconds harus > 0")
        if self.watch_max_rounds < 0:
            raise ConfigError("watch_max_rounds tidak boleh negatif")
        if not (1 <= self.watch_max_mint_attempts <= 10):
            raise ConfigError("watch_max_mint_attempts harus 1-10")
        for entry in self.watchlist:
            if not isinstance(entry, dict):
                raise ConfigError("watchlist harus daftar object")
            unknown = set(entry) - {"contract", "collection_slug",
                                    "label", "link", "chain",
                                    "rpc_url"}
            if unknown:
                raise ConfigError("field watchlist tidak dikenal: %s"
                                  % sorted(unknown))
            contract = entry.get("contract", "")
            if contract and not _ADDR_RE.match(contract):
                raise ConfigError("watchlist contract tidak valid: %r"
                                  % contract)
            if entry.get("collection_slug"):
                _validate_slug_or_address(entry["collection_slug"])
            if entry.get("link") and not isinstance(entry["link"], str):
                raise ConfigError("watchlist link harus string")
            if entry.get("chain") and not isinstance(entry["chain"], str):
                raise ConfigError("watchlist chain harus string")
            if entry.get("rpc_url"):
                validate_url(entry["rpc_url"], "rpc")
            if not contract and not entry.get("collection_slug") \
                    and not entry.get("link"):
                raise ConfigError(
                    "tiap entri watchlist butuh contract, "
                    "collection_slug, atau link")
        if self.open_time:
            _ = self.open_timestamp  # parse check
        return self


def _validate_slug_or_address(value: str):
    """collection_slug boleh slug aman, alamat kontrak, atau URL koleksi
    OpenSea yang slug-nya aman. Selain itu (mis. '../') ditolak."""
    text = (value or "").strip()
    if _ADDR_RE.match(text):
        return text
    m = re.search(r"opensea\.io/collection/([A-Za-z0-9_-]+)", text)
    if m:
        return validate_slug(m.group(1))
    return validate_slug(text)


def load_config(path: str) -> Config:
    path = os.path.expanduser(path)
    with open(path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    if not isinstance(raw, dict):
        raise ConfigError("config harus object JSON")
    known = {f for f in Config.__dataclass_fields__}
    unknown = set(raw) - known
    if unknown:
        raise ConfigError("field config tidak dikenal: %s" % sorted(unknown))
    return Config(**raw).validate()


# --- bedah calldata bersarang --------------------------------------------

_MAX_SCAN_DEPTH = 6
_MAX_SCAN_ITEMS = 1024


def _blocked_in(blob: bytes):
    """Nama fungsi terlarang bila selector-nya muncul di blob, else None."""
    for sel, name in BLOCKED_SELECTORS.items():
        if sel in blob:
            return name, sel
    return None


def _scan_nested_bytes(content: bytes, depth: int, context: str):
    """Isi argumen bytes bersarang: tolak selector bahaya di mana pun
    di dalamnya, dan bedah rekursif bila isinya sendiri calldata
    (selector dikenal/multicall di awal)."""
    hit = _blocked_in(content)
    if hit:
        raise SafetyError(
            "calldata bersarang (%s) mengandung %s (selector 0x%s); "
            "bot mint menolak approve/transfer/permit di dalam "
            "multicall/argumen bytes" % (context, hit[0], hit[1].hex()))
    if len(content) >= 4 and content[:4] in MULTICALL_SELECTORS:
        _scan_calldata(content, depth + 1)


def _word_at(buf: bytes, offset: int):
    if offset < 0 or offset + 32 > len(buf):
        return None
    return int.from_bytes(buf[offset:offset + 32], "big")


def _scan_dynamic(buf: bytes, offset: int, depth: int, seen: set):
    """Bedah satu region dinamis ABI di buf[offset:] (word panjang +
    isi). Dicoba sebagai bytes dan sebagai array (bytes[]/tuple[]);
    selector bahaya di isi bytes mana pun = tolak. Return True bila
    region terbaca sebagai struktur dinamis yang masuk akal."""
    if depth > _MAX_SCAN_DEPTH:
        raise SafetyError("calldata bersarang terlalu dalam; ditolak")
    if offset in seen:
        return False
    length = _word_at(buf, offset)
    if length is None or length > len(buf):
        return False
    start = offset + 32
    if start + length > len(buf) and length > _MAX_SCAN_ITEMS:
        return False
    seen = seen | {offset}
    readable = False
    # Sebagai bytes/string: isi sepanjang length.
    if start + length <= len(buf):
        readable = True
        if length >= 4:
            _scan_nested_bytes(buf[start:start + length], depth,
                               "argumen bytes")
    # Sebagai array: length elemen, tiap elemen word offset (relatif
    # ke start untuk bytes[]/tuple[]) atau tuple inline.
    if 0 < length <= _MAX_SCAN_ITEMS and start + 32 * length <= len(buf):
        readable = True
        for i in range(length):
            elem_word = _word_at(buf, start + 32 * i)
            if elem_word is None:
                continue
            # Elemen dinamis: offset relatif ke start (bytes[]).
            if elem_word % 32 == 0 and start + elem_word + 32 <= len(buf):
                _scan_dynamic(buf, start + elem_word, depth + 1, seen)
            # Tuple inline (aggregate): (address, bytes) /
            # (address, bool, bytes) / (address, bool, uint, bytes):
            # word offset bytes relatif ke awal tuple.
            tuple_start = start + elem_word if (
                elem_word % 32 == 0
                and start + elem_word + 32 <= len(buf)) else None
            if tuple_start is not None:
                for j in (1, 2, 3):
                    inner = _word_at(buf, tuple_start + 32 * j)
                    if inner is not None and inner % 32 == 0 \
                            and tuple_start + inner + 32 <= len(buf):
                        _scan_dynamic(buf, tuple_start + inner,
                                      depth + 1, seen)
    return readable


def _scan_calldata(data: bytes, depth: int = 0):
    if depth > _MAX_SCAN_DEPTH:
        raise SafetyError("calldata bersarang terlalu dalam; ditolak")
    if len(data) < 4:
        return
    sel = data[:4]
    if sel in BLOCKED_SELECTORS:
        raise SafetyError(
            "calldata memanggil %s (selector 0x%s); bot mint menolak "
            "approve/transfer/permit" % (BLOCKED_SELECTORS[sel], sel.hex()))
    payload = data[4:]
    if not payload:
        return
    is_multicall = sel in MULTICALL_SELECTORS
    # Head words: yang tampak seperti offset dinamis dibedah.
    scanned_any = False
    head_words = min(len(payload) // 32, 32)
    for i in range(head_words):
        word = _word_at(payload, 32 * i)
        if word is None or word % 32 or word == 0:
            continue
        if word + 32 <= len(payload):
            if _scan_dynamic(payload, word, depth, set()):
                scanned_any = True
    if is_multicall and not scanned_any:
        raise SafetyError(
            "calldata %s tidak bisa dibedah argumen bersarangnya; "
            "ditolak (fail closed)" % MULTICALL_SELECTORS[sel])


def check_calldata_safety(data: bytes, value_wei: int, max_value_wei: int):
    if value_wei < 0 or value_wei > max_value_wei:
        raise SafetyError("value %d wei melebihi cap %d wei; ditolak"
                          % (value_wei, max_value_wei))
    _scan_calldata(bytes(data))


def _scan_arg_value(type_name: str, value, depth: int = 0):
    """Bedah argumen config sesuai tipenya sebelum encode: bytes dan
    bytes[] yang mengandung selector bahaya ditolak walau fungsi
    luarnya tidak dikenal."""
    if depth > _MAX_SCAN_DEPTH:
        raise SafetyError("argumen bersarang terlalu dalam; ditolak")
    t = canonical_type(type_name)
    arr = _array_parts(t)
    if arr:
        if isinstance(value, (list, tuple)):
            for item in value:
                _scan_arg_value(arr[0], item, depth + 1)
        return
    if t.startswith("("):
        if isinstance(value, (list, tuple)):
            for sub_t, item in zip(_split_types(t[1:-1]), value):
                _scan_arg_value(sub_t, item, depth + 1)
        return
    if t == "bytes" or (t.startswith("bytes") and t[5:].isdigit()):
        if isinstance(value, (bytes, bytearray)):
            content = bytes(value)
        elif isinstance(value, str):
            s = value.strip()
            if s.startswith(("0x", "0X")):
                s = s[2:]
            try:
                content = bytes.fromhex(s) if s else b""
            except ValueError:
                return  # encode_call akan menolak hex rusak
        else:
            return
        if len(content) >= 4:
            _scan_nested_bytes(content, depth, "argumen %s" % t)


def build_generic_calldata(cfg: Config) -> bytes:
    # double-check selector dari signature, bukan hanya bytes hasil encode
    if selector(cfg.function_signature) in BLOCKED_SELECTORS:
        raise SafetyError("function_signature termasuk daftar terlarang")
    _name, types = parse_signature(cfg.function_signature)
    if len(cfg.args) == len(types):
        for type_name, value in zip(types, cfg.args):
            _scan_arg_value(type_name, value)
    data = encode_call(cfg.function_signature, cfg.args)
    check_calldata_safety(data, cfg.value_wei, cfg.max_value_wei)
    return data
