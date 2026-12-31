"""Config JSON + validasi + cek keamanan calldata."""
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .abi import encode_call, selector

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

_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


class ConfigError(ValueError):
    pass


class SafetyError(ValueError):
    pass


@dataclass
class Config:
    rpc_url: str
    chain_id: int
    mode: str = "generic"               # "generic" | "seadrop"
    contract: str = ""                  # generic: kontrak mint; seadrop: NFT
    function_signature: str = "mint(uint256)"
    args: list = field(default_factory=list)
    value_wei: int = 0
    max_value_wei: int = 0              # cap wajib; value tidak boleh lewat
    gas_limit: int = 0                  # 0 = estimasi otomatis + margin
    max_fee_per_gas_wei: int = 0        # cap keras fee EIP-1559; 0 = tanpa cap
    max_priority_fee_wei: int = 0       # 0 = estimasi dari jaringan
    fee_multiplier: float = 1.0         # pengali estimasi fee jaringan
    priority_percentile: int = 50       # persentil reward feeHistory (0-100)
    open_time: str = ""                 # ISO 8601; kosong = sekarang
    poll_interval_seconds: float = 0.5
    max_retries: int = 3                # retry speed-up saat pending
    pending_timeout_seconds: float = 20.0
    receipt_timeout_seconds: float = 300.0
    # khusus seadrop
    collection_slug: str = ""
    seadrop_contract: str = "0x00005EA00Ac477B1030CE78506496e8C2dE24bf5"
    fee_recipient: str = "0x0000a26b00c1F0DF003000390027140000fAa719"
    quantity: int = 1                   # per wallet (multi-wallet: tiap wallet)
    opensea_api_key_env: str = "OPENSEA_API_KEY"
    # multi-wallet: daftar file key burner (izin 600). Kosong = satu wallet
    # dari --key-file / env FCFS_PRIVATE_KEY.
    key_files: list = field(default_factory=list)
    # notifikasi webhook generik (POST JSON). URL dari env lebih diutamakan
    # supaya tidak perlu menulis URL bertoken di config.
    webhook_url: str = ""
    webhook_url_env: str = "FCFS_WEBHOOK_URL"
    # watcher: pantau daftar drop. Tiap entri dict:
    # {"contract": "0x...", "label": "nama bebas"} atau
    # {"collection_slug": "slug", "label": "..."}.
    watchlist: list = field(default_factory=list)
    watch_interval_seconds: float = 60.0
    watch_auto_mint: bool = False       # mint otomatis HANYA kalau True
    watch_max_rounds: int = 0           # 0 = pantau terus; >0 = berhenti

    @property
    def open_timestamp(self):
        if not self.open_time:
            return None
        dt = datetime.fromisoformat(self.open_time.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()

    def validate(self):
        if not self.rpc_url.startswith(("http://", "https://")):
            raise ConfigError("rpc_url harus http(s)://")
        if self.chain_id <= 0:
            raise ConfigError("chain_id harus positif")
        if self.mode not in ("generic", "seadrop"):
            raise ConfigError("mode harus 'generic' atau 'seadrop'")
        if self.mode == "generic" and not _ADDR_RE.match(self.contract or ""):
            raise ConfigError("contract harus address 0x + 40 hex")
        if self.mode == "seadrop":
            if self.contract and not _ADDR_RE.match(self.contract):
                raise ConfigError("contract (NFT) tidak valid")
            if not self.contract and not self.collection_slug \
                    and not self.watchlist:
                raise ConfigError("seadrop butuh contract, "
                                  "collection_slug, atau watchlist")
            if not _ADDR_RE.match(self.seadrop_contract):
                raise ConfigError("seadrop_contract tidak valid")
            if not _ADDR_RE.match(self.fee_recipient):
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
        if self.fee_multiplier <= 0:
            raise ConfigError("fee_multiplier harus > 0")
        if not 0 <= self.priority_percentile <= 100:
            raise ConfigError("priority_percentile harus 0-100")
        if self.max_fee_per_gas_wei < 0 or self.max_priority_fee_wei < 0:
            raise ConfigError("fee tidak boleh negatif")
        if not all(isinstance(p, str) and p for p in self.key_files):
            raise ConfigError("key_files harus daftar path string")
        if len(set(self.key_files)) != len(self.key_files):
            raise ConfigError("key_files tidak boleh duplikat")
        if self.webhook_url and not self.webhook_url.startswith(
                ("http://", "https://")):
            raise ConfigError("webhook_url harus http(s)://")
        if self.watch_interval_seconds <= 0:
            raise ConfigError("watch_interval_seconds harus > 0")
        if self.watch_max_rounds < 0:
            raise ConfigError("watch_max_rounds tidak boleh negatif")
        for entry in self.watchlist:
            if not isinstance(entry, dict):
                raise ConfigError("watchlist harus daftar object")
            unknown = set(entry) - {"contract", "collection_slug", "label"}
            if unknown:
                raise ConfigError("field watchlist tidak dikenal: %s"
                                  % sorted(unknown))
            contract = entry.get("contract", "")
            if contract and not _ADDR_RE.match(contract):
                raise ConfigError("watchlist contract tidak valid: %r"
                                  % contract)
            if not contract and not entry.get("collection_slug"):
                raise ConfigError(
                    "tiap entri watchlist butuh contract atau "
                    "collection_slug")
        if self.open_time:
            _ = self.open_timestamp  # parse check
        return self


def load_config(path: str) -> Config:
    with open(path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    known = {f for f in Config.__dataclass_fields__}
    unknown = set(raw) - known
    if unknown:
        raise ConfigError("field config tidak dikenal: %s" % sorted(unknown))
    return Config(**raw).validate()


def check_calldata_safety(data: bytes, value_wei: int, max_value_wei: int):
    if value_wei > max_value_wei:
        raise SafetyError("value %d wei melebihi cap %d wei; ditolak"
                          % (value_wei, max_value_wei))
    if len(data) >= 4 and data[:4] in BLOCKED_SELECTORS:
        raise SafetyError(
            "calldata memanggil %s (selector 0x%s); bot mint menolak "
            "approve/transfer/permit" % (BLOCKED_SELECTORS[data[:4]],
                                         data[:4].hex()))


def build_generic_calldata(cfg: Config) -> bytes:
    data = encode_call(cfg.function_signature, cfg.args)
    check_calldata_safety(data, cfg.value_wei, cfg.max_value_wei)
    # double-check selector dari signature, bukan hanya bytes hasil encode
    if selector(cfg.function_signature) in BLOCKED_SELECTORS:
        raise SafetyError("function_signature termasuk daftar terlarang")
    return data
