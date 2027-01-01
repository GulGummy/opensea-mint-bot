"""Registry chain OpenSea/EVM + parsing link target mint.

Chain target tidak dikunci ke satu chain: link item/assets membawa
nama chain + kontrak, link koleksi/drop membawa slug yang deployment
chain+kontraknya di-resolve dari OpenSea API. Registry ini hanya
memetakan nama chain API -> chain_id + RPC publik bawaan (bila ada).
Chain yang RPC bawaannya kosong tetap dikenal, tetapi operator wajib
mengisi RPC sendiri (--rpc-url / rpc_urls config); bot tidak menebak
endpoint. Validasi SeaDrop resmi per chain ada di seadrop.py
(KNOWN_SEADROP_BY_CHAIN_ID) dan tetap gerbang keras sebelum mint.
"""
import re

# nama chain API OpenSea -> (chain_id, RPC publik bawaan atau "")
CHAINS = {
    "ethereum": (1, "https://ethereum-rpc.publicnode.com"),
    "optimism": (10, "https://mainnet.optimism.io"),
    "unichain": (130, "https://mainnet.unichain.org"),
    "polygon": (137, "https://polygon-rpc.com"),
    "monad": (143, "https://rpc.monad.xyz"),
    "shape": (360, "https://mainnet.shape.network"),
    "flow": (747, "https://mainnet.evm.nodes.onflow.org"),
    "hyperevm": (999, "https://rpc.hyperliquid.xyz/evm"),
    "sei": (1329, "https://evm-rpc.sei-apis.com"),
    "soneium": (1868, "https://rpc.soneium.org"),
    "ronin": (2020, "https://api.roninchain.com/rpc"),
    "abstract": (2741, "https://api.mainnet.abs.xyz"),
    "megaeth": (4326, "https://mainnet.megaeth.com/rpc"),
    "robinhood": (4663, ""),
    "somnia": (5031, ""),
    "base": (8453, "https://mainnet.base.org"),
    "apechain": (33139, "https://rpc.apechain.com/http"),
    "arbitrum": (42161, "https://arb1.arbitrum.io/rpc"),
    "gunz": (43419, ""),
    "avalanche": (43114, "https://api.avax.network/ext/bc/C/rpc"),
    "ink": (57073, "https://rpc-gel.inkonchain.com"),
    "animechain": (69000, ""),
    "berachain": (80094, "https://rpc.berachain.com"),
    "blast": (81457, "https://rpc.blast.io"),
    "zora": (7777777, "https://rpc.zora.energy"),
    "sepolia": (11155111, "https://ethereum-sepolia-rpc.publicnode.com"),
    "ink-sepolia": (763373, "https://rpc-gel-sepolia.inkonchain.com"),
}

# Alias nama chain yang pernah dipakai API/link OpenSea.
CHAIN_ALIASES = {
    "matic": "polygon",
    "polygon-pos": "polygon",
    "eth": "ethereum",
    "mainnet": "ethereum",
    "arbitrum-one": "arbitrum",
    "op": "optimism",
    "avax": "avalanche",
    "ape-chain": "apechain",
    "anime-chain": "animechain",
    "mega-eth": "megaeth",
    "hyper-evm": "hyperevm",
    "robinhood-chain": "robinhood",
}

CHAIN_ID_BY_NAME = {name: cid for name, (cid, _rpc) in CHAINS.items()}
CHAIN_NAME_BY_ID = {cid: name for name, (cid, _rpc) in CHAINS.items()}

_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")


class ChainError(ValueError):
    pass


def normalize_chain_name(name) -> str:
    """Nama chain API -> nama kanonis registry ('' bila kosong)."""
    key = str(name or "").strip().lower()
    return CHAIN_ALIASES.get(key, key)


def resolve_chain(name_or_id, rpc_url=""):
    """Nama chain / chain_id -> (chain_id, rpc_url).

    RPC eksplisit operator selalu menang. Chain dikenal tanpa RPC
    bawaan dan tanpa RPC operator = berhenti dengan instruksi,
    bukan menebak endpoint atau jatuh ke chain lain.
    """
    key = normalize_chain_name(name_or_id)
    if key in CHAINS:
        cid, rpc = CHAINS[key]
        rpc = rpc_url or rpc
        if not rpc:
            raise ChainError(
                "chain %s dikenal (chain_id %d) tetapi tidak ada RPC "
                "publik bawaan di bot; isi --rpc-url / rpc_urls "
                "config untuk chain ini" % (key, cid))
        return cid, rpc
    if key.isdigit():
        cid = int(key)
        name = CHAIN_NAME_BY_ID.get(cid)
        if name:
            return resolve_chain(name, rpc_url)
        if rpc_url:
            return cid, rpc_url
        raise ChainError("chain_id %d tidak dikenal, isi --rpc-url"
                         % cid)
    raise ChainError("chain %r tidak dikenal; pilihan: %s"
                     % (name_or_id, ", ".join(sorted(CHAINS))))


def parse_opensea_link(link: str) -> dict:
    """Link OpenSea -> {slug, chain, contract, token_id} (yang ketemu).

    - item/assets: chain + kontrak (+ token_id) langsung dari link;
    - collection/drops: slug saja, chain+kontrak deployment wajib
      di-resolve dari OpenSea API (link koleksi tidak mengkodekan
      chain, jadi tidak boleh ditebak/dikunci ke chain bawaan);
    - alamat kontrak polos: contract saja;
    - slug polos yang aman: slug saja.
    Selain itu ditolak (mis. '../'), tidak diteruskan ke URL API.
    """
    text = (link or "").strip()
    out = {"slug": "", "chain": "", "contract": "", "token_id": ""}
    if _ADDR_RE.match(text):
        out["contract"] = text
        return out
    m = re.search(r"opensea\.io/(?:collection|drops)/([A-Za-z0-9_-]+)",
                  text)
    if m:
        out["slug"] = m.group(1)
    m = re.search(r"opensea\.io/(?:assets|item)/([a-z0-9_-]+)/"
                  r"(0x[0-9a-fA-F]{40})(?:/(\d+))?", text)
    if m:
        out["chain"] = normalize_chain_name(m.group(1))
        out["contract"] = m.group(2)
        out["token_id"] = m.group(3) or ""
    if not out["slug"] and not out["contract"]:
        if not _SLUG_RE.match(text):
            raise ChainError(
                "link/slug tidak valid %r: tempel link koleksi/item "
                "OpenSea, slug aman, atau alamat kontrak" % (link,))
        out["slug"] = text
    return out
