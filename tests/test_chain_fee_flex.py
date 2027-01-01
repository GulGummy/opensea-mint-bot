"""Tes regresi chain fleksibel + fee fleksibel 100%.

Chain mengikuti link/API target (tidak dikunci satu chain, SeaDrop
resmi chain itu divalidasi). Batas fee/gwei awal boleh naik maks 2x,
tetapi cap total fee dan cap total mint+gas tetap keras.
Offline: mock API/RPC, tanpa mint nyata/key asli.
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fcfs_mint.config import Config, ConfigError
from fcfs_mint.gas import GasError, check_total_fee_cap, estimate_fees
from fcfs_mint.hide import resolve_collection
from fcfs_mint.quick import build_config, parse_opensea_link
from fcfs_mint.radar import NftRadar, RadarConfig
from fcfs_mint.seadrop import (KNOWN_SEADROP_BY_CHAIN_ID, SeaDropError,
                               resolve_config_target)
from fcfs_mint.watcher import Watcher
from test_all import MockRpc, NFT, generic_cfg, seadrop_cfg
from test_features import GasMock, fee_history
from test_radar import FakeApi, RadarRpc, radar_cfg

GWEI = 10 ** 9
NFT2 = "0x" + "33" * 20


class FeeFlex(unittest.TestCase):
    def test_estimate_may_rise_to_twice_initial(self):
        # Estimasi jaringan 24 gwei, batas awal 15, flex 100% ->
        # efektif 30, fee 24 lolos (flex 0 akan clamp 15).
        cfg = generic_cfg(max_fee_per_gas_wei=15 * GWEI)
        self.assertEqual(cfg.fee_flex_percent, 100.0)
        self.assertEqual(cfg.effective_max_fee_per_gas_wei(),
                         30 * GWEI)
        _priority, max_fee = estimate_fees(
            GasMock(fee_history=fee_history()), cfg)
        self.assertEqual(max_fee, 24 * GWEI)

    def test_estimate_clamped_at_twice_initial(self):
        cfg = generic_cfg(max_fee_per_gas_wei=10 * GWEI)
        _priority, max_fee = estimate_fees(
            GasMock(fee_history=fee_history(base_next=14 * GWEI,
                                            reward=2 * GWEI)), cfg)
        self.assertEqual(max_fee, 20 * GWEI)

    def test_base_fee_between_initial_and_twice_ok_over_twice_stops(self):
        cfg = generic_cfg(max_fee_per_gas_wei=15 * GWEI)
        _p, max_fee = estimate_fees(
            GasMock(fee_history=fee_history(base_next=20 * GWEI)), cfg)
        self.assertLessEqual(max_fee, 30 * GWEI)
        with self.assertRaises(GasError):
            estimate_fees(
                GasMock(fee_history=fee_history(base_next=31 * GWEI)),
                cfg)

    def test_speedup_may_use_flex_headroom(self):
        cfg = generic_cfg(max_fee_per_gas_wei=24 * GWEI)
        rpc = GasMock(fee_history=fee_history())
        p1, m1 = estimate_fees(rpc, cfg)
        self.assertEqual(m1, 24 * GWEI)
        # Replacement butuh >=27 gwei: di atas batas awal 24, di
        # bawah efektif 48, jadi lolos dengan flex 100%.
        _p2, m2 = estimate_fees(rpc, cfg, bump=1.25,
                                previous=(p1, m1))
        self.assertGreaterEqual(m2, 27 * GWEI)
        self.assertLessEqual(m2, 48 * GWEI)

    def test_flex_over_100_rejected(self):
        with self.assertRaises(ConfigError):
            generic_cfg(fee_flex_percent=101)

    def test_total_fee_cap_still_hard(self):
        cfg = generic_cfg(max_fee_per_gas_wei=10 * GWEI,
                          max_total_fee_wei=1_000_000)
        # Fee efektif 20 gwei x gas 100000 jauh di atas cap total.
        with self.assertRaises(GasError):
            check_total_fee_cap(cfg, 100000, 20 * GWEI,
                                value_wei=0)

    def test_total_mint_plus_gas_cap_still_hard(self):
        # Contoh $: mint $2,90 + fee fleksibel $0,20 = $3,10 di atas
        # cap total $3,00 (di sini wei): ditolak walau fee sendiri
        # masih di bawah cap total fee dan batas efektif 2x.
        cfg = generic_cfg(
            max_value_wei=290, value_wei=290,
            max_fee_per_gas_wei=10, max_total_fee_wei=20,
            max_total_cost_wei=300)
        with self.assertRaises(GasError) as ctx:
            check_total_fee_cap(cfg, 1, 20, value_wei=290)
        self.assertIn("cap total mint+gas", str(ctx.exception))
        # Mint $2,80 + fee $0,20 = $3,00 tepat: lolos.
        self.assertEqual(
            check_total_fee_cap(cfg, 1, 20, value_wei=280), 20)


class ChainFromLink(unittest.TestCase):
    def test_item_link_chain_and_contract(self):
        parsed = parse_opensea_link(
            "https://opensea.io/item/base/%s/7" % NFT)
        cfg = build_config(parsed, "", "", "", 1, 0, 5 * GWEI)
        self.assertEqual(cfg.chain_id, 8453)
        self.assertEqual(cfg.contract, NFT)
        self.assertEqual(cfg.seadrop_contract.lower(),
                         KNOWN_SEADROP_BY_CHAIN_ID[8453])

    def test_collection_link_chain_from_api_not_default(self):
        parsed = parse_opensea_link(
            "https://opensea.io/collection/contoh-drop")
        fetcher = lambda url, key: {"contracts": [
            {"address": NFT, "chain": "ink"}]}
        os.environ["OPENSEA_API_KEY"] = "kunci-uji"
        try:
            cfg = build_config(parsed, "", "", "", 1, 0, 5 * GWEI,
                               fetcher=fetcher)
        finally:
            os.environ.pop("OPENSEA_API_KEY", None)
        self.assertEqual(cfg.chain_id, 57073)
        self.assertIn("inkonchain", cfg.rpc_url)
        self.assertEqual(cfg.contract, NFT)

    def test_collection_link_without_api_or_chain_stops(self):
        parsed = parse_opensea_link(
            "https://opensea.io/collection/contoh-drop")
        os.environ.pop("OPENSEA_API_KEY", None)
        with self.assertRaises(SeaDropError):
            build_config(parsed, "", "", "", 1, 0, 5 * GWEI)

    def test_multi_deployment_needs_explicit_choice(self):
        parsed = parse_opensea_link(
            "https://opensea.io/collection/contoh-drop")
        fetcher = lambda url, key: {"contracts": [
            {"address": NFT, "chain": "base"},
            {"address": NFT2, "chain": "ink"}]}
        os.environ["OPENSEA_API_KEY"] = "kunci-uji"
        try:
            with self.assertRaises(SeaDropError):
                build_config(parsed, "", "", "", 1, 0, 5 * GWEI,
                             fetcher=fetcher)
            cfg = build_config(parsed, "ink", "", "", 1, 0, 5 * GWEI,
                               fetcher=fetcher)
        finally:
            os.environ.pop("OPENSEA_API_KEY", None)
        self.assertEqual((cfg.chain_id, cfg.contract), (57073, NFT2))

    def test_alt_seadrop_chain_uses_alt_contract(self):
        # Somnia SeaDrop-nya alamat alt, bukan standard chain lain.
        parsed = parse_opensea_link(
            "https://opensea.io/item/somnia/%s/1" % NFT)
        cfg = build_config(parsed, "", "",
                           "https://rpc.example", 1, 0, 5 * GWEI)
        self.assertEqual(cfg.chain_id, 5031)
        self.assertEqual(cfg.seadrop_contract.lower(),
                         KNOWN_SEADROP_BY_CHAIN_ID[5031])
        self.assertNotEqual(cfg.seadrop_contract.lower(),
                            KNOWN_SEADROP_BY_CHAIN_ID[1])

    def test_config_auto_chain_from_target_link(self):
        cfg = Config(mode="seadrop", chain_id=0, rpc_url="",
                     target_link="https://opensea.io/item/ink/%s/3"
                     % NFT,
                     max_value_wei=0,
                     max_fee_per_gas_wei=5 * GWEI).validate()
        name = resolve_config_target(cfg)
        self.assertEqual(name, "ink")
        self.assertEqual(cfg.chain_id, 57073)
        self.assertEqual(cfg.contract, NFT)

    def test_hide_resolve_follows_api_chain(self):
        class Client:
            def get_collection(self, slug):
                return {"collection": slug, "name": "Contoh",
                        "contracts": [{"address": NFT,
                                       "chain": "matic"}],
                        "fees": []}
        info = resolve_collection(
            Client(), "https://opensea.io/collection/contoh")
        # Alias matic dinormalisasi ke polygon.
        self.assertEqual((info["chain"], info["chain_id"]),
                         ("polygon", 137))


class WatcherChainPerEntry(unittest.TestCase):
    def test_entry_link_resolves_own_chain(self):
        drop = (0, 1000, 4102444800, 5, 1000, 1)
        rpc = MockRpc(public_drop=drop)
        rpc.call_orig = rpc.call

        def call(method, params=None):
            if method == "eth_chainId":
                return hex(57073)
            return rpc.call_orig(method, params)
        rpc.call = call
        cfg = seadrop_cfg(
            chain_id=0, rpc_url="", contract="",
            watchlist=[{"link": "https://opensea.io/collection/"
                                "contoh-drop", "label": "contoh"}],
            watch_interval_seconds=0.01)
        fetcher = lambda url, key: {"contracts": [
            {"address": NFT, "chain": "ink"}]}
        os.environ["OPENSEA_API_KEY"] = "kunci-uji"
        try:
            watcher = Watcher(cfg, lambda entry_cfg: rpc,
                              log=lambda m: None,
                              now=lambda: 1500.0,
                              sleep=lambda s: None, fetcher=fetcher)
            events = watcher.poll_once()
        finally:
            os.environ.pop("OPENSEA_API_KEY", None)
        self.assertEqual(events[0]["plan"]["chain_id"], 57073)
        self.assertEqual(events[0]["plan"]["nft_contract"], NFT)


class RadarChainAndFee(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state_file = os.path.join(self.tmp.name, "state.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_chains_all_expands_to_seadrop_chains(self):
        cfg = RadarConfig(chains=["all"]).validate()
        for chain in ("ethereum", "base", "ink", "polygon",
                      "avalanche", "somnia", "megaeth"):
            self.assertIn(chain, cfg.chains)
        self.assertNotIn("sepolia", cfg.chains)
        self.assertNotIn("blast", cfg.chains)  # SeaDrop belum dikenal

    def test_radar_fee_initial_ten_cents_may_double_within_cap(self):
        # Cap total $3, mint $2,70, fee awal $0,10 flex 100% ->
        # fee efektif $0,20, total $2,90 <= $3.
        cfg = radar_cfg(self.state_file, price_safety_margin_percent=0,
                        initial_max_fee_usd="0.10",
                        fee_flex_percent=100)
        radar = NftRadar(cfg, FakeApi(), rpc_factory=lambda c: None,
                         private_key=1, log=lambda m: None)
        plan = {"chain": "ethereum", "chain_id": 1, "contract": NFT,
                "slug": "contoh-drop",
                "price_wei": 900_000_000_000_000}  # $2,70 @ $3000
        mint_cfg, cap_native = radar._mint_cfg(plan)
        fee_usd = mint_cfg.max_total_fee_wei / 10 ** 18 * 3000
        self.assertAlmostEqual(fee_usd, 0.20, places=9)
        self.assertEqual(mint_cfg.max_total_cost_wei, cap_native)
        self.assertEqual(
            mint_cfg.effective_max_fee_per_gas_wei(),
            2 * mint_cfg.max_fee_per_gas_wei)

    def test_radar_fee_flex_cut_by_total_cap_room(self):
        # Mint $2,90, sisa ruang cap cuma $0,10: fee awal $0,10
        # flex 100% tetap efektif $0,10, total tidak lewat $3.
        cfg = radar_cfg(self.state_file, price_safety_margin_percent=0,
                        initial_max_fee_usd="0.10",
                        fee_flex_percent=100)
        radar = NftRadar(cfg, FakeApi(), rpc_factory=lambda c: None,
                         private_key=1, log=lambda m: None)
        plan = {"chain": "ethereum", "chain_id": 1, "contract": NFT,
                "slug": "contoh-drop",
                "price_wei": 966_666_666_666_667}  # ~$2,90 @ $3000
        mint_cfg, cap_native = radar._mint_cfg(plan)
        self.assertLessEqual(
            plan["price_wei"] + mint_cfg.max_total_fee_wei,
            cap_native)
        self.assertLess(mint_cfg.max_total_fee_wei / 10 ** 18 * 3000,
                        0.11)


if __name__ == "__main__":
    unittest.main()
