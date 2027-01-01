"""Tes NFT Radar offline: mock OpenSea API + mock RPC, tanpa mint nyata."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fcfs_mint.abi import selector
from fcfs_mint import radar as radar_mod
from fcfs_mint.pinned_http import pinned_request as real_pinned_request
from fcfs_mint.radar import (NftRadar, RadarApi, RadarConfig,
                             RadarError, RadarState,
                             load_radar_config)
from fcfs_mint.secp256k1 import private_to_address
from test_all import MockRpc, NFT, word

NOW = 1_800_000_000


class RadarRpc(MockRpc):
    def __init__(self, public_drop, minted=0):
        super().__init__(public_drop=public_drop)
        self.minted = minted

    def call(self, method, params=None):
        params = params or []
        if method == "eth_getBalance":
            return hex(10 ** 18)
        if method == "eth_call" and params[0]["data"].startswith(
                "0x" + selector("getMintStats(address,address)").hex()):
            total = self.public_drop[0] and 100 or 100
            return "0x" + b"".join(
                word(x) for x in (self.minted, total, 1000)).hex()
        return super().call(method, params)


class FakeApi:
    def __init__(self, rows=None):
        self.supply = 100
        self.owners = 50
        self.sales = 20
        self.start = NOW - 3600
        self.price = 0
        self.rows = rows
        self.calls = []

    def drops(self, drop_type, chains, limit, cursor=""):
        self.calls.append(("drops", drop_type))
        if self.rows is not None:
            return {"drops": self.rows if drop_type == "featured"
                    else []}
        return {"drops": [{"collection_slug": "contoh-drop",
                           "chain": "ethereum"}]
                if drop_type in ("featured", "recently_minted") else []}

    def drop(self, slug):
        self.calls.append(("drop", slug))
        return {
            "collection_slug": slug, "collection_name": "Contoh Drop",
            "chain": "ethereum", "contract_address": NFT,
            "total_supply": str(self.supply), "max_supply": "1000",
            "stages": [{
                "stage_type": "public_sale", "label": "Public",
                "price": str(self.price),
                "price_currency_address": "0x" + "0" * 40,
                "start_time": self.start, "end_time": NOW + 86400,
                "max_per_wallet": "5",
            }],
        }

    def collection(self, slug):
        self.calls.append(("collection", slug))
        return {
            "collection": slug, "name": "Contoh Drop",
            "owner": "0x" + "22" * 20,
            "twitter_username": "contoh",
            "contracts": [{"address": NFT, "chain": "ethereum"}],
            "total_supply": self.supply,
        }

    def stats(self, slug):
        self.calls.append(("stats", slug))
        return {"total": {"num_owners": self.owners,
                          "sales": self.sales, "floor_price": 0.01},
                "intervals": [{"sales": 5}]}


class TwoDropApi(FakeApi):
    """Dua drop beda nama/kontrak, dua-duanya lolos filter."""

    def __init__(self):
        super().__init__(rows=[{"collection_slug": "contoh-drop"},
                               {"collection_slug": "drop-kedua"}])

    def drop(self, slug):
        data = super().drop(slug)
        if slug == "drop-kedua":
            data["contract_address"] = "0x" + "33" * 20
            data["collection_name"] = "Drop Kedua"
        return data

    def collection(self, slug):
        data = super().collection(slug)
        if slug == "drop-kedua":
            data["name"] = "Drop Kedua"
            data["contracts"] = [{"address": "0x" + "33" * 20,
                                  "chain": "ethereum"}]
        return data


def radar_cfg(state_file, **kw):
    base = dict(
        chains=["ethereum"], poll_interval_seconds=5,
        api_delay_seconds=0, quantity=1, max_total_usd="3",
        native_usd_prices={"ethereum": "3000"},
        gas_limit=90000, auto_mint=True,
        state_file=state_file, max_mints_per_day=3,
        max_daily_usd="9")
    base.update(kw)
    return RadarConfig(**base).validate()


class RadarFlow(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state_file = os.path.join(self.tmp.name, "state.json")
        self.now = [float(NOW)]
        self.api = FakeApi()
        self.rpc = RadarRpc((0, NOW - 3600, NOW + 86400, 5, 1000, 1))
        self.logs = []
        self.webhooks = []

    def tearDown(self):
        self.tmp.cleanup()

    def make(self, broadcast=True, dry_run=False, cfg=None):
        return NftRadar(
            cfg or radar_cfg(self.state_file), self.api,
            rpc_factory=lambda chain: self.rpc, private_key=1,
            log=self.logs.append, now=lambda: self.now[0],
            sleep=lambda s: self.now.__setitem__(0, self.now[0] + s),
            poster=lambda u, b: self.webhooks.append(
                (u, json.loads(b))) or 200,
            broadcast=broadcast, dry_run=dry_run, verbose=True)

    def run_radar(self, radar, rounds=1):
        radar.state.acquire_lock()
        try:
            radar.state.load()
            out = None
            for _ in range(rounds):
                out = radar.poll_once()
            return out
        finally:
            radar.state.release_lock()

    def test_momentum_then_auto_mint_under_cap_and_no_double(self):
        radar = self.make()
        first = self.run_radar(radar)
        # Snapshot pertama + velocity/sales cukup: boleh mint.
        self.assertEqual(first["results"][0]["status"], "success")
        self.assertEqual(len(self.rpc.sent), 1)
        with open(self.state_file) as fh:
            state = json.load(fh)
        record = list(state["drops"].values())[0]
        self.assertEqual(record["status"], "minted")
        self.assertTrue(record["tx_hash"])
        self.assertFalse(record["reservation_active"])
        daily = list(state["daily"].values())[0]
        self.assertEqual(daily["mints"], 1)
        self.assertEqual(float(daily["spent_usd"]),
                         float(record["spent_usd"]))
        self.assertEqual(oct(os.stat(self.state_file).st_mode)[-3:],
                         "600")
        # Restart + momentum naik lagi: state mencegah mint dobel.
        self.api.supply = 130
        self.api.owners = 65
        self.now[0] += 3600
        second = self.run_radar(self.make())
        self.assertEqual(second["results"][0]["status"],
                         "skipped-minted")
        self.assertEqual(len(self.rpc.sent), 1)

    def test_first_snapshot_without_momentum_waits(self):
        self.api.start = NOW - 86400
        self.rpc.public_drop = (0, NOW - 86400, NOW + 86400, 5, 1000, 1)
        self.api.sales = 0
        radar = self.make()
        # interval sales dari stats tetap 5; turunkan lewat monkeypatch
        orig = self.api.stats
        self.api.stats = lambda slug: {
            "total": {"num_owners": self.api.owners, "sales": 0},
            "intervals": [{"sales": 0}]}
        out = self.run_radar(radar)
        self.assertEqual(out["candidates"], [])
        self.assertEqual(self.rpc.sent, [])
        self.api.stats = orig
        self.api.supply = 110
        self.api.owners = 55
        self.now[0] += 3600
        out = self.run_radar(self.make())
        self.assertEqual(out["results"][0]["status"], "success")

    def test_default_report_only_never_broadcasts(self):
        # Default: auto_mint mati -> kandidat hanya dilaporkan,
        # walau broadcast flag terlanjur True di konstruktor.
        cfg = radar_cfg(self.state_file, auto_mint=False)
        out = self.run_radar(self.make(broadcast=True, cfg=cfg))
        self.assertEqual(out["results"][0]["status"], "report-only")
        self.assertEqual(self.rpc.sent, [])
        self.assertTrue(any("report-only" in line
                            for line in self.logs))
        # Ronde berikutnya tidak spam laporan yang sama.
        out = self.run_radar(self.make(broadcast=True, cfg=cfg))
        self.assertEqual(out["results"][0]["status"],
                         "skipped-report-only-reported")
        self.assertEqual(self.rpc.sent, [])

    def test_auto_mint_true_without_broadcast_report_only(self):
        # Satu gerbang saja tidak cukup: auto_mint=true tanpa
        # --broadcast tetap lapor saja, tidak broadcast.
        out = self.run_radar(self.make(broadcast=False))
        self.assertEqual(out["results"][0]["status"], "report-only")
        self.assertEqual(self.rpc.sent, [])

    def test_main_default_config_report_only_no_key_no_broadcast(self):
        # CLI tanpa flag apa pun + config default auto_mint=false:
        # jalan lapor saja, tidak butuh key, tidak broadcast.
        cfg_path = os.path.join(self.tmp.name, "radar.json")
        with open(cfg_path, "w") as fh:
            json.dump({
                "chains": ["ethereum"], "auto_mint": False,
                "key_file": os.path.join(self.tmp.name, "tidak-ada.key"),
                "state_file": self.state_file,
                "native_usd_prices": {"ethereum": "3000"},
                "poll_interval_seconds": 5, "api_delay_seconds": 0,
            }, fh)
        rc = radar_mod.main(
            ["--config", cfg_path, "--once", "--verbose"],
            api=self.api, rpc_factory=lambda chain: self.rpc,
            now=lambda: self.now[0], sleep=lambda s: None)
        self.assertEqual(rc, 0)
        self.assertEqual(self.rpc.sent, [])

    def test_dry_run_never_broadcasts(self):
        out = self.run_radar(self.make(broadcast=False, dry_run=True))
        self.assertEqual(out["results"][0]["status"], "dry-run")
        self.assertEqual(self.rpc.sent, [])
        with open(self.state_file) as fh:
            state = json.load(fh)
        self.assertNotIn("status", list(state["drops"].values())[0])

    def test_total_cap_blocks_expensive_gas(self):
        self.api.price = 900_000_000_000_000  # $2.70, ruang gas $0.30
        self.rpc.public_drop = (self.api.price, NOW - 3600,
                                NOW + 86400, 5, 1000, 1)
        out = self.run_radar(self.make())
        self.assertEqual(out["results"][0]["status"], "skipped")
        self.assertEqual(self.rpc.sent, [])

    def test_missing_native_price_fails_closed(self):
        cfg = radar_cfg(self.state_file, native_usd_prices={})
        out = self.run_radar(self.make(cfg=cfg))
        self.assertEqual(out["results"][0]["status"], "skipped")
        self.assertIn("harga native", out["results"][0]["error"])
        self.assertEqual(self.rpc.sent, [])

    def test_copycat_duplicate_name_rejected(self):
        rows = [{"collection_slug": "contoh-drop"},
                {"collection_slug": "contoh-drop-2"}]
        self.api.rows = rows
        orig_collection = self.api.collection

        def collection(slug):
            data = orig_collection(slug)
            if slug.endswith("-2"):
                data["contracts"] = [{"address": "0x" + "33" * 20,
                                      "chain": "ethereum"}]
            return data
        self.api.collection = collection
        out = self.run_radar(self.make())
        self.assertEqual(out["candidates"], [])
        self.assertEqual(self.rpc.sent, [])

    def test_upcoming_featured_waits_until_open(self):
        self.api.start = NOW + 600
        self.api.supply = 0
        self.api.owners = 0
        self.rpc.public_drop = (0, NOW + 600, NOW + 86400, 5, 1000, 1)
        out = self.run_radar(self.make())
        self.assertEqual(out["results"][0]["status"], "success")
        self.assertGreaterEqual(self.now[0], NOW + 600)
        self.assertEqual(len(self.rpc.sent), 1)

    def test_stale_claim_unknown_not_retried(self):
        state = RadarState(self.state_file)
        state.data["drops"]["ethereum:%s:contoh-drop" % NFT.lower()] = {
            "status": "claimed", "claimed_at": NOW - 7200,
            "slug": "contoh-drop", "chain": "ethereum",
            # Record lama satu-wallet milik wallet kunci uji 1:
            # migrasi per wallet harus tetap mengunci wallet ini.
            "contract": NFT, "wallet": private_to_address(1)}
        state.save()
        radar = self.make()
        radar.state = state
        self.run_radar(radar)
        with open(self.state_file) as fh:
            saved = json.load(fh)
        self.assertEqual(saved["drops"]["ethereum:%s:contoh-drop" % NFT.lower()]["status"], "unknown")
        self.assertEqual(self.rpc.sent, [])
        # Record lama tanpa reservasi: outcome belum pasti, jadi
        # reservasi cap + slot dipasang agar budget tidak dilewati.
        record = saved["drops"]["ethereum:%s:contoh-drop" % NFT.lower()]
        self.assertTrue(record["reservation_active"])
        self.assertEqual(record["reserved_usd"], "3")

    def _unknown_radar(self, cfg):
        self.api = TwoDropApi()
        self.api.price = 500_000_000_000_000  # $1.50 di harga $3000
        self.rpc.public_drop = (self.api.price, NOW - 3600,
                                NOW + 86400, 5, 1000, 1)
        self.rpc.receipts = [None] * 3000  # receipt timeout: unknown
        return self.make(cfg=cfg)

    def test_unknown_reserves_budget_stops_round_and_restart(self):
        cfg = radar_cfg(self.state_file, gas_limit=20000,
                        max_daily_usd="3", max_mints_per_day=3)
        out = self.run_radar(self._unknown_radar(cfg))
        # Tx unknown: kandidat lain ronde ini tidak disentuh.
        self.assertEqual([r["status"] for r in out["results"]],
                         ["unknown"])
        sent_after_unknown = len(self.rpc.sent)
        self.assertGreaterEqual(sent_after_unknown, 1)
        with open(self.state_file) as fh:
            state = json.load(fh)
        record = [r for r in state["drops"].values()
                   if r.get("status") == "unknown"][0]
        self.assertTrue(record["reservation_active"])
        self.assertGreater(float(record["reserved_usd"]), 1.5)
        daily = list(state["daily"].values())[0]
        self.assertEqual(daily["mints"], 0)
        self.assertEqual(float(daily["spent_usd"]), 0)
        # Restart + hari berikutnya: reservasi tetap memakan budget,
        # drop unknown tidak dicoba ulang, kandidat kedua ditolak
        # budget walau spent hari baru masih nol.
        self.now[0] += 90000
        self.api.supply = 130
        self.api.owners = 65
        orig_drop = self.api.drop

        def later_drop(slug):
            data = orig_drop(slug)
            data["stages"][0]["end_time"] = NOW + 200000
            return data
        self.api.drop = later_drop
        self.rpc.public_drop = (self.api.price, NOW - 3600,
                                NOW + 200000, 5, 1000, 1)
        self.rpc.receipts = []
        out = self.run_radar(self.make(cfg=cfg))
        self.assertEqual([r["status"] for r in out["results"]],
                         ["skipped-unknown", "daily-budget"])
        self.assertEqual(len(self.rpc.sent), sent_after_unknown)

    def test_unknown_reserves_daily_slot(self):
        cfg = radar_cfg(self.state_file, gas_limit=20000,
                        max_daily_usd="9", max_mints_per_day=1)
        out = self.run_radar(self._unknown_radar(cfg))
        self.assertEqual([r["status"] for r in out["results"]],
                         ["unknown"])
        sent_after_unknown = len(self.rpc.sent)
        self.rpc.receipts = []
        out = self.run_radar(self.make(cfg=cfg))
        self.assertEqual([r["status"] for r in out["results"]],
                         ["skipped-unknown", "daily-limit"])
        self.assertEqual(len(self.rpc.sent), sent_after_unknown)

    def test_revert_final_releases_slot_counts_spent_then_retry(self):
        cfg = radar_cfg(self.state_file, gas_limit=20000)
        # Receipt revert kedua = recovery idempotency mengecek tx lama
        # sebelum klaim dilepas untuk retry.
        self.rpc.receipts = [{"status": "0x0", "blockNumber": "0x7b"},
                             {"status": "0x0", "blockNumber": "0x7b"}]
        out = self.run_radar(self.make(cfg=cfg))
        self.assertEqual(out["results"][0]["status"], "error")
        with open(self.state_file) as fh:
            state = json.load(fh)
        record = list(state["drops"].values())[0]
        self.assertEqual(record["status"], "failed")
        self.assertFalse(record["reservation_active"])
        daily = list(state["daily"].values())[0]
        self.assertEqual(daily["mints"], 0)
        # Gas revert pasti terbakar: worst-case dicatat spent.
        self.assertGreater(float(daily["spent_usd"]), 0)
        # Retry sesudah backoff: reservasi baru, sukses mengubahnya
        # jadi spent + slot, tidak dihitung dobel sebagai reservasi.
        self.now[0] += 301
        out = self.run_radar(self.make(cfg=cfg))
        self.assertEqual(out["results"][0]["status"], "success")
        with open(self.state_file) as fh:
            state = json.load(fh)
        record = list(state["drops"].values())[0]
        self.assertEqual(record["status"], "minted")
        self.assertFalse(record["reservation_active"])
        daily = list(state["daily"].values())[0]
        self.assertEqual(daily["mints"], 1)
        self.assertAlmostEqual(float(daily["spent_usd"]),
                               2 * float(record["spent_usd"]),
                               places=9)

    def test_webhook_only_result(self):
        cfg = radar_cfg(self.state_file,
                        webhook_url="https://hooks.example/radar")
        self.run_radar(self.make(cfg=cfg))
        self.assertEqual(len(self.webhooks), 1)
        payload = self.webhooks[0][1]
        self.assertEqual(payload["status"], "success")
        self.assertNotIn("private", json.dumps(payload).lower())


class RadarFakeIpDns(unittest.TestCase):
    """Fake-IP tanpa proxy env: ditolak + langkah perbaikan;
    direct hanya opt-in eksplisit. Proxy env mesin tes
    diisolasi supaya deteksi otomatis tidak ikut campur."""

    def run_api(self, ips, opt_in):
        seen = {"connect": [], "tls_host": []}

        def resolver(host, port, proto=0):
            return [(2, 1, 6, "", (ip, port)) for ip in ips]

        class Sock:
            def settimeout(self, timeout):
                pass
            def close(self):
                pass
            def makefile(self, mode, buffering=None):
                import io
                body = b'{"drops": []}'
                return io.BytesIO(
                    b"HTTP/1.1 200 OK\r\nContent-Type: "
                    b"application/json\r\nContent-Length: "
                    + str(len(body)).encode() + b"\r\n\r\n" + body)
            def sendall(self, data):
                seen["request"] = data

        def connector(ip, port, timeout):
            seen["connect"].append((ip, port))
            return Sock()

        def tls_wrapper(sock, host):
            seen["tls_host"].append(host)
            return sock

        def pinned(url, **kw):
            return real_pinned_request(
                url, resolver=resolver, connector=connector,
                tls_wrapper=tls_wrapper, **kw)

        old_env = os.environ.get("FCFS_ALLOW_FAKE_IP_DNS")
        proxy_names = ("HTTPS_PROXY", "https_proxy", "ALL_PROXY",
                       "all_proxy", "FCFS_ALLOW_PROXY")
        old_proxy = {n: os.environ.get(n) for n in proxy_names}
        for n in proxy_names:
            os.environ.pop(n, None)
        old_pinned = radar_mod.pinned_request
        try:
            if opt_in:
                os.environ["FCFS_ALLOW_FAKE_IP_DNS"] = "1"
            else:
                os.environ.pop("FCFS_ALLOW_FAKE_IP_DNS", None)
            radar_mod.pinned_request = pinned
            return RadarApi("test-key").drops("featured", ["ink"], 1), seen
        finally:
            radar_mod.pinned_request = old_pinned
            if old_env is None:
                os.environ.pop("FCFS_ALLOW_FAKE_IP_DNS", None)
            else:
                os.environ["FCFS_ALLOW_FAKE_IP_DNS"] = old_env
            for n, v in old_proxy.items():
                if v is None:
                    os.environ.pop(n, None)
                else:
                    os.environ[n] = v

    def test_fake_ip_rejected_by_default_with_hint(self):
        with self.assertRaises(RadarError) as ctx:
            self.run_api(["198.18.244.112"], opt_in=False)
        self.assertIn("FCFS_ALLOW_FAKE_IP_DNS=1", str(ctx.exception))

    def test_fake_ip_opt_in_tls_original_hostname(self):
        payload, seen = self.run_api(["198.18.244.112"], opt_in=True)
        self.assertEqual(payload, {"drops": []})
        self.assertEqual(seen["connect"], [("198.18.244.112", 443)])
        # TLS/SNI tetap hostname asli, bukan IP fake.
        self.assertEqual(seen["tls_host"], ["api.opensea.io"])
        self.assertIn(b"Host: api.opensea.io", seen["request"])

    def test_private_ip_still_rejected_with_opt_in(self):
        for ips in (["10.0.0.5"], ["192.168.1.5"], ["127.0.0.1"],
                    ["169.254.169.254"],
                    ["198.18.244.112", "10.0.0.5"]):
            with self.assertRaises(RadarError, msg=str(ips)):
                self.run_api(ips, opt_in=True)


class RadarConfigTests(unittest.TestCase):
    def test_example_config_cap_three_auto_off(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        cfg = load_radar_config(os.path.join(
            root, "config.radar.example.json"))
        self.assertEqual(str(cfg.cap_usd), "3")
        self.assertFalse(cfg.auto_mint)
        self.assertFalse(RadarConfig().auto_mint)
        self.assertEqual(cfg.native_usd_prices, {})

    def test_env_names_locked(self):
        with self.assertRaises(Exception):
            RadarConfig(opensea_api_key_env="FCFS_PRIVATE_KEY").validate()
        with self.assertRaises(Exception):
            RadarConfig(webhook_url_env="FCFS_PRIVATE_KEY").validate()

    def test_systemd_template_watchdog_restart_no_install(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        with open(os.path.join(
                root, "deploy", "systemd",
                "fcfs-nft-radar.service")) as fh:
            text = fh.read()
        self.assertIn("Type=notify", text)
        self.assertIn("WatchdogSec=", text)
        self.assertIn("Restart=on-failure", text)
        self.assertIn("fcfs_mint.radar", text)
        self.assertNotIn("systemctl", text)
        # Template bawaan lapor saja: ExecStart tanpa flag broadcast.
        exec_lines = [ln for ln in text.splitlines()
                      if ln.startswith("ExecStart=")]
        self.assertEqual(len(exec_lines), 1)
        self.assertNotIn("--broadcast", exec_lines[0])
        self.assertNotIn("--yes", exec_lines[0])
        self.assertIn("lapor saja", text)
        # Panduan ID/EN: default report-only + agen tanya owner.
        for name, phrases in (
                ("README.md", ("lapor saja, auto-mint mati",
                               "Tanya pemilik eksplisit")),
                ("README.en.md", ("report-only, auto-mint off",
                                  "Ask the owner explicitly"))):
            with open(os.path.join(root, name)) as fh:
                guide = fh.read()
            for phrase in phrases:
                self.assertIn(phrase, guide, (name, phrase))
        with open(os.path.join(
                root, "deploy", "systemd", "env.example")) as fh:
            env_text = fh.read()
        self.assertIn("# FCFS_ALLOW_FAKE_IP_DNS=1", env_text)
        self.assertIn("198.18.0.0/15", env_text)
        # VM ber-proxy: systemd tidak mewarisi env shell.
        self.assertIn("# https_proxy=", env_text)
        self.assertIn("TIDAK mewarisi", env_text)


if __name__ == "__main__":
    unittest.main()
