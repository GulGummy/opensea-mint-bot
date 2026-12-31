"""Tes FCFS terjadwal. Offline, mock RPC, jam palsu."""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fcfs_mint.abi import selector
from fcfs_mint.schedule import DEFAULT_MAX_VALUE_WEI, main, parse_open_time, \
    wait_until
from test_all import NFT, MockRpc
from test_quick import QuickMock

WIB = timezone(timedelta(hours=7))
NOW = datetime(2027, 1, 1, 4, 0, tzinfo=WIB).timestamp()


class SchedMock(QuickMock):
    def __init__(self, supply=None, **kw):
        super().__init__(**kw)
        self.supply = supply

    def call(self, method, params=None):
        if method == "eth_call" and self.supply:
            data = params[0]["data"]
            for fn, val in (("totalSupply()", self.supply[0]),
                            ("maxSupply()", self.supply[1])):
                if data.startswith("0x" + selector(fn).hex()):
                    return "0x" + val.to_bytes(32, "big").hex()
        return super().call(method, params)


def run_sched(rpc, extra, now=NOW, sleeps=None):
    return main(["https://opensea.io/collection/contoh", "--contract", NFT,
                 "--chain", "ethereum", "--address", NFT,
                 "--max-fee-gwei", "100"] + extra,
                rpc_factory=lambda: rpc, now=lambda: now,
                sleep=(sleeps.append if sleeps is not None
                       else lambda s: None))


class ParseOpen(unittest.TestCase):
    def test_wib(self):
        ts = parse_open_time("2027-01-01 12:00 WIB", now=NOW)
        self.assertEqual(datetime.fromtimestamp(ts, WIB).hour, 12)

    def test_jam_saja_besok(self):
        ts = parse_open_time("03:00 WIB", now=NOW)
        self.assertEqual(datetime.fromtimestamp(ts, WIB).day, 2)

    def test_epoch_dan_iso(self):
        self.assertEqual(parse_open_time("1798752000"), 1798752000)
        self.assertIsNotNone(parse_open_time("2027-01-01T12:00:00+07:00"))


class WaitUntil(unittest.TestCase):
    def test_tunggu_sampai_buka(self):
        clock = [1000.0]
        wait_until(1010.0, now=lambda: clock[0],
                   sleep=lambda s: clock.__setitem__(0, clock[0] + s),
                   log=lambda *a: None)
        self.assertGreaterEqual(clock[0], 1010.0)


class ScheduleMain(unittest.TestCase):
    def test_cap_policy_bawaan(self):
        self.assertEqual(DEFAULT_MAX_VALUE_WEI, 1_700_000_000_000_000)

    def test_harga_di_atas_cap_berhenti(self):
        drop = (DEFAULT_MAX_VALUE_WEI + 1, int(NOW) - 10, int(NOW) + 3600,
                5, 1000, 0)
        rpc = SchedMock(public_drop=drop)
        self.assertEqual(run_sched(rpc, []), 1)
        self.assertEqual(rpc.sent, [])

    def test_allowlist_only_berhenti(self):
        drop = (0, 0, 0, 0, 0, 0)
        rpc = SchedMock(public_drop=drop, allowlist_root=b"\x01" * 32)
        self.assertEqual(run_sched(rpc, []), 1)
        self.assertEqual(rpc.sent, [])

    def test_sold_out_berhenti(self):
        drop = (0, int(NOW) - 10, int(NOW) + 3600, 5, 1000, 0)
        rpc = SchedMock(public_drop=drop, supply=(100, 100))
        self.assertEqual(run_sched(rpc, []), 1)
        self.assertEqual(rpc.sent, [])

    def test_dry_run_jam_mendatang_tanpa_kirim(self):
        drop = (0, int(NOW) + 3600, int(NOW) + 7200, 5, 1000, 0)
        rpc = SchedMock(public_drop=drop)
        self.assertEqual(run_sched(rpc, ["--open", "12:00 WIB"]), 0)
        self.assertEqual(rpc.sent, [])

    def test_broadcast_tanpa_yes_ditolak(self):
        drop = (0, int(NOW) - 10, int(NOW) + 3600, 5, 1000, 0)
        rpc = SchedMock(public_drop=drop)
        self.assertEqual(run_sched(rpc, ["--broadcast"]), 2)
        self.assertEqual(rpc.sent, [])


if __name__ == "__main__":
    unittest.main()
