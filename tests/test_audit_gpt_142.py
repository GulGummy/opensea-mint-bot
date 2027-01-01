"""Regresi audit GPT 1.4.2: ECDSA native, scanner independen, CI."""
import os
import pathlib
import unittest
from unittest import mock

from fcfs_mint import secp256k1
from fcfs_mint.keccak import keccak256
from fcfs_mint.secp256k1 import (native_available, private_to_address,
                                 public_key, sign_hash, verify_hash)

ROOT = pathlib.Path(__file__).resolve().parent.parent


class NativeEcdsa(unittest.TestCase):
    def test_native_vector_matches_rfc6979(self):
        # Di CI coincurve terpasang dari requirements.txt; vektor
        # sama persis dengan implementasi lama (RFC 6979 low-s).
        if not native_available():
            # Di CI native WAJIB jalan: skip = gagal, bukan hijau palsu.
            if os.environ.get("FCFS_REQUIRE_NATIVE_ECDSA") == "1" or \
                    os.environ.get("CI") == "true":
                self.fail("coincurve wajib terpasang di CI "
                          "(native ECDSA tidak boleh skip)")
            self.skipTest("coincurve tidak terpasang di mesin ini")
        h = keccak256(b"")
        r, s, rec = sign_hash(1, h)
        self.assertEqual(
            r, 0x3925438bf9bdfed9cb8d9d9467f8fc624f389846f0db71f4f5c84b483077da6)
        self.assertEqual(
            s, 0x2ca68cb1027ace392bc6a84fe0ba29288aa07942f571f56201dd33c009ee3886)
        self.assertEqual(rec, 1)
        self.assertEqual(private_to_address(1),
                         "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf")
        r2, s2, _ = sign_hash(2, keccak256(b"uji"))
        self.assertTrue(verify_hash(public_key(2), keccak256(b"uji"),
                                    r2, s2))
        self.assertFalse(verify_hash(public_key(3), keccak256(b"uji"),
                                     r2, s2))

    def test_fallback_refused_without_opt_in(self):
        # Tanpa native dan tanpa opt-in eksplisit: tolak, jangan
        # diam-diam variable-time.
        with mock.patch.object(secp256k1, "_coincurve", None), \
                mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(RuntimeError):
                sign_hash(1, keccak256(b""))
            with self.assertRaises(RuntimeError):
                private_to_address(1)

    def test_fallback_opt_in_warns_and_signs(self):
        env = {"FCFS_ALLOW_VARIABLE_TIME_ECDSA": "1"}
        with mock.patch.object(secp256k1, "_coincurve", None), \
                mock.patch.object(secp256k1, "_warned_fallback", False), \
                mock.patch.dict(os.environ, env, clear=True):
            r, s, rec = sign_hash(1, keccak256(b""))
            self.assertEqual(rec, 1)
            self.assertTrue(secp256k1._warned_fallback)

    def test_requirements_pins_coincurve(self):
        req = (ROOT / "requirements.txt").read_text()
        self.assertIn("coincurve==21.0.0", req)


class IndependentScannerAndCi(unittest.TestCase):
    def test_gitleaks_config_and_script_fail_closed(self):
        cfg = (ROOT / ".gitleaks.toml").read_text()
        self.assertIn("useDefault = true", cfg)
        script = (ROOT / "scan-secrets-independent.sh").read_text()
        self.assertIn("gitleaks git", script)
        self.assertIn("gitleaks dir", script)
        self.assertIn("--redact", script)
        self.assertIn("exit 2", script)  # tidak terpasang != bersih
        self.assertTrue(os.access(
            ROOT / "scan-secrets-independent.sh", os.X_OK))

    def test_workflow_covers_all_gates(self):
        # Validasi struktur YAML CI yang benar (name/on/jobs/steps),
        # bukan mencari kata literal di dalam file.
        wf = (ROOT / ".github/workflows/ci.yml").read_text()
        lines = [ln.rstrip() for ln in wf.splitlines()]
        self.assertIn("name: CI", lines)
        self.assertIn("on:", lines)
        self.assertIn("  push:", lines)
        self.assertIn("  pull_request:", lines)
        self.assertIn("jobs:", lines)
        self.assertIn("  test:", lines)
        self.assertIn("    runs-on: ubuntu-latest", lines)
        for needle in ("unittest discover", "npm ci", "npm test",
                       "npm audit", "scan-leak.sh",
                       "scan-secrets-independent.sh",
                       "requirements.txt"):
            self.assertIn(needle, wf)

    def test_wc_signer_uses_pinned_transport_only(self):
        src = (ROOT / "signer/wc-signer.js").read_text()
        self.assertIn("pinnedRpc.createPinnedProvider", src)
        self.assertNotIn("new ethers.JsonRpcProvider", src)
        self.assertNotIn("global-agent", src)
        pkg = (ROOT / "signer/package.json").read_text()
        self.assertNotIn("global-agent", pkg)


if __name__ == "__main__":
    unittest.main()
