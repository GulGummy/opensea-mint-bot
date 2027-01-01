"""Regresi audit GPT 1.4.3: tes CI, fixture secret, checksum.

Fixture secret PALSU dibangun dinamis (konkatenasi) supaya file tes
ini sendiri tidak memicu scanner repo. Secret palsu tidak pernah
boleh tercetak di output scanner mana pun.
"""
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
# Token palsu format GitHub; dibangun dinamis, bukan literal utuh.
FAKE = "gh" + "p_" + hashlib.sha256(b"fixture-palsu").hexdigest()[:40]


def run(cmd, cwd, env=None):
    e = dict(os.environ)
    if env:
        e.update(env)
    return subprocess.run(cmd, cwd=cwd, env=e, shell=True,
                          capture_output=True, text=True, timeout=120)


class CiStructure(unittest.TestCase):
    def test_ci_yaml_structure_and_checksum_order(self):
        wf = (ROOT / ".github/workflows/ci.yml").read_text()
        lines = [ln.rstrip() for ln in wf.splitlines()]
        for line in ("name: CI", "on:", "  push:", "  pull_request:",
                     "permissions:", "  contents: read", "jobs:",
                     "  test:", "    runs-on: ubuntu-latest",
                     "    steps:"):
            self.assertIn(line, lines)
        # Checksum resmi gitleaks 8.28.0 terpin dan diverifikasi
        # SEBELUM tar diekstrak/dijalankan.
        self.assertIn("a65b5253807a68ac0cafa4414031fd740aeb55f54fb7e55"
                      "f386acb52e6a840eb", wf)
        self.assertLess(wf.index("sha256sum -c"),
                        wf.index("tar -xzf"))
        # Gitleaks terpasang sebelum tes Python supaya fixture
        # scanner independen benar-benar jalan di CI, bukan skip.
        self.assertLess(wf.index("Install gitleaks"),
                        wf.index("Tes Python"))
        # Native ECDSA + gitleaks wajib di CI: skip = gagal.
        self.assertIn('FCFS_REQUIRE_NATIVE_ECDSA: "1"', wf)
        self.assertIn('FCFS_REQUIRE_GITLEAKS: "1"', wf)
        # Action resmi runtime Node24, terpin SHA + versi.
        for needle in ("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1",
                       "fetch-depth: 0",
                       "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0",
                       "actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0",
                       "pip install -r requirements.txt",
                       "unittest discover", "npm ci", "npm test",
                       "npm audit", "scan-leak.sh",
                       "scan-secrets-independent.sh"):
            self.assertIn(needle, wf)
        for old in ("actions/checkout@v4", "actions/setup-python@v5",
                    "actions/setup-node@v4"):
            self.assertNotIn(old, wf)


class WsPatched(unittest.TestCase):
    """GHSA-w7p6-25gg-jppr: ws 8.x < 8.23.2 / 7.x < 7.5.15 rentan."""

    def test_all_ws_copies_patched_and_pinned(self):
        pkg = json.loads((ROOT / "signer/package.json").read_text())
        self.assertEqual(pkg["overrides"]["ethers"]["ws"], "8.23.4")
        lock = json.loads(
            (ROOT / "signer/package-lock.json").read_text())
        copies = {k: v["version"] for k, v in lock["packages"].items()
                  if k.endswith("node_modules/ws")}
        self.assertTrue(copies)
        for path, ver in copies.items():
            nums = tuple(int(x) for x in ver.split("."))
            floor = (8, 23, 4) if nums[0] == 8 else (7, 5, 16)
            self.assertGreaterEqual(nums, floor, f"{path} ws {ver}")
        # Audit CI tidak boleh dilonggarkan untuk menutupi temuan.
        wf = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("npm audit --audit-level=high", wf)

    def test_es_toolkit_patched_and_pinned(self):
        # GHSA-mc5p-3gj7-h877: es-toolkit >=1.26.0 <1.53.1 rentan.
        pkg = json.loads((ROOT / "signer/package.json").read_text())
        self.assertEqual(pkg["overrides"]["es-toolkit"], "1.53.1")
        lock = json.loads(
            (ROOT / "signer/package-lock.json").read_text())
        copies = {k: v["version"] for k, v in lock["packages"].items()
                  if k.endswith("node_modules/es-toolkit")}
        self.assertTrue(copies)
        for path, ver in copies.items():
            nums = tuple(int(x) for x in ver.split("."))
            self.assertGreaterEqual(nums, (1, 53, 1),
                                    f"{path} es-toolkit {ver}")


class SecretFixture(unittest.TestCase):
    """Scanner wajib MENANGKAP secret palsu, tanpa mencetaknya."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fcfs-fixture-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for name in ("scan-leak.sh", "scan-secrets-independent.sh",
                     ".gitleaks.toml"):
            shutil.copy(ROOT / name, pathlib.Path(self.tmp) / name)
        run("git init -q && git config user.email t@example.invalid "
            "&& git config user.name fixture "
            "&& echo bersih > README.txt && git add -A "
            "&& git commit -qm awal", self.tmp)

    def assert_caught(self, proc, label):
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 1,
                         f"{label}: rc={proc.returncode} out={out}")
        self.assertNotIn(FAKE, out,
                         f"{label}: secret palsu tercetak ke log!")

    def test_scan_leak_working_tree_and_history(self):
        # 1) Working tree untracked berisi secret palsu.
        pathlib.Path(self.tmp, "fixture.txt").write_text(
            "token = " + FAKE + "\n")
        self.assert_caught(run("./scan-leak.sh", self.tmp),
                           "scan-leak working tree")
        # 2) Secret masuk riwayat lalu file dihapus: tetap ketahuan.
        run("git add fixture.txt && git commit -qm fixture "
            "&& git rm -q fixture.txt && git commit -qm hapus",
            self.tmp)
        self.assert_caught(run("./scan-leak.sh", self.tmp),
                           "scan-leak riwayat")

    def test_independent_scanner_working_tree_and_history(self):
        if not shutil.which("gitleaks"):
            if os.environ.get("FCFS_REQUIRE_GITLEAKS") == "1" or \
                    os.environ.get("CI") == "true":
                self.fail("gitleaks wajib terpasang di CI "
                          "(fixture scanner tidak boleh skip)")
            self.skipTest("gitleaks tidak terpasang di mesin ini")
        pathlib.Path(self.tmp, "fixture.txt").write_text(
            "token = " + FAKE + "\n")
        self.assert_caught(
            run("./scan-secrets-independent.sh", self.tmp),
            "gitleaks working tree")
        run("git add fixture.txt && git commit -qm fixture "
            "&& git rm -q fixture.txt && git commit -qm hapus",
            self.tmp)
        self.assert_caught(
            run("./scan-secrets-independent.sh", self.tmp),
            "gitleaks riwayat")


if __name__ == "__main__":
    unittest.main()
