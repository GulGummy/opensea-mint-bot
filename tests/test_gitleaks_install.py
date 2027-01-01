"""Panduan + script install Gitleaks: terpin, checksum, tanpa sudo.

Muse teman yang belum punya Gitleaks tidak boleh gagal diam:
scan independen exit 2 (bukan bersih) dan menunjuk
./install-gitleaks.sh; script memasang versi terpin yang sama
dengan CI ke folder user lokal, checksum resmi diverifikasi
sebelum ekstrak, tanpa sudo.
"""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

PINNED = "8.28.0"
LINUX_X64_SHA256 = (
    "a65b5253807a68ac0cafa4414031fd740aeb55f54fb7e55f386acb52e6a840eb")


class InstallScript(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script = (ROOT / "install-gitleaks.sh").read_text()

    def test_executable_and_syntax(self):
        self.assertTrue(os.access(ROOT / "install-gitleaks.sh", os.X_OK))
        subprocess.run(["sh", "-n", "install-gitleaks.sh"], cwd=ROOT,
                       check=True)

    def test_pinned_version_and_official_checksums(self):
        self.assertIn(f'VERSION="{PINNED}"', self.script)
        # Checksum linux_x64 sama persis dengan yang diverifikasi CI.
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn(LINUX_X64_SHA256, ci)
        self.assertIn(LINUX_X64_SHA256, self.script)
        for asset in ("linux_x64", "linux_arm64",
                      "darwin_arm64", "darwin_x64"):
            self.assertIn(asset, self.script)
        self.assertIn(
            "https://github.com/gitleaks/gitleaks/releases/download/",
            self.script)

    def test_no_sudo_https_only_checksum_before_extract(self):
        code = "\n".join(line for line in self.script.splitlines()
                         if not line.lstrip().startswith("#"))
        self.assertNotIn("sudo", code)
        self.assertIn("--proto '=https'", self.script)
        self.assertIn("sha256sum -c", self.script)
        self.assertLess(self.script.index("sha256sum -c"),
                        self.script.index("tar -xzf"))
        self.assertIn('INSTALL_DIR="${GITLEAKS_INSTALL_DIR:-'
                      '$HOME/.local/bin}"', self.script)

    def test_check_mode_missing_is_exit_2_not_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, GITLEAKS_INSTALL_DIR=tmp,
                       PATH="/usr/bin:/bin")
            # Pastikan PATH tes memang tanpa gitleaks; bila mesin
            # memasangnya di /usr/bin, tes ini tidak berlaku.
            if subprocess.run(["sh", "-c", "command -v gitleaks"],
                              env=env, capture_output=True).returncode == 0:
                self.skipTest("gitleaks ada di PATH sistem")
            proc = subprocess.run(
                ["sh", "install-gitleaks.sh", "--check"], cwd=ROOT,
                env=env, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("bukan bersih", proc.stderr)
            self.assertIn("./install-gitleaks.sh", proc.stderr)


class FallbackMessage(unittest.TestCase):
    def test_scan_without_scanner_points_to_installer(self):
        env = dict(os.environ, PATH="/usr/bin:/bin")
        if subprocess.run(["sh", "-c",
                           "command -v gitleaks || command -v trufflehog"],
                          env=env, capture_output=True).returncode == 0:
            self.skipTest("scanner ada di PATH sistem")
        proc = subprocess.run(
            ["sh", "scan-secrets-independent.sh"], cwd=ROOT, env=env,
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("bukan bersih", proc.stderr)
        self.assertIn("./install-gitleaks.sh", proc.stderr)


class ReadmeGuide(unittest.TestCase):
    def test_readme_id_en_guide(self):
        idn = (ROOT / "README.md").read_text()
        en = (ROOT / "README.en.md").read_text()
        for text in (idn, en):
            self.assertIn("./install-gitleaks.sh", text)
            self.assertIn("./install-gitleaks.sh --check", text)
            self.assertIn(PINNED, text)
            self.assertIn("~/.local/bin", text)
        self.assertIn("tanpa sudo", idn)
        self.assertIn("exit 2", idn)
        self.assertIn("bukan bersih", idn)
        self.assertIn("without sudo", en)
        self.assertIn("not clean", en)


if __name__ == "__main__":
    unittest.main()
