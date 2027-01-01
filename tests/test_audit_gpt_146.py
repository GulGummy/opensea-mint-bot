"""Regresi audit GPT 1.4.6: "ws 0.3.5" adalah crossws, bukan ws.

Audit v1.4.5 menandai ws 0.3.5 yang perlu ditelusuri. Dari
lockfile, 0.3.5 adalah package `crossws` (jalur WalletConnect ->
unstorage -> h3 -> crossws), package berbeda dari `ws`. Tes ini
mengunci fakta itu supaya tidak ada override ws kuno yang
ditambahkan karena salah baca nama, dan semua salinan `ws` asli
tetap di atas versi fix advisory-nya.
"""
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class CrosswsBukanWs(unittest.TestCase):
    def test_crossws_terpisah_dari_ws(self):
        lock = json.loads(
            (ROOT / "signer/package-lock.json").read_text())
        pkgs = lock["packages"]
        # crossws ada sebagai package sendiri, ditarik h3.
        self.assertIn("node_modules/crossws", pkgs)
        self.assertEqual(
            pkgs["node_modules/h3"]["dependencies"]["crossws"],
            "^0.3.5")
        self.assertEqual(
            pkgs["node_modules/@walletconnect/keyvaluestorage"
                 "/node_modules/unstorage"]
            ["dependencies"]["h3"], "^1.15.11")
        # Tidak ada salinan ws versi 0.x: ws asli hanya jalur
        # ethers (8.23.4 override) dan WalletConnect (7.5.16).
        ws = {k: v["version"] for k, v in pkgs.items()
              if k.endswith("node_modules/ws")}
        self.assertEqual(sorted(ws.values()), ["7.5.16", "8.23.4"])
        # Dokumentasi changelog menyebut pembedaan ini.
        changelog = (ROOT / "CHANGELOG.md").read_text()
        self.assertIn("## 1.4.6", changelog)
        self.assertIn("crossws", changelog)
        version = tuple(int(x) for x in
                        (ROOT / "VERSION").read_text().strip().split("."))
        self.assertGreaterEqual(version, (1, 4, 6))


if __name__ == "__main__":
    unittest.main()
