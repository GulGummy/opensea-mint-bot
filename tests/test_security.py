"""Regresi keamanan hasil audit: config env, URL, slug, calldata."""
import json
import os
import unittest

from fcfs_mint.abi import encode_call, selector
from fcfs_mint.config import (Config, ConfigError, SafetyError,
                              check_calldata_safety, resolve_public_url,
                              validate_slug, validate_url)

NFT = "0x" + "11" * 20


def cfg(**kw):
    base = dict(rpc_url="https://rpc.example", chain_id=1, contract=NFT,
                function_signature="mint(uint256)", args=[1],
                value_wei=0, max_value_wei=10 ** 16)
    base.update(kw)
    return Config(**base)


class SecurityRegression(unittest.TestCase):
    def test_env_names_locked(self):
        with self.assertRaises(SafetyError):
            cfg(opensea_api_key_env="FCFS_PRIVATE_KEY").validate()
        with self.assertRaises(SafetyError):
            cfg(webhook_url_env="FCFS_PRIVATE_KEY").validate()

    def test_rpc_https_only_except_localhost(self):
        with self.assertRaises(SafetyError):
            validate_url("http://rpc.example", "rpc")
        with self.assertRaises(SafetyError):
            validate_url("https://169.254.169.254/latest", "rpc")
        self.assertEqual(validate_url("http://127.0.0.1:8545", "rpc"),
                         "http://127.0.0.1:8545")

    def test_dns_rebinding_rejected(self):
        def resolver(ip):
            return lambda host, port, proto=0: [
                (2, 1, 6, "", (ip, port))]
        # Hostname publik yang resolve ke internal = tolak.
        for ip in ("127.0.0.1", "10.0.0.5", "192.168.1.1",
                   "169.254.169.254", "::1", "fd00::1"):
            with self.assertRaises(SafetyError, msg=ip):
                resolve_public_url("https://rpc.example", "rpc",
                                   resolver=resolver(ip))
        # Campuran publik + internal = tolak seluruhnya.
        def mixed(host, port, proto=0):
            return [(2, 1, 6, "", ("8.8.8.8", port)),
                    (2, 1, 6, "", ("127.0.0.1", port))]
        with self.assertRaises(SafetyError):
            resolve_public_url("https://rpc.example", "rpc",
                               resolver=mixed)
        # Publik murni lolos; DNS gagal/kosong fail closed.
        self.assertEqual(
            resolve_public_url("https://rpc.example", "rpc",
                               resolver=resolver("8.8.8.8")),
            ["8.8.8.8"])
        with self.assertRaises(SafetyError):
            resolve_public_url("https://rpc.example", "rpc",
                               resolver=lambda *a, **k: [])
        def boom(*a, **k):
            raise OSError("nxdomain")
        with self.assertRaises(SafetyError):
            resolve_public_url("https://rpc.example", "rpc",
                               resolver=boom)
        # Localhost eksplisit RPC tetap boleh tanpa resolusi.
        self.assertEqual(
            resolve_public_url("http://127.0.0.1:8545", "rpc",
                               resolver=boom), [])

    def test_slug_traversal_rejected(self):
        with self.assertRaises(SafetyError):
            validate_slug("../etc")
        self.assertEqual(validate_slug("contoh-abc_1"), "contoh-abc_1")

    def test_multicall_hiding_approve_rejected(self):
        inner = encode_call("approve(address,uint256)",
                            ["0x" + "22" * 20, 1])
        outer = selector("multicall(bytes[])") + (32).to_bytes(32, "big") \
            + (1).to_bytes(32, "big") + (32).to_bytes(32, "big") \
            + len(inner).to_bytes(32, "big") + inner \
            + b"\x00" * (-len(inner) % 32)
        with self.assertRaises(SafetyError):
            check_calldata_safety(outer, 0, 10 ** 16)

    def test_seadrop_known_per_chain(self):
        from fcfs_mint.seadrop import (KNOWN_SEADROP_BY_CHAIN_ID,
                                       require_known_seadrop_targets,
                                       seadrop_target_status)
        std = "0x00005EA00Ac477B1030CE78506496e8c2dE24bf5"
        for chain_id in (1, 8453, 137, 42161, 10, 57073, 7777777):
            self.assertEqual(KNOWN_SEADROP_BY_CHAIN_ID[chain_id],
                             std.lower(), chain_id)
        ok = cfg(mode="seadrop", chain_id=8453)
        self.assertTrue(seadrop_target_status(ok)["seadrop_known"])
        require_known_seadrop_targets(ok)
        # Chain tak dikenal (Blast) tidak otomatis dikenal.
        unknown = cfg(mode="seadrop", chain_id=81457)
        self.assertFalse(seadrop_target_status(unknown)["seadrop_known"])
        with self.assertRaises(SafetyError):
            require_known_seadrop_targets(unknown)
        # Alamat standard di chain alt (Somnia) ditolak.
        wrong = cfg(mode="seadrop", chain_id=5031)
        with self.assertRaises(SafetyError):
            require_known_seadrop_targets(wrong)

    def test_example_configs_have_fee_caps(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        for name in ("config.example.json", "config.seadrop.example.json"):
            with open(os.path.join(root, name)) as fh:
                data = json.load(fh)
            self.assertGreater(data["max_fee_per_gas_wei"], 0, name)
            self.assertGreater(data["max_total_fee_wei"], 0, name)


    def test_setup_guide_requires_asking_owner_cap(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        with open(os.path.join(root, "README.md")) as fh:
            readme = fh.read()
        for phrase in ("wajib tanya pemiliknya langsung",
                       "cap total per transaksi",
                       "Tidak boleh asumsi cap bawaan",
                       "fleksibel mengikuti link/API",
                       "batas fee awal",
                       "fee fleksibel",
                       "tetap\n  mati"):
            self.assertIn(phrase, readme)
        with open(os.path.join(root, "README.en.md")) as fh:
            readme_en = fh.read()
        for phrase in ("must ask the owner directly",
                       "total cap per transaction",
                       "Never assume a default cap",
                       "flexible following the",
                       "initial fee limit",
                       "stay\n  off"):
            self.assertIn(phrase, readme_en)
        with open(os.path.join(root, "config.watch.example.json")) as fh:
            watch = json.load(fh)
        self.assertIs(watch["watch_auto_mint"], False)

    def test_opensea_registration_guide_complete(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        with open(os.path.join(root, "README.md")) as fh:
            readme = fh.read()
        for phrase in ("Daftar OpenSea + ambil API key (panduan lengkap)",
                       "wallet agent/burner",
                       "login cepat signer",
                       "Sudah tersimpan/terverifikasi?",
                       "tersimpan di Muse/akun dan sudah terverifikasi",
                       "langsung lanjut ke langkah 4 (ambil API key)",
                       "aplikasi OpenSea terpasang di HP",
                       "link verifikasi bisa ketarik membuka aplikasi itu",
                       "Settings → Developer",
                       "Get access",
                       "Organization Name",
                       "Intended use of",
                       "reCAPTCHA",
                       "Create key",
                       "kedaluwarsa 7 hari",
                       "opensea-api-key.txt",
                       "chmod 600 ~/.fcfs-mint-bot/opensea-api-key.txt",
                       "OPENSEA_API_KEY",
                       "jangan share key/data pemilik",
                       "https://docs.opensea.io/reference/api-keys"):
            self.assertIn(phrase, readme)
        with open(os.path.join(root, "README.en.md")) as fh:
            readme_en = fh.read()
        for phrase in ("Register on OpenSea + get an API key (full guide)",
                       "agent/burner",
                       "signer quick login",
                       "Already saved/verified?",
                       "saved in Muse/your account and already verified",
                       "go straight to step 4 (get the API key)",
                       "OpenSea app is installed on your",
                       "verification link may be pulled into the app",
                       "Settings → Developer",
                       "Get access",
                       "Organization Name",
                       "Intended use",
                       "reCAPTCHA",
                       "Create key",
                       "expires",
                       "after 7 days",
                       "opensea-api-key.txt",
                       "chmod 600 ~/.fcfs-mint-bot/opensea-api-key.txt",
                       "OPENSEA_API_KEY",
                       "never share the owner's key/data",
                       "https://docs.opensea.io/reference/api-keys"):
            self.assertIn(phrase, readme_en)

    def test_red_warning_covers_owner_leaks(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        with open(os.path.join(root, "README.md")) as fh:
            readme = fh.read()
        self.assertTrue(readme.startswith("> [!CAUTION]"))
        for phrase in ("PERINGATAN UNTUK MUSE",
                       "nama, email, alamat wallet, key, API key, project, "
                       "akun, atau status pemilik",
                       "Scan deteksi bocor dulu sebelum share/push",
                       "berhenti bila ditemukan",
                       "cap total mint+gas, jumlah, chain target "
                       "(atau fleksibel ikut link/API), batas fee "
                       "awal, dan fee fleksibel"):
            self.assertIn(phrase, readme)
        with open(os.path.join(root, "README.en.md")) as fh:
            readme_en = fh.read()
        self.assertTrue(readme_en.startswith("> [!CAUTION]"))
        for phrase in ("WARNING FOR MUSE",
                       "name, email, wallet address, key, API key, projects, "
                       "accounts, or status",
                       "leak scan before sharing/pushing",
                       "stop if anything is found",
                       "total mint+gas cap, quantity, target chain "
                       "(or flexible following the link/API), "
                       "initial fee limit, and fee flexibility"):
            self.assertIn(phrase, readme_en)


if __name__ == "__main__":
    unittest.main()
