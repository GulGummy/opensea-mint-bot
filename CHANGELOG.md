# Changelog

## 1.3.0 — 2027-01-01

- Anti DNS rebinding: hostname RPC/webhook/API OpenSea di-resolve
  sebelum fetch; hasil resolve ke IP private/internal/metadata
  ditolak, DNS gagal/kosong fail closed, redirect tetap tidak
  diikuti. Cek RPC dilakukan saat client dibuat (fase persiapan)
  dengan cache 120 detik agar detik mint tidak lambat.
- SeaDrop dikenal sadar chain: peta alamat resmi per chain_id dari
  `ProjectOpenSea/seadrop` `docs/Deployments.md` (chain Standard
  alamat sama, Somnia/MegaETH/GUNZ beda). Chain di luar peta tetap
  manual lewat flag eksplisit.
- Panduan setup agen AI wajib tanya pemilik cap total per transaksi
  (mint + gas), jumlah mint, dan chain sebelum auto aktif; tanpa
  asumsi cap bawaan.
- Signer lengkap (validate/contract-check), dependency dipin
  lockfile, auto-policy default mati dan isi transaksi dibedah,
  auto-approve SIWE dihapus.

## 1.2.0 — 2027-01-01

- Perbaikan keamanan dokumentasi: README (Indonesia + Inggris) ditulis
  ulang generik dan aman dibagikan — panduan wallet burner saldo
  kecil, peringatan config sama berbahayanya dengan kode (jangan salin
  config orang), file key izin `600` di luar repo dan jangan pernah
  mengetik private key/API key di perintah shell, dry-run dan approval
  manual sebagai default, auto-policy/watch auto-mint sebagai opt-in
  berisiko, verifikasi alamat clone resmi dan commit sebelum
  menjalankan, serta pin dependency signer dari lockfile (`npm ci`).
- `.gitignore` diperlebar: config lokal, `.env*`, file key/secret/
  token/credentials, log dan hasil JSONL, serta seluruh state signer
  (sesi WalletConnect, policy, approval, daftar origin, API key) tidak
  ikut ter-commit.
- Koreksi catatan rilis: klaim CI di entri 1.1.0 dihapus karena repo
  ini tidak memiliki konfigurasi CI; tests dijalankan lokal.
- Mode hide OpenSea (`fcfs_mint/hide.py`): slug -> kontrak+chain+fee
  via API v2 (key dari env/file 600), probe drop, mint terjadwal dari
  slug, listing Seaport 1.6 via API (order EIP-712, tanda tangan lokal,
  POST listing). Default dry-run; broadcast/post butuh flag + `--yes`.
- Jalur cepat (`quick`) dan FCFS terjadwal (`schedule`) dari link
  OpenSea dengan cap harga/gas yang ditetapkan pengguna sendiri;
  default dry-run.

## 1.1.0

- Koreksi penting dari uji chain asli: alamat SeaDrop v1 resmi adalah
  `0x00005EA00Ac477B1030CE78506496e8C2dE24bf5` dan fungsi mint publiknya
  `mintPublic(...)`. Versi 1.0.0 keliru memakai alamat Seaport 1.5 dan
  nama fungsi yang salah; keduanya diperbaiki.
- Gas otomatis: estimasi fee dari `eth_feeHistory` (persentil reward
  bisa diatur), fallback base fee + `eth_maxPriorityFeePerGas`, lalu
  `eth_gasPrice`. `max_fee_per_gas_wei` adalah cap keras yang tidak
  pernah dilewati, termasuk saat speed-up.
- Multi-wallet: `key_files` di config atau `--key-file` diulang; tiap
  wallet mint paralel dengan quantity dan batas per wallet masing-masing,
  hasil dilaporkan per wallet.
- Watcher (`--watch`): pantau `watchlist` kontrak/slug, deteksi drop
  publik baru/berubah, susun rencana mint. Mint otomatis hanya kalau
  `watch_auto_mint=true` secara eksplisit.
- Notifikasi: ringkasan hasil terstruktur ke log + webhook POST JSON
  generik (`FCFS_WEBHOOK_URL` / `webhook_url`).
- Mode `--probe` read-only untuk membaca public drop SeaDrop tanpa key.
- Slug OpenSea: dokumentasi jujur soal API key wajib; fallback alamat
  kontrak dipermulus (alamat/URL koleksi bisa ditempel langsung).
- `VERSION` dan README Inggris (`README.en.md`).

## 1.0.0

- Rilis awal: bot mint FCFS EVM generik + mode OpenSea SeaDrop publik,
  simulasi wajib, cek calldata berbahaya, cap value, pre-sign,
  broadcast jam buka, speed-up pending. Python stdlib saja.
