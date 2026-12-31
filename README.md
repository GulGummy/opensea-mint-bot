# Bot Mint FCFS EVM

Bot mint *first-come-first-served* untuk jaringan EVM, termasuk mode
**OpenSea SeaDrop**. Ditulis murni dengan Python standard library —
tidak perlu install apa pun (Python 3.9+).

Cara kerjanya: baca config → simulasi transaksi dulu (`eth_call`) →
tanda tangani transaksi sebelum jam buka → broadcast tepat jam buka →
pantau receipt → kalau pending kelamaan, kirim ulang dengan fee lebih
tinggi → berhenti kalau revert/supply habis.

> **Jujur dulu:** bot ini tidak menjamin menang FCFS. RPC publik bisa
> lambat, jaringan bisa padat, dan mint bisa habis dalam hitungan detik.
> Bot ini hanya menghilangkan jeda manual (klik, konfirmasi wallet) dan
> menyiapkan semuanya sebelum jam buka.

## Keamanan

- Pakai **wallet burner** saldo kecil khusus mint. Jangan pernah pakai
  wallet utama.
- Private key dibaca dari env `FCFS_PRIVATE_KEY` atau file lokal
  berizin `600` (`--key-file`). Key tidak pernah dicetak/log, dan tidak
  boleh ditulis di config JSON.
- Bot **menolak** calldata `approve`, `setApprovalForAll`, `transfer`,
  `transferFrom`, `safeTransferFrom`, `permit`, dan value di atas cap
  `max_value_wei` yang kamu tetapkan sendiri.
- Simulasi `eth_call` wajib lolos sebelum broadcast. Kalau simulasi
  revert (mis. supply habis), bot berhenti dan tidak mengirim apa pun.
- Mode SeaDrop hanya memakai jalur publik resmi `mintPublic`. Kalau
  koleksi hanya allowlist / signed mint, bot berhenti dengan penjelasan
  — tidak mengakali apa pun.
- Selalu jalankan `--dry-run` dan latihan di testnet dulu sebelum
  mainnet.

## Tutor singkat

### 1. Siapkan wallet burner

Buat wallet baru khusus mint, isi secukupnya (harga mint + gas). Simpan
private key-nya di file berizin ketat:

```bash
printf '0xPRIVATE_KEY_KAMU' > ~/.fcfs-key
chmod 600 ~/.fcfs-key
```

Atau lewat env: `export FCFS_PRIVATE_KEY=0x...`

### 2a. Mode generik (kontrak mint apa pun)

Salin `config.example.json` jadi `config.json`, isi:

- `rpc_url` — RPC jaringan tujuan (RPC berbayar/privat lebih cepat
  daripada publik)
- `chain_id` — mis. Ethereum `1`, Base `8453`
- `contract` — alamat kontrak mint
- `function_signature` + `args` — mis. `mint(uint256)` dan `[1]`
- `value_wei` — harga mint dalam wei (1 ETH = 1000000000000000000 wei)
- `max_value_wei` — batas maksimum yang rela kamu bayar; bot menolak
  kalau value melewatinya
- `open_time` — jam buka format ISO, mis. `2027-01-01T12:00:00+07:00`

### 2b. Mode OpenSea (SeaDrop)

Salin `config.seadrop.example.json`. Isi `contract` dengan alamat
kontrak NFT koleksinya, atau `collection_slug` + env `OPENSEA_API_KEY`
kalau mau bot yang mencarikan kontraknya dari slug.

Bot membaca public drop langsung dari kontrak SeaDrop: harga, fee,
batas per wallet, waktu mulai/selesai. Value dihitung otomatis
(harga × `quantity`) dan tetap dicek terhadap `max_value_wei`.
`open_time` boleh dikosongkan — bot memakai waktu mulai dari drop-nya.

Jujur soal slug: OpenSea API v2 **mewajibkan API key** untuk mencari
kontrak dari slug; tidak ada jalur publik resmi tanpa key, dan bot ini
tidak scraping/bypass. Key gratis resmi bisa diambil dari endpoint
instant key OpenSea / developer portal. Tanpa key, tempel alamat kontrak NFT dari
halaman koleksi OpenSea (bagian detail kontrak) ke field `contract` —
hasilnya sama persis. Alamat atau URL koleksi juga bisa ditempel
langsung ke `collection_slug`.

Cek drop tanpa key dan tanpa kirim apa pun (read-only):

```bash
python3 -m fcfs_mint --config config.json --probe
```

### 3. Dry-run dulu

```bash
python3 -m fcfs_mint --config config.json --key-file ~/.fcfs-key --dry-run
```

Harus muncul `simulasi eth_call OK`. Kalau mint-nya belum buka,
simulasi bisa revert dengan pesan seperti "not started" — itu normal.
Untuk kasus itu ada flag `--skip-simulation-before-open`: simulasi
ditunda sampai tepat jam buka, sebelum broadcast. Pahami risikonya:
kalau ternyata revert juga di jam buka, tidak ada tx yang terkirim
(bot berhenti), tapi kamu kehilangan beberapa ratus milidetik.

### 4. Jalankan beneran

```bash
python3 -m fcfs_mint --config config.json --key-file ~/.fcfs-key
```

Ketik `MINT` untuk konfirmasi. Bot menandatangani tx, menunggu jam
buka, lalu broadcast. Log menampilkan hash tx dan hasil akhirnya.
Biarkan terminal tetap terbuka dan komputer tidak sleep.

### 5. Gas otomatis + cap

Fee diestimasi otomatis dari `eth_feeHistory` (persentil reward diatur
`priority_percentile`, pengali `fee_multiplier`), fallback base fee +
`eth_maxPriorityFeePerGas`, lalu `eth_gasPrice` untuk chain lama.
`max_fee_per_gas_wei` adalah **cap keras**: fee tidak pernah melewatinya,
termasuk saat speed-up tx pending. Kalau base fee jaringan saja sudah
di atas cap, bot berhenti. Isi cap yang rela kamu bayar; `0` berarti
tanpa cap (tidak disarankan di mainnet).

### 6. Multi-wallet

Isi `key_files` di config (daftar file key burner izin 600) atau ulang
`--key-file` di CLI. Tiap wallet mint paralel, `quantity` dan batas per
wallet berlaku untuk masing-masing, satu wallet gagal tidak
menghentikan yang lain, hasil dilaporkan per wallet.

### 7. Watcher

Isi `watchlist` di config (lihat `config.watch.example.json`), lalu:

```bash
python3 -m fcfs_mint --config config.json --watch
```

Watcher membaca public drop tiap entri secara read-only tiap
`watch_interval_seconds`, melaporkan drop baru/berubah (harga, jam,
batas) dan rencana mint-nya. **Mint otomatis hanya kalau
`watch_auto_mint: true`** kamu set eksplisit (dan key tersedia);
jalurnya tetap simulasi wajib + cap + cek bahaya + deteksi allowlist.
Default-nya watcher hanya melaporkan.

### 8. Notifikasi

Hasil mint selalu ditulis terstruktur di log (`hasil mint: ...` dan
`hasil-json: {...}`). Untuk notifikasi keluar, set env
`FCFS_WEBHOOK_URL` (diutamakan) atau `webhook_url` di config: bot
mengirim POST JSON generik berisi status, wallet publik, hash tx,
block, dan value. Tidak ada key/token di payload.

## Field config

| Field | Arti |
|---|---|
| `rpc_url` | URL JSON-RPC |
| `chain_id` | ID jaringan; bot berhenti kalau RPC beda chain |
| `mode` | `generic` atau `seadrop` |
| `contract` | Kontrak mint (generic) / kontrak NFT (seadrop) |
| `function_signature`, `args` | Fungsi mint + argumennya (generic) |
| `value_wei` | Value yang dikirim (generic) |
| `max_value_wei` | Cap value wajib; di atas ini bot menolak |
| `gas_limit` | 0 = estimasi otomatis + margin |
| `max_fee_per_gas_wei` | Cap keras fee EIP-1559; tidak pernah dilewati; 0 = tanpa cap |
| `fee_multiplier`, `priority_percentile` | Pengali estimasi fee; persentil reward feeHistory |
| `max_priority_fee_wei` | Priority fee; 0 = ikut jaringan |
| `open_time` | ISO 8601; kosong = sekarang / waktu drop (seadrop) |
| `poll_interval_seconds` | Interval cek jam/receipt |
| `max_retries` | Maksimal speed-up saat pending |
| `pending_timeout_seconds` | Pending berapa lama sebelum speed-up |
| `receipt_timeout_seconds` | Batas tunggu receipt |
| `collection_slug` | Slug koleksi OpenSea (seadrop, alternatif contract) |
| `seadrop_contract` | Alamat SeaDrop (default resmi OpenSea) |
| `fee_recipient` | Penerima fee SeaDrop (default OpenSea) |
| `quantity` | Jumlah mint per wallet (seadrop) |
| `key_files` | Daftar file key burner untuk multi-wallet |
| `webhook_url` | URL webhook notifikasi (env `FCFS_WEBHOOK_URL` menang) |
| `watchlist` | Daftar `{contract|collection_slug, label}` untuk watcher |
| `watch_interval_seconds` | Interval pantau watcher |
| `watch_auto_mint` | `true` = watcher boleh mint otomatis; default `false` |
| `watch_max_rounds` | Batas ronde watcher; 0 = terus |

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Tests offline (mock RPC) mencakup vektor Keccak/secp256k1/EIP-155,
penolakan calldata berbahaya, dry-run, revert, speed-up pending, alur
SeaDrop termasuk deteksi allowlist, gas otomatis + cap, multi-wallet,
watcher, webhook, dan probe read-only.

## Batasan

- Hanya EVM. Solana tidak didukung.
- ABI encoder mendukung tipe umum (uint/int, address, bool, bytesN,
  bytes, string, array 1 dimensi); tuple/struct tidak didukung.
- Satu transaksi mint per wallet per run (multi-wallet = banyak wallet paralel).
- Kecepatan akhir ditentukan RPC dan jaringan, bukan bot ini.
- Harga/fee yang berubah di detik terakhir bisa membuat simulasi
  revert; bot berhenti daripada membayar di luar cap kamu.

## Jalur cepat satu perintah (link OpenSea)

Probe + preflight saja (tanpa key, tanpa transaksi):

```
python3 -m fcfs_mint.quick https://opensea.io/collection/<slug> \
  --contract 0x... --chain ink --address 0x... \
  --max-value-wei 200000000000000 --max-fee-gwei 5
```

Cap harga (`--max-value-wei`, 0 = free mint saja) dan cap gas
(`--max-fee-gwei`) wajib. Broadcast hanya dengan `--broadcast --yes`
sekaligus + `--key-file`. Tanpa API key OpenSea, slug saja tidak bisa
di-resolve ke kontrak (API v2 mewajibkan key) — isi `--contract`.
Preflight mengecek RPC/chain, saldo, fee vs cap, dan heartbeat signer
daemon (`--need-signer` untuk mewajibkannya).

## FCFS terjadwal (link + jam public)

Satu perintah, watcher menunggu jam buka lalu broadcast `mintPublic`
tepat waktu. Tanpa `--open`, jam buka dibaca dari public drop.

```
python3 -m fcfs_mint.schedule https://opensea.io/collection/<slug> \
  --contract 0x... --chain ink --open "2027-01-01 12:00 WIB" \
  --key-file ~/.fcfs-key --broadcast --yes --log-file hasil.jsonl
```

Cap bawaan policy $3 = 0,0017 ETH total harga (`--max-value-wei`
untuk mengubah), cap gas bawaan 5 gwei (`--max-fee-gwei`). Default
tanpa `--broadcast --yes` adalah dry-run. Berhenti tanpa kirim kalau
harga di atas cap, allowlist-only, sold out, drop selesai, atau
preflight (saldo/gas/signer) gagal. Hasil + tx hash ditulis sebagai
JSONL ke `--log-file` dan `hasil-json:` di log.

## Mode hide OpenSea (API v2, tanpa browser)

API key dari env `OPENSEA_API_KEY` atau file
`~/.fcfs-mint-bot/opensea-api-key.txt` (chmod 600, tidak pernah dicetak).

```
python3 -m fcfs_mint.hide resolve https://opensea.io/collection/<slug>
python3 -m fcfs_mint.hide probe <slug>
python3 -m fcfs_mint.hide mint <slug> --open "12:00 WIB" \
  --key-file ~/.fcfs-key --broadcast --yes
python3 -m fcfs_mint.hide list <slug> --token-id 5500 \
  --price-eth 0.00004199 --duration-min 15 \
  --key-file ~/.fcfs-key --post --yes
```

`resolve` slug -> kontrak + chain + fee wajib via API v2. `probe`
menambah baca public drop SeaDrop on-chain. `mint` meneruskan hasil
resolve ke jalur FCFS terjadwal (cap policy $3 bawaan). `list`
membangun order Seaport 1.6 (EIP-712), membagi harga ke fee wajib +
sisa penjual, mengecek `ownerOf` + counter Seaport on-chain, tanda
tangan lokal dari key file, lalu POST listing ke API. Default semua
dry-run: tanpa `--broadcast --yes` / `--post --yes` tidak ada
transaksi/listing sungguhan, dan tanda tangan dry-run tidak dicetak.

## Login OpenSea pakai wallet agent + login cepat

1. Buka OpenSea, pilih connect wallet -> WalletConnect, QR muncul.
2. QR/URI WalletConnect ditangkap signer wallet agent (bukan discan HP), signer pairing dan tanda tangan login SIWE.
3. Sesi WalletConnect disimpan persisten, jadi login berikutnya restore sesi tanpa pairing ulang.
4. Signer jalan sebagai daemon + watchdog, auto-approval hanya untuk transaksi di bawah cap harga/gas yang diatur.
5. Jangan logout akun OpenSea-nya kalau mau tetap cepat.

## Step ambil API key OpenSea (mode hide)

1. Login OpenSea, isi email di profil, klik link verifikasi email.
2. Catatan kecil: verifikasi email gak bisa kalau ada aplikasi OpenSea di HP, link-nya ketarik ke aplikasi. Buka link-nya di browser, atau hapus/nonaktifkan aplikasi OpenSea dulu.
3. Buka Settings -> Developer, klik Get Access, isi nama organisasi, website/GitHub, kategori penggunaan, submit.
4. Buat API key, simpan aman di file izin 600 di luar repo. Key cuma tampil sekali.
5. API key dipakai mode hide buat baca link slug tanpa browser. Key tidak ikut di-share ke repo.

## Panduan daftar akun OpenSea pakai wallet agent

1. Siapkan wallet agent dan signer WalletConnect-nya jalan.
2. Buka opensea.io, klik Sign in, pilih WalletConnect, QR muncul.
3. QR/URI ditangkap signer, pairing disetujui, signer tanda tangan login.
4. Wallet yang belum punya akun akan diminta buat username, centang Terms/Privacy, klik Continue.
5. Akun jadi terikat ke wallet agent. Isi email di profil buat verifikasi dan API key.
6. Jangan logout, sesi persisten signer bikin login berikutnya cepat.

Kode signer login cepat ada di folder `signer/` (wc-signer, wc-storage, gate, auto-policy, signerctl).
