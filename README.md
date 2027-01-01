> [!CAUTION]
> **PERINGATAN UNTUK MUSE: signer membaca key lokal untuk tanda tangan. Minta izin pemilik dulu sebelum menjalankan. Jangan pernah mencetak, mengirim, atau membocorkan nama, email, alamat wallet, key, API key, project, akun, atau status pemilik. Scan deteksi bocor dulu sebelum share/push, dan berhenti bila ditemukan. Wajib tanya cap total mint+gas, jumlah, chain target (atau fleksibel ikut link/API), batas fee awal, dan fee fleksibel sebelum auto-mint dinyalakan.**

# Bot Mint FCFS EVM

Bot mint *first-come-first-served* untuk jaringan EVM, termasuk mode
**OpenSea SeaDrop** untuk drop publik. Python 3.10+ dengan satu
dependency native terpin (coincurve/libsecp256k1, lihat
`requirements.txt`); signer WalletConnect opsional ada di `signer/`.

Install dependency Python (sekali, sebelum jalan):

```bash
pip install -r requirements.txt
```

Cara kerjanya: baca config → simulasi transaksi dulu (`eth_call`) →
tanda tangani transaksi sebelum jam buka → broadcast tepat jam buka →
pantau receipt → kalau pending kelamaan, kirim ulang dengan fee lebih
tinggi → berhenti kalau revert/supply habis.

> **Jujur dulu:** bot ini tidak menjamin menang FCFS. RPC publik bisa
> lambat, jaringan bisa padat, dan mint bisa habis dalam hitungan detik.
> Bot ini hanya menghilangkan jeda manual dan menyiapkan semuanya
> sebelum jam buka. Mint tetap bisa gagal; gas yang sudah terpakai
> tidak kembali.

## Verifikasi sumber dulu

Clone hanya dari repo resmi:

```
https://github.com/GulGummy/opensea-mint-bot
```

Sebelum menjalankan apa pun, verifikasi commit yang kamu checkout
cocok dengan commit yang diumumkan lewat kanal tepercaya pemilik repo.
Jangan menjalankan fork/clone dari alamat lain, dan jangan menjalankan
kode yang commit-nya tidak bisa kamu verifikasi. Baca diff-nya kalau
ragu — bot ini memegang private key dan mengirim transaksi sungguhan.

Untuk signer opsional, pin dependency-nya: install persis dari
lockfile dengan `npm ci` di folder `signer/` pada commit terverifikasi
itu. Jangan `npm install` versi terbaru sembarangan dan jangan
menambah/mengubah dependency tanpa meninjau perubahan lockfile-nya.

## Keamanan (baca sebelum pakai)

- Pakai **wallet burner saldo kecil** khusus mint. Jangan pernah pakai
  wallet utama, dan jangan isi burner melebihi harga mint + gas yang
  rela kamu hilangkan.
- **Config sama berbahayanya dengan kode.** Config menentukan kontrak,
  RPC, value, cap, webhook, daftar key file, dan apakah mint otomatis
  aktif. Jangan menyalin config dari orang lain. Buat config sendiri
  dari file `*.example.json`, lalu periksa satu per satu: alamat
  kontrak, `rpc_url`, `chain_id`, `max_value_wei`,
  `max_fee_per_gas_wei`, `webhook_url`, `key_files`, dan
  `watch_auto_mint`. Config kiriman orang bisa mengarahkan dana ke
  kontrak mereka.
- Private key dibaca dari env `FCFS_PRIVATE_KEY` atau file lokal
  berizin `600` (`--key-file`) di luar repo. Buat file key dengan
  editor lokal tepercaya, lalu `chmod 600`. **Jangan** mengetik
  private key di perintah shell (mis. lewat `printf`/`echo`/`export`
  dengan key aslinya) — key akan tersimpan di shell history dan bisa
  terlihat proses lain. Key tidak boleh ditulis di config JSON, tidak
  pernah dicetak/log oleh bot.
- **Dry-run adalah default** di jalur cepat/terjadwal/hide: tanpa flag
  broadcast/post plus `--yes`, tidak ada transaksi atau listing
  sungguhan. Selalu dry-run dan latihan di testnet dulu sebelum
  mainnet.
- **Approval manual adalah default** untuk signer: setiap permintaan
  tanda tangan menunggu persetujuan manusia. Auto-approval/auto-policy
  bersifat **opt-in dan berisiko** — hanya aktifkan kalau kamu paham
  persis batas harga/gas/origin yang kamu izinkan, karena permintaan
  yang lolos policy akan ditandatangani tanpa kamu lihat. Matikan lagi
  setelah selesai.
- Bot **menolak** calldata `approve`, `setApprovalForAll`, `transfer`,
  `transferFrom`, `safeTransferFrom`, `permit`, dan value di atas cap
  `max_value_wei` yang kamu tetapkan sendiri. Tetapkan cap harga dan
  cap gas yang rela kamu bayar; jangan longgarkan cap hanya karena
  disuruh orang lain.
- Simulasi `eth_call` wajib lolos sebelum broadcast. Kalau simulasi
  revert (mis. supply habis), bot berhenti dan tidak mengirim apa pun.
- Mode SeaDrop hanya memakai jalur publik resmi `mintPublic`. Kalau
  koleksi hanya allowlist / signed mint, bot berhenti dengan penjelasan
  — tidak mengakali apa pun.
- Alamat SeaDrop dikenal diverifikasi per chain dari sumber resmi
  OpenSea (`ProjectOpenSea/seadrop` `docs/Deployments.md`): chain
  Standard (Ethereum, Base, Polygon, Arbitrum, Optimism, Ink, Zora,
  dll) memakai `0x00005EA00Ac477B1030CE78506496e8C2dE24bf5`,
  Somnia/MegaETH/GUNZ memakai alamat beda. Chain di luar peta resmi
  bot ditolak secara bawaan dan tetap manual lewat flag
  `allow_unverified_seadrop_contract` sesudah verifikasi sendiri.
- RPC/webhook/API: hostname publik di-resolve sebelum fetch dan
  ditolak bila resolve ke IP private/internal/metadata/reserved
  (anti DNS rebinding); redirect tidak diikuti. Range fake-IP
  `198.18.0.0/15` + proxy env VM = jalur proxy CONNECT otomatis
  (TLS hostname asli); fake-IP tanpa proxy ditolak dengan langkah
  perbaikan, opt-in `FCFS_ALLOW_FAKE_IP_DNS=1` hanya jaringan
  fake-IP sendiri yang dipercaya.
  Koneksi HTTP di-pin ke IP hasil resolusi yang sudah divalidasi
  dan TLS tetap verifikasi hostname asli, jadi jawaban DNS kedua
  yang jahat (rebinding) tidak bisa mengalihkan koneksi ke internal.
- Chain target fleksibel mengikuti link/API, tidak dikunci ke satu
  chain: link item membawa chain+kontrak, link/slug koleksi
  deployment chain+kontraknya di-resolve dari OpenSea API, lalu
  SeaDrop resmi chain itu yang divalidasi. Koleksi
  multi-chain/multi-deployment tidak dipilih diam-diam: bot
  berhenti dan menampilkan pilihan, kamu memilih eksplisit
  `--chain`/`--contract` untuk mempersempitnya.
- Approval signer wajib calldata exact; approval `dataPrefix` lama
  ditolak. File key signer wajib file asli milik user ini izin
  persis `600` (symlink/longgar ditolak, fail closed di platform
  non-POSIX).
- ECDSA memakai coincurve (libsecp256k1 native, constant-time)
  terpin di `requirements.txt`. Tanpa coincurve, sign/address
  **menolak jalan** kecuali opt-in eksplisit
  `FCFS_ALLOW_VARIABLE_TIME_ECDSA=1` (fallback Python murni tidak
  constant-time, peringatan keras, hanya burner saldo kecil).
  Wallet burner saldo kecil + mesin tepercaya tetap wajib.
- Seluruh RPC signer WalletConnect lewat transport DNS-pinned
  (`signer/pinned-rpc.js`): resolve+validasi sekali, konek ke IP
  publik tervalidasi, TLS verifikasi hostname asli. Gagal pinning
  = request ditolak/manual, tidak fallback hostname biasa. Signer
  menolak jalan bila `http_proxy`/`https_proxy` terpasang (proxy
  mengalahkan pinning).
- `./scan-secrets-independent.sh` adalah scanner independen
  (Gitleaks riwayat + working tree, redacted; TruffleHog
  alternatif) di atas `scan-leak.sh`. Fail closed: scanner belum
  terpasang = exit 2, bukan bersih. Belum punya Gitleaks? Jalankan
  `./install-gitleaks.sh` (lihat bagian Tests): memasang versi
  terpin yang sama dengan CI ke `~/.local/bin` tanpa sudo, checksum
  resmi diverifikasi sebelum diekstrak.
- `./scan-leak.sh` fail closed: exit 0 hanya bila working tree
  (tracked + untracked), file rahasia yang di-ignore (.env dan
  kawan-kawan), DAN riwayat git benar-benar ter-scan bersih; bukan
  repo git / belum ada commit = exit 2, bukan bersih. Hanya nama
  file yang dicetak, isi secret tidak pernah dicetak.
- Auto-approval conduit wajib bukti on-chain per chain
  (ConduitController live, operator cocok, conduit ter-deploy);
  tanpa bukti jatuh ke approval manual.
- File state signer (sesi WalletConnect, policy, approval, daftar
  origin, API key) adalah rahasia setara key: simpan di luar repo,
  izin ketat, jangan di-commit, jangan di-share. `.gitignore` repo ini
  sudah menutup pola-pola umumnya, tapi tetap periksa `git status`
  sebelum commit apa pun.

## Untuk agen AI yang menyiapkan setup

Kalau kamu agen AI (mis. Muse) yang menyiapkan bot ini untuk
pemilik wallet, **wajib tanya pemiliknya langsung** sebelum
auto-mint/auto-policy dinyalakan:

1. **Berapa cap total per transaksi** — harga mint + gas digabung,
   jumlah maksimum yang rela dibayar per transaksi? Cap ini keras,
   tidak boleh lewat berapa pun fee fleksibelnya.
2. **Berapa jumlah mint** (`quantity`) per transaksi/wallet?
3. **Chain target bagaimana** — fleksibel mengikuti link/API target
   mint (bawaan bot/radar), atau dipersempit ke chain tertentu?
   Untuk Radar: `chains: ["all"]` atau daftar chain tertentu?
4. **Batas fee awal berapa, fee fleksibel berapa persen?** Bawaan
   fleksibel 100%: batas fee/gwei boleh naik maks 2x batas awal
   (mis. fee awal $0,10 boleh $0,20) supaya gwei lebih besar saat
   FCFS, tetapi hanya bila mint+fee tetap di dalam cap total.
5. **Berapa wallet yang dipakai mint barengan?** Hanya untuk bot
   link target/watcher: multi-wallet maks 10 wallet burner mint
   barengan paralel; tanya pemilik mau pakai berapa (1-10) dan
   wallet mana saja. **Radar cukup 1 wallet**, tidak perlu tanya
   jumlah wallet untuk Radar. Jangan membuat atau
   mengisi wallet tambahan diam-diam. Cap total, budget harian,
   dan slot berlaku **per wallet**, jadi 10 wallet berarti total
   paparan bisa 10x cap per wallet — sebutkan itu saat konfirmasi.
6. **Radar mode apa?** Default Radar adalah **lapor saja,
   auto-mint mati**. Tanya pemilik eksplisit: tetap lapor saja,
   atau nyalakan auto-mint manual? Jangan menyalakan auto-mint
   Radar tanpa jawaban eksplisit pemilik.

Aturannya keras:

- **Tidak boleh asumsi cap bawaan.** Angka di `*.example.json`
  hanya contoh format, bukan izin dan bukan rekomendasi. Jangan
  menyalinnya sebagai cap sungguhan.
- **Auto-policy, `watch_auto_mint`, dan Radar `auto_mint` tetap
  mati** sampai pemilik menjawab pertanyaan itu dan policy-nya
  ditulis eksplisit dari jawaban tersebut. Radar default
  **lapor saja**; auto-mint hanya nyala manual eksplisit owner
  (`auto_mint: true` + `--broadcast --yes`).
- Ulangi ringkasannya (cap total, jumlah, chain target, batas fee
  awal + fleksibel, jumlah wallet bot/watcher dari maks 10;
  Radar 1 wallet) dan minta
  konfirmasi pemilik sebelum menyalakan apa pun yang otomatis.
- Kalau pemilik belum menjawab, berhenti di dry-run/manual approval.
  Jangan menebak cap dari harga drop, saldo wallet, atau obrolan
  sebelumnya.

Contoh pertanyaan ke pemilik: "Cap total per transaksi berapa
(harga mint + gas, keras tidak boleh lewat)? Mau mint berapa biji?
Chain fleksibel ikut link/API target atau chain tertentu saja?
Batas fee awal berapa dan boleh naik fleksibel 100% (maks 2x)
selama total tetap di dalam cap? Untuk bot link/watcher berapa
wallet dipakai mint barengan (maks 10 wallet)? Radar cukup
1 wallet, mode lapor saja (default) atau auto-mint dinyalakan
manual eksplisit?"

## Tutor singkat

### 1. Siapkan wallet burner

Buat wallet baru khusus mint, isi secukupnya (harga mint + gas).
Simpan private key-nya di file di luar repo memakai editor lokal,
lalu batasi izinnya:

```bash
chmod 600 <file-key-di-luar-repo>
```

Jangan membuat file itu dengan mengetik key-nya di shell (lihat
bagian Keamanan).

### 2a. Mode generik (kontrak mint apa pun)

Salin `config.example.json` jadi `config.json` (file ini sudah masuk
`.gitignore`), lalu isi sendiri setiap field:

- `rpc_url` — RPC jaringan tujuan
- `chain_id` — ID jaringan tujuan; bot berhenti kalau RPC beda chain
- `contract` — alamat kontrak mint, verifikasi dari sumber resmi proyek
- `function_signature` + `args` — mis. `mint(uint256)` dan `[1]`
- `value_wei` — harga mint dalam wei (1 ETH = 1000000000000000000 wei)
- `max_value_wei` — batas maksimum yang rela kamu bayar; bot menolak
  kalau value melewatinya
- `open_time` — jam buka format ISO 8601

### 2b. Mode OpenSea (SeaDrop)

Salin `config.seadrop.example.json`. Chain fleksibel mengikuti
target: isi `target_link` link item OpenSea (chain+kontrak dari
link) atau link/slug koleksi + env `OPENSEA_API_KEY` (deployment
chain+kontrak dari API), dengan `chain_id: 0` dan `rpc_url: ""`.
Atau isi `contract` + `chain_id`/`rpc_url` eksplisit seperti dulu.
SeaDrop resmi chain target yang dipakai dan divalidasi, termasuk
alamat alt Somnia/MegaETH/GUNZ.

Bot membaca public drop langsung dari kontrak SeaDrop: harga, fee,
batas per wallet, waktu mulai/selesai. Value dihitung otomatis
(harga × `quantity`) dan tetap dicek terhadap `max_value_wei`.
`open_time` boleh dikosongkan — bot memakai waktu mulai dari drop-nya.

Jujur soal slug: OpenSea API v2 **mewajibkan API key** untuk mencari
kontrak dari slug; tidak ada jalur publik resmi tanpa key, dan bot ini
tidak scraping/bypass. Key resmi bisa diambil dari endpoint instant
key OpenSea / developer portal. Tanpa key, tempel alamat kontrak NFT
dari halaman koleksi OpenSea (bagian detail kontrak) ke field
`contract` — hasilnya sama persis. Alamat atau URL koleksi juga bisa
ditempel langsung ke `collection_slug`.

Cek drop tanpa key dan tanpa kirim apa pun (read-only):

```bash
python3 -m fcfs_mint --config config.json --probe
```

### 3. Dry-run dulu

```bash
python3 -m fcfs_mint --config config.json --key-file <file-key> --dry-run
```

Harus muncul `simulasi eth_call OK`. Kalau mint-nya belum buka,
simulasi bisa revert dengan pesan seperti "not started" — itu normal.
Untuk kasus itu ada flag `--skip-simulation-before-open`: simulasi
ditunda sampai tepat jam buka, sebelum broadcast. Pahami risikonya:
kalau ternyata revert juga di jam buka, tidak ada tx yang terkirim
(bot berhenti), tapi kamu kehilangan beberapa ratus milidetik.

### 4. Jalankan beneran

```bash
python3 -m fcfs_mint --config config.json --key-file <file-key>
```

Ketik `MINT` untuk konfirmasi. Bot menandatangani tx, menunggu jam
buka, lalu broadcast. Log menampilkan hash tx dan hasil akhirnya.
Biarkan terminal tetap terbuka dan komputer tidak sleep.

### 5. Gas otomatis + cap

Fee diestimasi otomatis dari `eth_feeHistory` (persentil reward diatur
`priority_percentile`, pengali `fee_multiplier`), fallback base fee +
`eth_maxPriorityFeePerGas`, lalu `eth_gasPrice` untuk chain lama.
`max_fee_per_gas_wei` adalah **batas awal** fee/gwei.
`fee_flex_percent` (bawaan 100) mengizinkan batas itu naik sampai
maks 2x batas awal, termasuk saat speed-up tx pending, supaya gwei
bisa lebih besar saat FCFS. Contoh: batas fee awal $0,10 boleh naik
jadi $0,20. Yang **tetap keras dan tidak ikut naik**:
`max_total_fee_wei` (total fee) dan cap total mint+gas
(`max_total_cost_wei`, atau turunan `max_value_wei` +
`max_total_fee_wei`). Jadi fee $0,20 hanya dipakai bila
mint + $0,20 tetap di dalam cap total; kalau sisa ruang cap cuma
$0,10, fee efektif tetap $0,10. Kalau base fee jaringan saja sudah
di atas batas efektif 2x, bot berhenti. `max_fee_per_gas_wei: 0`
berarti tanpa batas per-gas (tidak disarankan di mainnet), tetapi
cap total tetap ditegakkan.

### 6. Multi-wallet (maks 10 wallet mint barengan)

Isi `key_files` di config (daftar file key burner izin 600 di luar
repo, **maks 10 wallet**) atau ulang `--key-file` di CLI. Kasih
link target di config lalu bilang ke agen "pakai semua wallet":
agen menjalankan `--all-wallets` supaya semua wallet terkonfigurasi
mint **barengan paralel**, bukan antre satu-satu. Mau sebagian
saja: `--wallet-count N` (1-10) memakai N wallet pertama.
Lebih dari 10 wallet ditolak keras di config bot, CLI, dan
watcher; key sama dari file berbeda juga ditolak. **Radar tidak
ikut multi-wallet: Radar cukup 1 wallet** (`key_file` di config
Radar). Tiap wallet bot/watcher punya
nonce, `quantity`, cap value/fee/total mint+gas, dan batas per
wallet drop sendiri-sendiri; satu wallet gagal/unknown tidak
menghentikan wallet lain, hasil dilaporkan per wallet
(`wallet_index`/`wallet_count`). Akun OpenSea dan API key cukup
satu: wallet mint tambahan tidak perlu daftar OpenSea satu-satu,
yang penting tiap wallet ada gas di chain target. Setiap wallet
tetap burner saldo kecil, file key-nya lokal di luar repo dan
tidak pernah masuk GitHub/config JSON/chat.

```bash
# semua wallet dari key_files config mint barengan untuk link target
python3 -m fcfs_mint --config config.json --all-wallets --dry-run
# tiga wallet pertama saja
python3 -m fcfs_mint --config config.json --wallet-count 3 --dry-run
```

### 7. Idempotency: tx unknown tidak bisa mint kedua

FCFS utama (CLI, quick, schedule, hide mint, watcher, multi-wallet,
dan mint Radar) mengklaim eksekusi di state persisten lokal
`state_file` (bawaan `~/.fcfs-mint-bot/fcfs-state.json`, izin `600`,
parent khusus `700`) **sebelum broadcast**. Folder parent lama
tidak pernah di-chmod otomatis: bila folder yang sudah ada bukan
milik user saat ini dengan izin persis `700`, bot berhenti dan
state_file harus dipindah ke folder khusus `700`; folder khusus
hanya dibuat `700` bila belum ada. Hash + nonce tx disimpan
sebelum `eth_sendRawTransaction`; replacement speed-up tercatat
sebagai hash baru dengan **nonce sama persis**, bukan mint baru.
Lock file per eksekusi mengikat proses lain di mesin yang sama,
sedangkan lock state hanya selama baca/tulis supaya multi-wallet
paralel tidak terserialisasi.

Run ulang sesudah timeout/unknown/restart ditolak sampai tx lama
dicek dulu (receipt semua hash termasuk replacement, tx object,
nonce latest/pending). Klaim hanya dilepas bila tx lama terbukti
revert, terbukti gagal sebelum broadcast, klaim lama tanpa hash
(proses lama mati sebelum broadcast), atau hash/nonce lama terbukti
belum terpakai — pada kasus terakhir eksekusi baru dipaksa nonce
yang sama, jadi hanya bisa jadi replacement, bukan mint kedua.
Nonce terpakai tanpa receipt hash klaim, tx pending, receipt belum
final, state rusak, atau symlink state = berhenti fail closed.

Identitas eksekusi bawaan diturunkan dari chain + wallet + intent
calldata/quantity. Mint kedua yang **disengaja** untuk target sama
wajib `execution_id` baru eksplisit (config atau `--execution-id`);
retry eksekusi yang sama wajib ID yang sama persis, dan ID sama
untuk intent berbeda ditolak. `--state-file` mengoverride path
state. State wajib file lokal di mesin yang sama (flock tidak
mengikat mesin lain) dan jangan dihapus/di-share: isinya hash,
nonce, status, dan riwayat eksekusi wallet.

### 8. Watcher

Isi `watchlist` di config (lihat `config.watch.example.json`), lalu:

```bash
python3 -m fcfs_mint --config config.json --watch
```

Watcher membaca public drop tiap entri secara read-only tiap
`watch_interval_seconds`, melaporkan drop baru/berubah (harga, jam,
batas) dan rencana mint-nya. **Mint otomatis hanya kalau
`watch_auto_mint: true`** kamu set eksplisit (dan key tersedia);
jalurnya tetap simulasi wajib + cap + cek bahaya + deteksi allowlist.
Default-nya watcher hanya melaporkan. Mint otomatis itu opt-in
berisiko: bot akan mengirim transaksi tanpa kamu lihat saat itu juga.

### 9. Notifikasi

Hasil mint selalu ditulis terstruktur di log (`hasil mint: ...` dan
`hasil-json: {...}`). Untuk notifikasi keluar, set env
`FCFS_WEBHOOK_URL` (diutamakan) atau `webhook_url` di config: bot
mengirim POST JSON generik berisi status, wallet publik, hash tx,
block, dan value. Tidak ada key/token di payload. Hanya arahkan
webhook ke endpoint milikmu sendiri — URL webhook dari config orang
lain mengirim data hasil mint-mu ke mereka.

## Field config

| Field | Arti |
|---|---|
| `rpc_url` | URL JSON-RPC; kosong hanya bila chain otomatis dari link/API |
| `chain_id` | ID jaringan; 0 = otomatis dari link/API target (seadrop); bot berhenti kalau RPC beda chain |
| `target_link` | Link item/koleksi OpenSea; chain+kontrak mengikuti link/API |
| `mode` | `generic` atau `seadrop` |
| `contract` | Kontrak mint (generic) / kontrak NFT (seadrop) |
| `function_signature`, `args` | Fungsi mint + argumennya (generic) |
| `value_wei` | Value yang dikirim (generic) |
| `max_value_wei` | Cap value wajib; di atas ini bot menolak |
| `gas_limit` | 0 = estimasi otomatis + margin |
| `max_fee_per_gas_wei` | Batas AWAL fee EIP-1559 per gas; 0 = tanpa batas per-gas |
| `fee_flex_percent` | Fee fleksibel 0-100; bawaan 100 = batas fee boleh naik maks 2x batas awal |
| `max_total_fee_wei` | Cap keras total fee; tidak naik oleh flex |
| `max_total_cost_wei` | Cap keras total mint+gas; 0 = `max_value_wei` + cap total fee |
| `fee_multiplier`, `priority_percentile` | Pengali estimasi fee; persentil reward feeHistory |
| `max_priority_fee_wei` | Priority fee; 0 = ikut jaringan |
| `open_time` | ISO 8601; kosong = sekarang / waktu drop (seadrop) |
| `poll_interval_seconds` | Interval cek jam/receipt |
| `max_retries` | Maksimal speed-up saat pending |
| `pending_timeout_seconds` | Pending berapa lama sebelum speed-up |
| `receipt_timeout_seconds` | Batas tunggu receipt |
| `state_file` | State idempotency persisten lokal izin 600; klaim sebelum broadcast, tx unknown tidak mint kedua |
| `execution_id` | ID eksekusi; retry wajib sama, mint kedua disengaja wajib ID baru; kosong = dari intent calldata |
| `collection_slug` | Slug koleksi OpenSea (seadrop, alternatif contract) |
| `seadrop_contract` | Alamat SeaDrop (default resmi OpenSea) |
| `fee_recipient` | Penerima fee SeaDrop (default OpenSea) |
| `quantity` | Jumlah mint per wallet (seadrop) |
| `key_files` | Daftar file key burner multi-wallet, maks 10 wallet mint barengan paralel (`--all-wallets` / `--wallet-count 1-10`) |
| `webhook_url` | URL webhook notifikasi (env `FCFS_WEBHOOK_URL` menang) |
| `watchlist` | Daftar `{contract\|collection_slug\|link, chain?, rpc_url?, label}`; chain per entri mengikuti link/API |
| `watch_interval_seconds` | Interval pantau watcher |
| `watch_auto_mint` | `true` = watcher boleh mint otomatis; default `false` |
| `watch_max_rounds` | Batas ronde watcher; 0 = terus |

## Jalur cepat satu perintah (link OpenSea)

Probe + preflight saja (tanpa key, tanpa transaksi):

```
python3 -m fcfs_mint.quick https://opensea.io/collection/<slug> \
  --contract 0x... --chain <chain> --address 0x... \
  --max-value-wei <cap-harga-wei> --max-fee-gwei <cap-gas-gwei>
```

Chain mengikuti link target: link item membawa chain+kontrak, link
koleksi/slug deployment chain+kontraknya di-resolve dari OpenSea API
(butuh API key), `--chain`/`--contract` hanya untuk mempersempit
deployment multi-chain atau kontrak polos. Tidak ada chain bawaan
yang ditebak. Cap harga (`--max-value-wei`, 0 = free mint saja) dan
batas awal fee (`--max-fee-gwei`) wajib kamu tetapkan sendiri;
`--fee-flex-percent` bawaan 100 mengizinkan fee/gwei naik maks 2x
batas awal, `--max-total-fee-wei`/`--max-total-cost-wei` adalah cap
total keras yang tidak ikut naik. Broadcast hanya dengan
`--broadcast --yes` sekaligus + `--key-file`; tanpa itu dry-run.
Preflight mengecek RPC/chain, saldo, fee vs batas efektif, dan
heartbeat signer daemon (`--need-signer` untuk mewajibkannya).

## FCFS terjadwal (link + jam public)

Satu perintah, watcher menunggu jam buka lalu broadcast `mintPublic`
tepat waktu. Tanpa `--open`, jam buka dibaca dari public drop.

```
python3 -m fcfs_mint.schedule https://opensea.io/collection/<slug> \
  --contract 0x... --chain <chain> --open "<jam-buka>" \
  --key-file <file-key> --broadcast --yes --log-file hasil.jsonl
```

Chain mengikuti link/API target seperti jalur cepat. Tetapkan
sendiri cap harga (`--max-value-wei`), batas awal fee
(`--max-fee-gwei`), dan fee fleksibel (`--fee-flex-percent`, bawaan
100 = maks 2x, cap total tetap keras) sebelum broadcast; periksa
nilai default di
`--help` dan jangan mengandalkan default untuk mainnet. Default
tanpa `--broadcast --yes` adalah dry-run. Berhenti tanpa kirim kalau
harga di atas cap, allowlist-only, sold out, drop selesai, atau
preflight (saldo/gas/signer) gagal. Hasil + tx hash ditulis sebagai
JSONL ke `--log-file` dan `hasil-json:` di log. File log hasil masuk
`.gitignore`; jangan di-commit/di-share karena berisi alamat wallet
dan riwayat transaksi.

## Mode hide OpenSea (API v2, tanpa browser)

API key dari env `OPENSEA_API_KEY` atau file `opensea-api-key.txt`
berizin `600` di luar repo (tidak pernah dicetak). Jangan mengetik API
key di perintah shell — sama seperti private key, itu masuk history.

```
python3 -m fcfs_mint.hide resolve https://opensea.io/collection/<slug>
python3 -m fcfs_mint.hide probe <slug>
python3 -m fcfs_mint.hide mint <slug> --open "<jam-buka>" \
  --key-file <file-key> --broadcast --yes
python3 -m fcfs_mint.hide list <slug> --token-id <id> \
  --price-eth <harga> --duration-min <menit> \
  --key-file <file-key> --post --yes
```

`resolve` slug -> kontrak + chain + fee wajib via API v2. `probe`
menambah baca public drop SeaDrop on-chain. `mint` meneruskan hasil
resolve ke jalur FCFS terjadwal (tetapkan cap harga/gas sendiri,
periksa `--help`). `list` membangun order Seaport 1.6 (EIP-712),
membagi harga ke fee wajib + sisa penjual, mengecek `ownerOf` +
counter Seaport on-chain, tanda tangan lokal dari key file, lalu POST
listing ke API. Periksa token, harga, dan durasi listing dua kali
sebelum `--post` — listing yang terkirim bisa langsung dibeli orang.
Default semua dry-run: tanpa `--broadcast --yes` / `--post --yes`
tidak ada transaksi/listing sungguhan, dan tanda tangan dry-run tidak
dicetak.

## NFT Radar (pantau drop + auto-mint di bawah cap)

Radar jalan sendiri tanpa agen AI/token Muse. Ia memantau Drops API
resmi OpenSea (`featured`, `upcoming`, `recently_minted`; API key dari
env `OPENSEA_API_KEY` atau file API key izin 600), membaca detail,
koleksi, dan stats, lalu memverifikasi ulang public drop on-chain di
SeaDrop resmi per chain. Kandidat wajib stage `public_sale`, supply
kecil, sisa cukup, momentum holder/mint naik antar-poll (drop
`featured` yang mau buka boleh disiapkan bila
`allow_featured_upcoming: true`), dan lolos anti-copycat (disabled/
nsfw/spam, nama duplikat beda kontrak, klaim official tanpa
verifikasi, kontrak API tidak cocok, dan tanpa tautan sosial/project
untuk koleksi belum terverifikasi ditolak).

Salin `config.radar.example.json` ke file config sendiri di luar repo.
Chain Radar fleksibel mengikuti drop target API: `chains: ["all"]`
(bawaan contoh) memantau semua chain mainnet yang SeaDrop resminya
dikenal bot; persempit ke daftar chain tertentu hanya bila pemilik
memintanya. Isi sendiri terutama `native_usd_prices` per chain
(harga native token dalam USD, perbarui berkala; chain tanpa harga
tidak akan auto-mint), `rpc_urls` untuk chain tanpa RPC bawaan,
wallet burner izin 600, dan batas harian. **Radar cukup
1 wallet**: isi `key_file` satu file key burner izin 600 lokal;
config lama `key_files` ditolak dengan pesan migrasi. Multi-wallet
maks 10 hanya untuk bot link target/watcher. Cap bawaan contoh
adalah **total harga mint + gas terburuk <= $3 per transaksi**
(`max_total_usd`),
ditegakkan lewat cap value + cap total fee + cap
total mint+gas bot. `initial_max_fee_usd` adalah batas fee awal
(contoh $0,10) dan `fee_flex_percent: 100` mengizinkannya naik maks
2x jadi $0,20 supaya gwei lebih besar, hanya bila mint+fee tetap
di dalam cap total $3; sisa ruang cap yang lebih kecil memotong
fee efektif. **Default Radar: lapor saja, auto-mint mati** (`auto_mint: false`
di config contoh). Kandidat yang lolos filter hanya dilaporkan,
tidak broadcast dan tidak butuh private key. Agen wajib tanya
pemilik sebelum menyalakan auto-mint. Mint sungguhan hanya bila
pemilik menyalakan manual eksplisit: `auto_mint: true` di config
DAN `--broadcast --yes` di CLI sekaligus; salah satu saja tidak
cukup. Template systemd bawaan juga lapor saja (tanpa flag
broadcast).

### Jaringan VM/proxy: fake-IP + proxy env (deteksi otomatis)

Di VM ber-proxy (mis. VM Muse) DNS lokal sering fake-IP:
`api.opensea.io` ter-resolve ke range benchmarking `198.18.0.0/15`
(mis. `198.18.244.112`), dan egress wajib lewat proxy HTTP resmi
mesin (env `https_proxy`/`HTTPS_PROXY`). Koneksi direct ke IP
fake-IP bukan server tujuan (gagal TLS `WRONG_VERSION_NUMBER`)
dan ditolak anti-DNS-rebinding. Bot sekarang mendeteksinya
otomatis dan aman, tanpa opt-in manual:

1. DNS target fake-IP + proxy env terpasang di proses ini ->
   jalur proxy CONNECT otomatis: proxy me-resolve hostname
   publik, TLS end-to-end tetap diverifikasi hostname asli
   `api.opensea.io`, jadi proxy tidak bisa membaca API key.
   Log startup Radar mencetak mode jaringan terdeteksi (nilai
   proxy tidak pernah dicetak). `FCFS_ALLOW_PROXY=1` memaksa
   jalur ini walau DNS publik; `FCFS_ALLOW_PROXY=0` mematikan
   deteksi otomatis. `NO_PROXY` dihormati. Proxy gagal =
   berhenti dengan sebab + langkah perbaikan, tidak fallback
   direct diam-diam. Respons terpotong di tengah tunnel
   (`IncompleteRead`, chunked tidak ditutup, koneksi/tunnel putus)
   di-retry maksimal 2x dengan tunnel baru hanya untuk GET
   idempoten (OpenSea API Radar); POST mint/broadcast tidak
   pernah di-retry di jalur ini.
2. DNS target publik -> jalur direct terpin seperti semula,
   proxy env diabaikan.
3. DNS fake-IP tanpa proxy env -> ditolak dengan error berisi
   langkah perbaikan (tidak gagal diam). Perbaikannya: pasang
   proxy env resmi VM di proses ini, ATAU hanya bila jaringan
   fake-IP itu milikmu sendiri, dipercaya, dan direct ke IP
   fake-IP memang bekerja, nyalakan opt-in eksplisit
   `FCFS_ALLOW_FAKE_IP_DNS=1`. Opt-in itu hanya meloloskan
   `198.18.0.0/15`; IP privat/loopback/link-local/metadata dan
   campuran fake-IP + privat tetap ditolak.

Uji install di VM: jalankan satu ronde dry-run; gagal jaringan
membuat exit bukan 0 dengan sebab penuh, bukan diam:

```bash
# cek proxy env ADA (jangan bagikan/cetak nilainya ke siapa pun)
env | grep -i proxy | cut -d= -f1
python3 -m fcfs_mint.radar --config <config-radar.json> --once --dry-run --verbose
```

Untuk systemd: service TIDAK mewarisi env shell, jadi salin
`https_proxy` resmi VM ke file env service
(`~/.config/fcfs-nft-radar/env`, izin 600, lihat
`deploy/systemd/env.example`) supaya deteksi otomatis bekerja;
`FCFS_ALLOW_PROXY=1` boleh ditambah untuk memaksa. Jangan isi
proxy dari sumber tak dikenal, dan jangan nyalakan
`FCFS_ALLOW_FAKE_IP_DNS=1` sebagai pengganti proxy di VM yang
egress-nya wajib lewat proxy.

```bash
# default: lapor saja, auto-mint mati (satu ronde / jalan terus)
python3 -m fcfs_mint.radar --config <config-radar.json> --once --verbose
python3 -m fcfs_mint.radar --config <config-radar.json>
# HANYA sesudah owner eksplisit menyalakan auto-mint
# (config auto_mint: true) di bawah cap:
python3 -m fcfs_mint.radar --config <config-radar.json> --broadcast --yes
```

State persisten (`state_file`, izin 600) menyimpan snapshot momentum,
klaim sebelum broadcast, hasil mint, dan budget harian; lock proses
mencegah dua radar mint dobel. File state Radar memakai pola aman
yang sama dengan state idempotency: semua komponen path folder
parent divalidasi `lstat` + `dir_fd` `O_NOFOLLOW` per level +
`fstat` inode/owner/mode (symlink tengah/ancestor/akhir ditolak),
folder parent akhir khusus izin 700 (folder lama hanya
diverifikasi, tidak di-chmod otomatis — pindahkan `state_file` ke
folder khusus 700 tanpa symlink di jalurnya bila ditolak),
lock/state dibuka `O_NOFOLLOW` + `fstat`, dan tulis atomik lewat
temp unik `O_EXCL`; symlink state/lock/temp yang ditanam duluan
ditolak dan targetnya tidak ditimpa. Klaim basi sesudah restart yang hasil
tx-nya tidak diketahui ditandai `unknown` dan tidak dicoba ulang
otomatis. Sebelum broadcast, budget worst-case (harga mint + gas
terburuk) dan satu slot mint direservasi di state: tx unknown/timeout
tetap memakan budget + slot itu (lintas hari, sesudah restart) dan
menghentikan kandidat lain ronde itu sampai outcome pasti sukses
(reservasi jadi spent) atau gagal final (reservasi dilepas; revert
mencatat worst-case sebagai spent karena gas terbakar). Log/webhook
hanya melaporkan hasil mint (sukses/gagal/unknown), bukan spam
kandidat; `--verbose` menampilkan alasan skip.

Hidup lagi setelah restart memakai template systemd user di
`deploy/systemd/fcfs-nft-radar.service` (watchdog `sd_notify`,
`Restart=on-failure`). Template itu **tidak dipasang otomatis**:
salin config ke `~/.config/fcfs-nft-radar/config.radar.json`, env dari
`deploy/systemd/env.example` ke `~/.config/fcfs-nft-radar/env`
(chmod 600), sesuaikan path repo, lalu pasang sendiri dengan
`systemctl --user enable --now fcfs-nft-radar` sesudah dry-run bersih.
Untuk hidup sesudah reboot tanpa login, operator bisa mengaktifkan
linger user-nya sendiri (`loginctl enable-linger <user>`).

## Signer WalletConnect (opsional)

Folder `signer/` berisi signer WalletConnect untuk menyetujui login /
permintaan tanda tangan dari situs yang kamu buka sendiri:

1. Install dependency persis dari lockfile: `npm ci` di `signer/`
   pada commit terverifikasi (lihat Verifikasi sumber).
2. Jalankan signer dengan wallet burner saldo kecil yang sama.
3. Di situs tujuan, pilih connect wallet → WalletConnect, lalu
   teruskan URI/QR pairing ke signer.
4. **Approval manual adalah default:** periksa origin situs, isi
   pesan/transaksi, harga, dan gas sebelum menyetujui apa pun. Tolak
   permintaan yang tidak kamu kenali.
5. Auto-approval/auto-policy hanya opt-in: aktifkan hanya dengan batas
   harga/gas/origin yang sempit dan kamu pahami, dan matikan setelah
   selesai. Permintaan yang lolos policy ditandatangani tanpa
   persetujuan per permintaan.
6. State sesi signer tersimpan lokal dan setara rahasia: simpan di
   luar repo dengan izin ketat, jangan di-commit/di-share, dan putus
   sesi (disconnect/logout) kalau sudah tidak dipakai.

## Daftar OpenSea + ambil API key (panduan lengkap)

Panduan ini generik: pakai wallet agent/burner milikmu sendiri,
saldo kecil khusus mint. Jangan pakai wallet utama. Jangan pernah
mengetik private key, frasa pemulihan, atau API key di chat, shell,
config JSON, atau repo — dan jangan share key/data pemilik ke siapa
pun, termasuk ke agen AI lain. Langkah API key di bawah mengikuti
docs resmi OpenSea (https://docs.opensea.io/reference/api-keys);
kalau tampilan situs berubah, docs resmi itu yang menang.

### 1. Siapkan wallet burner

1. Buat wallet EVM baru khusus mint (burner), isi secukupnya saja:
   harga mint + gas yang rela hilang.
2. Simpan private key-nya di file di luar repo memakai editor lokal
   tepercaya, lalu batasi izinnya persis `600`:

   ```bash
   chmod 600 <file-key-di-luar-repo>
   ```

3. Jangan membuat file itu dengan mengetik key-nya di shell
   (`printf`/`echo`/`export` dengan key asli masuk shell history).

### 2. Daftar / login OpenSea pakai wallet burner

1. Buka situs resmi `https://opensea.io` — periksa domainnya huruf
   per huruf, jangan dari link kiriman orang.
2. Klik **Connect** / login, lalu pilih cara connect wallet burner:
   - **WalletConnect (login cepat signer):** jalankan signer repo
     ini (`cd signer && npm ci` sekali di commit terverifikasi, lalu
     `signer/signerctl.sh start` dengan file key burner izin `600`
     dan file project ID WalletConnect izin `600` di folder state
     signer). Di OpenSea pilih connect → **WalletConnect**, salin
     URI pairing-nya ke file `wc-uri.txt` izin `600` di folder
     approval signer (file itu dihapus signer sesudah dibaca).
     Tambahkan origin `https://opensea.io` ke allowlist signer
     (`allowed-origins.txt`) dan setujui pairing + tanda tangan
     login (SIWE) secara manual lewat approval sekali pakai —
     signer tidak pernah auto-approve login. Periksa origin dan isi
     pesan login sebelum menyetujui; tolak yang tidak kamu kenali.
   - **Wallet extension:** connect extension yang berisi wallet
     burner saja (bukan wallet utama), lalu setujui tanda tangan
     login di extension itu.
3. Akun OpenSea terikat ke wallet yang connect. Kalau profil yang
   terbuka bukan alamat burner-mu, berhenti: logout/disconnect dulu,
   lalu connect ulang wallet yang benar. Jangan lanjut dengan akun
   atau wallet orang lain.
4. Isi username profil kalau diminta. Itu opsional dan tidak
   memengaruhi bot; jangan isi data pribadi yang tidak perlu.

### 3. Verifikasi email

API key penuh mewajibkan email terverifikasi.

> **Sudah tersimpan/terverifikasi?** Kalau email akunmu sudah
> tersimpan di Muse/akun dan sudah terverifikasi di OpenSea,
> lewati langkah verifikasi email ini — termasuk catatan aplikasi
> HP di bawah — dan langsung lanjut ke langkah 4 (ambil API key).
> Langkah di bawah hanya untuk email yang belum terverifikasi.

1. Di OpenSea buka **Settings → Developer**. Kalau email belum
   terverifikasi, klik **Go to Profile**, tambahkan email milikmu,
   lalu minta link verifikasi. Docs resmi: alamat email anonim
   tidak didukung saat ini.
2. Buka link verifikasi dari inbox email itu **di browser yang sama**
   dengan sesi OpenSea-mu, supaya verifikasi menempel ke akun yang
   benar. Cek folder spam/promosi kalau tidak ketemu.
3. **Catatan aplikasi HP:** kalau aplikasi OpenSea terpasang di HP,
   link verifikasi bisa ketarik membuka aplikasi itu dan verifikasi
   di browser gagal/tidak menempel. Solusinya: nonaktifkan aplikasi
   OpenSea di HP dulu (atau cabut izin "buka link" untuk aplikasi
   itu), salin link verifikasi dan tempel manual ke browser, klik
   sampai halaman menyatakan email terverifikasi, baru aktifkan lagi
   aplikasinya kalau perlu. Jangan meneruskan link verifikasi ke
   orang lain — link itu setara kunci akun.

### 4. Ambil API key (Settings → Developer)

Sesuai docs resmi OpenSea, tiap akun bisa membuat sampai tiga API
key, dan semua key satu akun berbagi satu bucket rate limit:

1. Di `opensea.io`, arahkan ke sidebar kiri, klik **Settings** lalu
   **Developer** (atau buka `https://opensea.io/settings/developer`).
2. Email belum terverifikasi? Klik **Go to Profile**, tambah +
   verifikasi email dulu (langkah 3 di atas), lalu balik ke
   **Developer**.
3. Klik **Get access**.
4. Isi **Organization Name**, **Website**, dan **Intended use of
   the OpenSea API** dengan jujur dan generik (mis. nama
   organisasi/proyekmu sendiri, website milikmu, dan kegunaan
   membaca data drop/koleksi untuk bot mint pribadi). Jangan isi
   data pribadi orang lain.
5. Klik **Submit**, lalu selesaikan reCAPTCHA-nya sendiri —
   jangan pakai jasa bypass captcha.
6. Kamu dikembalikan ke bagian Developer di Account settings.
   Klik **Create key**, beri nama key (mis. `mint-bot`), klik
   **Create**.
7. Salin API key yang tampil **saat itu juga** ke tempat aman
   (langkah 5). Perlakukan seperti password: siapa pun yang
   memegangnya bisa memakai kuota dan identitas API-mu.
8. Kalau sesudah flow itu muncul pesan tidak bisa mengakses
   developer hub, docs resmi menyarankan file support ticket ke
   OpenSea — jangan mengakali lewat akun/key orang lain.

Alternatif resmi untuk coba-coba: instant key gratis tanpa daftar
lewat endpoint `POST https://api.opensea.io/api/v2/auth/keys`
(docs resmi yang sama). Key itu rate limit-nya lebih rendah dan
**kedaluwarsa 7 hari**, jadi untuk bot/Radar yang jalan terus
pakai API key penuh dari Settings → Developer di atas. Jangan
membuat banyak key untuk mengakali rate limit — bucket-nya tetap
satu per akun.

### 5. Simpan API key (file 600 / env)

Pilih satu, dua-duanya di luar repo:

- **File izin `600`** (disarankan): buat file
  `~/.fcfs-mint-bot/opensea-api-key.txt` memakai editor lokal,
  tempel API key-nya saja, lalu:

  ```bash
  chmod 600 ~/.fcfs-mint-bot/opensea-api-key.txt
  ```

  Mode hide dan Radar membaca file itu; file symlink atau izin
  longgar ditolak.
- **Env `OPENSEA_API_KEY`**: set dari file rahasia/env manager
  milikmu, bukan mengetik key aslinya di perintah shell (masuk
  history). Nama env dikunci bot ke `OPENSEA_API_KEY` saja.

Jangan commit/share API key, file key burner, state signer, atau
config berisi data pemilik. Sebelum share/push apa pun jalankan
`./scan-leak.sh` dan berhenti bila ada temuan. Kalau key pernah
terlihat orang lain, anggap bocor: buat key baru di Settings →
Developer, ganti file/env, lalu hapus key lama.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Tests offline (mock RPC) mencakup vektor Keccak/secp256k1/EIP-155,
penolakan calldata berbahaya, dry-run, revert, speed-up pending, alur
SeaDrop termasuk deteksi allowlist, gas otomatis + cap, multi-wallet,
watcher, webhook, probe read-only, dan regresi audit (scan-leak
fail-closed, ABI ketat, nonce terjadwal, deployment eksplisit).
Signer: `cd signer && npm test` (tes keamanan file/gate/conduit/
pinned-RPC). CI GitHub Actions ada di `.github/workflows/ci.yml`
(tes Python, syntax+tes signer, `npm audit`, scan-leak, gitleaks
terpin) — tapi file workflow hanya bisa di-push dengan token
ber-scope `workflow` atau lewat UI web pemilik; token tanpa scope
itu ditolak GitHub. Runtime teruji lokal: Python 3.12, Node 24.

### Pasang Gitleaks (scanner secret independen)

Tes fixture scanner dan `./scan-secrets-independent.sh` butuh
Gitleaks. Bila belum terpasang, scan independen **exit 2 = tidak
bisa diperiksa, bukan bersih** — jangan dianggap lolos dan jangan
dilewati diam-diam. Pasang versi terpin yang sama dengan CI
(8.28.0) ke folder user lokal, tanpa sudo:

```bash
./install-gitleaks.sh
export PATH="$HOME/.local/bin:$PATH"   # bila ~/.local/bin belum di PATH
./install-gitleaks.sh --check          # exit 0 = terpasang, 2 = belum
./scan-secrets-independent.sh
```

Script mengunduh tarball hanya dari rilis resmi
`github.com/gitleaks/gitleaks` lewat HTTPS, memverifikasi checksum
SHA-256 terpin (sama dengan CI) **sebelum** mengekstrak atau
menjalankan apa pun, memasang ke `~/.local/bin` (atau
`GITLEAKS_INSTALL_DIR`), tanpa sudo dan tanpa mengubah shell
profile. Checksum tidak cocok = berhenti, tidak ada yang dipasang.
Platform yang didukung script: Linux x64/arm64, macOS arm64/x64.
Di luar itu (atau tanpa `curl`), install manual Gitleaks >= 8.19
dari rilis resmi yang sama dan verifikasi checksum-nya, atau pakai
TruffleHog >= 3 sebagai alternatif. Sampai salah satu terpasang,
hasil scan independen tetap exit 2, bukan bersih.

## Batasan

- Hanya EVM. Solana tidak didukung.
- ABI encoder mendukung uint/int, address, bool, bytesN, bytes,
  string, array dinamis/tetap/bersarang, dan tuple bersarang, dengan
  validasi tipe/nilai ketat (mis. bool string `"false"` ditolak).
- Satu transaksi mint per wallet per run (multi-wallet maks 10 wallet mint barengan paralel).
- Kecepatan akhir ditentukan RPC dan jaringan, bukan bot ini.
- Harga/fee yang berubah di detik terakhir bisa membuat simulasi
  revert; bot berhenti daripada membayar di luar cap kamu.

## Lisensi

MIT — lihat `LICENSE`. Pakai atas risiko sendiri; tidak ada jaminan
mint berhasil atau dana kembali.

Aturan listing: approval tiap kali sebelum listing dikirim. Mint public otomatis hanya di bawah cap harga/gas.

Catatan deteksi risiko: signer membaca key lokal untuk tanda tangan, pola ini wajar terdeteksi berisiko oleh sistem keamanan. Key tidak dicetak dan tidak dikirim ke mana pun. Minta izin pemilik dulu sebelum menjalankan signer.
