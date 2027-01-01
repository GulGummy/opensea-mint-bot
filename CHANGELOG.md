# Changelog

## 1.7.9 — 2027-01-01

- Symlink komponen tengah/ancestor path state ditutup
  (`secure_state` bersama Radar + idempotency): semua komponen
  folder parent divalidasi satu per satu dari root memakai
  `lstat` relatif `dir_fd` level sebelumnya, dibuka
  `O_DIRECTORY|O_NOFOLLOW` per level, lalu `fstat` inode sama
  dengan `lstat` + owner + mode. Symlink tengah/ancestor/akhir
  dan komponen `..` ditolak fail closed sebelum file state/
  lock/temp disentuh; folder khusus yang belum ada hanya dibuat
  700 lewat `mkdir(dir_fd=...)`, ancestor lama tidak di-chmod.
  Tes symlink tengah (parent akhir 700 di target), ancestor
  dengan parent belum ada (tidak dibuat di target), idempotency
  pola sama, dan komponen `..`.

## 1.7.8 — 2027-01-01

- RadarState tahan serangan symlink, pola file sama dengan state
  idempotency (`secure_state` bersama): parent khusus 700
  diverifikasi tanpa chmod folder lama (folder baru hanya dibuat
  700 bila belum ada), lock/state dibuka `O_NOFOLLOW` + `fstat`
  lewat descriptor parent, baca state hanya dari fd
  terverifikasi, tulis temp unik acak `O_CREAT|O_EXCL|O_NOFOLLOW`
  izin 600 + fsync + `os.replace` lewat `dir_fd` + fsync folder.
  Symlink state/lock/temp/parent yang ditanam duluan ditolak fail
  closed dan targetnya tidak pernah ditimpa; temp idempotency
  ikut pola unik O_EXCL yang sama. Tes serangan symlink
  state/lock/temp/parent + parent longgar tanpa chmod.

## 1.7.7 — 2027-01-01

- Folder parent state idempotency tidak lagi di-chmod diam-diam:
  folder lama hanya diverifikasi (direktori asli bukan symlink,
  milik user saat ini, izin persis 700) dan ditolak fail closed
  tanpa mengubah izinnya bila tidak aman. Folder khusus hanya
  dibuat persis 700 bila belum ada; folder induk lama di atasnya
  tidak diubah. Tes regresi folder existing 755/750/777, symlink,
  dan owner salah tidak berubah, folder baru 700.

## 1.7.6 — 2027-01-01

- Idempotency FCFS utama: eksekusi mint diklaim di state persisten
  lokal (`state_file`, bawaan `~/.fcfs-mint-bot/fcfs-state.json`,
  izin 600) sebelum broadcast di CLI/quick/schedule/hide mint/
  watcher/multi-wallet/Radar. Hash + nonce disimpan sebelum kirim;
  replacement speed-up tercatat hash baru nonce sama persis.
  Lock file per eksekusi mengikat proses lain di mesin yang sama
  tanpa menserialisasi multi-wallet paralel.
- Tx unknown/timeout/restart tidak bisa mint kedua: run ulang
  ditolak sampai tx lama dicek (receipt semua hash termasuk
  replacement, tx object, nonce latest/pending). Klaim hanya
  dilepas bila tx lama terbukti revert, gagal sebelum broadcast,
  klaim tanpa hash dari proses mati, atau nonce belum terpakai
  (eksekusi baru dipaksa nonce sama = replacement). Nonce terpakai
  tanpa receipt, tx pending, state rusak/symlink = fail closed.
- `execution_id` config/`--execution-id`: retry wajib ID sama,
  mint kedua disengaja wajib ID baru, ID sama intent beda ditolak.
  Tanpa ID, identitas dari chain+wallet+intent calldata/quantity.
  `--state-file` di semua jalur FCFS utama.
- Tes regresi timeout/restart, dua proses hanya satu broadcast,
  replacement nonce sama, revert dicek sebelum dilepas, klaim
  hash/nonce sebelum broadcast, state rusak/symlink fail closed.

## 1.7.5 — 2027-01-01

- Radar default **lapor saja, auto-mint mati**: config contoh
  `auto_mint: false`, kandidat lolos filter hanya dilaporkan
  (status `report-only`, tanpa private key/RPC mint/broadcast),
  template systemd bawaan tanpa `--broadcast --yes`. Auto-mint
  hanya nyala manual eksplisit owner: `auto_mint: true` di config
  DAN `--broadcast --yes` di CLI sekaligus. Panduan setup
  README ID/EN mewajibkan agen tanya owner mode Radar sebelum
  menyalakan auto-mint. Tes default report-only tidak broadcast.

## 1.7.4 — 2027-01-01

- Radar/jalur proxy VM CONNECT tahan respons terpotong:
  `IncompleteRead` (body lebih pendek dari Content-Length --
  sekarang dicek eksplisit karena `read(amt)` http.client bisa
  mengembalikan body parsial diam-diam -- chunked encoding tidak
  ditutup, connection close sebelum respons utuh, tunnel proxy
  putus saat CONNECT) di-retry maksimal 2x dengan tunnel baru
  HANYA untuk GET tanpa body yang idempoten (OpenSea API Radar).
  POST mint/broadcast/RPC/webhook tidak pernah di-retry di jalur
  ini; TLS gagal verifikasi, respons terlalu besar, dan proxy
  menolak CONNECT tetap fail closed tanpa retry. Body
  close-delimited tanpa Content-Length/chunked tetap respons utuh.
- Tes mock proxy berurutan: incomplete Content-Length, chunked
  terpotong lalu chunked utuh, close tanpa respons, tunnel putus
  saat CONNECT, gagal terus berhenti sesudah 3 percobaan, POST
  incomplete satu percobaan saja.

## 1.7.3 — 2027-01-01

- Panduan install Gitleaks untuk mesin yang belum punya scanner
  independen: `./install-gitleaks.sh` memasang Gitleaks terpin
  8.28.0 (versi sama dengan CI) dari rilis resmi GitHub ke
  `~/.local/bin` tanpa sudo, checksum SHA-256 resmi diverifikasi
  sebelum ekstrak (Linux x64/arm64, macOS arm64/x64);
  `--check` exit 0 terpasang / exit 2 belum. README ID/EN bagian
  Tests memuat langkahnya; fallback
  `./scan-secrets-independent.sh` tanpa scanner tetap exit 2
  (bukan bersih) dan sekarang menunjuk script install itu.
  Tes regresi script/panduan/fallback.

## 1.7.2 — 2027-01-01

- Radar disederhanakan kembali cukup 1 wallet: config Radar hanya
  `key_file` satu wallet (config lama `key_files` ditolak dengan
  pesan migrasi), konstruktor/jalur attempt Radar satu wallet
  tanpa pool multi-wallet. Multi-wallet maks 10 tetap hanya untuk
  bot link target/watcher.
- Init wallet Radar aman: `private_to_address`/`rpc_factory`/
  MintBot gagal jadi status `error` teredaksi dan ringkasan
  startup aman, tidak menjatuhkan Radar atau membocorkan key/token.
- Dokumentasi/contoh config Radar satu wallet; tes Radar satu
  wallet, penolakan `key_files`, init error aman, dan tes
  multi-wallet bot/watcher tetap.

## 1.7.1 — 2027-01-01

- Perbaikan audit GPT multi-wallet: init satu wallet yang gagal
  (`private_to_address`, `rpc_factory`, atau `MintBot`) tidak lagi
  menjatuhkan hasil multi-wallet di bot, watcher, dan NFT Radar.
  Semua init di dalam try per wallet; wallet itu status `error`,
  wallet lain tetap mint dan hasilnya tetap dilaporkan.
- Notify aman: error/label diredaksi dari private key, token,
  dan URL bertoken sebelum log/webhook/state Radar; kegagalan
  log/webhook best-effort dan tidak menjatuhkan hasil wallet.
- Tes regresi `rpc_factory` gagal satu wallet di bot/watcher/
  Radar (wallet lain sukses), redaksi key di hasil/log/webhook,
  dan log rusak tidak menghilangkan hasil.

## 1.7.0 — 2027-01-01

- Multi-wallet maks 10 wallet mint barengan paralel di bot,
  watcher, dan NFT Radar. Link target + "pakai semua wallet" =
  CLI `--all-wallets` memakai semua wallet `key_files`/`--key-file`
  terkonfigurasi; `--wallet-count N` (1-10) memakai N wallet
  pertama. Lebih dari 10 wallet ditolak keras di config, CLI,
  watcher, dan Radar; key sama dari file berbeda ditolak.
- Tiap wallet nonce, quantity, cap value/fee/total mint+gas, dan
  batas per wallet drop sendiri; hasil per wallet
  (`wallet_index`/`wallet_count`); satu wallet gagal/unknown tidak
  menghentikan wallet lain. Watcher retry hanya wallet yang belum
  berhasil; wallet sukses/unknown tidak dimint ulang.
- Radar `key_files` (maks 10 file key burner izin 600 lokal di
  luar repo) selain `key_file` lama satu wallet; dua-duanya diisi
  ditolak. Budget harian, slot, state anti-dobel, dan reservasi
  unknown per wallet; cap `max_total_usd` per transaksi per
  wallet. Akun OpenSea/API key tetap cukup satu.
- Dokumentasi setup ID+EN: agen wajib tanya pemilik berapa wallet
  dipakai (1-10) dan sebutkan paparan total per wallet; contoh
  config Radar multi-wallet. Tes mock paralel 10 wallet
  (barrier broadcast), penolakan 11 wallet/key sama, watcher dan
  Radar state per wallet + restart anti-dobel.

## 1.6.0 — 2027-01-01

- Chain fleksibel mengikuti target mint, tidak dikunci ke satu
  chain: registry chain terpusat (`fcfs_mint/chains.py`, termasuk
  alias `matic` -> `polygon`), link item membawa chain+kontrak,
  link/slug koleksi deployment chain+kontraknya di-resolve dari
  OpenSea API (multi-deployment tetap wajib pilihan eksplisit),
  config seadrop `target_link` + `chain_id: 0`/`rpc_url: ""`,
  watchlist per entri (`link`/`chain`/`rpc_url` sendiri), dan Radar
  `chains: ["all"]` memantau semua chain mainnet SeaDrop resmi
  dikenal. SeaDrop resmi chain target yang divalidasi, termasuk
  alamat alt Somnia/MegaETH/GUNZ; chain tanpa RPC bawaan wajib
  RPC operator, tidak ditebak.
- Fee fleksibel 100%: `max_fee_per_gas_wei`/`--max-fee-gwei` adalah
  batas AWAL fee/gwei, `fee_flex_percent` (bawaan 100) mengizinkan
  batas itu naik maks 2x (mis. fee awal $0,10 boleh $0,20) supaya
  gwei lebih besar saat FCFS/speed-up, di bot/quick/schedule/hide/
  watcher/Radar (`initial_max_fee_usd` + `fee_flex_percent`).
  Cap total fee (`max_total_fee_wei`) dan cap total mint+gas
  (`max_total_cost_wei` / Radar `max_total_usd`) tetap keras dan
  tidak ikut naik: fee fleksibel dipotong sisa ruang cap total.
- Dokumentasi setup ID+EN: agen wajib tanya owner cap total keras,
  jumlah, chain fleksibel ikut link/API atau chain tertentu, batas
  fee awal, dan fee fleksibel sebelum auto-mint dinyalakan.
- Tes regresi fee 2x/cap total keras/chain link/API/watcher/radar.
- Radar/bot di VM ber-proxy tidak gagal diam: DNS fake-IP
  (198.18.0.0/15) + proxy env VM terdeteksi otomatis aman ->
  jalur proxy CONNECT (TLS hostname asli, nilai proxy tidak
  dicetak), DNS publik tetap direct terpin,
  `FCFS_ALLOW_PROXY=1` memaksa, `=0` mematikan deteksi,
  fake-IP tanpa proxy ditolak dengan error berisi langkah
  perbaikan (proxy env systemd / opt-in
  `FCFS_ALLOW_FAKE_IP_DNS=1` hanya jaringan sendiri dipercaya).
  Radar `--once` yang gagal exit bukan 0 dengan sebab penuh;
  log startup mencetak mode jaringan terdeteksi. Panduan
  install VM + template systemd env diperbarui.

## 1.5.4 — 2027-01-01

- Radar dry-run di jaringan fake-IP + egress proxy: koneksi direct
  ke IP fake-IP `198.18.0.0/15` bukan server TLS tujuan
  (`WRONG_VERSION_NUMBER`). Jalur sah baru: opt-in eksplisit
  `FCFS_ALLOW_PROXY=1` membuka HTTPS lewat HTTP CONNECT ke proxy
  env resmi mesin (`https_proxy`/`HTTPS_PROXY`/`ALL_PROXY`,
  `NO_PROXY` dihormati); proxy me-resolve hostname publik, TLS
  end-to-end tetap SNI + verifikasi sertifikat hostname asli +
  ALPN http/1.1, API key hanya di dalam TLS. Tanpa opt-in proxy
  env diabaikan dan anti-rebinding direct tidak berubah
  (fake-IP tetap ditolak tanpa opt-in fake-IP tersendiri).
  Proxy tidak valid/ditolak/gagal = fail closed, tidak fallback
  direct; byte tak terduga sesudah CONNECT ditolak; target http
  polos tidak pernah lewat proxy. RpcClient melewati DNS lokal
  di mode proxy. Tes regresi CONNECT/NO_PROXY/fail-closed/RPC.
  Live read-only: `api.opensea.io` via proxy membalas HTTP 401
  tanpa API key (TLS tembus), direct fake-IP tetap
  WRONG_VERSION_NUMBER.

## 1.5.3 — 2027-01-01

- NFT Radar dry-run di jaringan fake-IP: jalur API Radar disamakan
  dengan mode hide. `api.opensea.io` yang resolve ke range
  benchmarking `198.18.0.0/15` tetap ditolak secara bawaan; hanya
  opt-in eksplisit `FCFS_ALLOW_FAKE_IP_DNS=1` untuk jaringan
  fake-IP sendiri yang dipercaya yang meloloskannya, dengan pesan
  error yang menyebut opt-in itu. IP privat/loopback/link-local/
  metadata dan campuran fake-IP + privat tetap ditolak, koneksi
  di-pin ke IP hasil resolusi, TLS tetap hostname asli.
- Dokumentasi setup fake-IP Radar di README ID+EN, template env
  systemd, dan komentar service. Tes regresi RadarApi fake-IP:
  ditolak bawaan + hint, opt-in lolos dengan TLS hostname asli,
  IP privat tetap ditolak walau opt-in.

## 1.5.2 — 2027-01-01

- Panduan daftar OpenSea lengkap di README ID+EN (generik, tanpa
  data pemilik): daftar/login pakai wallet agent/burner, login
  cepat signer WalletConnect dengan approval manual, verifikasi
  email termasuk catatan aplikasi OpenSea di HP menarik link
  verifikasi, ambil API key step lengkap Settings → Developer
  (Get access, Organization Name/Website/Intended use, Submit,
  reCAPTCHA, Create key) sesuai docs resmi OpenSea, alternatif
  instant key kedaluwarsa 7 hari, simpan key file izin 600 / env
  `OPENSEA_API_KEY`, jangan share key/data pemilik.
- Tes regresi panduan pendaftaran OpenSea ID+EN.

## 1.5.1 — 2027-01-01

- NFT Radar: budget harian tidak bisa lagi dilewati tx unknown.
  Sebelum broadcast, worst-case (harga mint + gas terburuk) dan
  satu slot mint direservasi persisten di state; tx unknown/timeout
  (termasuk speed-up gagal dan error RPC generik saat broadcast)
  menahan reservasi lintas hari dan sesudah restart, menghentikan
  kandidat lain ronde itu, dan tidak dicoba ulang. Sukses mengubah
  reservasi jadi spent + slot terpakai; gagal final melepasnya
  (revert on-chain mencatat worst-case sebagai spent karena gas
  terbakar). Record claimed/unknown lama tanpa reservasi dipasangi
  reservasi sebesar cap per transaksi saat recovery.
- Tes regresi unknown/timeout/retry/restart: reservasi budget dan
  slot, stop ronde, lintas hari, revert lalu retry sukses.

## 1.5.0 — 2027-01-01

- NFT Radar OpenSea (`python3 -m fcfs_mint.radar`): jalan sendiri
  tanpa agen AI, memantau Drops API resmi featured/upcoming/
  recently_minted, filter public_sale, supply kecil, momentum
  holder/mint naik, anti-copycat, SeaDrop resmi terverifikasi
  on-chain, auto-mint wallet burner hanya bila config
  `auto_mint: true` + CLI `--broadcast --yes`, total mint+gas
  terburuk di bawah cap USD config (contoh $3), budget harian,
  state persisten + lock anti dobel/restart, log/webhook hasil saja.
- Template systemd user + watchdog/restart di `deploy/systemd/`
  (tidak dipasang otomatis; operator memasang sendiri sesudah
  dry-run bersih).
- Tes offline mock API/RPC untuk momentum, copycat, cap total,
  dry-run, upcoming, state restart anti dobel, klaim basi, webhook.

## 1.4.7 — 2027-01-01

- Audit integrasi mock/testnet (RPC/DNS/chain, signer, mint,
  nonce, recovery), tanpa transaksi nyata:
  - Respons JSON-RPC divalidasi ketat: `jsonrpc` 2.0, `id` wajib
    cocok request, tepat satu dari `result`/`error` (`result: null`
    tetap valid untuk receipt pending). Signer `verifyRpcChainId`
    sama ketatnya.
  - Polling receipt tahan error RPC sesaat: retry polling sampai
    deadline, tx tidak dikirim ulang. Receipt tanpa `status`,
    hash tidak cocok, atau status tidak dikenal tidak lagi dibaca
    sebagai revert/sukses; polling lanjut lalu cek manual.
  - Replacement `underpriced` di speed-up: bump fee lagi terbatas
    dengan cap fee tetap keras. `nonce too low` saat speed-up
    berhenti cek manual, tidak mint ulang membabi buta. Hash
    broadcast wajib cocok hash lokal; `already known` memakai
    hash lokal.
  - Cache pin DNS yang IP-nya mati: buang cache, resolve+validasi
    ulang, coba sekali (Python + signer; signer mencoba semua IP
    tervalidasi dulu). Gagal TLS/sertifikat tetap fail closed,
    tidak cari IP lain.
- Kompatibilitas: RPC yang membalas id/result tidak standar
  sekarang ditolak.

## 1.4.6 — 2027-01-01

- Validasi final audit GPT v1.4.5, tanpa fitur mint baru:
  - "ws 0.3.5" yang ditandai audit ternyata BUKAN package `ws`,
    melainkan `crossws` 0.3.5. Jalurnya dari lockfile:
    `@walletconnect/sign-client` -> `@walletconnect/core` ->
    `@walletconnect/keyvaluestorage` -> `unstorage` 1.17.6 ->
    `h3` 1.15.11 -> `crossws` 0.3.5. Tidak ada `ws` kuno yang
    perlu di-override: package `ws` asli hanya dua salinan,
    8.23.4 (jalur ethers, override terpin) dan 7.5.16 (jalur
    WalletConnect), keduanya di atas versi fix advisory-nya.
    Tes regresi mengunci pembedaan `crossws` vs `ws` ini.
  - Native ECDSA (coincurve) dan Gitleaks wajib benar-benar
    jalan di tes/CI, bukan skip: dua tes yang gagal di
    lingkungan audit GPT disebabkan dependency itu belum
    terpasang di sana, bukan bug kode. Tesnya tidak dilemahkan.
- Kompatibilitas: tidak berubah dari 1.4.5.

## 1.4.5 — 2027-01-01

- Perbaikan CI `npm audit` signer: `es-toolkit` 1.45.1 transitif
  via `@walletconnect/core` rentan GHSA-mc5p-3gj7-h877
  (>=1.26.0 <1.53.1), di-override terpin ke 1.53.1 di
  `signer/package.json` + lockfile (integrity tercatat). Audit CI
  tetap `--audit-level=high`, tidak dilonggarkan. Tes regresi
  mengunci semua salinan `es-toolkit` di lockfile di atas versi
  aman.

## 1.4.4 — 2027-01-01

- Perbaikan CI `npm audit` signer: `ws` transitif bawaan ethers
  8.23.1 rentan DoS GHSA-w7p6-25gg-jppr, di-override terpin ke
  8.23.4 di `signer/package.json` + lockfile (integrity tercatat).
  `ws` 7.5.16 jalur WalletConnect sudah aman. Audit CI tetap
  `--audit-level=high`, tidak dilonggarkan. Tes regresi mengunci
  semua salinan `ws` di lockfile di atas versi aman.

## 1.4.3 — 2027-01-01

- Perbaikan rekomendasi audit GPT v1.4.2 (tes yang benar-benar
  menguji perilaku keamanan, bukan sekadar hijau):
  - Tes CI diperbaiki: memvalidasi struktur YAML yang benar
    (`name: CI`, `on: push/pull_request`, `jobs.test`, steps),
    bukan mencari kata literal di dalam file workflow.
  - CI memastikan native ECDSA benar-benar jalan: coincurve
    terpasang dari requirements dan tes vektor native TIDAK boleh
    skip di CI (`FCFS_REQUIRE_NATIVE_ECDSA=1`; skip = gagal).
  - Tes fixture secret PALSU: secret format token dibangun
    dinamis di repo tmp, `scan-leak.sh` dan scanner independen
    (gitleaks) wajib menangkapnya di working tree DAN riwayat git,
    tanpa mencetak secret ke log. Di CI gitleaks wajib terpasang
    sebelum tes Python (`FCFS_REQUIRE_GITLEAKS=1`; skip = gagal).
  - Checksum Gitleaks diverifikasi di CI: tarball rilis resmi
    8.28.0 dicek `sha256sum -c` terhadap hash terpin SEBELUM
    diekstrak/dijalankan.
  - Tes integrasi RPC signer mock testnet (Sepolia): verify
    chainId benar/salah dan baca state read-only (block, code,
    call, estimateGas) lewat transport DNS-pinned; tidak ada
    transaksi/key asli.
- Kompatibilitas: tidak berubah dari 1.4.2.

## 1.4.2 — 2027-01-01

- Perbaikan prioritas audit GPT v1.4.1:
  - DNS pinning SELURUH RPC signer WalletConnect: provider ethers
    sekarang memakai `signer/pinned-rpc.js` (FetchRequest
    getUrlFunc khusus) -- hostname di-resolve+divalidasi sekali,
    socket konek ke IP publik tervalidasi, TLS verifikasi hostname
    asli, redirect tidak diikuti, pin di-cache 2 menit. Berlaku
    chain check, code, simulasi, gas/fee, conduit proof,
    broadcast, dan receipt polling. Gagal pinning = request
    ditolak (operator manual), TIDAK fallback diam-diam ke
    hostname biasa. Proxy env ditolak signer (proxy mengalahkan
    pinning); dependency `global-agent` dibuang dari lockfile.
  - ECDSA native constant-time: coincurve (libsecp256k1) dipin
    persis di `requirements.txt` (coincurve==21.0.0) dan jadi
    jalur bawaan sign/address/verify, vektor RFC 6979 sama.
    Bot TIDAK lagi zero-dependency: install satu paket itu
    (`pip install -r requirements.txt`). Tanpa coincurve,
    sign/address menolak jalan kecuali opt-in eksplisit
    `FCFS_ALLOW_VARIABLE_TIME_ECDSA=1` dengan peringatan keras
    (fallback Python murni tidak constant-time, burner kecil saja).
  - Secret scanner independen: `.gitleaks.toml` +
    `scan-secrets-independent.sh` (Gitleaks riwayat + working
    tree, redacted; TruffleHog alternatif). Fail closed: scanner
    tidak terpasang = exit 2, bukan bersih. Lapisan tambahan di
    atas `scan-leak.sh`, bukan pengganti.
  - GitHub Actions `.github/workflows/ci.yml`: tes Python,
    syntax+tes signer, `npm audit`, scan-leak, gitleaks terpin.
    Push file workflow butuh token ber-scope `workflow` atau UI
    web pemilik; token tanpa scope itu ditolak GitHub.
- Kompatibilitas: perlu `pip install -r requirements.txt` sekali;
  signer menolak jalan bila http_proxy/https_proxy terpasang.

## 1.4.1 — 2027-01-01

- Perbaikan 5 temuan sisa audit GPT v1.4.0:
  - `scan-leak.sh` memeriksa juga file untracked dan file rahasia
    yang di-ignore (`.env*`, `*.key`, `*secret*`, dst), tetap fail
    closed; hanya nama file yang dicetak, isi secret tidak pernah
    dicetak ke log.
  - `signer/secure-file.js` menutup race direktori: rantai folder
    induk wajib milik user ini/root dan tidak bisa ditulis user lain
    (sticky /tmp boleh), folder dibuka `O_DIRECTORY|O_NOFOLLOW` dan
    diverifikasi/dirapikan lewat descriptor (fstat/fchmod, bukan
    chmod by path), identitas folder (dev+ino) dicek ulang sesudah
    baca/tulis; tertukar = batal. Folder home tidak lagi ikut
    di-chmod saat membaca key.
  - Conduit auto-approval wajib bukti on-chain per chain:
    `ConduitController.getConduit(standard key)` dibaca live di
    chain yang sama, operator harus cocok alamat resmi,
    `exists=true`, dan code ter-deploy di controller + conduit.
    Tanpa bukti (RPC mati, conduit belum ter-deploy, chain salah)
    jatuh ke approval manual. Conduit key non-nol di fulfill/listing
    juga wajib terverifikasi on-chain, bukan cuma allowlist.
    Verifikasi di-cache 5 menit di signer agar detik mint cepat.
  - DNS pinning (TOCTOU tertutup untuk jalur HTTP bot + signer):
    hostname di-resolve dan divalidasi sekali, socket konek ke IP
    itu, TLS tetap verifikasi hostname asli (SNI + sertifikat).
    Berlaku RPC, webhook, API OpenSea (Python) dan
    `verifyRpcChainId` (signer, lookup terpin). Redirect tetap
    tidak diikuti. Sisa jujur: provider ethers WalletConnect di
    signer memakai RPC hostname bawaan tetap (chainId + code +
    simulasi tetap dicek sebelum sign); pinning di jalur itu belum.
  - Klaim CI dikoreksi: repo ini BELUM punya GitHub Actions --
    workflow tidak bisa di-push token tanpa scope `workflow`.
    Tes dijalankan lokal sampai pemilik menambahkannya.
- Kompatibilitas: auto-approval `setApprovalForAll` ke conduit yang
  belum ter-deploy di chain itu sekarang manual; file key di folder
  induk yang bisa ditulis user lain ditolak (pindah ke folder 700).

## 1.4.0 — 2027-01-01

- Perbaikan temuan audit GPT v1.3.0 (P0/P1/P2):
  - `scan-leak.sh` fail closed: working tree dan riwayat git
    dipisah; bukan repo git/belum ada commit/git error = exit 2,
    tidak pernah menyatakan bersih. Pola diperluas (private key
    assignment, PEM, token GitHub).
  - Signer membaca private key lewat `signer/secure-file.js`:
    `O_NOFOLLOW` + `fstat` descriptor yang dibuka, file reguler
    milik user ini, izin persis `600`, symlink ditolak, platform
    non-POSIX fail closed. Storage/registry/auto-policy/approval
    memakai jalur yang sama; file korup/longgar/symlink ditolak,
    bukan diam-diam dikosongkan/di-chmod. Tulis state atomik
    `O_EXCL` tmp + rename.
  - Alamat conduit auto-policy diperbaiki ke operator terverifikasi
    `0x1E0049783F008A0085193E00003D00cd54003c71` per chain
    (1/8453/57073; `ConduitController.getConduit` on-chain + docs
    ProjectOpenSea/seaport). Nilai lama `0x00963f...` tidak
    terverifikasi dan sekarang ditolak auto-approval.
  - ABI encoder ketat: bool string ditolak, lebar uint/int dan
    bytesN divalidasi, tuple/array bersarang+tetap didukung.
  - Approval `dataPrefix` ditolak; calldata wajib exact.
  - Nonce terjadwal: lock per wallet dalam proses + cek ulang nonce
    sebelum broadcast; berubah = simulasi ulang + sign ulang,
    mundur = berhenti. Wallet burner khusus tetap wajib.
  - DNS: range fake-IP `198.18.0.0/15` ditolak bawaan, opt-in
    eksplisit `FCFS_ALLOW_FAKE_IP_DNS=1`; host reserved signer
    diperketat. TOCTOU resolusi-vs-koneksi tetap ada (belum pinning).
  - Deployment koleksi multi-chain dipilih eksplisit
    `--chain`/`--contract`/`chain_id`, tidak lagi `contracts[0]`.
  - secp256k1: validasi key/hash, `verify_hash`, retry kandidat
    RFC6979, test vector deterministik; didokumentasikan tidak
    constant-time (zero-dependency, belum migrasi native).
  - CI GitHub Actions: TIDAK jadi terpasang -- file workflow tidak
    bisa di-push dengan token tanpa scope `workflow` (lihat koreksi
    1.4.1); tes tetap dijalankan lokal.
- Kompatibilitas: approval `dataPrefix` lama berhenti bekerja;
  file key/state signer berizin longgar/symlink sekarang ditolak
  (chmod 600 file aslinya); jaringan fake-IP perlu
  `FCFS_ALLOW_FAKE_IP_DNS=1`; koleksi multi-deployment perlu pilihan
  eksplisit.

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
