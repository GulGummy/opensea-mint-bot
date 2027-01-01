#!/bin/sh
# Scan kebocoran secret: working tree (tracked + untracked), file
# rahasia yang di-ignore (.env*, *.key, *secret*, dst), dan riwayat
# git. FAIL CLOSED.
# Exit 0 hanya bila SEMUA tahap benar-benar jalan dan bersih.
# Exit 1 = pola secret ketemu. Exit 2 = scan tidak bisa diselesaikan
# (bukan repo git, belum ada commit, git/grep error) -- TIDAK boleh
# ditafsirkan bersih. Jalankan dari mana pun di dalam repo.
# Nama file temuan saja yang dicetak, isi baris secret TIDAK pernah
# dicetak (scan tidak boleh jadi jalur bocor ke log).
set -u

PATTERN='seed phrase|mnemonic|api[_-]?key[[:space:]]*[:=][[:space:]]*[A-Za-z0-9]{16,}|private[_-]?key[[:space:]]*[:=][[:space:]]*"?0x[0-9a-fA-F]{64}|BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|[A-Za-z0-9._%+-]+@(gmail|proton|yahoo|outlook|hotmail|icloud)\.'

ROOT=$(git rev-parse --show-toplevel 2>/dev/null) || {
  echo "TIDAK BISA DIPERIKSA: bukan repository git (riwayat tidak tersedia); scan GAGAL, bukan bersih" >&2
  exit 2
}
cd "$ROOT" || exit 2

status=0

# Tahap 1: working tree tracked + untracked (file baru yang belum
# di-add ikut diperiksa; --untracked tidak mencakup file ignored,
# itu tahap 2). -l: nama file saja.
git grep -ilE --untracked "$PATTERN" -- . ':!scan-leak.sh' ':!signer/package-lock.json'
rc=$?
if [ "$rc" -eq 0 ]; then
  echo "BOCOR (working tree tracked/untracked): file di atas" >&2
  status=1
elif [ "$rc" -eq 1 ]; then
  echo "working tree (tracked+untracked): bersih"
else
  echo "TIDAK BISA DIPERIKSA: git grep working tree error (rc=$rc); scan GAGAL" >&2
  exit 2
fi

# Tahap 2: file rahasia yang di-ignore (.env dan kawan-kawan).
# File-file ini memang tidak akan ter-commit, tapi secret di dalamnya
# tetap harus ketahuan sebelum folder di-zip/di-share. Hanya nama
# file rahasia yang diperiksa; node_modules/__pycache__ dilewati.
IGNORED=$(git ls-files --others --ignored --exclude-standard 2>/dev/null) || {
  echo "TIDAK BISA DIPERIKSA: git ls-files ignored gagal; scan GAGAL" >&2
  exit 2
}
env_status=0
# Nama file boleh ber-spasi: pisah per baris saja, matikan glob.
set -f
OLDIFS=$IFS
IFS='
'
# shellcheck disable=SC2086
for f in $IGNORED; do
  case "$f" in
    node_modules/*|*/node_modules/*|__pycache__/*|*/__pycache__/*) continue ;;
  esac
  base=$(basename "$f")
  case "$base" in
    .env|.env.*|*.key|*.pem|*.p12|*secret*|*token*|credentials*.json|\
    wc-storage.json|auto-policy.json|allowed-origins.txt|opensea-api-key.txt)
      [ -f "$f" ] || continue
      grep -ilE "$PATTERN" -- "$f" 2>/dev/null
      rc=$?
      if [ "$rc" -eq 0 ]; then
        env_status=1
      elif [ "$rc" -ne 1 ]; then
        echo "TIDAK BISA DIPERIKSA: grep file ignored $f error (rc=$rc); scan GAGAL" >&2
        exit 2
      fi
      ;;
  esac
done
IFS=$OLDIFS
set +f
if [ "$env_status" -ne 0 ]; then
  echo "BOCOR (file ignored .env/rahasia): file di atas" >&2
  status=1
else
  echo "file ignored (.env/rahasia): bersih"
fi

# Tahap 3: seluruh riwayat commit.
REVS=$(git rev-list --all 2>/dev/null) || {
  echo "TIDAK BISA DIPERIKSA: git rev-list gagal; scan riwayat GAGAL, bukan bersih" >&2
  exit 2
}
if [ -z "$REVS" ]; then
  echo "TIDAK BISA DIPERIKSA: repository belum punya commit; riwayat tidak tersedia, scan GAGAL" >&2
  exit 2
fi
# shellcheck disable=SC2086
git grep -ilE "$PATTERN" $REVS -- . ':!scan-leak.sh' ':!signer/package-lock.json'
rc=$?
if [ "$rc" -eq 0 ]; then
  echo "BOCOR (riwayat git): file di atas" >&2
  status=1
elif [ "$rc" -eq 1 ]; then
  echo "riwayat git: bersih"
else
  echo "TIDAK BISA DIPERIKSA: git grep riwayat error (rc=$rc); scan GAGAL" >&2
  exit 2
fi

if [ "$status" -ne 0 ]; then
  exit 1
fi
echo "bersih: working tree + untracked + .env/ignored + riwayat git tidak ada secret bocor"
exit 0
