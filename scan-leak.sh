#!/bin/sh
# Scan kebocoran secret: working tree + riwayat git, FAIL CLOSED.
# Exit 0 hanya bila KEDUA tahap benar-benar jalan dan bersih.
# Exit 1 = pola secret ketemu. Exit 2 = scan tidak bisa diselesaikan
# (bukan repo git, belum ada commit, git error) -- TIDAK boleh
# ditafsirkan bersih. Jalankan dari mana pun di dalam repo.
set -u

PATTERN='seed phrase|mnemonic|api[_-]?key[[:space:]]*[:=][[:space:]]*[A-Za-z0-9]{16,}|private[_-]?key[[:space:]]*[:=][[:space:]]*"?0x[0-9a-fA-F]{64}|BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|[A-Za-z0-9._%+-]+@(gmail|proton|yahoo|outlook|hotmail|icloud)\.'

ROOT=$(git rev-parse --show-toplevel 2>/dev/null) || {
  echo "TIDAK BISA DIPERIKSA: bukan repository git (riwayat tidak tersedia); scan GAGAL, bukan bersih" >&2
  exit 2
}
cd "$ROOT" || exit 2

status=0

# Tahap 1: working tree (file ter-track).
git grep -inE "$PATTERN" -- . ':!scan-leak.sh' ':!signer/package-lock.json'
rc=$?
if [ "$rc" -eq 0 ]; then
  echo "BOCOR (working tree): temuan di atas" >&2
  status=1
elif [ "$rc" -eq 1 ]; then
  echo "working tree: bersih"
else
  echo "TIDAK BISA DIPERIKSA: git grep working tree error (rc=$rc); scan GAGAL" >&2
  exit 2
fi

# Tahap 2: seluruh riwayat commit.
REVS=$(git rev-list --all 2>/dev/null) || {
  echo "TIDAK BISA DIPERIKSA: git rev-list gagal; scan riwayat GAGAL, bukan bersih" >&2
  exit 2
}
if [ -z "$REVS" ]; then
  echo "TIDAK BISA DIPERIKSA: repository belum punya commit; riwayat tidak tersedia, scan GAGAL" >&2
  exit 2
fi
# shellcheck disable=SC2086
git grep -inE "$PATTERN" $REVS -- . ':!scan-leak.sh' ':!signer/package-lock.json'
rc=$?
if [ "$rc" -eq 0 ]; then
  echo "BOCOR (riwayat git): temuan di atas" >&2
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
echo "bersih: working tree + riwayat git tidak ada secret bocor"
exit 0
