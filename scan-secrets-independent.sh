#!/bin/sh
# Scanner secret INDEPENDEN (lapisan tambahan di atas scan-leak.sh
# yang berbasis pola sendiri). Memakai Gitleaks bila terpasang,
# atau TruffleHog sebagai alternatif.
#
# FAIL CLOSED: exit 0 hanya bila scanner independen benar-benar
# jalan dan bersih. Scanner tidak terpasang = exit 2 (bukan
# bersih), temuan = exit 1. Output di-redact: isi secret tidak
# dicetak ke log.
#
# Install: ./install-gitleaks.sh memasang Gitleaks terpin
# (versi sama dengan CI, checksum resmi diverifikasi) ke
# ~/.local/bin tanpa sudo. Alternatif manual (verifikasi checksum
# rilis resminya): Gitleaks >= 8.19 dari
# https://github.com/gitleaks/gitleaks/releases atau
# TruffleHog >= 3 dari
# https://github.com/trufflesecurity/trufflehog/releases
set -u
cd "$(dirname "$0")" || exit 2

if command -v gitleaks >/dev/null 2>&1; then
  echo "gitleaks: scan riwayat git + working tree (redacted)"
  gitleaks git --config .gitleaks.toml --redact --exit-code 1 .
  rc_git=$?
  gitleaks dir --config .gitleaks.toml --redact --exit-code 1 .
  rc_dir=$?
  if [ "$rc_git" -eq 0 ] && [ "$rc_dir" -eq 0 ]; then
    echo "gitleaks bersih: riwayat + working tree"
    exit 0
  fi
  # rc 1 = temuan; rc lain = scanner error. Keduanya bukan bersih.
  echo "GAGAL: gitleaks rc git=$rc_git dir=$rc_dir (1=temuan, lain=error)" >&2
  [ "$rc_git" -eq 1 ] || [ "$rc_dir" -eq 1 ] && exit 1
  exit 2
fi

if command -v trufflehog >/dev/null 2>&1; then
  echo "trufflehog: scan git + filesystem (redacted)"
  trufflehog git file://. --no-update --fail
  rc_git=$?
  trufflehog filesystem . --no-update --fail \
    --exclude-paths .gitignore
  rc_fs=$?
  if [ "$rc_git" -eq 0 ] && [ "$rc_fs" -eq 0 ]; then
    echo "trufflehog bersih: git + filesystem"
    exit 0
  fi
  echo "GAGAL: trufflehog rc git=$rc_git fs=$rc_fs" >&2
  exit 1
fi

echo "TIDAK BISA DIPERIKSA: gitleaks/trufflehog tidak terpasang;" >&2
echo "scan independen GAGAL (exit 2), bukan bersih. Pasang Gitleaks" >&2
echo "terpin tanpa sudo, lalu jalankan ulang script ini:" >&2
echo "  ./install-gitleaks.sh" >&2
echo "  export PATH=\"\$HOME/.local/bin:\$PATH\"  # bila belum di PATH" >&2
echo "Alternatif manual: https://github.com/gitleaks/gitleaks/releases" >&2
echo "(>=8.19, verifikasi checksum) atau TruffleHog." >&2
exit 2
