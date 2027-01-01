#!/bin/sh
# Install Gitleaks TERPIN ke folder user lokal, tanpa sudo.
#
# Kenapa: ./scan-secrets-independent.sh fail closed (exit 2, bukan
# bersih) bila Gitleaks/TruffleHog belum terpasang. Script ini
# memasang versi persis yang dipakai CI repo ini, dari rilis resmi
# GitHub gitleaks/gitleaks, dan checksum SHA-256 tarball diverifikasi
# terhadap nilai terpin di bawah SEBELUM diekstrak/dijalankan.
# Checksum tidak cocok = berhenti, tidak ada yang dipasang.
#
# Pemakaian:
#   ./install-gitleaks.sh           install ke ~/.local/bin
#   ./install-gitleaks.sh --check   cek saja: exit 0 bila gitleaks
#                                   terpin terpasang, exit 2 bila
#                                   belum (bukan bersih)
#   GITLEAKS_INSTALL_DIR=/path ./install-gitleaks.sh
#
# Tidak memakai sudo, tidak mengubah shell profile, tidak menulis
# ke luar folder install. Sesudah install, bila folder install
# belum ada di PATH, script mencetak baris export yang perlu
# dijalankan sendiri.
set -eu

VERSION="8.28.0"
INSTALL_DIR="${GITLEAKS_INSTALL_DIR:-$HOME/.local/bin}"

# Checksum resmi rilis v8.28.0 (gitleaks_8.28.0_checksums.txt),
# terpin di sini dan sama dengan yang diverifikasi CI.
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64|Linux-amd64)
    ASSET="gitleaks_${VERSION}_linux_x64.tar.gz"
    SHA256="a65b5253807a68ac0cafa4414031fd740aeb55f54fb7e55f386acb52e6a840eb"
    ;;
  Linux-aarch64|Linux-arm64)
    ASSET="gitleaks_${VERSION}_linux_arm64.tar.gz"
    SHA256="eff65261156100e5d94a6b3dec313d532fddfe19ae1590bf7a2b4f2699128356"
    ;;
  Darwin-arm64)
    ASSET="gitleaks_${VERSION}_darwin_arm64.tar.gz"
    SHA256="d942f3ad147250c9edbaab3fed9e482f98d3b59ba10ae97b8d75647e3ade492c"
    ;;
  Darwin-x86_64)
    ASSET="gitleaks_${VERSION}_darwin_x64.tar.gz"
    SHA256="edf5a507008b0d2ef4959575772772770586409c1f6f74dabf19cbe7ec341ced"
    ;;
  *)
    echo "TIDAK BISA DIPERIKSA: platform $(uname -s)-$(uname -m) tidak" >&2
    echo "didukung script ini. Install manual Gitleaks >= 8.19 dari" >&2
    echo "rilis resmi https://github.com/gitleaks/gitleaks/releases" >&2
    echo "(verifikasi checksum), lalu jalankan ulang" >&2
    echo "./scan-secrets-independent.sh. Belum terpasang = exit 2," >&2
    echo "bukan bersih." >&2
    exit 2
    ;;
esac

installed_version() {
  # Cetak versi gitleaks di $1, atau kosong bila tidak bisa jalan.
  "$1" version 2>/dev/null | tr -d 'v \n' || true
}

if [ "${1:-}" = "--check" ]; then
  for candidate in "$INSTALL_DIR/gitleaks" "$(command -v gitleaks || true)"; do
    [ -n "$candidate" ] && [ -x "$candidate" ] || continue
    if [ "$(installed_version "$candidate")" = "$VERSION" ]; then
      echo "gitleaks $VERSION terpasang: $candidate"
      exit 0
    fi
  done
  echo "TIDAK BISA DIPERIKSA: gitleaks $VERSION belum terpasang;" >&2
  echo "scan independen exit 2, bukan bersih. Pasang dengan:" >&2
  echo "  ./install-gitleaks.sh" >&2
  exit 2
fi

if [ -x "$INSTALL_DIR/gitleaks" ] && \
   [ "$(installed_version "$INSTALL_DIR/gitleaks")" = "$VERSION" ]; then
  echo "gitleaks $VERSION sudah terpasang: $INSTALL_DIR/gitleaks"
else
  command -v curl >/dev/null 2>&1 || {
    echo "GAGAL: curl tidak ditemukan; install manual dari rilis resmi" >&2
    echo "https://github.com/gitleaks/gitleaks/releases (verifikasi" >&2
    echo "checksum). Belum terpasang = scan exit 2, bukan bersih." >&2
    exit 2
  }
  TMPDIR_INSTALL="$(mktemp -d)"
  trap 'rm -rf "$TMPDIR_INSTALL"' EXIT INT TERM
  URL="https://github.com/gitleaks/gitleaks/releases/download/v${VERSION}/${ASSET}"
  echo "unduh $URL"
  curl -fsSL --proto '=https' --tlsv1.2 -o "$TMPDIR_INSTALL/$ASSET" "$URL"
  # Verifikasi checksum terpin SEBELUM ekstrak/jalankan apa pun.
  if command -v sha256sum >/dev/null 2>&1; then
    echo "$SHA256  $TMPDIR_INSTALL/$ASSET" | sha256sum -c -
  else
    echo "$SHA256  $TMPDIR_INSTALL/$ASSET" | shasum -a 256 -c -
  fi
  tar -xzf "$TMPDIR_INSTALL/$ASSET" -C "$TMPDIR_INSTALL" gitleaks
  mkdir -p "$INSTALL_DIR"
  install -m 0755 "$TMPDIR_INSTALL/gitleaks" "$INSTALL_DIR/.gitleaks.tmp.$$"
  mv -f "$INSTALL_DIR/.gitleaks.tmp.$$" "$INSTALL_DIR/gitleaks"
  echo "terpasang: $INSTALL_DIR/gitleaks"
fi

GOT="$(installed_version "$INSTALL_DIR/gitleaks")"
if [ "$GOT" != "$VERSION" ]; then
  echo "GAGAL: versi terpasang '$GOT', wajib $VERSION" >&2
  exit 2
fi
"$INSTALL_DIR/gitleaks" version

case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *)
    echo "Folder install belum ada di PATH. Jalankan sekali di shell ini:"
    echo "  export PATH=\"$INSTALL_DIR:\$PATH\""
    echo "Lalu verifikasi: ./scan-secrets-independent.sh"
    ;;
esac
