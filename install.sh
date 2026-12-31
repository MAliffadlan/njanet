#!/usr/bin/env sh
# NjaNet installer — unduh binary rilis siap pakai, tanpa perlu build.
#
# Pemakaian:
#   curl -fsSL https://raw.githubusercontent.com/MAliffadlan/njanet/master/install.sh | sh
#
# Variabel opsional:
#   INSTALL_DIR=/path  -> paksa lokasi instalasi (tanpa sudo)
set -eu

REPO="MAliffadlan/njanet"
BIN="njanet"

if [ "$(uname -s)" != "Linux" ]; then
  echo "NjaNet hanya untuk Linux (terdeteksi: $(uname -s))." >&2
  exit 1
fi

case "$(uname -m)" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "Arsitektur $(uname -m) belum didukung. Tersedia: amd64, arm64." >&2
    exit 1
    ;;
esac

URL="https://github.com/${REPO}/releases/latest/download/${BIN}-linux-${ARCH}"
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

echo "Mengunduh ${BIN} (linux/${ARCH})..."
if command -v curl >/dev/null 2>&1; then
  curl -fsSL -o "$TMP" "$URL"
elif command -v wget >/dev/null 2>&1; then
  wget -qO "$TMP" "$URL"
else
  echo "Butuh curl atau wget untuk mengunduh." >&2
  exit 1
fi
chmod +x "$TMP"

if [ -n "${INSTALL_DIR:-}" ]; then
  mkdir -p "$INSTALL_DIR"
  mv "$TMP" "$INSTALL_DIR/${BIN}"
  DEST="$INSTALL_DIR/${BIN}"
elif [ -w /usr/local/bin ]; then
  mv "$TMP" "/usr/local/bin/${BIN}"
  DEST="/usr/local/bin/${BIN}"
elif command -v sudo >/dev/null 2>&1; then
  sudo mv "$TMP" "/usr/local/bin/${BIN}"
  DEST="/usr/local/bin/${BIN}"
else
  mkdir -p "$HOME/.local/bin"
  mv "$TMP" "$HOME/.local/bin/${BIN}"
  DEST="$HOME/.local/bin/${BIN}"
  case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *) echo "Catatan: tambahkan \$HOME/.local/bin ke PATH supaya ${BIN} bisa dipanggil." ;;
  esac
fi

echo "Terpasang di ${DEST}"
echo "Coba: ${BIN} help"
