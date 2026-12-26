#!/usr/bin/env bash
set -euo pipefail

# Packages a compiled Linux `soga` release binary together with `release/*` templates
# into the official `soga-linux-<arch>.tar.gz` directory layout (`soga/...`).
#
# Usage:
#   ./scripts/package-release.sh <path/to/soga> <amd64|arm64> [out_dir]

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    echo "Usage: $0 <path/to/soga-binary> <amd64|arm64> [out_dir]" >&2
    exit 2
fi

BIN_PATH="$1"
ARCH="$2"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${3:-${REPO_ROOT}/dist}"

if [ ! -f "$BIN_PATH" ]; then
    echo "error: binary not found at '$BIN_PATH'" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

PKG_ROOT="${STAGE_DIR}/soga"
mkdir -p "$PKG_ROOT"

cp "$BIN_PATH" "${PKG_ROOT}/soga"
chmod 0755 "${PKG_ROOT}/soga"

for tmpl in soga.service dns.yml soga@.service whiteList soga.conf blockList routes.toml; do
    cp "${REPO_ROOT}/release/${tmpl}" "${PKG_ROOT}/${tmpl}"
    chmod 0644 "${PKG_ROOT}/${tmpl}"
done

ARCHIVE_NAME="soga-linux-${ARCH}.tar.gz"
ARCHIVE_PATH="${OUT_DIR}/${ARCHIVE_NAME}"

COPYFILE_DISABLE=1 tar -C "$STAGE_DIR" -czf "$ARCHIVE_PATH" soga

if command -v sha256sum >/dev/null 2>&1; then
    (cd "$OUT_DIR" && sha256sum "$ARCHIVE_NAME" > "${ARCHIVE_NAME}.sha256")
else
    (cd "$OUT_DIR" && shasum -a 256 "$ARCHIVE_NAME" > "${ARCHIVE_NAME}.sha256")
fi

echo "Packaged: ${ARCHIVE_PATH}"
cat "${ARCHIVE_PATH}.sha256"
