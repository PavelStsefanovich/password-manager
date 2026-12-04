#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -d "${SCRIPT_DIR}/SimplePasswordManager.app" ]]; then
    SRC_APP="${SCRIPT_DIR}/SimplePasswordManager.app"
elif [[ -d "${SCRIPT_DIR}/../dist/macos/SimplePasswordManager.app" ]]; then
    SRC_APP="$(cd "${SCRIPT_DIR}/../dist/macos" && pwd)/SimplePasswordManager.app"
else
    echo "Error: SimplePasswordManager.app not found. Run ./scripts/build-macos.sh first." >&2
    exit 1
fi

DEST_DIR="${HOME}/Applications"
if [[ "${1:-}" == "--system" ]]; then
    DEST_DIR="/Applications"
fi

mkdir -p "${DEST_DIR}" "${HOME}/.local/bin"
rm -rf "${DEST_DIR}/SimplePasswordManager.app"
cp -R "${SRC_APP}" "${DEST_DIR}/SimplePasswordManager.app"
ln -sf "${DEST_DIR}/SimplePasswordManager.app/Contents/MacOS/spm" "${HOME}/.local/bin/spm"

echo "Installed Simple Password Manager:"
echo "  App Bundle: ${DEST_DIR}/SimplePasswordManager.app"
echo "  CLI Link:   ${HOME}/.local/bin/spm"
echo "(Pass --system to install into /Applications instead of ~/Applications)"
