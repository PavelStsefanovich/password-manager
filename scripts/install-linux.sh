#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Locate built binary either alongside this script (in dist/linux) or in ../dist/linux
if [[ -f "${SCRIPT_DIR}/spm" ]]; then
    SRC_DIR="${SCRIPT_DIR}"
elif [[ -f "${SCRIPT_DIR}/../dist/linux/spm" ]]; then
    SRC_DIR="$(cd "${SCRIPT_DIR}/../dist/linux" && pwd)"
else
    echo "Error: Built 'spm' binary not found. Run ./scripts/build-linux.sh first." >&2
    exit 1
fi

BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"
ICON_DIR="${HOME}/.local/share/icons/hicolor/256x256/apps"

mkdir -p "${BIN_DIR}" "${APP_DIR}" "${ICON_DIR}"

install -m 0755 "${SRC_DIR}/spm" "${BIN_DIR}/spm"
install -m 0644 "${SRC_DIR}/favicon.png" "${ICON_DIR}/simple-password-manager.png"

cat > "${APP_DIR}/simple-password-manager.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Simple Password Manager
Comment=Offline Single-File Encrypted Password Manager
Exec=${BIN_DIR}/spm
Icon=simple-password-manager
Terminal=false
Categories=Utility;Security;
StartupWMClass=SimplePasswordManager
EOF

chmod 0644 "${APP_DIR}/simple-password-manager.desktop"

echo "Installed Simple Password Manager:"
echo "  Binary (GUI + CLI): ${BIN_DIR}/spm"
echo "  Desktop Launcher:   ${APP_DIR}/simple-password-manager.desktop"
if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
    echo ""
    echo "Note: Ensure ${BIN_DIR} is in your PATH to run 'spm' from any terminal:"
    echo "  export PATH=\"\$HOME/.local/bin:\$PATH\""
fi
