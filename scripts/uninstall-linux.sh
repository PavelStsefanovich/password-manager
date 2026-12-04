#!/usr/bin/env bash
set -euo pipefail

rm -f "${HOME}/.local/bin/spm"
rm -f "${HOME}/.local/share/applications/simple-password-manager.desktop"
rm -f "${HOME}/.local/share/icons/hicolor/256x256/apps/simple-password-manager.png"

echo "Uninstalled Simple Password Manager binaries and desktop launcher."
echo "(Your vault files and ~/.config/SimplePasswordManager were left intact.)"
