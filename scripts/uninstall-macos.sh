#!/usr/bin/env bash
set -euo pipefail

rm -rf "${HOME}/Applications/SimplePasswordManager.app"
if [[ -w "/Applications/SimplePasswordManager.app" ]]; then
    rm -rf "/Applications/SimplePasswordManager.app"
fi
rm -f "${HOME}/.local/bin/spm"

echo "Uninstalled Simple Password Manager app bundle and CLI symlink."
