#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

SKIP_TESTS=false
PACKAGE_ARCHIVE=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        --skip-tests)
            SKIP_TESTS=true
            shift
            ;;
        --package)
            PACKAGE_ARCHIVE=true
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [--skip-tests] [--package]"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

if ! command -v go >/dev/null 2>&1; then
    echo "Error: 'go' compiler not found. Install Go via 'brew install go' or https://go.dev/dl/" >&2
    exit 1
fi

if ! xcode-select -p >/dev/null 2>&1; then
    echo "Error: Xcode Command Line Tools not found. Run: xcode-select --install" >&2
    exit 1
fi

echo "==> Verifying zero network imports in core vault & CLI..."
OFFLINE_DEPS="$(go list -deps ./pkg/vault/... ./pkg/mobile/... ./internal/cli/... ./cmd/spm-cli)"
if echo "${OFFLINE_DEPS}" | grep -Eq '^(net|net/http)$'; then
    echo "SECURITY ERROR: prohibited network package detected!" >&2
    exit 1
fi

if [[ "${SKIP_TESTS}" == "false" ]]; then
    echo "==> Running unit & WebView security tests..."
    go test ./pkg/... ./internal/config/... ./internal/cli/...
    CGO_ENABLED=0 go test ./internal/gui/...
fi

VERSION="$(grep 'Version[[:space:]]*=' internal/version/version.go | sed -E 's/.*"([^"]+)".*/\1/')"
OUT_DIR="${ROOT_DIR}/dist/macos"
APP_BUNDLE="${OUT_DIR}/SimplePasswordManager.app"

rm -rf "${OUT_DIR}"
mkdir -p "${APP_BUNDLE}/Contents/MacOS" "${APP_BUNDLE}/Contents/Resources"

echo "==> Building unified macOS binary (GUI + CLI)..."
CGO_ENABLED=1 \
CGO_LDFLAGS="${CGO_LDFLAGS:-} -framework UniformTypeIdentifiers" \
go build -tags desktop,production -trimpath -ldflags="-s -w" -o "${APP_BUNDLE}/Contents/MacOS/spm" ./cmd/spm
cp "${ROOT_DIR}/packaging/icons/favicon.icns" "${APP_BUNDLE}/Contents/Resources/favicon.icns"

cat > "${APP_BUNDLE}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>Simple Password Manager</string>
    <key>CFBundleDisplayName</key>
    <string>Simple Password Manager</string>
    <key>CFBundleIdentifier</key>
    <string>com.pavelstsefanovich.simplepasswordmanager</string>
    <key>CFBundleVersion</key>
    <string>${VERSION}</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleExecutable</key>
    <string>spm</string>
    <key>CFBundleIconFile</key>
    <string>favicon.icns</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
EOF

cp "${SCRIPT_DIR}/install-macos.sh" "${OUT_DIR}/install-macos.sh"
cp "${SCRIPT_DIR}/uninstall-macos.sh" "${OUT_DIR}/uninstall-macos.sh"
cp "${ROOT_DIR}/README.md" "${OUT_DIR}/README.md"
chmod +x "${APP_BUNDLE}/Contents/MacOS/spm" "${OUT_DIR}/install-macos.sh" "${OUT_DIR}/uninstall-macos.sh"

if [[ "${PACKAGE_ARCHIVE}" == "true" ]]; then
    ARCH="$(go env GOARCH)"
    ZIP_PATH="${ROOT_DIR}/dist/SimplePasswordManager-macos-${ARCH}.zip"
    (
        cd "${OUT_DIR}"
        zip -r "${ZIP_PATH}" .
    )
    shasum -a 256 "${ZIP_PATH}" > "${ZIP_PATH}.sha256"
    echo "==> Created archive: ${ZIP_PATH}"
fi

echo "==> macOS build succeeded! Bundle: ${APP_BUNDLE}"
