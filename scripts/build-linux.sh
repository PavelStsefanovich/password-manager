#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

CLI_ONLY=false
SKIP_TESTS=false
PACKAGE_ARCHIVE=false

usage() {
    cat <<EOF
Usage: $0 [--cli-only] [--skip-tests] [--package]

Options:
  --cli-only     Build only the static pure-Go CLI binary (no C compiler or GTK/WebKit headers required)
  --skip-tests   Skip running Go unit tests before building
  --package      Create a .tar.gz release archive and .sha256 checksum in dist/
  -h, --help     Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --cli-only)
            CLI_ONLY=true
            shift
            ;;
        --skip-tests)
            SKIP_TESTS=true
            shift
            ;;
        --package)
            PACKAGE_ARCHIVE=true
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if ! command -v go >/dev/null 2>&1; then
    echo "Error: 'go' compiler not found in PATH." >&2
    echo "Install Go 1.23+ from https://go.dev/dl/ or via your package manager." >&2
    exit 1
fi

echo "==> Verifying zero network imports in core vault & CLI..."
OFFLINE_DEPS="$(go list -deps ./pkg/vault/... ./pkg/mobile/... ./internal/cli/... ./cmd/spm-cli)"
if echo "${OFFLINE_DEPS}" | grep -Eq '^(net|net/http)$'; then
    echo "SECURITY ERROR: prohibited network package detected in vault/CLI dependency tree!" >&2
    exit 1
fi

if [[ "${SKIP_TESTS}" == "false" ]]; then
    echo "==> Running unit & WebView security tests..."
    go test ./pkg/... ./internal/config/... ./internal/cli/...
    CGO_ENABLED=0 go test ./internal/gui/...
fi

OUT_DIR="${ROOT_DIR}/dist/linux"
rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

echo "==> Building static CLI binary (dist/linux/spm-cli)..."
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${OUT_DIR}/spm-cli" ./cmd/spm-cli

if [[ "${CLI_ONLY}" == "false" ]]; then
    MISSING=()
    command -v gcc >/dev/null 2>&1 || MISSING+=("gcc")
    command -v pkg-config >/dev/null 2>&1 || MISSING+=("pkg-config")

    BUILD_TAGS="desktop,production"
    if command -v pkg-config >/dev/null 2>&1; then
        pkg-config --exists gtk+-3.0 2>/dev/null || MISSING+=("gtk+-3.0 (libgtk-3-dev)")
        if pkg-config --exists webkit2gtk-4.1 2>/dev/null; then
            BUILD_TAGS="desktop,production,webkit2_41"
        elif ! pkg-config --exists webkit2gtk-4.0 2>/dev/null; then
            MISSING+=("webkit2gtk-4.1 (libwebkit2gtk-4.1-dev)")
        fi
    fi

    if [[ ${#MISSING[@]} -gt 0 ]]; then
        echo "Error: Missing Linux GTK/WebKit dependencies for Desktop GUI: ${MISSING[*]}" >&2
        echo "" >&2
        echo "Install them on Ubuntu/Debian:" >&2
        echo "  sudo apt-get update && sudo apt-get install -y gcc pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev" >&2
        echo "" >&2
        echo "(Or pass --cli-only to build only the terminal CLI, or use ./scripts/build-docker.sh)" >&2
        exit 1
    fi

    echo "==> Building unified Linux Desktop GUI + CLI binary (dist/linux/spm, tags=${BUILD_TAGS})..."
    CGO_ENABLED=1 go build -tags "${BUILD_TAGS}" -trimpath -ldflags="-s -w" -o "${OUT_DIR}/spm" ./cmd/spm
else
    cp "${OUT_DIR}/spm-cli" "${OUT_DIR}/spm"
fi

cp "${ROOT_DIR}/packaging/icons/favicon.png" "${OUT_DIR}/favicon.png"
cp "${SCRIPT_DIR}/install-linux.sh" "${OUT_DIR}/install-linux.sh"
cp "${SCRIPT_DIR}/uninstall-linux.sh" "${OUT_DIR}/uninstall-linux.sh"
cp "${ROOT_DIR}/README.md" "${OUT_DIR}/README.md"
chmod +x "${OUT_DIR}/spm" "${OUT_DIR}/spm-cli" "${OUT_DIR}/install-linux.sh" "${OUT_DIR}/uninstall-linux.sh"

(
    cd "${OUT_DIR}"
    sha256sum spm spm-cli > SHA256SUMS.txt
)

if [[ "${PACKAGE_ARCHIVE}" == "true" ]]; then
    ARCH="$(go env GOARCH)"
    TARBALL="${ROOT_DIR}/dist/SimplePasswordManager-linux-${ARCH}.tar.gz"
    tar -C "${ROOT_DIR}/dist/linux" -czf "${TARBALL}" .
    (
        cd "${ROOT_DIR}/dist"
        sha256sum "$(basename "${TARBALL}")" > "$(basename "${TARBALL}").sha256"
    )
    echo "==> Created archive: ${TARBALL}"
fi

echo "==> Linux build succeeded! Artifacts are in: ${OUT_DIR}"
