#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

ABI="arm64"
USE_CONTAINER=false
ENGINE="auto"
OUT_DIR="${ROOT_DIR}/dist/android"

usage() {
    cat <<EOF
Usage: $0 [--abi arm64|all] [--container] [--engine auto|docker|podman] [--out <dir>]

Builds and signs the Simple Password Manager Android APK (.spmv offline vault).

Options:
  --abi <target>       Target ABI: arm64 (default) or all (arm64-v8a, armeabi-v7a, x86_64)
  --container          Delegate build to hermetic Dockerfile.build (no host SDK/NDK/Go needed)
  --engine <name>      Container engine for --container: auto (default), docker, or podman
  --out <dir>          Output directory (default: ./dist/android)
  -h, --help           Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --abi)
            ABI="${2:-}"
            shift 2
            ;;
        --container)
            USE_CONTAINER=true
            shift
            ;;
        --engine)
            ENGINE="${2:-}"
            shift 2
            ;;
        --out)
            OUT_DIR="${2:-}"
            shift 2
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

case "${ABI}" in
    arm64|all) ;;
    *)
        echo "Error: Invalid --abi '${ABI}' (expected arm64 or all)." >&2
        exit 1
        ;;
esac

if [[ "${USE_CONTAINER}" == "true" ]]; then
    TMP_EXPORT="$(mktemp -d)"
    trap 'rm -rf "${TMP_EXPORT}"' EXIT
    "${SCRIPT_DIR}/build-docker.sh" \
        --platform android \
        --abi "${ABI}" \
        --engine "${ENGINE}" \
        --out "${TMP_EXPORT}"
    mkdir -p "${OUT_DIR}"
    cp "${TMP_EXPORT}/android/SimplePasswordManager.apk" "${OUT_DIR}/SimplePasswordManager.apk"
    (cd "${OUT_DIR}" && sha256sum SimplePasswordManager.apk > SimplePasswordManager.apk.sha256)
    echo ""
    echo "==> Exported signed APK to: ${OUT_DIR}/SimplePasswordManager.apk"
    cat "${OUT_DIR}/SimplePasswordManager.apk.sha256"
    exit 0
fi

# Native Android build checks
for tool in go java keytool gradle; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "Error: '${tool}' is not installed or not in PATH." >&2
        echo "Tip: Run '$0 --container' to build inside an isolated Podman/Docker container instead." >&2
        exit 1
    fi
done

SDK_DIR="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [[ -z "${SDK_DIR}" || ! -d "${SDK_DIR}" ]]; then
    echo "Error: ANDROID_HOME (or ANDROID_SDK_ROOT) is not set or does not exist." >&2
    echo "Tip: Run '$0 --container' to build without a host Android SDK." >&2
    exit 1
fi

if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
    if [[ -d "${SDK_DIR}/ndk" ]]; then
        LATEST_NDK="$(ls -1 "${SDK_DIR}/ndk" | sort -V | tail -n1)"
        if [[ -n "${LATEST_NDK}" ]]; then
            export ANDROID_NDK_HOME="${SDK_DIR}/ndk/${LATEST_NDK}"
        fi
    fi
fi
if [[ -z "${ANDROID_NDK_HOME:-}" || ! -d "${ANDROID_NDK_HOME}" ]]; then
    echo "Error: Android NDK not found. Install NDK via sdkmanager or set ANDROID_NDK_HOME." >&2
    exit 1
fi

BUILD_TOOLS_DIR=""
if [[ -d "${SDK_DIR}/build-tools" ]]; then
    LATEST_BT="$(ls -1 "${SDK_DIR}/build-tools" | sort -V | tail -n1)"
    if [[ -n "${LATEST_BT}" ]]; then
        BUILD_TOOLS_DIR="${SDK_DIR}/build-tools/${LATEST_BT}"
    fi
fi
if [[ -z "${BUILD_TOOLS_DIR}" || ! -x "${BUILD_TOOLS_DIR}/apksigner" || ! -x "${BUILD_TOOLS_DIR}/zipalign" ]]; then
    echo "Error: Android SDK build-tools (zipalign, apksigner) not found under ${SDK_DIR}/build-tools." >&2
    exit 1
fi

if ! command -v gomobile >/dev/null 2>&1; then
    echo "Error: 'gomobile' not found in PATH." >&2
    echo "Install with: go install golang.org/x/mobile/cmd/gomobile@latest golang.org/x/mobile/cmd/gobind@latest && gomobile init" >&2
    exit 1
fi

echo "==> [1/6] Verifying zero network imports in core & mobile..."
if go list -deps ./pkg/vault/... ./pkg/mobile/... ./internal/cli/... ./cmd/spm-cli | grep -Eq '^(net|net/http)$'; then
    echo "SECURITY ERROR: prohibited network package detected!" >&2
    exit 1
fi

echo "==> [2/6] Running Go unit & WebView security tests..."
go test -v ./pkg/... ./internal/config/... ./internal/cli/...
CGO_ENABLED=0 go test -v ./internal/gui/...

echo "==> [3/6] Compiling pkg/mobile -> android/app/libs/vault.aar (abi=${ABI})..."
mkdir -p "${ROOT_DIR}/android/app/libs"
GOMOBILE_STAGE="$(mktemp -d)"
trap 'rm -rf "${GOMOBILE_STAGE}"' EXIT
cp "${ROOT_DIR}/go.mod" "${ROOT_DIR}/go.sum" "${GOMOBILE_STAGE}/"
cp -r "${ROOT_DIR}/pkg" "${GOMOBILE_STAGE}/pkg"

if [[ "${ABI}" == "all" ]]; then
    GOMOBILE_TARGET="android/arm64,android/arm,android/amd64"
else
    GOMOBILE_TARGET="android/arm64"
fi

(
    cd "${GOMOBILE_STAGE}"
    GOFLAGS="" go get golang.org/x/mobile/bind@latest
    GOFLAGS="" gomobile bind \
        -target="${GOMOBILE_TARGET}" \
        -androidapi 26 \
        -ldflags="-s -w" \
        -javapkg="com.pavelstsefanovich.spm" \
        -o "${ROOT_DIR}/android/app/libs/vault.aar" \
        ./pkg/mobile
)

echo "==> [4/6] Running Android JVM unit tests & building release APK..."
(
    cd "${ROOT_DIR}/android"
    gradle --no-daemon -PspmAbi="${ABI}" testReleaseUnitTest assembleRelease
)

UNSIGNED_APK="${ROOT_DIR}/android/app/build/outputs/apk/release/app-release-unsigned.apk"
if [[ ! -f "${UNSIGNED_APK}" ]]; then
    echo "Error: Expected unsigned APK not found at ${UNSIGNED_APK}" >&2
    exit 1
fi

echo "==> [5/6] Verifying zero android.permission.INTERNET in APK..."
if [[ -x "${BUILD_TOOLS_DIR}/aapt2" ]]; then
    PERMS="$("${BUILD_TOOLS_DIR}/aapt2" dump permissions "${UNSIGNED_APK}")"
    echo "${PERMS}"
    if echo "${PERMS}" | grep -q "android.permission.INTERNET"; then
        echo "SECURITY ERROR: android.permission.INTERNET detected in APK!" >&2
        exit 1
    fi
fi

KEYSTORE_DIR="${SPM_ANDROID_KEYSTORE_DIR:-${HOME}/.config/SimplePasswordManager}"
KEYSTORE_FILE="${SPM_ANDROID_KEYSTORE:-${KEYSTORE_DIR}/android-release.keystore}"
KEYSTORE_PROPS="${SPM_ANDROID_KEYSTORE_PROPS:-${KEYSTORE_DIR}/android-keystore.env}"
mkdir -p "${KEYSTORE_DIR}"
chmod 700 "${KEYSTORE_DIR}"

if [[ -f "${KEYSTORE_FILE}" && ! -f "${KEYSTORE_PROPS}" ]]; then
    echo "Error: Keystore exists at '${KEYSTORE_FILE}', but '${KEYSTORE_PROPS}' is missing." >&2
    exit 1
fi

if [[ ! -f "${KEYSTORE_FILE}" ]]; then
    echo "==> Generating persistent local Android release keystore at: ${KEYSTORE_FILE}"
    RAND_STORE="$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')"
    # PKCS12 keystores require storepass and keypass to match.
    RAND_KEY="${RAND_STORE}"
    umask 077
    cat > "${KEYSTORE_PROPS}" <<EOF
KEY_ALIAS=simplepasswordmanager
STORE_PASS=${RAND_STORE}
KEY_PASS=${RAND_KEY}
EOF
    chmod 600 "${KEYSTORE_PROPS}"
    keytool -genkeypair -v \
        -keystore "${KEYSTORE_FILE}" \
        -storetype PKCS12 \
        -alias simplepasswordmanager \
        -keyalg RSA \
        -keysize 4096 \
        -validity 10000 \
        -storepass "${RAND_STORE}" \
        -keypass "${RAND_KEY}" \
        -dname "CN=Simple Password Manager, O=Local Self-Signed, C=US"
    chmod 600 "${KEYSTORE_FILE}"
fi

echo "==> [6/6] Zipaligning and signing APK with local keystore..."
# shellcheck source=/dev/null
source "${KEYSTORE_PROPS}"
mkdir -p "${OUT_DIR}"
ALIGNED_APK="${GOMOBILE_STAGE}/app-release-aligned.apk"
SIGNED_APK="${OUT_DIR}/SimplePasswordManager.apk"

"${BUILD_TOOLS_DIR}/zipalign" -p -f 4 "${UNSIGNED_APK}" "${ALIGNED_APK}"
"${BUILD_TOOLS_DIR}/apksigner" sign \
    --ks "${KEYSTORE_FILE}" \
    --ks-key-alias "${KEY_ALIAS}" \
    --ks-pass "pass:${STORE_PASS}" \
    --key-pass "pass:${KEY_PASS}" \
    --out "${SIGNED_APK}" \
    "${ALIGNED_APK}"
"${BUILD_TOOLS_DIR}/apksigner" verify --verbose "${SIGNED_APK}"

(cd "${OUT_DIR}" && sha256sum SimplePasswordManager.apk > SimplePasswordManager.apk.sha256)
echo ""
echo "==> Native Android build complete: ${SIGNED_APK}"
cat "${OUT_DIR}/SimplePasswordManager.apk.sha256"
