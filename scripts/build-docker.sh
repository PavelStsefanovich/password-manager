#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

ENGINE="${CONTAINER_ENGINE:-auto}"
PLATFORMS="all"
ANDROID_ABI="arm64"
OUT_DIR="${ROOT_DIR}/dist/docker"

usage() {
    cat <<EOF
Usage: $0 [--engine auto|docker|podman] [--platform all|linux|windows|cli|android] [--abi arm64|all] [--out <dir>]

Builds binaries hermetically inside a disposable container using Docker or Podman.

Options:
  --engine <name>      Container engine: auto (default), docker, or podman
  --platform <target>  What to compile: all (desktop+CLI, default), linux, windows, cli, or android
  --abi <abi>          Android ABI target when --platform android: arm64 (default) or all
  --out <dir>          Output directory (default: ./dist/docker)
  -h, --help           Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --engine)
            ENGINE="${2:-}"
            shift 2
            ;;
        --platform)
            PLATFORMS="${2:-}"
            shift 2
            ;;
        --abi)
            ANDROID_ABI="${2:-}"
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

case "${PLATFORMS}" in
    all|linux|windows|cli|android) ;;
    *)
        echo "Error: Invalid --platform '${PLATFORMS}' (expected all, linux, windows, cli, or android)." >&2
        exit 1
        ;;
esac

case "${ANDROID_ABI}" in
    arm64|all) ;;
    *)
        echo "Error: Invalid --abi '${ANDROID_ABI}' (expected arm64 or all)." >&2
        exit 1
        ;;
esac

resolve_engine() {
    case "${ENGINE}" in
        docker)
            command -v docker >/dev/null 2>&1 || { echo "Error: 'docker' not found in PATH." >&2; exit 1; }
            echo "docker"
            ;;
        podman)
            command -v podman >/dev/null 2>&1 || { echo "Error: 'podman' not found in PATH." >&2; exit 1; }
            echo "podman"
            ;;
        auto)
            if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
                echo "docker"
            elif command -v podman >/dev/null 2>&1; then
                echo "podman"
            elif command -v docker >/dev/null 2>&1; then
                echo "Error: 'docker' is installed, but the Docker daemon is not reachable (check 'sudo systemctl start docker' or user group permissions), and 'podman' is not installed." >&2
                exit 1
            else
                echo "Error: Neither 'docker' nor 'podman' was found in PATH." >&2
                echo "Install Docker or Podman, or use the native build scripts (./scripts/build-linux.sh, build-macos.sh, build-windows.ps1)." >&2
                exit 1
            fi
            ;;
        *)
            echo "Error: Invalid --engine '${ENGINE}' (expected auto, docker, or podman)." >&2
            exit 1
            ;;
    esac
}

CONTAINER_TOOL="$(resolve_engine)"

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

ensure_android_keystore() {
    local ks_dir="${SPM_ANDROID_KEYSTORE_DIR:-${HOME}/.config/SimplePasswordManager}"
    local ks_file="${SPM_ANDROID_KEYSTORE:-${ks_dir}/android-release.keystore}"
    local ks_props="${SPM_ANDROID_KEYSTORE_PROPS:-${ks_dir}/android-keystore.env}"

    mkdir -p "${ks_dir}"
    chmod 700 "${ks_dir}"

    if [[ -f "${ks_file}" && ! -f "${ks_props}" ]]; then
        echo "Error: Keystore exists at '${ks_file}', but props file '${ks_props}' is missing." >&2
        echo "Provide SPM_ANDROID_KEYSTORE_PROPS or create '${ks_props}' with KEY_ALIAS, STORE_PASS, KEY_PASS." >&2
        exit 1
    fi

    if [[ ! -f "${ks_file}" ]]; then
        echo "==> Generating persistent local Android release keystore at: ${ks_file}"
        local rand_store rand_key
        rand_store="$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')"
        # PKCS12 keystores require storepass and keypass to match.
        rand_key="${rand_store}"

        umask 077
        cat > "${ks_props}" <<EOF
KEY_ALIAS=simplepasswordmanager
STORE_PASS=${rand_store}
KEY_PASS=${rand_key}
EOF
        chmod 600 "${ks_props}"

        if command -v keytool >/dev/null 2>&1; then
            keytool -genkeypair -v \
                -keystore "${ks_file}" \
                -storetype PKCS12 \
                -alias simplepasswordmanager \
                -keyalg RSA \
                -keysize 4096 \
                -validity 10000 \
                -storepass "${rand_store}" \
                -keypass "${rand_key}" \
                -dname "CN=Simple Password Manager, O=Local Self-Signed, C=US"
        else
            echo "==> Host 'keytool' not found; initializing Android base image to generate local keystore..."
            local base_tag="spm-android-base:local"
            if [[ "${CONTAINER_TOOL}" == "podman" ]]; then
                podman build --file "${ROOT_DIR}/Dockerfile.build" --target android-base --tag "${base_tag}" "${ROOT_DIR}"
            else
                docker build --file "${ROOT_DIR}/Dockerfile.build" --target android-base --tag "${base_tag}" "${ROOT_DIR}"
            fi
            local ks_dir_abs ks_base
            ks_dir_abs="$(cd "$(dirname "${ks_file}")" && pwd)"
            ks_base="$(basename "${ks_file}")"
            "${CONTAINER_TOOL}" run --rm \
                -v "${ks_dir_abs}:/keys:Z" \
                "${base_tag}" \
                keytool -genkeypair -v \
                    -keystore "/keys/${ks_base}" \
                    -storetype PKCS12 \
                    -alias simplepasswordmanager \
                    -keyalg RSA \
                    -keysize 4096 \
                    -validity 10000 \
                    -storepass "${rand_store}" \
                    -keypass "${rand_key}" \
                    -dname "CN=Simple Password Manager, O=Local Self-Signed, C=US"
        fi
        chmod 600 "${ks_file}"
        echo "==> Keystore saved locally (NOT committed to git). Back it up if you want seamless adb install -r upgrades across machines."
    fi

    ANDROID_KS_FILE="${ks_file}"
    ANDROID_KS_PROPS="${ks_props}"
}

echo "==> Building '${PLATFORMS}' artifacts inside isolated container using ${CONTAINER_TOOL}..."

if [[ "${PLATFORMS}" == "android" ]]; then
    ensure_android_keystore
    if [[ "${CONTAINER_TOOL}" == "podman" ]]; then
        podman build \
            --file "${ROOT_DIR}/Dockerfile.build" \
            --build-arg "ANDROID_ABI=${ANDROID_ABI}" \
            --secret "id=android_keystore,src=${ANDROID_KS_FILE}" \
            --secret "id=android_keystore_props,src=${ANDROID_KS_PROPS}" \
            --target export-android \
            --output "type=local,dest=${OUT_DIR}" \
            "${ROOT_DIR}"
    else
        if ! docker buildx version >/dev/null 2>&1; then
            echo "Error: Building Android APK via Docker requires 'docker buildx' (for --secret mounts)." >&2
            exit 1
        fi
        docker buildx build \
            --file "${ROOT_DIR}/Dockerfile.build" \
            --build-arg "ANDROID_ABI=${ANDROID_ABI}" \
            --secret "id=android_keystore,src=${ANDROID_KS_FILE}" \
            --secret "id=android_keystore_props,src=${ANDROID_KS_PROPS}" \
            --target export-android \
            --output "type=local,dest=${OUT_DIR}" \
            "${ROOT_DIR}"
    fi
elif [[ "${CONTAINER_TOOL}" == "podman" ]]; then
    podman build \
        --file "${ROOT_DIR}/Dockerfile.build" \
        --build-arg "TARGET_PLATFORMS=${PLATFORMS}" \
        --target export \
        --output "type=local,dest=${OUT_DIR}" \
        "${ROOT_DIR}"
else
    if docker buildx version >/dev/null 2>&1; then
        docker buildx build \
            --file "${ROOT_DIR}/Dockerfile.build" \
            --build-arg "TARGET_PLATFORMS=${PLATFORMS}" \
            --target export \
            --output "type=local,dest=${OUT_DIR}" \
            "${ROOT_DIR}"
    else
        echo "==> 'docker buildx' plugin not detected; using classic 'docker build' + 'docker cp' export..."
        IMAGE_TAG="spm-hermetic-builder:local"
        DOCKER_BUILDKIT=0 docker build \
            --file "${ROOT_DIR}/Dockerfile.build" \
            --build-arg "TARGET_PLATFORMS=${PLATFORMS}" \
            --target builder \
            --tag "${IMAGE_TAG}" \
            "${ROOT_DIR}"
        CID="$(docker create "${IMAGE_TAG}")"
        trap 'docker rm -f "${CID}" >/dev/null 2>&1 || true' EXIT
        docker cp "${CID}:/out/." "${OUT_DIR}/"
        docker rm -f "${CID}" >/dev/null
        trap - EXIT
    fi
fi

echo ""
echo "==> Container build complete (${CONTAINER_TOOL}, platform=${PLATFORMS})! Artifacts exported to: ${OUT_DIR}"
cat "${OUT_DIR}/SHA256SUMS.txt"
