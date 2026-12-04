#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

ENGINE="${CONTAINER_ENGINE:-auto}"
PLATFORMS="all"
OUT_DIR="${ROOT_DIR}/dist/docker"

usage() {
    cat <<EOF
Usage: $0 [--engine auto|docker|podman] [--platform all|linux|windows|cli] [--out <dir>]

Builds binaries hermetically inside a disposable container using Docker or Podman.

Options:
  --engine <name>      Container engine: auto (default), docker, or podman
  --platform <target>  What to compile: all (default), linux, windows, or cli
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
    all|linux|windows|cli) ;;
    *)
        echo "Error: Invalid --platform '${PLATFORMS}' (expected all, linux, windows, or cli)." >&2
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

echo "==> Building '${PLATFORMS}' artifacts inside isolated container using ${CONTAINER_TOOL}..."

if [[ "${CONTAINER_TOOL}" == "podman" ]]; then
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
