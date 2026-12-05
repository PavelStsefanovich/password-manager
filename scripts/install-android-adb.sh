#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
APP_ID="com.pavelstsefanovich.simplepasswordmanager"

APK_PATH=""
SERIAL=""
PAIR_ADDR=""
PAIR_CODE=""
CONNECT_ADDR=""
WIRELESS=false
UNINSTALL=false

usage() {
    cat <<EOF
Usage: $0 [options]

Installs (or uninstalls) the locally built Simple Password Manager APK over USB or Wireless ADB.

Options:
  --apk <path>         Path to APK (default: dist/android/SimplePasswordManager.apk or dist/docker/android/SimplePasswordManager.apk)
  --serial <id>        Target ADB device serial (required if multiple devices are attached)
  --pair <ip:port>     Pair with Android Wireless Debugging first (prompts for 6-digit pairing code)
  --connect <ip:port>  Connect to Android Wireless Debugging endpoint
  --wireless           Interactive prompt for Wireless Debugging pair/connect
  --uninstall          Uninstall ${APP_ID} from the target device
  -h, --help           Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --apk)
            APK_PATH="${2:-}"
            shift 2
            ;;
        --serial)
            SERIAL="${2:-}"
            shift 2
            ;;
        --pair)
            PAIR_ADDR="${2:-}"
            shift 2
            ;;
        --connect)
            CONNECT_ADDR="${2:-}"
            shift 2
            ;;
        --wireless)
            WIRELESS=true
            shift
            ;;
        --uninstall)
            UNINSTALL=true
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

if ! command -v adb >/dev/null 2>&1; then
    echo "Error: 'adb' not found in PATH. Install Android Platform Tools (e.g. 'sudo apt-get install android-sdk-platform-tools' or 'adb')." >&2
    exit 1
fi

if [[ "${WIRELESS}" == "true" && -z "${PAIR_ADDR}" && -z "${CONNECT_ADDR}" ]]; then
    echo "=== Android Wireless Debugging Setup ==="
    echo ""
    echo "Step 1 (Connect address):"
    echo "  On your phone, open: Settings -> Developer options -> Wireless debugging"
    echo "  (tap the 'Wireless debugging' text itself, not just the toggle)."
    echo "  Look at 'IP address & Port' shown on that main screen (e.g. 192.168.1.45:41283)."
    read -r -p "Enter Wireless debugging connect IP:port: " CONNECT_ADDR
    echo ""
    echo "Step 2 (Pairing - only needed the first time from this PC):"
    echo "  Tap 'Pair device with pairing code' and KEEP that popup open on your phone."
    echo "  The popup shows a DIFFERENT port number and a 6-digit Wi-Fi pairing code."
    read -r -p "Enter pairing IP:port from popup (or leave blank if already paired): " PAIR_ADDR
    if [[ -n "${PAIR_ADDR}" ]]; then
        read -r -p "Enter 6-digit Wi-Fi pairing code from popup: " PAIR_CODE
    fi
fi

if [[ -n "${PAIR_ADDR}" ]]; then
    echo "==> Pairing with ${PAIR_ADDR}..."
    if [[ -n "${PAIR_CODE}" ]]; then
        adb pair "${PAIR_ADDR}" "${PAIR_CODE}"
    else
        adb pair "${PAIR_ADDR}"
    fi
fi

if [[ -n "${CONNECT_ADDR}" ]]; then
    echo "==> Connecting to ${CONNECT_ADDR}..."
    adb connect "${CONNECT_ADDR}"
fi

mapfile -t DEVICES < <(adb devices | awk 'NR>1 && $2=="device" {print $1}')
if [[ -z "${SERIAL}" ]]; then
    if [[ ${#DEVICES[@]} -eq 0 ]]; then
        echo ""
        echo "Error: No authorized ADB devices detected." >&2
        echo "Checklist:" >&2
        echo "  1. Enable Developer options -> USB debugging (or Wireless debugging)." >&2
        echo "  2. On Samsung Galaxy (One UI 6+): temporarily turn OFF Settings -> Security and privacy -> Auto Blocker before installing." >&2
        echo "  3. Accept the 'Allow USB debugging' RSA prompt on your phone screen." >&2
        exit 1
    elif [[ ${#DEVICES[@]} -gt 1 ]]; then
        echo "Error: Multiple ADB devices detected: ${DEVICES[*]}" >&2
        echo "Re-run with --serial <device-id>." >&2
        exit 1
    fi
    SERIAL="${DEVICES[0]}"
fi

ADB_ARGS=(-s "${SERIAL}")

if [[ "${UNINSTALL}" == "true" ]]; then
    echo "==> Uninstalling ${APP_ID} from ${SERIAL}..."
    adb "${ADB_ARGS[@]}" uninstall "${APP_ID}"
    exit 0
fi

if [[ -z "${APK_PATH}" ]]; then
    if [[ -f "${ROOT_DIR}/dist/android/SimplePasswordManager.apk" ]]; then
        APK_PATH="${ROOT_DIR}/dist/android/SimplePasswordManager.apk"
    elif [[ -f "${ROOT_DIR}/dist/docker/android/SimplePasswordManager.apk" ]]; then
        APK_PATH="${ROOT_DIR}/dist/docker/android/SimplePasswordManager.apk"
    else
        echo "Error: No APK found at dist/android/SimplePasswordManager.apk or dist/docker/android/SimplePasswordManager.apk." >&2
        echo "Build first with: ./scripts/build-android.sh --container (or ./scripts/build-docker.sh --platform android)" >&2
        exit 1
    fi
fi

if [[ ! -f "${APK_PATH}" ]]; then
    echo "Error: APK file not found: ${APK_PATH}" >&2
    exit 1
fi

# Verify zero INTERNET permission when aapt2 or apkanalyzer is available locally.
if command -v aapt2 >/dev/null 2>&1; then
    if aapt2 dump permissions "${APK_PATH}" | grep -q "android.permission.INTERNET"; then
        echo "SECURITY ERROR: Refusing to install APK with android.permission.INTERNET!" >&2
        exit 1
    fi
elif command -v apkanalyzer >/dev/null 2>&1; then
    if apkanalyzer manifest permissions "${APK_PATH}" | grep -q "android.permission.INTERNET"; then
        echo "SECURITY ERROR: Refusing to install APK with android.permission.INTERNET!" >&2
        exit 1
    fi
fi

echo "==> Installing ${APK_PATH} onto device ${SERIAL}..."
if ! adb "${ADB_ARGS[@]}" install -r "${APK_PATH}"; then
    echo "" >&2
    echo "Installation failed." >&2
    echo "  - If you are on a Samsung Galaxy device, make sure Settings -> Security and privacy -> Auto Blocker is OFF during installation." >&2
    echo "  - If the APK was previously signed with a different keystore, uninstall the old app first: $0 --serial ${SERIAL} --uninstall" >&2
    exit 1
fi

echo ""
echo "==> Installed Simple Password Manager successfully on ${SERIAL}!"
echo "    Post-install hardening:"
echo "      1. Turn OFF USB debugging / Wireless debugging in Developer options."
echo "      2. Samsung Galaxy: Re-enable Settings -> Security and privacy -> Auto Blocker -> ON."
