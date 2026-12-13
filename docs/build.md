# Build & Installation Guide

Simple Password Manager supports two first-class build workflows:
1. **Native Platform Scripts (`scripts/build-*`)** — Compiles directly on your machine using Go and standard OS libraries. Pulls **zero** container images.
2. **Hermetic Container Builder (`Dockerfile.build` + `scripts/build-docker.sh`)** — Compiles inside a disposable Docker/Podman container so you do not need to install Go or Linux GTK/WebKit headers on your host machine.

---

## Why Linux/macOS Build 1 Binary While Windows Builds 2

- **Linux & macOS (`spm`):** Operating systems on Unix allow a single executable to run cleanly in a terminal when given arguments (`spm list`) and open a graphical window without spawning an extra terminal when launched with zero arguments (`spm` or double-clicking `SimplePasswordManager.app`).
- **Windows (`SimplePasswordManager.exe` + `spm.exe`):** Windows distinguishes between `WINDOWS_GUI` (`-ldflags="-H=windowsgui"`) and `WINDOWS_CUI` executables at the PE header level. A `windowsgui` executable detaches `stdout`/`stderr` in PowerShell and `cmd.exe`, whereas a console executable flashes an empty black console window behind the UI when double-clicked from Explorer. Building both lightweight entrypoints from the same codebase gives native behavior in both Start Menu and PowerShell—and with Wails v2 (`WebView2`), **both Windows binaries compile in pure Go (`CGO_ENABLED=0`) in seconds without needing MinGW or GCC!**

---

## Option 1: Native Builds by Platform

### Linux

#### Prerequisites
- **Go 1.27+**
- **For Desktop GUI (GTK3 + WebKitGTK):** `gcc`, `pkg-config`, `libgtk-3-dev`, `libwebkit2gtk-4.1-dev`.
  - **Ubuntu / Debian:**
    ```bash
    sudo apt-get update && sudo apt-get install -y golang-go gcc pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev
    ```
  - **Fedora:**
    ```bash
    sudo dnf install -y golang gcc pkgconf-pkg-config gtk3-devel webkit2gtk4.1-devel
    ```
  - **Arch Linux:**
    ```bash
    sudo pacman -S --needed go gcc pkgconf gtk3 webkit2gtk-4.1
    ```
  *(If only `webkit2gtk-4.0` is installed on older distros, `./scripts/build-linux.sh` automatically detects it.)*

#### Build, Install & Uninstall
```bash
# Full build (runs offline check + unit tests + builds dist/linux/spm & dist/linux/spm-cli)
./scripts/build-linux.sh

# Optional: build archive + SHA-256 checksum
./scripts/build-linux.sh --package

# Optional: build ONLY the static CLI (requires only Go — no gcc or GTK/WebKit headers)
./scripts/build-linux.sh --cli-only

# Install to ~/.local/bin/spm and ~/.local/share/applications/ (no sudo)
./scripts/install-linux.sh

# Uninstall
./scripts/uninstall-linux.sh
```

---

### macOS

#### Prerequisites
- **Xcode Command Line Tools:** `xcode-select --install`
- **Go 1.27+:** `brew install go` (or download from [go.dev/dl](https://go.dev/dl/))
  *(Uses macOS's built-in `WKWebView` framework.)*

#### Build, Install & Uninstall
```bash
# Build dist/macos/SimplePasswordManager.app (unified WKWebView GUI + CLI binary)
./scripts/build-macos.sh

# Optional: create .zip archive + .sha256 checksum
./scripts/build-macos.sh --package

# Install to ~/Applications and symlink ~/.local/bin/spm (no sudo)
./scripts/install-macos.sh

# Or install system-wide to /Applications
./scripts/install-macos.sh --system

# Uninstall
./scripts/uninstall-macos.sh
```

---

### Windows

#### Prerequisites
- **Go 1.27+:** `winget install GoLang.Go`
- **Zero C compiler required:** Uses Windows 10/11's built-in Microsoft Edge **WebView2** runtime via pure Go (`CGO_ENABLED=0`), and `build-windows.ps1` automatically embeds `favicon.ico`, the `asInvoker` + `PerMonitorV2` UAC manifest, and `VS_VERSION_INFO` PE metadata in pure Go (`packaging/windows/gensyso`) with no MinGW or `windres` required.

#### Build, Install & Uninstall (PowerShell)
```powershell
# Build dist\windows\SimplePasswordManager.exe (GUI) and dist\windows\spm.exe (CLI)
.\scripts\build-windows.ps1

# Optional: create .zip release archive + .sha256
.\scripts\build-windows.ps1 -Package

# Optional: build only spm.exe CLI
.\scripts\build-windows.ps1 -CliOnly

# Install to %LOCALAPPDATA%\Programs\SimplePasswordManager + Start Menu + User PATH (no Admin required)
.\scripts\install-windows.ps1

# Uninstall
.\scripts\uninstall-windows.ps1
```

#### Windows 11 "Smart App Control" & Unsigned Self-Built `.exe` Files
On clean Windows 11 installations, Microsoft's **Smart App Control (SAC)** (`Windows Security -> App & browser control -> Smart App Control settings`) blocks **unsigned executables that do not yet have global cloud prevalence**—without offering SmartScreen's *"More info -> Run anyway"* button. Even self-signed local certificates (`New-SelfSignedCertificate`) do not bypass SAC because SAC enforces commercial Certificate Authorities chained to the Microsoft Trusted Root Program.

To minimize heuristic false positives, our Windows build embeds full `VS_VERSION_INFO` metadata, an `asInvoker` UAC manifest, and `favicon.ico` (`packaging/windows/app.rc`), keeps Go's PE symbol tables unstripped, and runs `Unblock-File` during `install-windows.ps1`. Because Smart App Control has **no per-app allowlist or folder exception list**, if SAC is set to **On** and still blocks your unsigned `.exe`:
1. **Unblock copied files first** in PowerShell (`Unblock-File .\SimplePasswordManager.exe`).
2. **Build locally on Windows** via `.\scripts\build-windows.ps1` so the `.exe` is compiled directly onto NTFS without a cross-machine copy / Mark-of-the-Web (`Zone.Identifier`) tag.
3. **Add your app folder to Microsoft Defender Exclusions** (`Windows Security -> Virus & threat protection -> Manage settings -> Exclusions -> Add folder`, e.g. `%LOCALAPPDATA%\Programs\SimplePasswordManager`) if Defender's heuristic scanner flags a newly built binary (note: this affects Defender AV, not SAC).
4. **Sign with a Microsoft-trusted public CA certificate** (**Microsoft Azure Artifact Signing / Trusted Signing**, **Certum Open Source Code Signing**, etc.) if distributing binaries to other Windows 11 PCs with SAC enabled, or **turn Smart App Control Off** (`Windows Security -> App & browser control -> Smart App Control settings -> Off`) on personal self-build machines while keeping Defender Antivirus and SmartScreen active.

---

## Option 2: Hermetic Container Builder (Docker or Podman)

### How It Works
`Dockerfile.build` is a plain-text, multi-stage recipe in this repository:
1. On the first run, Docker/Podman pulls the upstream official `docker.io/library/golang:1.27.4-bookworm` image, installs Debian's `libgtk-3-dev` + `libwebkit2gtk-4.1-dev` + `binutils-mingw-w64-x86-64` (`windres` for Windows PE metadata), verifies `go.sum`, and **pre-compiles all third-party Go, Wails v2, GTK3/WebKitGTK, and WebView2 dependencies** into a cached build layer using identical flags before copying local source files (`cmd/`, `internal/`, `pkg/`). Subsequent warm rebuilds after code edits only recompile local packages. *(You do **not** pull any custom image hosted by this project.)*
2. It runs the zero-network dependency check, runs all unit + WebView CSP security tests, and compiles:
   - `linux/spm` (Unified Linux WebKitGTK GUI + CLI) & `linux/spm-cli` (Static Linux CLI)
   - `windows/SimplePasswordManager.exe` (Pure-Go Windows WebView2 GUI) & `windows/spm.exe` (Windows CLI)
   - `macos/spm-cli-amd64` & `macos/spm-cli-arm64` (Static macOS CLI binaries)
   - `SHA256SUMS.txt`
3. Using `FROM scratch AS export`, it copies **only** the finished binaries and install scripts out to `./dist/docker/` on your host.

### Running the Container Builder (Docker or Podman)
```bash
# Auto-detects a running Docker daemon or rootless Podman and builds all targets:
./scripts/build-docker.sh

# Build only a single target group:
./scripts/build-docker.sh --platform linux     # Linux GUI+CLI + static CLI only
./scripts/build-docker.sh --platform windows   # Windows GUI + CLI only
./scripts/build-docker.sh --platform cli       # Static CLI for Linux, Windows, and macOS

# Explicitly choose Docker vs Podman:
./scripts/build-docker.sh --engine podman
./scripts/build-docker.sh --engine docker
```

`build-docker.sh` works seamlessly across:
- **Rootless Podman** (`podman build --target export --output ...`)
- **Docker Desktop / Docker CE with Buildx** (`docker buildx build --target export --output ...`)
- **Minimal Debian/Ubuntu `docker.io` without `docker-buildx`** (automatically falls back to classic `docker build` + `docker cp`)

To pin the upstream Golang image to a specific immutable digest during your own audit (replace `podman` with `docker buildx` if using Docker):
```bash
podman build \
  --build-arg GO_IMAGE=docker.io/library/golang:1.27.4-bookworm@sha256:<digest> \
  --target export \
  --output type=local,dest=./dist/docker \
  -f Dockerfile.build .
```

---

## Android Build & Private `adb install` Guide (Phase 3)

The Android application (`android/`) wraps `pkg/mobile` via `gomobile bind`, carries **zero `android.permission.INTERNET`** in `AndroidManifest.xml`, signs with a persistent local keystore generated on your own computer, and installs privately via `adb` without publishing to any store or needing Google Play Console setup.

### Building the Signed APK

#### Option A: Container Build (Podman or Docker — Zero Host Android SDK/NDK Needed)
```bash
# Builds vault.aar via gomobile, runs Go + Android JVM unit tests, verifies zero INTERNET permission,
# and signs dist/android/SimplePasswordManager.apk (default arm64-v8a; pass --abi all for universal)
./scripts/build-android.sh --container

# Or invoke build-docker.sh directly (exports to dist/docker/android/SimplePasswordManager.apk):
./scripts/build-docker.sh --platform android
```

#### Option B: Native Host Build
Requires Go 1.27+, `gomobile`/`gobind`, OpenJDK 17, Gradle 8.11+, Android SDK (API 35 + Build-Tools 35), and Android NDK:
```bash
./scripts/build-android.sh
```

> **Local Signing Keystore:** Both build modes store your persistent self-signed keystore and metadata at `~/.config/SimplePasswordManager/android-release.keystore` and `~/.config/SimplePasswordManager/android-keystore.env` (`chmod 600`, never committed to git or baked into container layers). Back up both files so future `adb install -r` updates preserve app data and SAF permissions cleanly.

### Verifying Zero Network Permissions
You can inspect the built APK directly:
```bash
aapt2 dump permissions dist/android/SimplePasswordManager.apk
# Or: apkanalyzer manifest permissions dist/android/SimplePasswordManager.apk
# Expected: android.permission.INTERNET is NOT listed.
```

### Installing Privately via `adb` (Including Samsung Galaxy Devices)

Use the helper script for USB or Wireless Debugging:
```bash
# USB Debugging (auto-detects single connected device and runs adb install -r)
./scripts/install-android-adb.sh

# Wireless Debugging (guided prompt: Connect IP:port -> Pairing popup IP:port + code)
./scripts/install-android-adb.sh --wireless
```

> **WSL2 Note:** WSL2 does not expose Windows USB ports by default, so `adb devices` inside WSL2 will not see a USB-cabled phone without USB/IP forwarding. Either run `./scripts/install-android-adb.sh --wireless` over Wi-Fi from WSL2, or run `adb.exe install -r ...` from Windows PowerShell.

#### Samsung One UI "Auto Blocker" Note (One UI 6.0 / 6.1.1 / 7 / 8+)
Samsung enables **Auto Blocker** by default on modern Galaxy devices, which greys out *USB debugging* and blocks `adb install` commands while active. Because Auto Blocker only checks at **installation time** (not when running already-installed apps), follow these exact steps:

1. On your Samsung phone, open **Settings -> Security and privacy -> Auto Blocker** and toggle it **OFF** temporarily.
2. Open **Settings -> Developer options** *(if hidden, go to Settings -> About phone -> Software information and tap **Build number** 7 times)*.
3. Choose either connection method:
   - **USB Cable:** Toggle **USB debugging -> ON**, plug in your cable, and tap **Allow** on the RSA fingerprint prompt.
   - **Wireless Debugging (Wi-Fi, no cable):** Toggle **Wireless debugging -> ON**, tap the **Wireless debugging** text (not just the toggle) to note the main screen's **IP address & Port**, then tap **Pair device with pairing code** (keeping the popup open) and run:
     ```bash
     ./scripts/install-android-adb.sh --wireless
     # Or non-interactively:
     ./scripts/install-android-adb.sh --pair <phone-ip>:<pairing-port> --connect <phone-ip>:<connect-port>
     ```
4. Once `adb install -r` completes, **harden your phone again immediately:** turn **USB debugging** / **Wireless debugging -> OFF**, and turn **Settings -> Security and privacy -> Auto Blocker -> ON**. Simple Password Manager will continue to launch, unlock vaults, and read/write via Google Drive SAF normally with Auto Blocker enabled.
