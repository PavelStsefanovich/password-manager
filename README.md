![favicon](packaging/icons/favicon.png)

# Simple Password Manager

> Offline, zero-trust password manager storing secrets in a single encrypted `.spmv` vault file (`Argon2id` + `XChaCha20-Poly1305`).

Simple Password Manager never connects to the Internet. You own your encrypted `.spmv` vault file and can sync it across computers and devices using any file-sync solution you already trust (such as Google Drive, OneDrive, or Syncthing). Because transparency matters for security tools, you can audit the codebase and build your own binary in seconds instead of trusting pre-built packages.

---

## Build & Install From Source

Choose **Option 1 (Native Scripts)** to compile directly with your OS toolchain, or **Option 2 (Container Builder)** to compile inside an isolated Docker/Podman container without installing compilers on your host machine.

### Option 1: Native Build Scripts (Zero Container Images)

#### Linux (Ubuntu / Debian)
```bash
# 1. Install Go and GTK3/WebKitGTK headers (once)
sudo apt-get update && sudo apt-get install -y golang-go gcc pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev

# 2. Build unified binary (Desktop GUI + CLI)
./scripts/build-linux.sh

# 3. Install to ~/.local/bin/spm + desktop launcher (no sudo needed)
./scripts/install-linux.sh
```
*(Headless server without GTK/WebKit? Run `./scripts/build-linux.sh --cli-only` — requires only `go`.)*

#### macOS
```bash
# 1. Install Xcode Command Line Tools & Go (once)
xcode-select --install
brew install go

# 2. Build SimplePasswordManager.app bundle (WKWebView GUI + CLI)
./scripts/build-macos.sh

# 3. Install to ~/Applications + ~/.local/bin/spm
./scripts/install-macos.sh
```

#### Windows (PowerShell)
```powershell
# 1. Install Go (once — zero C compiler / MinGW required!)
winget install GoLang.Go

# 2. Build SimplePasswordManager.exe (WebView2 GUI) + spm.exe (CLI)
.\scripts\build-windows.ps1

# 3. Install to %LOCALAPPDATA%\Programs\SimplePasswordManager + Start Menu + User PATH
.\scripts\install-windows.ps1
```

#### Android APK (Offline Compose + `gomobile` `.aar`)
```bash
# Build signed APK inside Podman/Docker (zero host Android SDK needed):
./scripts/build-android.sh --container

# Or build natively with Go + Android SDK/NDK + Gradle:
./scripts/build-android.sh

# Install privately over USB or Wireless ADB (see docs/build.md for Samsung Auto Blocker steps):
./scripts/install-android-adb.sh
```

---

### Option 2: Hermetic Container Builder (Docker or Podman — Zero Host Compilers)

If you have **Docker** or **Podman** installed, you can build Linux, Windows, and macOS CLI binaries, Linux and Windows Desktop GUIs, or the Android APK inside a disposable container:

```bash
# Auto-detects Docker or Podman (exports desktop + CLI targets to ./dist/docker/)
./scripts/build-docker.sh

# Tip: build a single platform target quickly:
./scripts/build-docker.sh --platform windows
./scripts/build-docker.sh --platform linux
./scripts/build-docker.sh --platform android
```

*(Note: Native macOS `.app` GUI bundles require Apple's Cocoa/WKWebView SDK and must be built on macOS via `./scripts/build-macos.sh`.)*

---

## Quick Start

### Desktop GUI
- **Linux / macOS:** Launch **Simple Password Manager** from your app menu, or run `spm` with no arguments.
- **Windows:** Launch **Simple Password Manager** from the Start Menu (`SimplePasswordManager.exe`).

### Terminal CLI
```bash
# Create a new encrypted vault
spm init ~/GoogleDrive/personal.spmv

# Add, list, and retrieve secrets (remembers last used vault automatically)
spm add --name "GitHub" --identity "you@example.com" --url "https://github.com"
spm list
spm get GitHub --show

# Migrate an existing v1.x SQLite (.db) vault to v2 (.spmv)
spm import-sqlite --from ~/old-vault.db --to ~/GoogleDrive/personal.spmv
```

---

## Documentation

- **[Architecture & `.spmv` Specification](docs/architecture.md)** — Cryptographic design, binary vault layout, Wails v2 WebView CSP lockdown, revision/conflict guard, and offline verification.
- **[Build & Platform Guide](docs/build.md)** — Detailed OS prerequisites, native vs. container builds, Windows 11 Smart App Control notes, and Android / Samsung `adb install` setup.
- **[Usage & Sync Guide](docs/usage.md)** — Desktop GUI walkthrough, full CLI flag reference, v1 `.db` migration, Read-Only mode, and Google Drive sync best practices.
- **[Agent Guidelines (`AGENTS.md`)](AGENTS.md)** — Repository structure, security invariants, and verification rules for contributors and coding agents.
