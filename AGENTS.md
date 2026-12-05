# AGENTS.md — Contributor & Coding Agent Guide

## Project Summary

**Simple Password Manager** is a strictly offline, zero-trust, single-file password manager written in Go (with Wails v2 OS WebView + strict CSP for Desktop GUI and a thin Kotlin/Jetpack Compose wrapper via `gomobile` planned for Phase 3 Android).

## Git & Workflow Rules (CRITICAL)

1. **Active Branch:** All v2 work happens on local branch `v2` or feature branches created off that branch - ask the user whether to create feature branch.
2. **NEVER Run `git push`:** Remote GitHub access is protected by hardware YubiKey authentication, and the repository owner reviews all commits locally before pushing. Never execute `git push` or modify remote refs unless explicitly instructed.

---

## Repository Layout

```text
cmd/
  spm/            Unified entrypoint (Linux/macOS: 0 args -> GUI, >=1 args -> CLI; Windows: GUI)
  spm-cli/        Pure-Go static CLI entrypoint (CGO_ENABLED=0; builds spm.exe on Windows)
internal/
  assets/         Embedded PNG icons (//go:embed)
  cli/            CLI subcommand router, flags, and terminal password prompts
  config/         OS-specific config.json loader/saver (vault_path, default_theme, timeouts)
  gui/            Wails v2 Desktop UI backend, StrictCSP middleware, & locked-down frontend/
  version/        Single source of truth for version & app identifiers
pkg/
  vault/          Core .spmv binary format, Argon2id + XChaCha20-Poly1305 AEAD, CRUD, conflict guard
  vault/legacy/   Pure-Go read-only SQLite3 B-tree reader & Fernet v1 migrator
  mobile/         gomobile-strict facade for Phase 3 Android (.aar) bindings
packaging/
  icons/          Platform icons (.png, .ico, .icns)
  windows/        Windows PE VERSIONINFO & PerMonitorV2 app manifest (app.rc / app.manifest)
scripts/          Native per-OS build/install/uninstall scripts + Hermetic Container Builder wrapper
docs/             Detailed architecture, build, and usage documentation
Dockerfile.build  Multi-stage hermetic container build recipe (Docker & Podman, with pre-compiled Go/Wails dependency cache)
```

---

## Non-Negotiable Security Invariants

1. **Zero Network Access:**
   - Never import `net`, `net/http`, `net/rpc`, or any networking client package in `pkg/vault`, `pkg/mobile`, `internal/config`, `internal/cli`, or `cmd/spm-cli`.
   - `internal/gui` uses `net/http` **only** for Wails's in-process virtual `AssetServer` middleware (`wails://`) — never open TCP listeners, sockets, or outbound HTTP clients.
   - On Android (Phase 3), `AndroidManifest.xml` must **never** request `android.permission.INTERNET`.
2. **Desktop WebView Lockdown (`internal/gui`):**
   - Preserve `StrictCSP` (`default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';`) in both `csp.go` middleware and `<meta http-equiv="Content-Security-Policy">` in `frontend/index.html`.
   - Keep `EnableFraudulentWebsiteDetection: false` and `EnableDefaultContextMenu: false` in `internal/gui/run.go`.
   - Never use `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, `fetch`, `XMLHttpRequest`, `WebSocket`, inline `<script>`/`<style>`, inline `style=`, or inline event attributes (`onclick=`) in `internal/gui/frontend/`. Always render untrusted vault strings via `.textContent` / `.value`.
   - `OpenHomePage()` must only ever pass the static `version.HomePage` constant to `runtime.BrowserOpenURL` (never accept an arbitrary URL parameter from the WebView).
3. **Full-Vault Authenticated Encryption (`.spmv`):**
   - Never store plaintext secret names, URLs, usernames, counts, or standalone password hashes outside the `XChaCha20-Poly1305` ciphertext.
   - Always generate a fresh 24-byte random `Nonce` (`crypto/rand`) on **every** vault write, and bind all 55 header bytes (`0..54`) as AEAD `AAD`.
   - Regenerate the 16-byte `Salt` whenever `ChangePassword` is called.
4. **Secret Handling Hygiene:**
   - Never print plaintext passwords/secrets in error messages, logs, or default `spm get` output (require explicit `--show` or `--field secret`).
   - Never accept master passwords or secrets via CLI command-line flags (`os.Args`); use interactive masked terminal input (`term.ReadPassword`) or `--password-stdin` / `--secret-stdin`.
   - Zero temporary derived keys and decrypted byte slices with `clear(...)`.
5. **Sync Safety & Read-Only Enforcement:**
   - Preserve monotonic `revision` increments on every mutation and `ErrVaultModifiedExternally` baseline checks in `SaveFile` / `CheckConflictBytes`.
   - All mutating methods must check `readOnly` and return `ErrReadOnlyVault` when active.
6. **`gomobile` Type Discipline (`pkg/mobile`):**
   - Exported signatures in `pkg/mobile` must strictly use `gomobile`-bindable types (`bool`, `int`, `int64`, `float64`, `string`, `[]byte`, `error`, and pointers to exported structs in `pkg/mobile`). Avoid exposing `uint64`, `uint32`, `time.Time`, or slices of structs in `pkg/mobile` public methods.

---

## Build & Verification Commands

Always run these checks after modifying Go code:

```bash
# 1. Verify zero network imports in core & CLI
go list -deps ./pkg/vault/... ./pkg/mobile/... ./internal/cli/... ./cmd/spm-cli | grep -E '^(net|net/http)$' && exit 1 || echo "OK"

# 2. Run unit, migration, and WebView CSP/backend tests (with race detector)
go test -v -race ./pkg/... ./internal/config/... ./internal/cli/...
CGO_ENABLED=0 go test -v ./internal/gui/...

# 3. Verify pure-Go static CLI & Windows Wails GUI cross-compilation
CGO_ENABLED=0 go build -trimpath ./cmd/spm-cli
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -tags desktop,production -trimpath -ldflags="-H=windowsgui" ./cmd/spm

# 4. Full native Linux build (requires gcc, pkg-config, libgtk-3-dev, libwebkit2gtk-4.1-dev)
./scripts/build-linux.sh
```

---

## Phase 3 Android Implementation Checklist

When implementing Phase 3 (`android/`):
- Bind `pkg/mobile` via `gomobile bind -target=android -androidapi 26 -o android/app/libs/vault.aar ./pkg/mobile`.
- Omit `android.permission.INTERNET` completely and verify the compiled APK with `apkanalyzer manifest permissions` / `aapt dump permissions`.
- Support opening/saving `.spmv` vaults via both Android **Storage Access Framework (SAF)** (`ACTION_OPEN_DOCUMENT` / `ACTION_CREATE_DOCUMENT` with `takePersistableUriPermission` for Google Drive) and local files.
- Default every unlocked Android session to **Read-Only mode** with an explicit *"Enable Editing"* toggle, and invoke `Session.CheckConflictJSON` before writing changes.
- Enable `WindowManager.LayoutParams.FLAG_SECURE`, Android 13+ `ClipDescription.EXTRA_IS_SENSITIVE` clipboard masking + auto-clear timer, and background/inactivity auto-lock.
- Provide `scripts/build-android.sh` (using a user-local keystore, never committed to git), extend `Dockerfile.build` with an optional Android stage, and provide `scripts/install-android-adb.sh` supporting USB & Wireless Debugging (with Samsung Auto Blocker instructions).
