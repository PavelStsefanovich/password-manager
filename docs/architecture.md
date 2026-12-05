# Architecture & Cryptographic Specification

## Design Philosophy

Simple Password Manager v2 is built around four strict principles:
1. **Strictly Offline:** Zero internet access, zero telemetry, zero cloud SDKs. Syncing is delegated entirely to external file-sync tools chosen by the user.
2. **Full-Vault Encryption:** Unlike v1.x (which encrypted secret values with Fernet inside a plaintext SQLite schema that left `name`, `url`, timestamps, and a single-round SHA-256 `password_hash` visible), v2 encrypts **100% of vault metadata and secret entries** inside a single authenticated envelope (`.spmv`).
3. **Stream & Cloud-Sync Friendly:** Reading and writing the vault as a single atomic byte stream avoids SQLite POSIX file-locking corruption on cloud drives and works natively over Android's stream-based **Storage Access Framework (SAF)** (`content://` URIs).
4. **Shared Auditable Core:** One small pure-Go package (`pkg/vault`) powers the CLI, the Wails v2 Desktop GUI, and (via `pkg/mobile` + `gomobile`) the Android app.

---

## Component Overview

```mermaid
flowchart TD
    subgraph Core["Shared Pure-Go Core (Zero Network Imports)"]
        Vault["pkg/vault\n.spmv encode/decode, Argon2id + XChaCha20-Poly1305\nCRUD, search, Read-Only & revision conflict guard"]
        Legacy["pkg/vault/legacy\nPure-Go v1 SQLite (.db) B-tree reader & Fernet decryptor"]
        Mobile["pkg/mobile\ngomobile-compatible Session facade"]
        Config["internal/config\nOS-native config.json manager"]
    end

    CLI["internal/cli + cmd/spm-cli\nStatic pure-Go CLI (CGO_ENABLED=0)"]
    GUI["internal/gui + cmd/spm\nWails v2 (OS WebView) + Strict CSP + 5m ActivityMonitor"]
    Android["android/\nKotlin + Jetpack Compose + SAF + FLAG_SECURE"]

    CLI --> Vault
    CLI --> Legacy
    CLI --> Config
    GUI --> Vault
    GUI --> Legacy
    GUI --> Config
    Mobile --> Vault
    Android -. "gomobile .aar" .-> Mobile
```

### Package Boundaries
- `pkg/vault`: Core `.spmv` format, `Argon2id` key derivation, `XChaCha20-Poly1305` AEAD, CRUD operations, Read-Only state enforcement, and SHA-256/revision conflict detection.
- `pkg/vault/legacy`: Self-contained, pure-Go read-only SQLite 3 table B-tree parser and `PBKDF2-HMAC-SHA256` + `Fernet` (`AES-128-CBC` + `HMAC-SHA256`) decryptor for migrating v1.x `.db` vaults without requiring `cgo` or external SQLite libraries.
- `pkg/mobile`: `gomobile`-strict wrapper around `pkg/vault` using only `gomobile`-supported primitive/slice types (`bool`, `int`, `int64`, `string`, `[]byte`, `error`) so `gomobile bind` generates `android/app/libs/vault.aar` without touching core packages.
- `android/`: Kotlin + Jetpack Compose Material 3 Android app wrapping `vault.aar`, enforcing zero `INTERNET` permission in `AndroidManifest.xml`, `FLAG_SECURE`, SAF (`content://`) + local app-private `.spmv` storage, automatic scoped Read-Only mode with pre-mutation sync conflict guard, local `BiometricPrompt` + `AndroidKeyStore` unlock, and configurable background/inactivity auto-lock + `EXTRA_IS_SENSITIVE` clipboard auto-clear.
- `internal/config`: Per-OS configuration storage (`~/.config/SimplePasswordManager/config.json` on Linux, `~/Library/Application Support/SimplePasswordManager/config.json` on macOS, `%LOCALAPPDATA%\SimplePasswordManager\config.json` on Windows).
- `internal/cli`: Terminal subcommand router (`init`, `list`, `get`, `add`, `edit`, `rm`, `info`, `passwd`, `import-sqlite`) using `golang.org/x/term` for masked password input.
- `internal/gui`: Wails v2 Desktop UI backend, strict CSP `AssetServer` middleware, zero-npm embedded HTML/CSS/JS frontend (`internal/gui/frontend/`), and background inactivity monitor.
- `cmd/spm`: Unified entrypoint on Linux and macOS (`0` args -> Desktop GUI; `>=1` args -> CLI without initializing GTK/WebKit or WKWebView), and pure-Go Windows GUI entrypoint (`CGO_ENABLED=0 -H=windowsgui`).
- `cmd/spm-cli`: Pure-Go (`CGO_ENABLED=0`) CLI entrypoint used for `spm.exe` on Windows and headless CLI builds on any OS.

---

## Desktop WebView Lockdown (`internal/gui`)

The Desktop GUI uses **Wails v2**, which renders an embedded HTML/CSS/JS UI inside the operating system's native WebView (**WebView2** on Windows, **WKWebView** on macOS, **WebKitGTK** on Linux) and communicates with Go exclusively over Wails's in-process `postMessage` IPC bridge (no localhost TCP server or open network ports).

Because a WebView is a full browser engine, `internal/gui` enforces strict defense-in-depth containment:

1. **Strict Zero-Egress Content Security Policy (`StrictCSP` in `internal/gui/csp.go`):**
   Attached as an HTTP response header by Wails's internal virtual `AssetServer` (`wails://`) **and** mirrored in `<meta http-equiv="Content-Security-Policy">` inside `index.html`:
   ```text
   default-src 'none';
   script-src 'self';
   style-src 'self';
   img-src 'self' data:;
   font-src 'self';
   connect-src 'none';
   frame-src 'none';
   object-src 'none';
   base-uri 'none';
   form-action 'none';
   ```
   This guarantees the WebView cannot execute inline scripts/styles, load external fonts/images, open WebSockets/`fetch()`/`XMLHttpRequest` connections, or submit forms externally.
2. **Additional Browser Security Headers:**
   `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()`.
3. **XSS-Immune DOM Rendering (`app.js`):**
   - Zero `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval()`, `new Function()`, or inline event handlers (`onclick=`).
   - All vault fields (`name`, `identity`, `url`, `notes`, `secret`) are written strictly via `.textContent` and `.value`, so storing literal HTML like `<script>alert(1)</script>` in a secret's notes renders safely as inert text.
   - `ListSecrets` returns only non-sensitive summaries (`ID`, `Name`, `Identity`, `URL`, timestamps); plaintext `Secret` and `Notes` are fetched on demand only when opening a specific entry (`GetSecret`).
4. **OS Telemetry Suppression:**
   `EnableFraudulentWebsiteDetection: false` ensures WebView2 / WKWebView does not send URLs or page metadata to external SmartScreen/SafeBrowsing cloud endpoints, and `EnableDefaultContextMenu: false` disables browser context menus in production builds.
5. **Hardcoded External Link Launcher (`OpenHomePage`):**
   Clicking the About dialog homepage invokes `Backend.OpenHomePage()` with zero arguments, calling `runtime.BrowserOpenURL(ctx, version.HomePage)` with a compile-time constant URL so the project page opens in the user's external OS browser without relaxing WebView `StrictCSP` or exposing an arbitrary URL opener.
6. **Privacy-Shielded Inactivity Lock:**
   Upon entering the inactivity warning countdown, the backend emits `inactivity:warning` (rendering an opaque `#inactivityModal` privacy shield over the entire viewport) before unminimizing, showing, and pinning the window on top (`WindowUnminimise`, `WindowShow`, `WindowSetAlwaysOnTop(ctx, true)`), preventing any underlying vault entries or revealed secrets from leaking on screen while idle.

---

## `.spmv` v1 Binary File Format

Every `.spmv` file consists of a **55-byte binary header** followed immediately by the **`XChaCha20-Poly1305` ciphertext and 16-byte Poly1305 authentication tag**.

### Header Layout (`55 bytes`)

| Byte Offset | Size | Type | Field | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0..3` | `4 B` | `[4]byte` | `Magic` | ASCII `"SPMV"` (`0x53 0x50 0x4D 0x56`) |
| `4` | `1 B` | `uint8` | `Version` | Format version (`0x01`) |
| `5` | `1 B` | `uint8` | `KDFID` | `0x01` = `Argon2id` |
| `6..9` | `4 B` | `uint32 LE` | `MemoryKiB` | Argon2id memory cost in KiB (default `65536` = 64 MiB; bounded `[8192, 1048576]`) |
| `10..13` | `4 B` | `uint32 LE` | `Iterations` | Argon2id time parameter (default `3`; bounded `[1, 32]`) |
| `14` | `1 B` | `uint8` | `Parallelism` | Argon2id threads/lanes (default `4`; bounded `[1, 16]`) |
| `15..30` | `16 B` | `[16]byte` | `Salt` | Random `crypto/rand` salt (regenerated on vault creation & `ChangePassword`) |
| `31..54` | `24 B` | `[24]byte` | `Nonce` | Random `crypto/rand` 192-bit XChaCha20 nonce (regenerated on **every** save) |

### Cryptographic Construction
1. **Key Derivation (`Argon2id`):**
   `Key = Argon2id(password, Salt, Iterations=3, Memory=64 MiB, Parallelism=4, KeyLen=32)`
   Memory-hard derivation resists GPU/ASIC brute-force attacks. There is **no** separate password hash stored in the file; successful AEAD tag verification proves knowledge of the master password.
2. **Authenticated Encryption (`XChaCha20-Poly1305` with Header `AAD`):**
   - The 24-byte extended nonce of `XChaCha20-Poly1305` makes random per-save nonce generation safe against collisions without maintaining stateful counters.
   - All 55 header bytes (`raw[0:55]`) are passed as **Additional Authenticated Data (`AAD`)**. Any bit-flip in `Version`, KDF parameters, `Salt`, or `Nonce` causes authentication to fail immediately with `ErrInvalidPassword`.
3. **Memory Hygiene:**
   Derived 32-byte keys and temporary plaintext byte buffers are zeroed via Go's `clear()` immediately after sealing/opening, and `Vault.Close()` scrubs in-memory secret structs on window close or inactivity timeout.

### Decrypted JSON Payload Schema

```json
{
  "schema_version": 1,
  "revision": 4,
  "next_id": 3,
  "created_at": "2026-12-03T22:00:00Z",
  "updated_at": "2026-12-03T22:45:12Z",
  "secrets": [
    {
      "id": 1,
      "name": "GitHub",
      "identity": "user@example.com",
      "secret": "example-secret-value",
      "url": "https://github.com",
      "notes": "2FA backup codes...",
      "created_at": "2026-12-03T22:05:00Z",
      "updated_at": "2026-12-03T22:45:12Z"
    }
  ]
}
```

---

## Atomic Writes & Cloud-Sync Conflict Protection

1. **Monotonic `revision` & `updated_at`:** Every mutating operation (`AddSecret`, `UpdateSecret`, `DeleteSecret`, `ImportSecrets`, `ChangePassword`) increments `revision` by `1` and updates `updated_at` in UTC.
2. **Baseline Digest Check (`ErrVaultModifiedExternally`):**
   When a `.spmv` vault is unlocked, the `Vault` instance records the SHA-256 digest and `revision` of the opened byte stream. Before overwriting the same file path (`SaveFile(path, false)`), it re-reads the on-disk file's digest:
   - If another device synced a newer copy while the vault was open locally, `SaveFile` aborts with `ErrVaultModifiedExternally` (reporting both the opened revision and the newer on-disk revision/timestamp if unlocked with the same password) instead of silently clobbering remote edits.
   - In the Desktop GUI, a confirmation dialog lets the user cancel (preserving the synced file) or explicitly force-overwrite; in the CLI, `--force` overrides the guard.
3. **Crash-Safe Atomic File Replacement:**
   `SaveFile` writes encrypted bytes to a hidden `.tmp` sibling in the same directory, calls `fsync`, closes the descriptor, and atomically renames over the target path so cloud-sync watchers never upload a half-written file.

---

## Verifying Offline Guarantees Yourself

Anyone auditing a checkout can verify in one command that the core vault engine, mobile library, and CLI do not even compile Go's `net` or `net/http` packages:

```bash
go list -deps ./pkg/vault/... ./pkg/mobile/... ./internal/cli/... ./cmd/spm-cli | grep -E '^(net|net/http)$'
# Expected output: empty (0 matches)
```

*(Note: `internal/gui` imports `net/http` strictly for Wails's in-process `assetserver.Options.Middleware` virtual handler interface (`wails://`), which serves embedded assets with `StrictCSP` and binds zero TCP ports. The desktop frontend security tests in `internal/gui/backend_test.go` verify zero network APIs and exact `StrictCSP` enforcement.)*
