# Usage & Cloud Sync Guide

## 1. Desktop GUI Guide

### Creating or Opening a Vault
1. Launch **Simple Password Manager** (`spm` with no arguments on Linux/macOS, or `SimplePasswordManager.exe` on Windows).
2. On first launch, the **Open / Create New Vault** modal lets you switch between **Open** and **Create New** tabs. Choose **Create New**, browse to a location for your `.spmv` vault file (for example, inside your synced Google Drive or OneDrive folder), and set a strong Master Password.
3. On subsequent launches, the **Open Vault** modal automatically pre-fills your most recently used vault path.
   - You can switch between multiple `.spmv` vaults, lock the current vault (**Vault -> Lock Vault**), or create new vaults anytime from the top **Vault** menu.
   - **Automatic Read-Only Protection:** Every vault stays in **Read-Only mode by default** while browsing, searching, or viewing/copying secrets. Writes are unlocked automatically only when you click **`(+)` Add**, the **pencil (Edit)** icon inside View Secret, or **Change Master Password...**, and the vault returns to Read-Only immediately once saved or cancelled.

### Managing Secrets
- **Instant Search & Sort:** The **Search** bar receives focus automatically as soon as you unlock or create a vault (or press `Ctrl+F` / `Cmd+F` anytime) so you can start typing immediately to filter across `Name`, `Identity`, and `URL` (press `Enter` to open View Secret when narrowed down to a single match). Click any column header (`Name`, `Identity`, `URL`, `Updated`) to toggle ascending `↑` / descending `↓` sort order.
- **View, Edit & Delete:**
  - **Add:** Click the **`(+)`** icon button on the left of the toolbar to create a new secret.
  - **View:** Double-click any secret row to open the crisp read-only secret modal. Use the eye icon to reveal/hide the password, select text directly, or click the copy icon next to `Name`, `Identity`, `Secret`, or `URL` (copied icons flash a green checkmark for 2 seconds; copied `Secret` values also auto-clear from the clipboard after a configurable 5–120s timeout—30s default—or immediately when locking/closing if unchanged).
  - **Edit & Delete:** Inside the View Secret modal (when the vault is unlocked in editable mode), click the **pencil (Edit)** icon in the bottom-left to switch into Edit Mode. A **trash (Delete)** icon appears in the bottom-left of Edit Mode (hidden in View-Only mode) so deletions require intentional Edit Mode entry plus confirmation.
- **Theme Switcher:** By default, the app follows your OS-wide Light/Dark setting (`System`). Once a vault is unlocked, switch themes anytime from the **Theme icon** (`monitor` / `sun` / `moon`) in the top bar or configure **Default Theme** inside **Settings** (gear icon)—your choice is saved as `"default_theme"` in `config.json`.
- **Status Bar & About Info:** The bottom status bar displays your current operation status on the left and the total secret count plus active vault path on the right (hover for the full path). Open **About** (info icon) to inspect version/crypto details or click the project homepage URL to open it in your external OS browser.
- **Master Password Rotation:** Choose **Vault -> Change Master Password...** to re-encrypt the vault with a new password and a freshly generated 16-byte Argon2id salt.
- **Inactivity Auto-Lock:** By default, after **4 minutes** of inactivity a warning countdown modal appears (`Keep Open`) behind an opaque privacy shield—unminimizing and raising the window above other windows (`AlwaysOnTop`, subject to Wayland compositor rules) while masking underlying entries—and at **5 minutes** the in-memory vault and any pending copied secret in the clipboard are scrubbed and the app closes. Customize timeouts (including clipboard clear 5–120s) and Default Theme via **Settings** (gear icon).

---

## 2. Terminal CLI Reference

On Linux and macOS, the installed `spm` binary serves both GUI (no arguments) and CLI (any argument). On Windows, `spm.exe` provides the CLI.

> **Security Note:** Never pass passwords as command-line flags (which leak to shell history and process listings). `spm` prompts interactively with echo disabled, or reads from standard input via `--password-stdin` / `--secret-stdin` for scripts.

### Commands

#### `spm init` — Create a new `.spmv` vault
```bash
spm init ~/GoogleDrive/vault.spmv
```

#### `spm list` (`ls`) — List or search entries
```bash
# Uses last opened vault from config.json by default
spm list

# Filter entries matching a keyword in Name, Identity, or URL
spm list --search github

# Specify a different vault file or output JSON
spm list --vault ~/work.spmv --json
```

#### `spm get` (`show`) — Retrieve an entry by ID or name
```bash
# Displays metadata with Secret masked by default
spm get GitHub

# Reveal plaintext secret in terminal output
spm get GitHub --show

# Print ONLY a single raw field (ideal for piping to clipboard tools like xclip / wl-copy / pbcopy / clip)
spm get GitHub --field secret | wl-copy
```

#### `spm add` — Add a secret
```bash
# Interactive prompts for missing fields & masked secret input
spm add --name "ProtonMail" --identity "me@proton.me" --url "https://mail.proton.me"

# Non-interactive scripting (line 1 = master password, line 2 = secret value)
printf '%s\n%s\n' "$MASTER_PW" "$NEW_SECRET" | \
  spm add --vault ~/vault.spmv --name "API Token" --password-stdin --secret-stdin
```

#### `spm edit` (`update`) — Modify an existing secret
```bash
# Update username/URL while keeping existing secret value
spm edit ProtonMail --identity "new@proton.me"

# Prompt interactively for a new secret value
spm edit ProtonMail --prompt-secret
```

#### `spm rm` (`delete`) — Delete a secret
```bash
spm rm ProtonMail
# Skip interactive confirmation:
spm rm 4 --yes
```

#### `spm info` — Inspect vault metadata & revision
```bash
spm info
# Prints path, format/schema version, monotonic Revision, secret count, Argon2id params, and timestamps
```

#### `spm passwd` — Rotate master password
```bash
spm passwd --vault ~/GoogleDrive/vault.spmv
```

---

## 3. Migrating From v1.x SQLite (`.db`) Vaults

v2 includes a built-in, offline migrator that reads v1.x PySide SQLite `.db` vaults (`PBKDF2-HMAC-SHA256` + `Fernet`) and writes a fully encrypted `.spmv` vault preserving all entries and timestamps:

- **Via Desktop GUI:** Click **Vault -> Import v1 SQLite (.db)...**, choose your `.db` file and destination `.spmv` path, and enter your master password.
- **Via CLI:**
  ```bash
  spm import-sqlite --from ~/old-vault.db --to ~/GoogleDrive/personal.spmv
  ```

After verifying your new `.spmv` vault opens and lists all secrets, securely delete the old `.db` file (and remove it from cloud-drive trash/version history if you want to eliminate v1's unencrypted `name`/`url` metadata).

---

## 4. Safe Cloud Syncing Practices (Google Drive / Android SAF)

Because Simple Password Manager never connects to cloud APIs itself, keep these practices in mind when sharing a `.spmv` file across desktop and mobile:

1. **Automatic Read-Only at Rest:** Both the Desktop GUI and the Android app automatically keep vaults in **Read-Only** mode while browsing, searching, and viewing/copying secrets—guaranteeing lookup never modifies the file or triggers sync uploads. Writes are unlocked automatically only while adding, editing, deleting, or changing the master password, and return to Read-Only immediately on save or cancel.
2. **Let Sync Clients Settle:** Wait a few seconds after saving on Desktop so Google Drive Desktop finishes uploading before unlocking and editing on another device.
3. **Built-In Conflict Detection:** Every write increments the vault's internal `revision` counter. If a background sync updates the `.spmv` file while you have it unlocked, Simple Password Manager detects the digest/revision mismatch (`Sync Conflict Detected`) and warns you before overwriting.
4. **CLI & Sync Behavior:**
   - **Read commands (`list`, `get`, `info`):** Open the `.spmv` file strictly read-only in memory with zero disk writes or timestamp changes, so sync clients never re-upload the vault.
   - **Write commands (`add`, `edit`, `rm`, `passwd`):** Check the baseline SHA-256 digest for external changes (`ErrVaultModifiedExternally`), increment `revision`, and perform a single atomic `.tmp` + `fsync` + rename write so sync clients upload one clean version. If the Desktop GUI was already left open while you edited via CLI, saving from the GUI detects the newer on-disk revision and prompts before overwriting.
5. **Android App (`android/`) & Google Drive SAF:**
   - **Direct SAF Picker:** Tap **Open .spmv via Files / Google Drive** to select a `.spmv` vault via Android's Storage Access Framework (`content://`) with persisted URI permissions, or manage app-private local `.spmv` vaults.
   - **Scoped Edit Protection:** Tapping a secret opens its read-only View screen (with masked secret, eye toggle, and copy buttons). Tap the **pencil (Edit)** icon inside View Secret to unlock editing, reveal the **Generate Strong Password** panel, or delete the entry; cancelling or saving immediately re-locks Read-Only mode.
   - **Screen & Clipboard Security:** `FLAG_SECURE` blocks screenshots and recents previews; secret copies are flagged `EXTRA_IS_SENSITIVE` on Android 13+ and auto-clear on a configurable 5–120s timer (default 30s) or immediately when locking/closing the app.
   - **Optional Local Biometric Unlock:** Opt-in per vault in **Settings** using `BiometricPrompt` + `AndroidKeyStore` AES-GCM (100% on-device; zero Google Play Services or network access).
   - **Dedicated Folder Sync (Optional):** If you edit frequently offline on both phone and PC, pairing a local folder sync utility (such as *FolderSync*, *Autosync for Google Drive*, or *Syncthing*) with local file opening avoids stale cloud-provider caches.
