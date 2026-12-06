package gui

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PavelStsefanovich/password-manager/internal/config"
	"github.com/PavelStsefanovich/password-manager/internal/version"
	"github.com/PavelStsefanovich/password-manager/pkg/vault"
	"github.com/PavelStsefanovich/password-manager/pkg/vault/legacy"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// BootstrapState is returned to the WebView on initial load.
type BootstrapState struct {
	AppDisplayName        string         `json:"app_display_name"`
	Version               string         `json:"version"`
	HomePage              string         `json:"home_page"`
	ConfigPath            string         `json:"config_path"`
	LastVaultPath         string         `json:"last_vault_path"`
	LastVaultExists       bool           `json:"last_vault_exists"`
	DefaultTheme          string         `json:"default_theme"`
	TimeoutSeconds        int            `json:"timeout_seconds"`
	WarningSeconds        int            `json:"warning_seconds"`
	ClipboardClearSeconds int            `json:"clipboard_clear_seconds"`
	Vault                 *VaultSnapshot `json:"vault,omitempty"`
}

// VaultSnapshot describes the currently open vault without exposing secret values.
type VaultSnapshot struct {
	Open        bool   `json:"open"`
	SourcePath  string `json:"source_path"`
	Revision    uint64 `json:"revision"`
	SecretCount int    `json:"secret_count"`
	ReadOnly    bool   `json:"read_only"`
	UpdatedAt   string `json:"updated_at"`
}

// SecretSummary is sent to the main table list (never includes plaintext Secret or Notes).
type SecretSummary struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Identity  string `json:"identity"`
	URL       string `json:"url"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

// SecretDetail is fetched on demand only when viewing or editing a single entry.
type SecretDetail struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Identity  string `json:"identity"`
	Secret    string `json:"secret"`
	URL       string `json:"url"`
	Notes     string `json:"notes"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

// SecretInput carries fields submitted from Add / Edit dialogs.
type SecretInput struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Identity string `json:"identity"`
	Secret   string `json:"secret"`
	URL      string `json:"url"`
	Notes    string `json:"notes"`
}

// SaveOutcome reports either a successful save or a sync conflict requiring explicit force confirmation.
type SaveOutcome struct {
	Saved           bool          `json:"saved"`
	Conflict        bool          `json:"conflict"`
	ConflictMessage string        `json:"conflict_message,omitempty"`
	SecretID        int64         `json:"secret_id,omitempty"`
	Vault           VaultSnapshot `json:"vault"`
}

// ImportResult reports the result of migrating a v1.x SQLite (.db) vault.
type ImportResult struct {
	ImportedCount int           `json:"imported_count"`
	Vault         VaultSnapshot `json:"vault"`
}

// SettingsRequest carries updated user preferences.
type SettingsRequest struct {
	DefaultTheme          string `json:"default_theme"`
	TimeoutSeconds        int    `json:"timeout_seconds"`
	WarningSeconds        int    `json:"warning_seconds"`
	ClipboardClearSeconds int    `json:"clipboard_clear_seconds"`
}

// Backend exposes Go vault, config, dialog, clipboard, and inactivity methods to the Wails WebView.
type Backend struct {
	ctx context.Context

	mu          sync.Mutex
	cfg         *config.Config
	activeVault *vault.Vault
	vaultOpts   []vault.Option

	lastActivityNano atomic.Int64
	stopMonitorCh    chan struct{}
	monitorStopped   bool
	warningActive    bool

	clipboardSecretHash    [32]byte
	clipboardPending       bool
	clipboardGen           uint64
	clipboardTimer         *time.Timer
	clipboardDelayOverride time.Duration
	clipboardGetFn         func() (string, error)
	clipboardSetFn         func(string) error
}

// NewBackend creates a Backend initialized with the user's OS configuration.
func NewBackend(opts ...vault.Option) *Backend {
	cfg, err := config.Load()
	if err != nil {
		cfg = &config.Config{
			DefaultTheme:          config.ThemeSystem,
			TimeoutSeconds:        config.DefaultTimeoutSeconds,
			WarningSeconds:        config.DefaultWarningSeconds,
			ClipboardClearSeconds: config.DefaultClipboardClearSeconds,
			FirstLaunch:           true,
		}
	}
	b := &Backend{
		cfg:           cfg,
		vaultOpts:     opts,
		stopMonitorCh: make(chan struct{}),
	}
	b.RegisterActivity()
	return b
}

func (b *Backend) startup(ctx context.Context) {
	b.mu.Lock()
	b.ctx = ctx
	themeMode := b.cfg.DefaultTheme
	b.mu.Unlock()

	b.applyOSWindowTheme(themeMode)
	b.startInactivityMonitor()
}

func (b *Backend) shutdown(_ context.Context) {
	b.stopInactivityMonitor()
	b.mu.Lock()
	ctx := b.ctx
	wasWarning := b.warningActive
	b.warningActive = false
	if b.activeVault != nil {
		b.activeVault.Close()
		b.activeVault = nil
	}
	hasClip, clipHash := b.takePendingClipboardLocked(0)
	b.mu.Unlock()

	b.applyClipboardClear(hasClip, clipHash)
	if wasWarning && ctx != nil {
		runtime.WindowSetAlwaysOnTop(ctx, false)
	}
}

func (b *Backend) startInactivityMonitor() {
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-b.stopMonitorCh:
				return
			case <-ticker.C:
				if b.checkInactivityTick() {
					return
				}
			}
		}
	}()
}

func (b *Backend) stopInactivityMonitor() {
	b.mu.Lock()
	if !b.monitorStopped {
		b.monitorStopped = true
		close(b.stopMonitorCh)
	}
	b.mu.Unlock()
}

func (b *Backend) checkInactivityTick() bool {
	b.mu.Lock()
	ctx := b.ctx
	timeout := time.Duration(b.cfg.TimeoutSeconds) * time.Second
	warning := time.Duration(b.cfg.WarningSeconds) * time.Second
	wasWarning := b.warningActive
	b.mu.Unlock()

	if timeout <= 0 {
		timeout = config.DefaultTimeoutSeconds * time.Second
	}
	if warning <= 0 || warning >= timeout {
		warning = config.DefaultWarningSeconds * time.Second
	}

	elapsed := time.Since(time.Unix(0, b.lastActivityNano.Load()))
	remaining := int((timeout - elapsed).Round(time.Second).Seconds())
	if remaining < 0 {
		remaining = 0
	}

	if elapsed >= timeout {
		b.mu.Lock()
		if b.activeVault != nil {
			b.activeVault.Close()
			b.activeVault = nil
		}
		b.warningActive = false
		hasClip, clipHash := b.takePendingClipboardLocked(0)
		b.mu.Unlock()
		b.applyClipboardClear(hasClip, clipHash)
		if ctx != nil {
			runtime.WindowSetAlwaysOnTop(ctx, false)
			runtime.EventsEmit(ctx, "inactivity:timeout", true)
			runtime.Quit(ctx)
		}
		return true
	}

	if elapsed >= timeout-warning {
		b.mu.Lock()
		b.warningActive = true
		b.mu.Unlock()
		if ctx != nil {
			runtime.EventsEmit(ctx, "inactivity:warning", remaining)
			if !wasWarning {
				runtime.WindowUnminimise(ctx)
				runtime.WindowShow(ctx)
				runtime.WindowSetAlwaysOnTop(ctx, true)
			}
		}
	} else if wasWarning {
		b.mu.Lock()
		b.warningActive = false
		b.mu.Unlock()
		if ctx != nil {
			runtime.WindowSetAlwaysOnTop(ctx, false)
			runtime.EventsEmit(ctx, "inactivity:clear", true)
		}
	}
	return false
}

// RegisterActivity resets the inactivity countdown timer.
func (b *Backend) RegisterActivity() {
	b.lastActivityNano.Store(time.Now().UnixNano())
	b.mu.Lock()
	wasWarning := b.warningActive
	b.warningActive = false
	ctx := b.ctx
	b.mu.Unlock()

	if wasWarning && ctx != nil {
		runtime.WindowSetAlwaysOnTop(ctx, false)
		runtime.EventsEmit(ctx, "inactivity:clear", true)
	}
}

// Bootstrap returns initial app metadata, config, and active vault state to the frontend.
func (b *Backend) Bootstrap() BootstrapState {
	b.RegisterActivity()
	b.mu.Lock()
	defer b.mu.Unlock()

	lastExists := false
	if b.cfg.VaultPath != "" {
		if st, err := os.Stat(b.cfg.VaultPath); err == nil && !st.IsDir() {
			lastExists = true
		}
	}

	state := BootstrapState{
		AppDisplayName:        version.AppDisplayName,
		Version:               version.Version,
		HomePage:              version.HomePage,
		ConfigPath:            b.cfg.ConfigPath,
		LastVaultPath:         b.cfg.VaultPath,
		LastVaultExists:       lastExists,
		DefaultTheme:          b.cfg.DefaultTheme,
		TimeoutSeconds:        b.cfg.TimeoutSeconds,
		WarningSeconds:        b.cfg.WarningSeconds,
		ClipboardClearSeconds: b.cfg.ClipboardClearSeconds,
	}
	if b.activeVault != nil {
		snap := snapshotLocked(b.activeVault)
		state.Vault = &snap
	}
	return state
}

// BrowseOpenVault opens the native OS Open File dialog filtered to .spmv files.
func (b *Backend) BrowseOpenVault() (string, error) {
	b.RegisterActivity()
	if b.ctx == nil {
		return "", errors.New("GUI context not initialized")
	}
	return runtime.OpenFileDialog(b.ctx, runtime.OpenDialogOptions{
		Title:            "Open Password Vault",
		DefaultDirectory: b.startDir(),
		Filters: []runtime.FileFilter{
			{DisplayName: "Simple Password Manager Vault (*.spmv)", Pattern: "*.spmv"},
			{DisplayName: "All Files (*.*)", Pattern: "*"},
		},
	})
}

// BrowseSaveVault opens the native OS Save File dialog for creating a new .spmv vault.
func (b *Backend) BrowseSaveVault() (string, error) {
	b.RegisterActivity()
	if b.ctx == nil {
		return "", errors.New("GUI context not initialized")
	}
	chosen, err := runtime.SaveFileDialog(b.ctx, runtime.SaveDialogOptions{
		Title:            "Create Password Vault",
		DefaultDirectory: b.startDir(),
		DefaultFilename:  "personal.spmv",
		Filters: []runtime.FileFilter{
			{DisplayName: "Simple Password Manager Vault (*.spmv)", Pattern: "*.spmv"},
			{DisplayName: "All Files (*.*)", Pattern: "*"},
		},
	})
	if err != nil || chosen == "" {
		return chosen, err
	}
	if filepath.Ext(chosen) == "" {
		chosen += ".spmv"
	}
	return chosen, nil
}

// BrowseOpenLegacyDB opens the native OS Open File dialog filtered to legacy v1 .db files.
func (b *Backend) BrowseOpenLegacyDB() (string, error) {
	b.RegisterActivity()
	if b.ctx == nil {
		return "", errors.New("GUI context not initialized")
	}
	return runtime.OpenFileDialog(b.ctx, runtime.OpenDialogOptions{
		Title:            "Select Legacy v1 SQLite Vault",
		DefaultDirectory: b.startDir(),
		Filters: []runtime.FileFilter{
			{DisplayName: "SQLite Database (*.db;*.sqlite;*.sqlite3)", Pattern: "*.db;*.sqlite;*.sqlite3"},
			{DisplayName: "All Files (*.*)", Pattern: "*"},
		},
	})
}

func (b *Backend) startDir() string {
	b.mu.Lock()
	vp := b.cfg.VaultPath
	b.mu.Unlock()
	if vp != "" {
		dir := filepath.Dir(vp)
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			return dir
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		return home
	}
	return ""
}

// CreateVault creates a brand-new .spmv vault, saves it to path, and sets it active.
func (b *Backend) CreateVault(path, password string) (VaultSnapshot, error) {
	b.RegisterActivity()
	target := strings.TrimSpace(path)
	if target == "" {
		return VaultSnapshot{}, errors.New("please choose a vault file path")
	}
	if filepath.Ext(target) == "" {
		target += ".spmv"
	}
	if abs, err := filepath.Abs(target); err == nil {
		target = abs
	}
	if password == "" {
		return VaultSnapshot{}, vault.ErrEmptyMasterPassword
	}

	newV, err := vault.New(password, b.vaultOpts...)
	if err != nil {
		return VaultSnapshot{}, err
	}
	if err := newV.SaveFile(target, true); err != nil {
		newV.Close()
		return VaultSnapshot{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.activeVault != nil {
		b.activeVault.Close()
	}
	b.activeVault = newV
	_ = b.cfg.UpdateVaultPath(target)
	return snapshotLocked(newV), nil
}

// OpenVault unlocks an existing .spmv file and sets it active.
func (b *Backend) OpenVault(path, password string, readOnly bool) (VaultSnapshot, error) {
	b.RegisterActivity()
	target := strings.TrimSpace(path)
	if target == "" {
		return VaultSnapshot{}, errors.New("please choose a vault file path")
	}
	if abs, err := filepath.Abs(target); err == nil {
		target = abs
	}
	if password == "" {
		return VaultSnapshot{}, vault.ErrEmptyMasterPassword
	}

	opened, err := vault.OpenFile(target, password, readOnly)
	if err != nil {
		return VaultSnapshot{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.activeVault != nil {
		b.activeVault.Close()
	}
	b.activeVault = opened
	_ = b.cfg.UpdateVaultPath(target)
	return snapshotLocked(opened), nil
}

// ImportLegacySQLite migrates a v1.x PySide SQLite (.db) vault into a new .spmv vault and opens it.
func (b *Backend) ImportLegacySQLite(srcDB, dstSPMV, password string) (ImportResult, error) {
	b.RegisterActivity()
	src := strings.TrimSpace(srcDB)
	dst := strings.TrimSpace(dstSPMV)
	if src == "" || dst == "" {
		return ImportResult{}, errors.New("both source (.db) and destination (.spmv) paths are required")
	}
	if filepath.Ext(dst) == "" {
		dst += ".spmv"
	}
	if abs, err := filepath.Abs(dst); err == nil {
		dst = abs
	}
	if password == "" {
		return ImportResult{}, vault.ErrEmptyMasterPassword
	}

	migrated, err := legacy.ImportSQLiteFile(src, password, b.vaultOpts...)
	if err != nil {
		return ImportResult{}, err
	}
	if err := migrated.SaveFile(dst, true); err != nil {
		migrated.Close()
		return ImportResult{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.activeVault != nil {
		b.activeVault.Close()
	}
	b.activeVault = migrated
	_ = b.cfg.UpdateVaultPath(dst)
	snap := snapshotLocked(migrated)
	return ImportResult{
		ImportedCount: snap.SecretCount,
		Vault:         snap,
	}, nil
}

// SetReadOnly toggles read-only protection on the currently open vault.
func (b *Backend) SetReadOnly(readOnly bool) (VaultSnapshot, error) {
	b.RegisterActivity()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.activeVault == nil {
		return VaultSnapshot{}, errors.New("no vault is open")
	}
	b.activeVault.SetReadOnly(readOnly)
	return snapshotLocked(b.activeVault), nil
}

// LockVault scrubs the active vault from memory without exiting the window.
func (b *Backend) LockVault() {
	b.RegisterActivity()
	b.mu.Lock()
	if b.activeVault != nil {
		b.activeVault.Close()
		b.activeVault = nil
	}
	hasClip, clipHash := b.takePendingClipboardLocked(0)
	b.mu.Unlock()
	b.applyClipboardClear(hasClip, clipHash)
}

// ListSecrets returns sorted, filtered non-sensitive secret summaries for the table view.
func (b *Backend) ListSecrets(query string) ([]SecretSummary, error) {
	b.RegisterActivity()
	b.mu.Lock()
	v := b.activeVault
	b.mu.Unlock()

	if v == nil {
		return []SecretSummary{}, nil
	}
	list := v.ListSecrets(query)
	out := make([]SecretSummary, 0, len(list))
	for _, s := range list {
		out = append(out, SecretSummary{
			ID:        s.ID,
			Name:      s.Name,
			Identity:  s.Identity,
			URL:       s.URL,
			CreatedAt: s.CreatedAt.Local().Format(time.RFC3339),
			UpdatedAt: s.UpdatedAt.Local().Format(time.RFC3339),
		})
	}
	return out, nil
}

// GetSecret returns full secret details (including secret value and notes) for a single ID.
func (b *Backend) GetSecret(id int64) (SecretDetail, error) {
	b.RegisterActivity()
	b.mu.Lock()
	v := b.activeVault
	b.mu.Unlock()

	if v == nil {
		return SecretDetail{}, errors.New("no vault is open")
	}
	sec, err := v.GetSecret(id)
	if err != nil {
		return SecretDetail{}, err
	}
	return SecretDetail{
		ID:        sec.ID,
		Name:      sec.Name,
		Identity:  sec.Identity,
		Secret:    sec.Secret,
		URL:       sec.URL,
		Notes:     sec.Notes,
		CreatedAt: sec.CreatedAt.Local().Format(time.RFC3339),
		UpdatedAt: sec.UpdatedAt.Local().Format(time.RFC3339),
	}, nil
}

// AddSecret adds a new secret and persists the vault atomically.
func (b *Backend) AddSecret(in SecretInput, force bool) (SaveOutcome, error) {
	b.RegisterActivity()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.activeVault == nil {
		return SaveOutcome{}, errors.New("no vault is open")
	}

	if !force {
		if conflictMsg, hasConflict := b.checkOnDiskConflictLocked(); hasConflict {
			return SaveOutcome{
				Saved:           false,
				Conflict:        true,
				ConflictMessage: conflictMsg,
				Vault:           snapshotLocked(b.activeVault),
			}, nil
		}
	}

	created, err := b.activeVault.AddSecret(vault.Secret{
		Name:     in.Name,
		Identity: in.Identity,
		Secret:   in.Secret,
		URL:      in.URL,
		Notes:    in.Notes,
	})
	if err != nil {
		return SaveOutcome{}, err
	}
	if err := b.activeVault.SaveFile(b.activeVault.SourcePath(), force); err != nil {
		if errors.Is(err, vault.ErrVaultModifiedExternally) {
			return SaveOutcome{
				Saved:           false,
				Conflict:        true,
				ConflictMessage: err.Error(),
				SecretID:        created.ID,
				Vault:           snapshotLocked(b.activeVault),
			}, nil
		}
		return SaveOutcome{}, err
	}
	return SaveOutcome{
		Saved:    true,
		SecretID: created.ID,
		Vault:    snapshotLocked(b.activeVault),
	}, nil
}

// UpdateSecret updates an existing secret by ID and persists the vault atomically.
func (b *Backend) UpdateSecret(in SecretInput, force bool) (SaveOutcome, error) {
	b.RegisterActivity()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.activeVault == nil {
		return SaveOutcome{}, errors.New("no vault is open")
	}

	if !force {
		if conflictMsg, hasConflict := b.checkOnDiskConflictLocked(); hasConflict {
			return SaveOutcome{
				Saved:           false,
				Conflict:        true,
				ConflictMessage: conflictMsg,
				SecretID:        in.ID,
				Vault:           snapshotLocked(b.activeVault),
			}, nil
		}
	}

	updated, err := b.activeVault.UpdateSecret(vault.Secret{
		ID:       in.ID,
		Name:     in.Name,
		Identity: in.Identity,
		Secret:   in.Secret,
		URL:      in.URL,
		Notes:    in.Notes,
	})
	if err != nil {
		return SaveOutcome{}, err
	}
	if err := b.activeVault.SaveFile(b.activeVault.SourcePath(), force); err != nil {
		if errors.Is(err, vault.ErrVaultModifiedExternally) {
			return SaveOutcome{
				Saved:           false,
				Conflict:        true,
				ConflictMessage: err.Error(),
				SecretID:        updated.ID,
				Vault:           snapshotLocked(b.activeVault),
			}, nil
		}
		return SaveOutcome{}, err
	}
	return SaveOutcome{
		Saved:    true,
		SecretID: updated.ID,
		Vault:    snapshotLocked(b.activeVault),
	}, nil
}

// DeleteSecret removes a secret by ID and persists the vault atomically.
func (b *Backend) DeleteSecret(id int64, force bool) (SaveOutcome, error) {
	b.RegisterActivity()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.activeVault == nil {
		return SaveOutcome{}, errors.New("no vault is open")
	}

	if !force {
		if conflictMsg, hasConflict := b.checkOnDiskConflictLocked(); hasConflict {
			return SaveOutcome{
				Saved:           false,
				Conflict:        true,
				ConflictMessage: conflictMsg,
				SecretID:        id,
				Vault:           snapshotLocked(b.activeVault),
			}, nil
		}
	}

	if err := b.activeVault.DeleteSecret(id); err != nil {
		return SaveOutcome{}, err
	}
	if err := b.activeVault.SaveFile(b.activeVault.SourcePath(), force); err != nil {
		if errors.Is(err, vault.ErrVaultModifiedExternally) {
			return SaveOutcome{
				Saved:           false,
				Conflict:        true,
				ConflictMessage: err.Error(),
				SecretID:        id,
				Vault:           snapshotLocked(b.activeVault),
			}, nil
		}
		return SaveOutcome{}, err
	}
	return SaveOutcome{
		Saved: true,
		Vault: snapshotLocked(b.activeVault),
	}, nil
}

// ChangeMasterPassword rotates the master password and Argon2id salt, then saves atomically.
func (b *Backend) ChangeMasterPassword(newPassword string, force bool) (SaveOutcome, error) {
	b.RegisterActivity()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.activeVault == nil {
		return SaveOutcome{}, errors.New("no vault is open")
	}
	if b.activeVault.IsReadOnly() {
		return SaveOutcome{}, vault.ErrReadOnlyVault
	}
	if newPassword == "" {
		return SaveOutcome{}, vault.ErrEmptyMasterPassword
	}

	if !force {
		if conflictMsg, hasConflict := b.checkOnDiskConflictLocked(); hasConflict {
			return SaveOutcome{
				Saved:           false,
				Conflict:        true,
				ConflictMessage: conflictMsg,
				Vault:           snapshotLocked(b.activeVault),
			}, nil
		}
	}

	if err := b.activeVault.ChangePassword(newPassword); err != nil {
		return SaveOutcome{}, err
	}
	if err := b.activeVault.SaveFile(b.activeVault.SourcePath(), force); err != nil {
		if errors.Is(err, vault.ErrVaultModifiedExternally) {
			return SaveOutcome{
				Saved:           false,
				Conflict:        true,
				ConflictMessage: err.Error(),
				Vault:           snapshotLocked(b.activeVault),
			}, nil
		}
		return SaveOutcome{}, err
	}
	return SaveOutcome{
		Saved: true,
		Vault: snapshotLocked(b.activeVault),
	}, nil
}

// DeleteVault permanently deletes the active vault file when confirmWord == "DELETE".
func (b *Backend) DeleteVault(confirmWord string) error {
	b.RegisterActivity()
	if confirmWord != "DELETE" {
		return errors.New("confirmation failed: please type exact word DELETE")
	}
	b.mu.Lock()
	if b.activeVault == nil {
		b.mu.Unlock()
		return errors.New("no vault is open")
	}
	targetPath := b.activeVault.SourcePath()
	b.activeVault.Close()
	b.activeVault = nil
	hasClip, clipHash := b.takePendingClipboardLocked(0)
	b.mu.Unlock()

	b.applyClipboardClear(hasClip, clipHash)

	if targetPath != "" {
		if err := os.Remove(targetPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("failed to delete vault file: %w", err)
		}
	}
	_ = b.cfg.UpdateVaultPath("")
	return nil
}

// SetTheme updates the UI and OS window theme ("system", "light", or "dark") and persists config.json.
func (b *Backend) SetTheme(mode string) (string, error) {
	b.RegisterActivity()
	normalized := normalizeThemeMode(mode)

	b.mu.Lock()
	b.cfg.DefaultTheme = normalized
	err := b.cfg.Save()
	b.mu.Unlock()
	if err != nil {
		return normalized, err
	}
	b.applyOSWindowTheme(normalized)
	return normalized, nil
}

// SaveSettings validates and persists all application settings.
func (b *Backend) SaveSettings(req SettingsRequest) (BootstrapState, error) {
	b.RegisterActivity()
	if req.TimeoutSeconds < 15 {
		return BootstrapState{}, errors.New("inactivity timeout must be at least 15 seconds")
	}
	if req.WarningSeconds < 5 || req.WarningSeconds >= req.TimeoutSeconds {
		return BootstrapState{}, errors.New("warning countdown must be >= 5 seconds and less than timeout")
	}
	if req.ClipboardClearSeconds != 0 &&
		(req.ClipboardClearSeconds < config.MinClipboardClearSeconds || req.ClipboardClearSeconds > config.MaxClipboardClearSeconds) {
		return BootstrapState{}, fmt.Errorf("clipboard clear timeout must be between %d and %d seconds",
			config.MinClipboardClearSeconds, config.MaxClipboardClearSeconds)
	}

	normalizedTheme := normalizeThemeMode(req.DefaultTheme)

	b.mu.Lock()
	b.cfg.DefaultTheme = normalizedTheme
	b.cfg.TimeoutSeconds = req.TimeoutSeconds
	b.cfg.WarningSeconds = req.WarningSeconds
	if req.ClipboardClearSeconds != 0 {
		b.cfg.ClipboardClearSeconds = req.ClipboardClearSeconds
	}
	err := b.cfg.Save()
	b.mu.Unlock()
	if err != nil {
		return BootstrapState{}, err
	}

	b.applyOSWindowTheme(normalizedTheme)
	return b.Bootstrap(), nil
}

// CopyToClipboard copies non-sensitive text via Wails's native OS clipboard API
// and cancels any pending sensitive-secret clear timer.
func (b *Backend) CopyToClipboard(text string) error {
	b.RegisterActivity()
	if err := b.setClipboardText(text); err != nil {
		return err
	}
	b.mu.Lock()
	b.cancelPendingClipboardLocked()
	b.mu.Unlock()
	return nil
}

// CopySecretToClipboard copies a sensitive secret and schedules automatic OS clipboard
// clearing after the configured clipboard timeout (and on vault lock/window close).
func (b *Backend) CopySecretToClipboard(text string) error {
	b.RegisterActivity()
	if err := b.setClipboardText(text); err != nil {
		return err
	}

	b.mu.Lock()
	b.cancelPendingClipboardLocked()
	if text == "" {
		b.mu.Unlock()
		return nil
	}
	delay := time.Duration(b.cfg.ClipboardClearSeconds) * time.Second
	if delay <= 0 {
		delay = config.DefaultClipboardClearSeconds * time.Second
	}
	if b.clipboardDelayOverride > 0 {
		delay = b.clipboardDelayOverride
	}
	b.clipboardSecretHash = sha256.Sum256([]byte(text))
	b.clipboardPending = true
	b.clipboardGen++
	gen := b.clipboardGen
	b.clipboardTimer = time.AfterFunc(delay, func() {
		b.clearClipboardIfMatching(gen)
	})
	b.mu.Unlock()
	return nil
}

func (b *Backend) setClipboardText(text string) error {
	b.mu.Lock()
	setFn := b.clipboardSetFn
	ctx := b.ctx
	b.mu.Unlock()
	if setFn != nil {
		return setFn(text)
	}
	if ctx == nil {
		return errors.New("GUI context not initialized")
	}
	return runtime.ClipboardSetText(ctx, text)
}

func (b *Backend) getClipboardText() (string, error) {
	b.mu.Lock()
	getFn := b.clipboardGetFn
	ctx := b.ctx
	b.mu.Unlock()
	if getFn != nil {
		return getFn()
	}
	if ctx == nil {
		return "", errors.New("GUI context not initialized")
	}
	return runtime.ClipboardGetText(ctx)
}

func (b *Backend) cancelPendingClipboardLocked() {
	if b.clipboardTimer != nil {
		b.clipboardTimer.Stop()
		b.clipboardTimer = nil
	}
	b.clipboardPending = false
	clear(b.clipboardSecretHash[:])
	b.clipboardGen++
}

func (b *Backend) takePendingClipboardLocked(expectedGen uint64) (bool, [32]byte) {
	var hash [32]byte
	if !b.clipboardPending {
		return false, hash
	}
	if expectedGen != 0 && b.clipboardGen != expectedGen {
		return false, hash
	}
	hash = b.clipboardSecretHash
	b.cancelPendingClipboardLocked()
	return true, hash
}

func (b *Backend) clearClipboardIfMatching(expectedGen uint64) {
	b.mu.Lock()
	hasClip, expectedHash := b.takePendingClipboardLocked(expectedGen)
	b.mu.Unlock()
	b.applyClipboardClear(hasClip, expectedHash)
}

func (b *Backend) applyClipboardClear(hasClip bool, expectedHash [32]byte) {
	if !hasClip {
		return
	}
	defer clear(expectedHash[:])
	cur, err := b.getClipboardText()
	if err != nil || sha256.Sum256([]byte(cur)) == expectedHash {
		_ = b.setClipboardText("")
	}
}

// OpenHomePage opens the fixed project homepage URL in the user's external OS browser.
func (b *Backend) OpenHomePage() error {
	b.RegisterActivity()
	b.mu.Lock()
	ctx := b.ctx
	b.mu.Unlock()
	if ctx == nil {
		return errors.New("GUI context not initialized")
	}
	runtime.BrowserOpenURL(ctx, version.HomePage)
	return nil
}

// QuitApp closes the active vault and exits cleanly.
func (b *Backend) QuitApp() {
	b.mu.Lock()
	if b.activeVault != nil {
		b.activeVault.Close()
		b.activeVault = nil
	}
	hasClip, clipHash := b.takePendingClipboardLocked(0)
	ctx := b.ctx
	b.mu.Unlock()

	b.applyClipboardClear(hasClip, clipHash)
	if ctx != nil {
		runtime.Quit(ctx)
	}
}

func (b *Backend) applyOSWindowTheme(mode string) {
	b.mu.Lock()
	ctx := b.ctx
	b.mu.Unlock()
	if ctx == nil {
		return
	}
	switch mode {
	case config.ThemeDark:
		runtime.WindowSetDarkTheme(ctx)
	case config.ThemeLight:
		runtime.WindowSetLightTheme(ctx)
	default:
		runtime.WindowSetSystemDefaultTheme(ctx)
	}
}

func (b *Backend) checkOnDiskConflictLocked() (string, bool) {
	if b.activeVault == nil || b.activeVault.SourcePath() == "" {
		return "", false
	}
	raw, err := os.ReadFile(b.activeVault.SourcePath())
	if err != nil {
		return "", false
	}
	if _, conflictErr := b.activeVault.CheckConflictBytes(raw); conflictErr != nil {
		return conflictErr.Error(), true
	}
	return "", false
}

func snapshotLocked(v *vault.Vault) VaultSnapshot {
	info := v.Info()
	return VaultSnapshot{
		Open:        true,
		SourcePath:  info.SourcePath,
		Revision:    info.Revision,
		SecretCount: info.SecretCount,
		ReadOnly:    info.ReadOnly,
		UpdatedAt:   info.UpdatedAt.Local().Format(time.RFC3339),
	}
}

func normalizeThemeMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case config.ThemeLight:
		return config.ThemeLight
	case config.ThemeDark:
		return config.ThemeDark
	default:
		return config.ThemeSystem
	}
}
