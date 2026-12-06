package gui

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PavelStsefanovich/password-manager/internal/config"
	"github.com/PavelStsefanovich/password-manager/pkg/vault"
)

func TestStrictCSPMiddlewareHeaders(t *testing.T) {
	called := false
	handler := securityHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !called {
		t.Fatal("wrapped handler was not called")
	}
	res := rec.Result()
	defer res.Body.Close()

	if got := res.Header.Get("Content-Security-Policy"); got != StrictCSP {
		t.Fatalf("unexpected Content-Security-Policy:\n got: %q\nwant: %q", got, StrictCSP)
	}
	if got := res.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("expected X-Content-Type-Options=nosniff, got %q", got)
	}
	if got := res.Header.Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("expected Referrer-Policy=no-referrer, got %q", got)
	}
	if got := res.Header.Get("Permissions-Policy"); got == "" {
		t.Fatal("expected non-empty Permissions-Policy header")
	}
}

func TestEmbeddedFrontendSecurityInvariants(t *testing.T) {
	frontendFS, err := fs.Sub(embeddedFrontend, "frontend")
	if err != nil {
		t.Fatalf("fs.Sub failed: %v", err)
	}

	indexRaw, err := fs.ReadFile(frontendFS, "index.html")
	if err != nil {
		t.Fatalf("read index.html failed: %v", err)
	}
	indexStr := string(indexRaw)
	if !strings.Contains(indexStr, `<meta http-equiv="Content-Security-Policy" content="`+StrictCSP+`">`) {
		t.Fatal("index.html missing exact StrictCSP <meta> defense-in-depth tag")
	}

	jsRaw, err := fs.ReadFile(frontendFS, "app.js")
	if err != nil {
		t.Fatalf("read app.js failed: %v", err)
	}
	cssRaw, err := fs.ReadFile(frontendFS, "styles.css")
	if err != nil {
		t.Fatalf("read styles.css failed: %v", err)
	}

	// Note: W3C XML/SVG namespace URI in index.html is excluded; check strictly for http:// and https:// network literals.
	forbidden := []string{
		"innerHTML",
		"outerHTML",
		"insertAdjacentHTML",
		"document.write",
		"eval(",
		"new Function",
		"fetch(",
		"XMLHttpRequest",
		"WebSocket",
		"onclick=",
		"onchange=",
		"onerror=",
		"onload=",
		"style=",
		".style.",
		"http://",
		"https://",
	}

	files := map[string]string{
		"index.html": indexStr,
		"app.js":     string(jsRaw),
		"styles.css": string(cssRaw),
	}
	for name, content := range files {
		for _, needle := range forbidden {
			if strings.Contains(content, needle) {
				t.Fatalf("SECURITY FAILURE: forbidden token %q found in %s", needle, name)
			}
		}
	}
}

func TestBackendEndToEndLifecycle(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(config.EnvConfigDir, filepath.Join(dir, "cfg"))

	b := NewBackend(vault.WithKDFParams(vault.KDFParams{
		MemoryKiB:   8 * 1024,
		Iterations:  1,
		Parallelism: 1,
	}))
	defer b.shutdown(t.Context())

	boot := b.Bootstrap()
	if boot.DefaultTheme != config.ThemeSystem {
		t.Fatalf("expected default theme %q, got %q", config.ThemeSystem, boot.DefaultTheme)
	}
	if boot.Vault != nil {
		t.Fatal("expected nil Vault on initial bootstrap")
	}

	// Create Vault
	vPath := filepath.Join(dir, "wails-test.spmv")
	snap, err := b.CreateVault(vPath, "MasterPass!1")
	if err != nil {
		t.Fatalf("CreateVault failed: %v", err)
	}
	if !snap.Open || snap.Revision != 1 || snap.SecretCount != 0 {
		t.Fatalf("unexpected CreateVault snapshot: %+v", snap)
	}

	// Add Secret
	addRes, err := b.AddSecret(SecretInput{
		Name:     "GitLab",
		Identity: "dev@example.com",
		Secret:   "glpat-SuperSecret99",
		URL:      "https://gitlab.com",
		Notes:    "<script>alert(1)</script>",
	}, false)
	if err != nil || !addRes.Saved || addRes.Conflict {
		t.Fatalf("AddSecret failed: res=%+v err=%v", addRes, err)
	}
	if addRes.Vault.Revision != 2 || addRes.Vault.SecretCount != 1 {
		t.Fatalf("unexpected AddSecret vault state: %+v", addRes.Vault)
	}

	// ListSecrets returns summary only
	list, err := b.ListSecrets("gitlab")
	if err != nil || len(list) != 1 || list[0].Name != "GitLab" {
		t.Fatalf("ListSecrets failed: list=%+v err=%v", list, err)
	}

	// GetSecret returns plaintext details on demand
	detail, err := b.GetSecret(addRes.SecretID)
	if err != nil || detail.Secret != "glpat-SuperSecret99" || detail.Notes != "<script>alert(1)</script>" {
		t.Fatalf("GetSecret failed: detail=%+v err=%v", detail, err)
	}

	// UpdateSecret
	updRes, err := b.UpdateSecret(SecretInput{
		ID:       detail.ID,
		Name:     "GitLab Enterprise",
		Identity: "dev@corp.example",
		Secret:   "glpat-Rotated00",
		URL:      "https://gitlab.corp.example",
		Notes:    "Updated",
	}, false)
	if err != nil || !updRes.Saved || updRes.Vault.Revision != 3 {
		t.Fatalf("UpdateSecret failed: res=%+v err=%v", updRes, err)
	}

	// Read-Only enforcement
	roSnap, err := b.SetReadOnly(true)
	if err != nil || !roSnap.ReadOnly {
		t.Fatalf("SetReadOnly(true) failed: snap=%+v err=%v", roSnap, err)
	}
	if _, err := b.AddSecret(SecretInput{Name: "Blocked", Secret: "x"}, false); err == nil {
		t.Fatal("expected error adding secret while ReadOnly")
	}
	if _, err := b.SetReadOnly(false); err != nil {
		t.Fatalf("SetReadOnly(false) failed: %v", err)
	}

	// External modification conflict detection + force overwrite
	raw, err := os.ReadFile(vPath)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0x01 // simulate external file modification on disk
	if err := os.WriteFile(vPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	conflictRes, err := b.AddSecret(SecretInput{Name: "ConflictTest", Secret: "pw"}, false)
	if err != nil || !conflictRes.Conflict || conflictRes.Saved {
		t.Fatalf("expected Conflict=true, Saved=false; got res=%+v err=%v", conflictRes, err)
	}
	forcedRes, err := b.AddSecret(SecretInput{Name: "ForcedSave", Secret: "pw"}, true)
	if err != nil || !forcedRes.Saved || forcedRes.Conflict {
		t.Fatalf("expected forced AddSecret to succeed; got res=%+v err=%v", forcedRes, err)
	}

	// ChangeMasterPassword & unlock verification
	pwRes, err := b.ChangeMasterPassword("MasterPass!2", false)
	if err != nil || !pwRes.Saved {
		t.Fatalf("ChangeMasterPassword failed: res=%+v err=%v", pwRes, err)
	}
	b.LockVault()
	if _, err := b.OpenVault(vPath, "MasterPass!1", false); err == nil {
		t.Fatal("old password should fail after rotation")
	}
	if _, err := b.OpenVault(vPath, "MasterPass!2", false); err != nil {
		t.Fatalf("new password failed: %v", err)
	}

	// Default-ReadOnly + temporary edit toggle workflow
	roOpenSnap, err := b.OpenVault(vPath, "MasterPass!2", true)
	if err != nil || !roOpenSnap.ReadOnly {
		t.Fatalf("expected OpenVault(..., true) to start ReadOnly; snap=%+v err=%v", roOpenSnap, err)
	}
	if _, err := b.AddSecret(SecretInput{Name: "BlockedDefaultRO", Secret: "x"}, false); err == nil {
		t.Fatal("expected AddSecret to be rejected while default ReadOnly is active")
	}
	rwSnap, err := b.SetReadOnly(false)
	if err != nil || rwSnap.ReadOnly {
		t.Fatalf("SetReadOnly(false) failed: snap=%+v err=%v", rwSnap, err)
	}
	if res, err := b.AddSecret(SecretInput{Name: "AllowedTempEdit", Secret: "ok"}, false); err != nil || !res.Saved {
		t.Fatalf("expected AddSecret to succeed after SetReadOnly(false); res=%+v err=%v", res, err)
	}
	roBackSnap, err := b.SetReadOnly(true)
	if err != nil || !roBackSnap.ReadOnly {
		t.Fatalf("SetReadOnly(true) failed: snap=%+v err=%v", roBackSnap, err)
	}
	if _, err := b.AddSecret(SecretInput{Name: "BlockedAgain", Secret: "x"}, false); err == nil {
		t.Fatal("expected AddSecret to be rejected after returning to ReadOnly")
	}

	// Theme & Settings persistence
	appliedTheme, err := b.SetTheme("dark")
	if err != nil || appliedTheme != config.ThemeDark {
		t.Fatalf("SetTheme failed: %q err=%v", appliedTheme, err)
	}
	updatedBoot, err := b.SaveSettings(SettingsRequest{
		DefaultTheme:   "light",
		TimeoutSeconds: 120,
		WarningSeconds: 30,
	})
	if err != nil || updatedBoot.DefaultTheme != config.ThemeLight || updatedBoot.TimeoutSeconds != 120 {
		t.Fatalf("SaveSettings failed: %+v err=%v", updatedBoot, err)
	}

	// Inactivity tick transitions: warning -> clear -> timeout
	b.lastActivityNano.Store(time.Now().Add(-95 * time.Second).UnixNano())
	if timedOut := b.checkInactivityTick(); timedOut {
		t.Fatal("expected warning phase, not immediate timeout")
	}
	b.mu.Lock()
	warn := b.warningActive
	b.mu.Unlock()
	if !warn {
		t.Fatal("expected warningActive=true inside warning window")
	}
	b.RegisterActivity()
	if timedOut := b.checkInactivityTick(); timedOut {
		t.Fatal("expected warning cleared after RegisterActivity")
	}

	// DeleteVault confirmation enforcement
	if err := b.DeleteVault("nope"); err == nil {
		t.Fatal("expected DeleteVault to reject wrong confirmation")
	}
	if err := b.DeleteVault("DELETE"); err != nil {
		t.Fatalf("DeleteVault failed: %v", err)
	}
	if _, err := os.Stat(vPath); !os.IsNotExist(err) {
		t.Fatalf("expected vault file deleted, stat err=%v", err)
	}
}

func TestInactivityWarningAndResetLifecycle(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(config.EnvConfigDir, filepath.Join(dir, "cfg"))

	b := NewBackend()
	defer b.shutdown(t.Context())

	if _, err := b.SaveSettings(SettingsRequest{
		DefaultTheme:   config.ThemeSystem,
		TimeoutSeconds: 60,
		WarningSeconds: 15,
	}); err != nil {
		t.Fatalf("SaveSettings failed: %v", err)
	}

	b.lastActivityNano.Store(time.Now().Add(-50 * time.Second).UnixNano())
	if timedOut := b.checkInactivityTick(); timedOut {
		t.Fatal("expected warning phase, not immediate timeout")
	}
	b.mu.Lock()
	warn := b.warningActive
	b.mu.Unlock()
	if !warn {
		t.Fatal("expected warningActive=true inside warning window")
	}

	b.RegisterActivity()
	b.mu.Lock()
	warnAfterReset := b.warningActive
	b.mu.Unlock()
	if warnAfterReset {
		t.Fatal("expected warningActive=false after RegisterActivity")
	}
}

func TestClipboardAutoClearAndLifecycle(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(config.EnvConfigDir, filepath.Join(dir, "cfg"))

	b := NewBackend()
	defer b.shutdown(t.Context())

	var clipMu sync.Mutex
	clipboard := ""
	b.clipboardGetFn = func() (string, error) {
		clipMu.Lock()
		defer clipMu.Unlock()
		return clipboard, nil
	}
	b.clipboardSetFn = func(val string) error {
		clipMu.Lock()
		defer clipMu.Unlock()
		clipboard = val
		return nil
	}
	readClip := func() string {
		clipMu.Lock()
		defer clipMu.Unlock()
		return clipboard
	}

	// Reject out-of-range clipboard clear timeouts (5..120s).
	if _, err := b.SaveSettings(SettingsRequest{
		DefaultTheme:          config.ThemeSystem,
		TimeoutSeconds:        300,
		WarningSeconds:        60,
		ClipboardClearSeconds: 4,
	}); err == nil {
		t.Fatal("expected SaveSettings to reject clipboard_clear_seconds < 5")
	}
	if _, err := b.SaveSettings(SettingsRequest{
		DefaultTheme:          config.ThemeSystem,
		TimeoutSeconds:        300,
		WarningSeconds:        60,
		ClipboardClearSeconds: 121,
	}); err == nil {
		t.Fatal("expected SaveSettings to reject clipboard_clear_seconds > 120")
	}
	boot, err := b.SaveSettings(SettingsRequest{
		DefaultTheme:          config.ThemeSystem,
		TimeoutSeconds:        300,
		WarningSeconds:        60,
		ClipboardClearSeconds: 120,
	})
	if err != nil || boot.ClipboardClearSeconds != 120 {
		t.Fatalf("expected ClipboardClearSeconds=120, got %+v err=%v", boot, err)
	}

	// Timer auto-clears matching copied secret.
	b.mu.Lock()
	b.clipboardDelayOverride = 25 * time.Millisecond
	b.mu.Unlock()
	if err := b.CopySecretToClipboard("s3cr3t-A"); err != nil {
		t.Fatalf("CopySecretToClipboard failed: %v", err)
	}
	if got := readClip(); got != "s3cr3t-A" {
		t.Fatalf("expected clipboard %q, got %q", "s3cr3t-A", got)
	}
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if readClip() == "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := readClip(); got != "" {
		t.Fatalf("expected clipboard auto-cleared, still got %q", got)
	}

	// External clipboard overwrite must NOT be wiped when stale timer expires.
	if err := b.CopySecretToClipboard("s3cr3t-B"); err != nil {
		t.Fatalf("CopySecretToClipboard failed: %v", err)
	}
	clipMu.Lock()
	clipboard = "user-copied-something-else"
	clipMu.Unlock()
	time.Sleep(60 * time.Millisecond)
	if got := readClip(); got != "user-copied-something-else" {
		t.Fatalf("expected external clipboard content preserved, got %q", got)
	}

	// LockVault immediately clears matching copied secret.
	b.mu.Lock()
	b.clipboardDelayOverride = 10 * time.Second
	b.mu.Unlock()
	if err := b.CopySecretToClipboard("s3cr3t-C"); err != nil {
		t.Fatalf("CopySecretToClipboard failed: %v", err)
	}
	b.LockVault()
	if got := readClip(); got != "" {
		t.Fatalf("expected LockVault to clear clipboard, got %q", got)
	}

	// shutdown immediately clears matching copied secret.
	if err := b.CopySecretToClipboard("s3cr3t-D"); err != nil {
		t.Fatalf("CopySecretToClipboard failed: %v", err)
	}
	b.shutdown(t.Context())
	if got := readClip(); got != "" {
		t.Fatalf("expected shutdown to clear clipboard, got %q", got)
	}
}
