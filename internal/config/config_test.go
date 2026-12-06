package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigLoadAndSave(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(EnvConfigDir, dir)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("first Load failed: %v", err)
	}
	if !cfg.FirstLaunch {
		t.Fatal("expected FirstLaunch == true on initial creation")
	}
	if cfg.DefaultTheme != ThemeSystem {
		t.Fatalf("expected DefaultTheme %q, got %q", ThemeSystem, cfg.DefaultTheme)
	}
	if cfg.TimeoutSeconds != DefaultTimeoutSeconds || cfg.WarningSeconds != DefaultWarningSeconds || cfg.ClipboardClearSeconds != DefaultClipboardClearSeconds {
		t.Fatalf("unexpected default timeouts: %+v", cfg)
	}

	targetVault := filepath.Join(dir, "work.spmv")
	if err := cfg.UpdateVaultPath(targetVault); err != nil {
		t.Fatalf("UpdateVaultPath failed: %v", err)
	}

	rawBytes, err := os.ReadFile(cfg.ConfigPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	raw := string(rawBytes)
	if !strings.Contains(raw, `"default_theme"`) || !strings.Contains(raw, `"clipboard_clear_seconds"`) {
		t.Fatalf("expected config.json to contain \"default_theme\" and \"clipboard_clear_seconds\", got:\n%s", raw)
	}
	for _, legacyKey := range []string{`"db_path"`, `"read_only_default"`, `"theme"`} {
		if strings.Contains(raw, legacyKey) {
			t.Fatalf("expected config.json NOT to contain %s, got:\n%s", legacyKey, raw)
		}
	}

	reloaded, err := Load()
	if err != nil {
		t.Fatalf("second Load failed: %v", err)
	}
	if reloaded.FirstLaunch {
		t.Fatal("expected FirstLaunch == false on existing config")
	}
	if reloaded.VaultPath != targetVault {
		t.Fatalf("expected VaultPath %q, got %q", targetVault, reloaded.VaultPath)
	}

	// Verify ClipboardClearSeconds clamping to [MinClipboardClearSeconds, MaxClipboardClearSeconds].
	reloaded.ClipboardClearSeconds = 999
	if err := reloaded.Save(); err != nil {
		t.Fatalf("Save with high clipboard timeout failed: %v", err)
	}
	if reloaded.ClipboardClearSeconds != MaxClipboardClearSeconds {
		t.Fatalf("expected clamped max %d, got %d", MaxClipboardClearSeconds, reloaded.ClipboardClearSeconds)
	}
	reloaded.ClipboardClearSeconds = 1
	if err := reloaded.Save(); err != nil {
		t.Fatalf("Save with low clipboard timeout failed: %v", err)
	}
	if reloaded.ClipboardClearSeconds != MinClipboardClearSeconds {
		t.Fatalf("expected clamped min %d, got %d", MinClipboardClearSeconds, reloaded.ClipboardClearSeconds)
	}
}
