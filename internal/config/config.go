package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/PavelStsefanovich/password-manager/internal/version"
)

const (
	DefaultTimeoutSeconds        = 300
	DefaultWarningSeconds        = 60
	DefaultClipboardClearSeconds = 30
	MinClipboardClearSeconds     = 5
	MaxClipboardClearSeconds     = 120
	ThemeSystem                  = "system"
	ThemeLight                   = "light"
	ThemeDark                    = "dark"
	EnvConfigDir                 = "SPM_CONFIG_DIR"
)

// Config holds persistent per-user application settings stored in config.json.
type Config struct {
	VaultPath             string `json:"vault_path"`
	DefaultTheme          string `json:"default_theme"`
	TimeoutSeconds        int    `json:"timeout_seconds"`
	WarningSeconds        int    `json:"warning_seconds"`
	ClipboardClearSeconds int    `json:"clipboard_clear_seconds"`
	FirstLaunch           bool   `json:"-"`
	ConfigPath            string `json:"-"`
}

// DefaultDir returns the OS-appropriate configuration directory for SimplePasswordManager.
func DefaultDir() (string, error) {
	if override := strings.TrimSpace(os.Getenv(EnvConfigDir)); override != "" {
		return filepath.Clean(override), nil
	}
	switch runtime.GOOS {
	case "windows":
		if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
			return filepath.Join(localAppData, version.AppName), nil
		}
	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, "Library", "Application Support", version.AppName), nil
	default:
		if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
			return filepath.Join(xdg, version.AppName), nil
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, ".config", version.AppName), nil
	}

	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, version.AppName), nil
}

// Load reads config.json from the OS config directory, creating default values on first launch.
func Load() (*Config, error) {
	dir, err := DefaultDir()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	cfgPath := filepath.Join(dir, "config.json")

	cfg := &Config{
		DefaultTheme:          ThemeSystem,
		TimeoutSeconds:        DefaultTimeoutSeconds,
		WarningSeconds:        DefaultWarningSeconds,
		ClipboardClearSeconds: DefaultClipboardClearSeconds,
		FirstLaunch:           true,
		ConfigPath:            cfgPath,
	}

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if saveErr := cfg.Save(); saveErr != nil {
				return nil, saveErr
			}
			return cfg, nil
		}
		return nil, err
	}

	cfg.FirstLaunch = false
	if err := json.Unmarshal(raw, cfg); err != nil {
		return nil, err
	}
	cfg.normalize()
	cfg.ConfigPath = cfgPath
	return cfg, nil
}

func (c *Config) normalize() {
	switch strings.ToLower(strings.TrimSpace(c.DefaultTheme)) {
	case ThemeLight:
		c.DefaultTheme = ThemeLight
	case ThemeDark:
		c.DefaultTheme = ThemeDark
	default:
		c.DefaultTheme = ThemeSystem
	}
	if c.TimeoutSeconds <= 0 {
		c.TimeoutSeconds = DefaultTimeoutSeconds
	}
	if c.WarningSeconds <= 0 || c.WarningSeconds >= c.TimeoutSeconds {
		if c.TimeoutSeconds > DefaultWarningSeconds {
			c.WarningSeconds = DefaultWarningSeconds
		} else {
			c.WarningSeconds = max(1, c.TimeoutSeconds/5)
		}
	}
	if c.ClipboardClearSeconds <= 0 {
		c.ClipboardClearSeconds = DefaultClipboardClearSeconds
	} else if c.ClipboardClearSeconds < MinClipboardClearSeconds {
		c.ClipboardClearSeconds = MinClipboardClearSeconds
	} else if c.ClipboardClearSeconds > MaxClipboardClearSeconds {
		c.ClipboardClearSeconds = MaxClipboardClearSeconds
	}
}

// Save writes Config atomically to ConfigPath.
func (c *Config) Save() error {
	c.normalize()
	dir := filepath.Dir(c.ConfigPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".config.*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, c.ConfigPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// UpdateVaultPath saves the most recently opened/created vault path to config.json.
func (c *Config) UpdateVaultPath(vaultPath string) error {
	if vaultPath == "" {
		c.VaultPath = ""
	} else if abs, err := filepath.Abs(vaultPath); err == nil {
		c.VaultPath = abs
	} else {
		c.VaultPath = filepath.Clean(vaultPath)
	}
	return c.Save()
}
