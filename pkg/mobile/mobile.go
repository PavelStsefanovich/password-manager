// Package mobile exposes a gomobile-compatible API over pkg/vault for Phase 3 Android integration.
// Every exported type, parameter, and return value strictly uses gomobile-supported primitives
// (bool, int, int64, string, []byte, error, and *Session).
package mobile

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/PavelStsefanovich/password-manager/pkg/vault"
)

var errClosedSession = errors.New("vault session is closed")

// Session wraps an unlocked *vault.Vault for Android/JNI bindings via gomobile.
type Session struct {
	v *vault.Vault
}

type headerSummary struct {
	FormatVersion int    `json:"format_version"`
	MemoryKiB     uint32 `json:"memory_kib"`
	Iterations    uint32 `json:"iterations"`
	Parallelism   uint8  `json:"parallelism"`
}

type conflictResponse struct {
	HasConflict    bool   `json:"has_conflict"`
	OpenedRevision uint64 `json:"opened_revision,omitempty"`
	RemoteRevision uint64 `json:"remote_revision,omitempty"`
	RemoteUpdated  string `json:"remote_updated,omitempty"`
	DetailsKnown   bool   `json:"details_known,omitempty"`
	Message        string `json:"message,omitempty"`
}

type secretSummary struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Identity  string `json:"identity"`
	URL       string `json:"url"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

// NewVault creates a new in-memory .spmv session protected by password.
func NewVault(password string) (*Session, error) {
	v, err := vault.New(password)
	if err != nil {
		return nil, err
	}
	return &Session{v: v}, nil
}

// OpenVault unlocks an encrypted .spmv byte stream (such as an Android SAF content:// stream).
// On Android, callers should pass readOnly = true by default until the user toggles editing on.
func OpenVault(raw []byte, password string, readOnly bool) (*Session, error) {
	v, err := vault.OpenBytes(raw, password, readOnly)
	if err != nil {
		return nil, err
	}
	return &Session{v: v}, nil
}

// InspectHeaderJSON parses the unencrypted 55-byte .spmv header and returns JSON metadata.
func InspectHeaderJSON(raw []byte) (string, error) {
	hdr, err := vault.ParseHeader(raw)
	if err != nil {
		return "", err
	}
	out, err := json.Marshal(headerSummary{
		FormatVersion: int(hdr.Version),
		MemoryKiB:     hdr.KDF.MemoryKiB,
		Iterations:    hdr.KDF.Iterations,
		Parallelism:   hdr.KDF.Parallelism,
	})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// InfoJSON returns VaultInfo encoded as a JSON object string.
func (s *Session) InfoJSON() (string, error) {
	if s == nil || s.v == nil {
		return "", errClosedSession
	}
	b, err := json.Marshal(s.v.Info())
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// IsReadOnly reports whether editing/saving is currently disabled.
func (s *Session) IsReadOnly() bool {
	if s == nil || s.v == nil {
		return true
	}
	return s.v.IsReadOnly()
}

// SetReadOnly toggles read-only mode on the open session.
func (s *Session) SetReadOnly(readOnly bool) {
	if s != nil && s.v != nil {
		s.v.SetReadOnly(readOnly)
	}
}

// Revision returns the current monotonic vault revision as int64.
func (s *Session) Revision() int64 {
	if s == nil || s.v == nil {
		return 0
	}
	return int64(s.v.Info().Revision)
}

// UpdatedAtUnix returns the vault's last updated UTC timestamp in Unix seconds.
func (s *Session) UpdatedAtUnix() int64 {
	if s == nil || s.v == nil {
		return 0
	}
	return s.v.Info().UpdatedAt.Unix()
}

// SecretCount returns the number of entries in the vault.
func (s *Session) SecretCount() int {
	if s == nil || s.v == nil {
		return 0
	}
	return s.v.Info().SecretCount
}

// ListSecretsJSON returns matching secrets sorted by name as a JSON array string.
func (s *Session) ListSecretsJSON(query string) (string, error) {
	if s == nil || s.v == nil {
		return "", errClosedSession
	}
	list := s.v.ListSecrets(query)
	b, err := json.Marshal(list)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ListSecretSummariesJSON returns sorted, filtered non-sensitive secret summaries
// (omitting plaintext secret and notes) as a JSON array string.
func (s *Session) ListSecretSummariesJSON(query string) (string, error) {
	if s == nil || s.v == nil {
		return "", errClosedSession
	}
	list := s.v.ListSecrets(query)
	out := make([]secretSummary, 0, len(list))
	for _, item := range list {
		out = append(out, secretSummary{
			ID:        item.ID,
			Name:      item.Name,
			Identity:  item.Identity,
			URL:       item.URL,
			CreatedAt: item.CreatedAt.UTC().Format(time.RFC3339),
			UpdatedAt: item.UpdatedAt.UTC().Format(time.RFC3339),
		})
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// GetSecretJSON returns a single secret by ID as a JSON object string.
func (s *Session) GetSecretJSON(id int64) (string, error) {
	if s == nil || s.v == nil {
		return "", errClosedSession
	}
	sec, err := s.v.GetSecret(id)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(sec)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// AddSecretJSON parses secretJSON, adds the entry, and returns the created Secret as JSON.
func (s *Session) AddSecretJSON(secretJSON string) (string, error) {
	if s == nil || s.v == nil {
		return "", errClosedSession
	}
	var in vault.Secret
	if err := json.Unmarshal([]byte(secretJSON), &in); err != nil {
		return "", err
	}
	created, err := s.v.AddSecret(in)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(created)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// UpdateSecretJSON parses secretJSON, updates the matching entry by ID, and returns it as JSON.
func (s *Session) UpdateSecretJSON(secretJSON string) (string, error) {
	if s == nil || s.v == nil {
		return "", errClosedSession
	}
	var in vault.Secret
	if err := json.Unmarshal([]byte(secretJSON), &in); err != nil {
		return "", err
	}
	updated, err := s.v.UpdateSecret(in)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(updated)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// DeleteSecret deletes an entry by ID.
func (s *Session) DeleteSecret(id int64) error {
	if s == nil || s.v == nil {
		return errClosedSession
	}
	return s.v.DeleteSecret(id)
}

// ChangePassword rotates the master password and Argon2id salt.
func (s *Session) ChangePassword(newPassword string) error {
	if s == nil || s.v == nil {
		return errClosedSession
	}
	return s.v.ChangePassword(newPassword)
}

// CheckConflictJSON compares currentRaw (re-read from SAF or local storage before saving)
// against the snapshot that was unlocked, returning a JSON conflict report.
func (s *Session) CheckConflictJSON(currentRaw []byte) (string, error) {
	if s == nil || s.v == nil {
		return "", errClosedSession
	}
	info, conflictErr := s.v.CheckConflictBytes(currentRaw)
	resp := conflictResponse{HasConflict: conflictErr != nil}
	if info != nil {
		resp.OpenedRevision = info.OpenedRevision
		resp.RemoteRevision = info.RemoteRevision
		resp.DetailsKnown = info.DetailsKnown
		if !info.RemoteUpdated.IsZero() {
			resp.RemoteUpdated = info.RemoteUpdated.Format("2006-01-02T15:04:05Z07:00")
		}
	}
	if conflictErr != nil {
		resp.Message = conflictErr.Error()
	}
	b, err := json.Marshal(resp)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ExportBytes serializes and encrypts the current vault state into a .spmv byte slice.
func (s *Session) ExportBytes() ([]byte, error) {
	if s == nil || s.v == nil {
		return nil, errClosedSession
	}
	return s.v.MarshalEncryptedBytes()
}

// Close wipes sensitive data in memory and invalidates the session.
func (s *Session) Close() {
	if s != nil && s.v != nil {
		s.v.Close()
		s.v = nil
	}
}

const (
	pwLower   = "abcdefghijklmnopqrstuvwxyz"
	pwUpper   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	pwDigits  = "0123456789"
	pwSymbols = "!@#$%^&*()-_=+[]{}|;:,.<>?"
)

// GeneratePassword produces a cryptographically random password using crypto/rand
// with unbiased sampling and guaranteed inclusion of every enabled character class.
func GeneratePassword(length int, includeLower, includeUpper, includeDigits, includeSymbols bool) (string, error) {
	if length < 8 || length > 128 {
		return "", fmt.Errorf("password length %d out of allowed range [8, 128]", length)
	}

	var classes []string
	var pool string
	if includeLower {
		classes = append(classes, pwLower)
		pool += pwLower
	}
	if includeUpper {
		classes = append(classes, pwUpper)
		pool += pwUpper
	}
	if includeDigits {
		classes = append(classes, pwDigits)
		pool += pwDigits
	}
	if includeSymbols {
		classes = append(classes, pwSymbols)
		pool += pwSymbols
	}

	if len(classes) == 0 {
		return "", errors.New("at least one character class must be enabled")
	}
	if length < len(classes) {
		return "", fmt.Errorf("password length %d must be at least %d to include all enabled character classes", length, len(classes))
	}

	buf := make([]byte, length)
	defer clear(buf)

	for i, cls := range classes {
		idx, err := randIndex(len(cls))
		if err != nil {
			return "", err
		}
		buf[i] = cls[idx]
	}

	for i := len(classes); i < length; i++ {
		idx, err := randIndex(len(pool))
		if err != nil {
			return "", err
		}
		buf[i] = pool[idx]
	}

	// Fisher-Yates shuffle using crypto/rand so guaranteed characters are uniformly positioned.
	for i := len(buf) - 1; i > 0; i-- {
		j, err := randIndex(i + 1)
		if err != nil {
			return "", err
		}
		buf[i], buf[j] = buf[j], buf[i]
	}

	return string(buf), nil
}

func randIndex(limit int) (int, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(limit)))
	if err != nil {
		return 0, err
	}
	return int(n.Int64()), nil
}
