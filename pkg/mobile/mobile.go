// Package mobile exposes a gomobile-compatible API over pkg/vault for Phase 3 Android integration.
// Every exported type, parameter, and return value strictly uses gomobile-supported primitives
// (bool, int, int64, string, []byte, error, and *Session).
package mobile

import (
	"encoding/json"
	"errors"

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
