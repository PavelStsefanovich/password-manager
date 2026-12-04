package vault

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrInvalidPassword         = errors.New("incorrect master password or corrupted vault")
	ErrInvalidFormat           = errors.New("invalid or unsupported .spmv vault format")
	ErrReadOnlyVault           = errors.New("vault is open in read-only mode")
	ErrVaultModifiedExternally = errors.New("vault was modified externally since it was opened")
	ErrSecretNotFound          = errors.New("secret not found")
	ErrEmptyMasterPassword     = errors.New("master password cannot be empty")
	ErrValidation              = errors.New("validation error")
)

const (
	CurrentSchemaVersion = 1

	DefaultArgonMemoryKiB   uint32 = 64 * 1024 // 64 MiB
	DefaultArgonIterations  uint32 = 3
	DefaultArgonParallelism uint8  = 4

	minArgonMemoryKiB   uint32 = 8 * 1024        // 8 MiB
	maxArgonMemoryKiB   uint32 = 1024 * 1024     // 1 GiB
	minArgonIterations  uint32 = 1
	maxArgonIterations  uint32 = 32
	minArgonParallelism uint8  = 1
	maxArgonParallelism uint8  = 16
)

// KDFParams defines the Argon2id parameters stored in the .spmv header.
type KDFParams struct {
	MemoryKiB   uint32 `json:"memory_kib"`
	Iterations  uint32 `json:"iterations"`
	Parallelism uint8  `json:"parallelism"`
}

// DefaultKDFParams returns production Argon2id parameters (64 MiB, 3 iterations, 4 lanes).
func DefaultKDFParams() KDFParams {
	return KDFParams{
		MemoryKiB:   DefaultArgonMemoryKiB,
		Iterations:  DefaultArgonIterations,
		Parallelism: DefaultArgonParallelism,
	}
}

// Validate ensures KDF parameters are within safe memory and CPU bounds.
func (p KDFParams) Validate() error {
	if p.MemoryKiB < minArgonMemoryKiB || p.MemoryKiB > maxArgonMemoryKiB {
		return fmt.Errorf("%w: argon2id memory %d KiB out of allowed range [%d, %d]",
			ErrInvalidFormat, p.MemoryKiB, minArgonMemoryKiB, maxArgonMemoryKiB)
	}
	if p.Iterations < minArgonIterations || p.Iterations > maxArgonIterations {
		return fmt.Errorf("%w: argon2id iterations %d out of allowed range [%d, %d]",
			ErrInvalidFormat, p.Iterations, minArgonIterations, maxArgonIterations)
	}
	if p.Parallelism < minArgonParallelism || p.Parallelism > maxArgonParallelism {
		return fmt.Errorf("%w: argon2id parallelism %d out of allowed range [%d, %d]",
			ErrInvalidFormat, p.Parallelism, minArgonParallelism, maxArgonParallelism)
	}
	return nil
}

// Secret represents a single credential entry stored inside the encrypted vault.
type Secret struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Identity  string    `json:"identity"`
	Secret    string    `json:"secret"`
	URL       string    `json:"url"`
	Notes     string    `json:"notes"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Normalize trims surrounding whitespace on single-line fields and normalizes line endings on Notes.
func (s *Secret) Normalize() {
	s.Name = strings.TrimSpace(s.Name)
	s.Identity = strings.TrimSpace(s.Identity)
	s.Secret = strings.TrimSpace(s.Secret)
	s.URL = strings.TrimSpace(s.URL)
	s.Notes = strings.TrimSpace(strings.ReplaceAll(s.Notes, "\r\n", "\n"))
}

// Validate checks required fields on a Secret.
func (s Secret) Validate() error {
	if strings.TrimSpace(s.Name) == "" {
		return fmt.Errorf("%w: secret name is required", ErrValidation)
	}
	if strings.TrimSpace(s.Secret) == "" {
		return fmt.Errorf("%w: secret value is required", ErrValidation)
	}
	return nil
}

// Payload is the plaintext JSON structure encrypted inside the .spmv AEAD envelope.
type Payload struct {
	SchemaVersion int       `json:"schema_version"`
	Revision      uint64    `json:"revision"`
	NextID        int64     `json:"next_id"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	Secrets       []Secret  `json:"secrets"`
}

// VaultInfo exposes non-sensitive metadata about an open vault.
type VaultInfo struct {
	FormatVersion uint8     `json:"format_version"`
	SchemaVersion int       `json:"schema_version"`
	Revision      uint64    `json:"revision"`
	SecretCount   int       `json:"secret_count"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	KDF           KDFParams `json:"kdf"`
	ReadOnly      bool      `json:"read_only"`
	SourcePath    string    `json:"source_path,omitempty"`
}

// ConflictInfo provides details when an external modification is detected before saving.
type ConflictInfo struct {
	OpenedRevision uint64
	RemoteRevision uint64
	RemoteUpdated  time.Time
	DetailsKnown   bool
}
