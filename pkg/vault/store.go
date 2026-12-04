package vault

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Option customizes vault creation.
type Option func(*Vault)

// WithKDFParams overrides the default Argon2id KDF parameters.
func WithKDFParams(params KDFParams) Option {
	return func(v *Vault) {
		v.kdf = params
	}
}

// Vault manages an unlocked .spmv vault in memory.
type Vault struct {
	mu             sync.RWMutex
	password       string
	salt           [SaltSize]byte
	kdf            KDFParams
	payload        Payload
	readOnly       bool
	sourcePath     string
	hasBaseline    bool
	openedDigest   [32]byte
	openedRevision uint64
}

// New initializes a new unlocked in-memory vault with revision 1.
func New(password string, opts ...Option) (*Vault, error) {
	if password == "" {
		return nil, ErrEmptyMasterPassword
	}
	saltSlice, err := randomBytes(SaltSize)
	if err != nil {
		return nil, err
	}
	var salt [SaltSize]byte
	copy(salt[:], saltSlice)

	now := time.Now().UTC()
	v := &Vault{
		password: password,
		salt:     salt,
		kdf:      DefaultKDFParams(),
		payload: Payload{
			SchemaVersion: CurrentSchemaVersion,
			Revision:      1,
			NextID:        1,
			CreatedAt:     now,
			UpdatedAt:     now,
			Secrets:       []Secret{},
		},
	}
	for _, opt := range opts {
		opt(v)
	}
	if err := v.kdf.Validate(); err != nil {
		return nil, err
	}
	return v, nil
}

// OpenBytes decrypts and opens a vault from an in-memory byte slice (e.g. Android SAF stream).
func OpenBytes(raw []byte, password string, readOnly bool) (*Vault, error) {
	hdr, payload, digest, err := decodeBytes(raw, password)
	if err != nil {
		return nil, err
	}
	ensureNextID(&payload)
	return &Vault{
		password:       password,
		salt:           hdr.Salt,
		kdf:            hdr.KDF,
		payload:        payload,
		readOnly:       readOnly,
		hasBaseline:    true,
		openedDigest:   digest,
		openedRevision: payload.Revision,
	}, nil
}

// OpenReader decrypts and opens a vault from any io.Reader stream.
func OpenReader(r io.Reader, password string, readOnly bool) (*Vault, error) {
	raw, err := readBounded(r)
	if err != nil {
		return nil, err
	}
	return OpenBytes(raw, password, readOnly)
}

// OpenFile reads, authenticates, and decrypts a .spmv file from disk.
func OpenFile(path string, password string, readOnly bool) (*Vault, error) {
	cleanPath := filepath.Clean(path)
	raw, err := os.ReadFile(cleanPath)
	if err != nil {
		return nil, err
	}
	v, err := OpenBytes(raw, password, readOnly)
	if err != nil {
		return nil, err
	}
	v.sourcePath = cleanPath
	return v, nil
}

func ensureNextID(p *Payload) {
	var maxID int64
	for _, s := range p.Secrets {
		if s.ID > maxID {
			maxID = s.ID
		}
	}
	if p.NextID <= maxID {
		p.NextID = maxID + 1
	}
	if p.Revision == 0 {
		p.Revision = 1
	}
}

// Info returns metadata about the open vault.
func (v *Vault) Info() VaultInfo {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return VaultInfo{
		FormatVersion: FormatVersionV1,
		SchemaVersion: v.payload.SchemaVersion,
		Revision:      v.payload.Revision,
		SecretCount:   len(v.payload.Secrets),
		CreatedAt:     v.payload.CreatedAt,
		UpdatedAt:     v.payload.UpdatedAt,
		KDF:           v.kdf,
		ReadOnly:      v.readOnly,
		SourcePath:    v.sourcePath,
	}
}

// IsReadOnly reports whether mutations and saves are currently disabled.
func (v *Vault) IsReadOnly() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.readOnly
}

// SetReadOnly toggles the read-only guard on the open vault.
func (v *Vault) SetReadOnly(readOnly bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.readOnly = readOnly
}

// SourcePath returns the file path this vault was opened from or last saved to.
func (v *Vault) SourcePath() string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.sourcePath
}

// ListSecrets returns a sorted copy of secrets, optionally filtered by a case-insensitive search query
// matching Name, Identity, or URL.
func (v *Vault) ListSecrets(query string) []Secret {
	v.mu.RLock()
	defer v.mu.RUnlock()

	q := strings.ToLower(strings.TrimSpace(query))
	out := make([]Secret, 0, len(v.payload.Secrets))
	for _, s := range v.payload.Secrets {
		if q != "" {
			if !strings.Contains(strings.ToLower(s.Name), q) &&
				!strings.Contains(strings.ToLower(s.Identity), q) &&
				!strings.Contains(strings.ToLower(s.URL), q) {
				continue
			}
		}
		out = append(out, s)
	}

	sort.Slice(out, func(i, j int) bool {
		ni := strings.ToLower(out[i].Name)
		nj := strings.ToLower(out[j].Name)
		if ni != nj {
			return ni < nj
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// GetSecret retrieves a single secret by numeric ID.
func (v *Vault) GetSecret(id int64) (Secret, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	for _, s := range v.payload.Secrets {
		if s.ID == id {
			return s, nil
		}
	}
	return Secret{}, ErrSecretNotFound
}

// ResolveSecret resolves either a numeric ID ("12") or a case-insensitive secret name.
// Returns an error if zero or multiple entries match by name.
func (v *Vault) ResolveSecret(idOrName string) (Secret, error) {
	target := strings.TrimSpace(idOrName)
	if target == "" {
		return Secret{}, ErrSecretNotFound
	}
	if id, err := strconv.ParseInt(target, 10, 64); err == nil {
		if s, err := v.GetSecret(id); err == nil {
			return s, nil
		}
	}

	v.mu.RLock()
	defer v.mu.RUnlock()

	var exact []Secret
	var partial []Secret
	lower := strings.ToLower(target)
	for _, s := range v.payload.Secrets {
		sn := strings.ToLower(s.Name)
		if sn == lower {
			exact = append(exact, s)
		} else if strings.Contains(sn, lower) {
			partial = append(partial, s)
		}
	}
	if len(exact) == 1 {
		return exact[0], nil
	}
	if len(exact) > 1 {
		return Secret{}, fmt.Errorf("multiple secrets named %q; please specify numeric ID", target)
	}
	if len(partial) == 1 {
		return partial[0], nil
	}
	if len(partial) > 1 {
		return Secret{}, fmt.Errorf("query %q matched %d secrets; please specify numeric ID or exact name", target, len(partial))
	}
	return Secret{}, ErrSecretNotFound
}

// AddSecret validates and appends a new secret, incrementing vault revision.
func (v *Vault) AddSecret(s Secret) (Secret, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.readOnly {
		return Secret{}, ErrReadOnlyVault
	}
	s.Normalize()
	if err := s.Validate(); err != nil {
		return Secret{}, err
	}

	now := time.Now().UTC()
	s.ID = v.payload.NextID
	v.payload.NextID++
	if s.CreatedAt.IsZero() {
		s.CreatedAt = now
	} else {
		s.CreatedAt = s.CreatedAt.UTC()
	}
	s.UpdatedAt = now

	v.payload.Secrets = append(v.payload.Secrets, s)
	v.bumpRevisionLocked(now)
	return s, nil
}

// UpdateSecret updates an existing secret by ID, preserving CreatedAt and incrementing vault revision.
func (v *Vault) UpdateSecret(updated Secret) (Secret, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.readOnly {
		return Secret{}, ErrReadOnlyVault
	}
	if updated.ID <= 0 {
		return Secret{}, fmt.Errorf("%w: secret ID is required for update", ErrValidation)
	}
	updated.Normalize()
	if err := updated.Validate(); err != nil {
		return Secret{}, err
	}

	for i, existing := range v.payload.Secrets {
		if existing.ID == updated.ID {
			now := time.Now().UTC()
			updated.CreatedAt = existing.CreatedAt
			updated.UpdatedAt = now
			v.payload.Secrets[i] = updated
			v.bumpRevisionLocked(now)
			return updated, nil
		}
	}
	return Secret{}, ErrSecretNotFound
}

// DeleteSecret removes a secret by ID and increments vault revision.
func (v *Vault) DeleteSecret(id int64) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.readOnly {
		return ErrReadOnlyVault
	}
	for i, existing := range v.payload.Secrets {
		if existing.ID == id {
			v.payload.Secrets = append(v.payload.Secrets[:i], v.payload.Secrets[i+1:]...)
			v.bumpRevisionLocked(time.Now().UTC())
			return nil
		}
	}
	return ErrSecretNotFound
}

// ImportSecrets bulk-imports secrets while preserving their original CreatedAt and UpdatedAt timestamps.
func (v *Vault) ImportSecrets(entries []Secret) (int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.readOnly {
		return 0, ErrReadOnlyVault
	}
	if len(entries) == 0 {
		return 0, nil
	}

	now := time.Now().UTC()
	imported := 0
	for _, s := range entries {
		s.Normalize()
		if err := s.Validate(); err != nil {
			return imported, err
		}
		s.ID = v.payload.NextID
		v.payload.NextID++
		if s.CreatedAt.IsZero() {
			s.CreatedAt = now
		} else {
			s.CreatedAt = s.CreatedAt.UTC()
		}
		if s.UpdatedAt.IsZero() {
			s.UpdatedAt = s.CreatedAt
		} else {
			s.UpdatedAt = s.UpdatedAt.UTC()
		}
		v.payload.Secrets = append(v.payload.Secrets, s)
		imported++
	}
	v.bumpRevisionLocked(now)
	return imported, nil
}

// ChangePassword rotates the master password and generates a new 16-byte Argon2id salt.
func (v *Vault) ChangePassword(newPassword string) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.readOnly {
		return ErrReadOnlyVault
	}
	if newPassword == "" {
		return ErrEmptyMasterPassword
	}
	saltSlice, err := randomBytes(SaltSize)
	if err != nil {
		return err
	}
	copy(v.salt[:], saltSlice)
	v.password = newPassword
	v.bumpRevisionLocked(time.Now().UTC())
	return nil
}

func (v *Vault) bumpRevisionLocked(now time.Time) {
	v.payload.Revision++
	v.payload.UpdatedAt = now
}

// CheckConflictBytes checks whether currentRaw (read from disk or SAF stream right before saving)
// differs from the snapshot that was originally opened.
func (v *Vault) CheckConflictBytes(currentRaw []byte) (*ConflictInfo, error) {
	v.mu.RLock()
	hasBaseline := v.hasBaseline
	expected := v.openedDigest
	openedRev := v.openedRevision
	pw := v.password
	v.mu.RUnlock()

	if !hasBaseline {
		return nil, nil
	}
	actual := sha256.Sum256(currentRaw)
	if actual == expected {
		return nil, nil
	}

	info := &ConflictInfo{
		OpenedRevision: openedRev,
	}
	if _, remotePayload, _, err := decodeBytes(currentRaw, pw); err == nil {
		info.RemoteRevision = remotePayload.Revision
		info.RemoteUpdated = remotePayload.UpdatedAt
		info.DetailsKnown = true
		return info, fmt.Errorf("%w (opened rev %d, on-disk rev %d updated %s)",
			ErrVaultModifiedExternally, openedRev, remotePayload.Revision, remotePayload.UpdatedAt.Format(time.RFC3339))
	}
	return info, ErrVaultModifiedExternally
}

// MarshalEncryptedBytes encrypts the current vault state with a fresh Nonce and updates the baseline digest.
func (v *Vault) MarshalEncryptedBytes() ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.readOnly {
		return nil, ErrReadOnlyVault
	}
	raw, sum, err := encodeBytes(v.payload, v.password, v.salt, v.kdf)
	if err != nil {
		return nil, err
	}
	v.hasBaseline = true
	v.openedDigest = sum
	v.openedRevision = v.payload.Revision
	return raw, nil
}

// SaveWriter writes the encrypted vault stream to w.
func (v *Vault) SaveWriter(w io.Writer) error {
	raw, err := v.MarshalEncryptedBytes()
	if err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}

// SaveFile atomically writes the encrypted vault to path (via temp file + fsync + rename).
// Unless force is true, if saving back to the same existing file path, it verifies the on-disk file
// was not modified externally since it was opened or last saved.
func (v *Vault) SaveFile(path string, force bool) error {
	cleanPath := filepath.Clean(path)

	v.mu.RLock()
	isReadOnly := v.readOnly
	sameTarget := v.hasBaseline && v.sourcePath != "" && v.sourcePath == cleanPath
	v.mu.RUnlock()

	if isReadOnly {
		return ErrReadOnlyVault
	}

	var perm os.FileMode = 0o600
	if st, err := os.Stat(cleanPath); err == nil {
		perm = st.Mode().Perm()
		if sameTarget && !force {
			existingRaw, readErr := os.ReadFile(cleanPath)
			if readErr != nil {
				return readErr
			}
			if _, conflictErr := v.CheckConflictBytes(existingRaw); conflictErr != nil {
				return conflictErr
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	dir := filepath.Dir(cleanPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	v.mu.Lock()
	if v.readOnly {
		v.mu.Unlock()
		return ErrReadOnlyVault
	}
	raw, sum, err := encodeBytes(v.payload, v.password, v.salt, v.kdf)
	if err != nil {
		v.mu.Unlock()
		return err
	}
	rev := v.payload.Revision
	v.mu.Unlock()

	tmpFile, err := os.CreateTemp(dir, "."+filepath.Base(cleanPath)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmpFile.Chmod(perm); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, cleanPath); err != nil {
		return err
	}
	cleanupTmp = false

	v.mu.Lock()
	v.sourcePath = cleanPath
	v.hasBaseline = true
	v.openedDigest = sum
	v.openedRevision = rev
	v.mu.Unlock()
	return nil
}

// Close scrubs sensitive fields held in memory and marks the vault read-only.
func (v *Vault) Close() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.password = ""
	clear(v.salt[:])
	for i := range v.payload.Secrets {
		v.payload.Secrets[i] = Secret{}
	}
	v.payload.Secrets = nil
	v.readOnly = true
}
