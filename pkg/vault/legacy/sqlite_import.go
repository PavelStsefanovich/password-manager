package legacy

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/PavelStsefanovich/password-manager/pkg/vault"
	"golang.org/x/crypto/pbkdf2"
)

const (
	legacyPBKDF2Iterations = 100_000
	legacyPBKDF2KeyLen     = 32
	fernetVersionByte      = 0x80
	// 1B version + 8B timestamp + 16B IV + >=16B ciphertext + 32B HMAC
	fernetMinDecodedLen = 1 + 8 + 16 + 16 + 32
)

// ImportSQLiteFile reads a v1.x PySide SQLite (.db) vault encrypted with masterPassword
// and returns a populated, unlocked v2 *vault.Vault ready to be saved as .spmv.
func ImportSQLiteFile(dbPath string, masterPassword string, opts ...vault.Option) (*vault.Vault, error) {
	raw, err := os.ReadFile(dbPath)
	if err != nil {
		return nil, err
	}
	return ImportSQLiteBytes(raw, masterPassword, opts...)
}

// ImportSQLiteBytes reads a v1.x PySide SQLite (.db) byte buffer and converts its entries into a v2 Vault.
func ImportSQLiteBytes(rawDB []byte, masterPassword string, opts ...vault.Option) (*vault.Vault, error) {
	if masterPassword == "" {
		return nil, vault.ErrEmptyMasterPassword
	}
	db, err := openSQLiteBytes(rawDB)
	if err != nil {
		return nil, err
	}

	roots, err := db.findTableRoots()
	if err != nil {
		return nil, err
	}
	metaRoot, ok := roots["metadata"]
	if !ok {
		return nil, fmt.Errorf("%w: missing 'metadata' table", errCorruptSQLite)
	}
	secretsRoot, ok := roots["secrets"]
	if !ok {
		return nil, fmt.Errorf("%w: missing 'secrets' table", errCorruptSQLite)
	}

	metaRows, err := db.scanTableBTree(metaRoot, map[int]bool{})
	if err != nil {
		return nil, err
	}
	meta := make(map[string]string, len(metaRows))
	for _, r := range metaRows {
		if len(r.values) >= 2 {
			meta[r.values[0].asString()] = r.values[1].asString()
		}
	}

	saltB64, ok := meta["salt"]
	if !ok || saltB64 == "" {
		return nil, fmt.Errorf("%w: missing 'salt' in metadata table", errCorruptSQLite)
	}
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64 salt in metadata: %v", errCorruptSQLite, err)
	}

	if storedHash, hasHash := meta["password_hash"]; hasHash && storedHash != "" {
		sum := sha256.Sum256([]byte(masterPassword + saltB64))
		computedHex := hex.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(strings.ToLower(storedHash)), []byte(computedHex)) != 1 {
			return nil, vault.ErrInvalidPassword
		}
	}

	derivedKey := pbkdf2.Key([]byte(masterPassword), salt, legacyPBKDF2Iterations, legacyPBKDF2KeyLen, sha256.New)
	defer clear(derivedKey)

	signingKey := derivedKey[:16]
	encKey := derivedKey[16:32]

	secretRows, err := db.scanTableBTree(secretsRoot, map[int]bool{})
	if err != nil {
		return nil, err
	}

	imported := make([]vault.Secret, 0, len(secretRows))
	for _, r := range secretRows {
		// v1 schema: (id, name, identity, secret, url, notes, created_at, updated_at)
		if len(r.values) < 8 {
			return nil, fmt.Errorf("%w: unexpected column count %d in secrets table", errCorruptSQLite, len(r.values))
		}

		name := r.values[1].asString()
		encIdentity := r.values[2].asBytes()
		encSecret := r.values[3].asBytes()
		urlVal := r.values[4].asString()
		encNotes := r.values[5].asBytes()
		createdStr := r.values[6].asString()
		updatedStr := r.values[7].asString()

		var identity string
		if len(encIdentity) > 0 {
			identity, err = decryptFernetToken(encIdentity, signingKey, encKey)
			if err != nil {
				return nil, err
			}
		}
		secretVal, err := decryptFernetToken(encSecret, signingKey, encKey)
		if err != nil {
			return nil, err
		}
		var notes string
		if len(encNotes) > 0 {
			notes, err = decryptFernetToken(encNotes, signingKey, encKey)
			if err != nil {
				return nil, err
			}
		}

		createdAt := parseLegacyTimestamp(createdStr)
		updatedAt := parseLegacyTimestamp(updatedStr)

		imported = append(imported, vault.Secret{
			Name:      name,
			Identity:  identity,
			Secret:    secretVal,
			URL:       urlVal,
			Notes:     notes,
			CreatedAt: createdAt,
			UpdatedAt: updatedAt,
		})
	}

	newVault, err := vault.New(masterPassword, opts...)
	if err != nil {
		return nil, err
	}
	if _, err := newVault.ImportSecrets(imported); err != nil {
		newVault.Close()
		return nil, err
	}
	return newVault, nil
}

func decryptFernetToken(tokenB64 []byte, signingKey, encKey []byte) (string, error) {
	trimmed := strings.TrimSpace(string(tokenB64))
	raw, err := base64.URLEncoding.DecodeString(trimmed)
	if err != nil {
		// Try RawURLEncoding fallback in case padding was stripped.
		raw, err = base64.RawURLEncoding.DecodeString(trimmed)
		if err != nil {
			return "", fmt.Errorf("%w: invalid Fernet base64 token", vault.ErrInvalidPassword)
		}
	}
	if len(raw) < fernetMinDecodedLen {
		return "", fmt.Errorf("%w: truncated Fernet token", vault.ErrInvalidPassword)
	}
	if raw[0] != fernetVersionByte {
		return "", fmt.Errorf("%w: unsupported Fernet version 0x%02x", vault.ErrInvalidPassword, raw[0])
	}

	signedPortion := raw[:len(raw)-32]
	expectedMAC := raw[len(raw)-32:]

	mac := hmac.New(sha256.New, signingKey)
	mac.Write(signedPortion)
	if !hmac.Equal(mac.Sum(nil), expectedMAC) {
		return "", vault.ErrInvalidPassword
	}

	iv := raw[9:25]
	ciphertext := raw[25 : len(raw)-32]
	if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return "", fmt.Errorf("%w: invalid Fernet AES block length", vault.ErrInvalidPassword)
	}

	block, err := aes.NewCipher(encKey)
	if err != nil {
		return "", err
	}
	plaintext := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plaintext, ciphertext)
	defer clear(plaintext)

	unpadded, err := pkcs7Unpad(plaintext, aes.BlockSize)
	if err != nil {
		return "", vault.ErrInvalidPassword
	}
	return string(unpadded), nil
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("invalid padded length")
	}
	padLen := int(data[len(data)-1])
	if padLen == 0 || padLen > blockSize || padLen > len(data) {
		return nil, errors.New("invalid PKCS#7 padding size")
	}
	for i := len(data) - padLen; i < len(data); i++ {
		if int(data[i]) != padLen {
			return nil, errors.New("invalid PKCS#7 padding byte")
		}
	}
	return data[:len(data)-padLen], nil
}

func parseLegacyTimestamp(value string) time.Time {
	s := strings.TrimSpace(value)
	if s == "" {
		return time.Now().UTC()
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05.999999",
		"2006-01-02 15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Now().UTC()
}
