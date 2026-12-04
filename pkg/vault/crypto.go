package vault

import (
	"crypto/rand"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	SaltSize  = 16
	NonceSize = chacha20poly1305.NonceSizeX // 24 bytes
	KeySize   = chacha20poly1305.KeySize    // 32 bytes
)

func randomBytes(n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return nil, fmt.Errorf("crypto/rand failure: %w", err)
	}
	return buf, nil
}

func deriveKey(password string, salt []byte, params KDFParams) ([]byte, error) {
	if password == "" {
		return nil, ErrEmptyMasterPassword
	}
	if len(salt) != SaltSize {
		return nil, fmt.Errorf("%w: invalid salt length %d", ErrInvalidFormat, len(salt))
	}
	if err := params.Validate(); err != nil {
		return nil, err
	}
	key := argon2.IDKey(
		[]byte(password),
		salt,
		params.Iterations,
		params.MemoryKiB,
		params.Parallelism,
		KeySize,
	)
	return key, nil
}

func sealAEAD(plaintext, aad, key, nonce []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize XChaCha20-Poly1305: %w", err)
	}
	return aead.Seal(nil, nonce, plaintext, aad), nil
}

func openAEAD(ciphertext, aad, key, nonce []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize XChaCha20-Poly1305: %w", err)
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrInvalidPassword
	}
	return plaintext, nil
}
