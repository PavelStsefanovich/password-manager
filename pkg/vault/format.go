package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
)

const (
	MagicBytes      = "SPMV"
	FormatVersionV1 = uint8(1)
	KDFIDArgon2id   = uint8(1)
	HeaderSize      = 4 + 1 + 1 + 4 + 4 + 1 + SaltSize + NonceSize // 55 bytes
	MaxVaultBytes   = 64 * 1024 * 1024                             // 64 MiB stream guard
)

// Header represents the 55-byte binary header at the start of a .spmv file.
// All 55 bytes are bound as Additional Authenticated Data (AAD) in XChaCha20-Poly1305.
type Header struct {
	Version uint8
	KDFID   uint8
	KDF     KDFParams
	Salt    [SaltSize]byte
	Nonce   [NonceSize]byte
}

// MarshalBinary encodes the 55-byte header deterministically.
func (h Header) MarshalBinary() ([HeaderSize]byte, error) {
	var out [HeaderSize]byte
	if h.Version != FormatVersionV1 {
		return out, fmt.Errorf("%w: unsupported format version %d", ErrInvalidFormat, h.Version)
	}
	if h.KDFID != KDFIDArgon2id {
		return out, fmt.Errorf("%w: unsupported KDF id %d", ErrInvalidFormat, h.KDFID)
	}
	if err := h.KDF.Validate(); err != nil {
		return out, err
	}

	copy(out[0:4], MagicBytes)
	out[4] = h.Version
	out[5] = h.KDFID
	binary.LittleEndian.PutUint32(out[6:10], h.KDF.MemoryKiB)
	binary.LittleEndian.PutUint32(out[10:14], h.KDF.Iterations)
	out[14] = h.KDF.Parallelism
	copy(out[15:15+SaltSize], h.Salt[:])
	copy(out[15+SaltSize:HeaderSize], h.Nonce[:])
	return out, nil
}

// ParseHeader decodes and validates the 55-byte .spmv header.
func ParseHeader(raw []byte) (Header, error) {
	var h Header
	if len(raw) < HeaderSize {
		return h, fmt.Errorf("%w: file shorter than %d-byte header", ErrInvalidFormat, HeaderSize)
	}
	if string(raw[0:4]) != MagicBytes {
		return h, fmt.Errorf("%w: invalid magic bytes", ErrInvalidFormat)
	}
	h.Version = raw[4]
	if h.Version != FormatVersionV1 {
		return h, fmt.Errorf("%w: unsupported vault format version %d", ErrInvalidFormat, h.Version)
	}
	h.KDFID = raw[5]
	if h.KDFID != KDFIDArgon2id {
		return h, fmt.Errorf("%w: unsupported KDF identifier %d", ErrInvalidFormat, h.KDFID)
	}
	h.KDF = KDFParams{
		MemoryKiB:   binary.LittleEndian.Uint32(raw[6:10]),
		Iterations:  binary.LittleEndian.Uint32(raw[10:14]),
		Parallelism: raw[14],
	}
	if err := h.KDF.Validate(); err != nil {
		return h, err
	}
	copy(h.Salt[:], raw[15:15+SaltSize])
	copy(h.Nonce[:], raw[15+SaltSize:HeaderSize])
	return h, nil
}

// encodeBytes serializes and encrypts Payload into a complete .spmv byte slice with a fresh random Nonce.
func encodeBytes(payload Payload, password string, salt [SaltSize]byte, kdf KDFParams) ([]byte, [32]byte, error) {
	var zeroSum [32]byte
	nonceSlice, err := randomBytes(NonceSize)
	if err != nil {
		return nil, zeroSum, err
	}
	var nonce [NonceSize]byte
	copy(nonce[:], nonceSlice)

	hdr := Header{
		Version: FormatVersionV1,
		KDFID:   KDFIDArgon2id,
		KDF:     kdf,
		Salt:    salt,
		Nonce:   nonce,
	}
	hdrBytes, err := hdr.MarshalBinary()
	if err != nil {
		return nil, zeroSum, err
	}

	key, err := deriveKey(password, salt[:], kdf)
	if err != nil {
		return nil, zeroSum, err
	}
	defer clear(key)

	plaintext, err := json.Marshal(payload)
	if err != nil {
		return nil, zeroSum, fmt.Errorf("failed to serialize vault payload: %w", err)
	}
	defer clear(plaintext)

	ciphertext, err := sealAEAD(plaintext, hdrBytes[:], key, nonce[:])
	if err != nil {
		return nil, zeroSum, err
	}

	out := make([]byte, HeaderSize+len(ciphertext))
	copy(out[:HeaderSize], hdrBytes[:])
	copy(out[HeaderSize:], ciphertext)
	sum := sha256.Sum256(out)
	return out, sum, nil
}

// decodeBytes validates, authenticates, and decrypts a complete .spmv byte slice.
func decodeBytes(raw []byte, password string) (Header, Payload, [32]byte, error) {
	var zeroHdr Header
	var zeroPayload Payload
	var zeroSum [32]byte

	if len(raw) > MaxVaultBytes {
		return zeroHdr, zeroPayload, zeroSum, fmt.Errorf("%w: vault exceeds maximum size (%d bytes)", ErrInvalidFormat, MaxVaultBytes)
	}
	// Minimum size is 55-byte header + 16-byte Poly1305 tag + at least 2 bytes ("{}").
	if len(raw) < HeaderSize+16+2 {
		return zeroHdr, zeroPayload, zeroSum, fmt.Errorf("%w: truncated vault file", ErrInvalidFormat)
	}

	hdr, err := ParseHeader(raw[:HeaderSize])
	if err != nil {
		return zeroHdr, zeroPayload, zeroSum, err
	}

	key, err := deriveKey(password, hdr.Salt[:], hdr.KDF)
	if err != nil {
		return zeroHdr, zeroPayload, zeroSum, err
	}
	defer clear(key)

	plaintext, err := openAEAD(raw[HeaderSize:], raw[:HeaderSize], key, hdr.Nonce[:])
	if err != nil {
		return zeroHdr, zeroPayload, zeroSum, err
	}
	defer clear(plaintext)

	var payload Payload
	dec := json.NewDecoder(bytes.NewReader(plaintext))
	if err := dec.Decode(&payload); err != nil {
		return zeroHdr, zeroPayload, zeroSum, fmt.Errorf("%w: invalid decrypted payload JSON: %v", ErrInvalidFormat, err)
	}
	if payload.SchemaVersion != CurrentSchemaVersion {
		return zeroHdr, zeroPayload, zeroSum, fmt.Errorf("%w: unsupported payload schema version %d", ErrInvalidFormat, payload.SchemaVersion)
	}
	if payload.Secrets == nil {
		payload.Secrets = []Secret{}
	}

	return hdr, payload, sha256.Sum256(raw), nil
}

func readBounded(r io.Reader) ([]byte, error) {
	lr := io.LimitReader(r, MaxVaultBytes+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxVaultBytes {
		return nil, fmt.Errorf("%w: stream exceeds %d bytes", ErrInvalidFormat, MaxVaultBytes)
	}
	return data, nil
}
