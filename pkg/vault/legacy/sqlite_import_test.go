package legacy

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PavelStsefanovich/password-manager/pkg/vault"
	"golang.org/x/crypto/pbkdf2"
)

func encryptFernetForTest(t *testing.T, plaintext string, password string, salt []byte) []byte {
	t.Helper()
	derived := pbkdf2.Key([]byte(password), salt, legacyPBKDF2Iterations, legacyPBKDF2KeyLen, sha256.New)
	signingKey := derived[:16]
	encKey := derived[16:32]

	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		t.Fatal(err)
	}

	// PKCS#7 pad
	raw := []byte(plaintext)
	padLen := aes.BlockSize - (len(raw) % aes.BlockSize)
	padded := append(raw, make([]byte, padLen)...)
	for i := len(raw); i < len(padded); i++ {
		padded[i] = byte(padLen)
	}

	block, err := aes.NewCipher(encKey)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)

	buf := make([]byte, 0, 1+8+16+len(ciphertext)+32)
	buf = append(buf, fernetVersionByte)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(time.Now().Unix()))
	buf = append(buf, ts[:]...)
	buf = append(buf, iv...)
	buf = append(buf, ciphertext...)

	mac := hmac.New(sha256.New, signingKey)
	mac.Write(buf)
	buf = append(buf, mac.Sum(nil)...)

	return []byte(base64.URLEncoding.EncodeToString(buf))
}

func findPython() string {
	for _, name := range []string{"python3", "python"} {
		bin, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		// Verify it is a real interpreter, not the Windows Store App Execution Alias stub.
		if err := exec.Command(bin, "--version").Run(); err == nil {
			return bin
		}
	}
	return ""
}

func TestImportRealSQLiteV1Database(t *testing.T) {
	pythonBin := findPython()
	if pythonBin == "" {
		t.Skip("python3/python not available to create real libsqlite3 fixture")
	}

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "legacy_v1.db")
	masterPassword := "LegacyMaster!2026"

	salt := []byte("0123456789abcdef")
	saltB64 := base64.StdEncoding.EncodeToString(salt)
	pwHashBytes := sha256.Sum256([]byte(masterPassword + saltB64))
	pwHashHex := hex.EncodeToString(pwHashBytes[:])

	largeNotes := strings.Repeat("Multi-page SQLite overflow note line with unicode 🔐.\n", 150)

	encID1 := string(encryptFernetForTest(t, "pavel@domain.tld", masterPassword, salt))
	encSec1 := string(encryptFernetForTest(t, "S3cr3tP@ssw0rd!", masterPassword, salt))
	encNotes1 := string(encryptFernetForTest(t, largeNotes, masterPassword, salt))
	encSec2 := string(encryptFernetForTest(t, "MinimalEntrySecret", masterPassword, salt))

	pyScript := `
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
cur = conn.cursor()
cur.execute("CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
cur.execute("CREATE TABLE secrets (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, identity TEXT, secret TEXT NOT NULL, url TEXT, notes TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)")
cur.execute("INSERT INTO metadata (key, value) VALUES ('salt', ?)", (sys.argv[2],))
cur.execute("INSERT INTO metadata (key, value) VALUES ('password_hash', ?)", (sys.argv[3],))
cur.execute(
    "INSERT INTO secrets (name, identity, secret, url, notes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    ("AWS Root", sys.argv[4].encode(), sys.argv[5].encode(), "https://console.aws.amazon.com", sys.argv[6].encode(), "2025-05-01T10:20:30", "2025-06-15T14:00:00")
)
cur.execute(
    "INSERT INTO secrets (name, identity, secret, url, notes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    ("WiFi Home", b"", sys.argv[7].encode(), "", b"", "2025-01-02T03:04:05", "2025-01-02T03:04:05")
)
conn.commit()
conn.close()
`
	cmd := exec.Command(pythonBin, "-c", pyScript, dbPath, saltB64, pwHashHex, encID1, encSec1, encNotes1, encSec2)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("python3 fixture builder failed: %v: %s", err, string(out))
	}

	fastOpt := vault.WithKDFParams(vault.KDFParams{MemoryKiB: 8 * 1024, Iterations: 1, Parallelism: 1})

	// Wrong password must fail.
	if _, err := ImportSQLiteFile(dbPath, "wrong-password", fastOpt); !errors.Is(err, vault.ErrInvalidPassword) {
		t.Fatalf("expected ErrInvalidPassword on wrong legacy password, got %v", err)
	}

	// Valid import must preserve all fields, overflow notes, and timestamps.
	migrated, err := ImportSQLiteFile(dbPath, masterPassword, fastOpt)
	if err != nil {
		t.Fatalf("ImportSQLiteFile failed: %v", err)
	}
	defer migrated.Close()

	secrets := migrated.ListSecrets("")
	if len(secrets) != 2 {
		t.Fatalf("expected 2 migrated secrets, got %d", len(secrets))
	}

	aws := secrets[0]
	if aws.Name != "AWS Root" ||
		aws.Identity != "pavel@domain.tld" ||
		aws.Secret != "S3cr3tP@ssw0rd!" ||
		aws.URL != "https://console.aws.amazon.com" ||
		aws.Notes != strings.TrimSpace(largeNotes) {
		t.Fatalf("AWS Root migrated fields mismatch: %+v", aws)
	}
	if aws.CreatedAt.Format("2006-01-02T15:04:05") != "2025-05-01T10:20:30" {
		t.Fatalf("unexpected CreatedAt %s", aws.CreatedAt)
	}

	wifi := secrets[1]
	if wifi.Name != "WiFi Home" || wifi.Identity != "" || wifi.Secret != "MinimalEntrySecret" || wifi.Notes != "" {
		t.Fatalf("WiFi Home migrated fields mismatch: %+v", wifi)
	}
}
