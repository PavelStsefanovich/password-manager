package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fastKDF() Option {
	return WithKDFParams(KDFParams{
		MemoryKiB:   8 * 1024,
		Iterations:  1,
		Parallelism: 1,
	})
}

func TestVaultRoundTripAndZeroPlaintextLeak(t *testing.T) {
	v, err := New("correct-horse-battery-staple", fastKDF())
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	if v.Info().Revision != 1 {
		t.Fatalf("expected initial revision 1, got %d", v.Info().Revision)
	}

	created, err := v.AddSecret(Secret{
		Name:     "GitHub SuperSecretOrg",
		Identity: "alice@supersecret.example",
		Secret:   "ghp_TopSecretToken999",
		URL:      "https://github.com/SuperSecretOrg",
		Notes:    "Recovery codes: 1111-2222-3333",
	})
	if err != nil {
		t.Fatalf("AddSecret failed: %v", err)
	}
	if created.ID != 1 {
		t.Fatalf("expected ID 1, got %d", created.ID)
	}
	if v.Info().Revision != 2 {
		t.Fatalf("expected revision 2 after AddSecret, got %d", v.Info().Revision)
	}

	raw, err := v.MarshalEncryptedBytes()
	if err != nil {
		t.Fatalf("MarshalEncryptedBytes failed: %v", err)
	}

	// Verify AC-1: zero plaintext metadata leakage anywhere in the .spmv file.
	for _, needle := range []string{
		"GitHub SuperSecretOrg",
		"alice@supersecret.example",
		"ghp_TopSecretToken999",
		"SuperSecretOrg",
		"Recovery codes",
	} {
		if bytes.Contains(raw, []byte(needle)) {
			t.Fatalf("SECURITY FAILURE: raw .spmv leaked plaintext substring %q", needle)
		}
	}

	// Wrong password must fail with ErrInvalidPassword.
	if _, err := OpenBytes(raw, "wrong-password", false); !errors.Is(err, ErrInvalidPassword) {
		t.Fatalf("expected ErrInvalidPassword on wrong password, got %v", err)
	}

	// Tampered header byte (AAD) must fail authentication!
	tamperedHeader := append([]byte(nil), raw...)
	tamperedHeader[15] ^= 0x01 // flip bit in salt/header AAD
	if _, err := OpenBytes(tamperedHeader, "correct-horse-battery-staple", false); !errors.Is(err, ErrInvalidPassword) {
		t.Fatalf("expected ErrInvalidPassword on tampered header AAD, got %v", err)
	}

	// Tampered ciphertext byte must fail authentication!
	tamperedCipher := append([]byte(nil), raw...)
	tamperedCipher[len(tamperedCipher)-5] ^= 0x80
	if _, err := OpenBytes(tamperedCipher, "correct-horse-battery-staple", false); !errors.Is(err, ErrInvalidPassword) {
		t.Fatalf("expected ErrInvalidPassword on tampered ciphertext, got %v", err)
	}

	// Unlock with valid password.
	reopened, err := OpenBytes(raw, "correct-horse-battery-staple", false)
	if err != nil {
		t.Fatalf("OpenBytes failed: %v", err)
	}
	defer reopened.Close()

	list := reopened.ListSecrets("")
	if len(list) != 1 {
		t.Fatalf("expected 1 secret, got %d", len(list))
	}
	if list[0].Name != "GitHub SuperSecretOrg" || list[0].Secret != "ghp_TopSecretToken999" {
		t.Fatalf("unexpected secret contents: %+v", list[0])
	}
}

func TestReadOnlyAndConflictDetection(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "personal.spmv")

	v1, err := New("master-pw-1", fastKDF())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v1.AddSecret(Secret{Name: "ProtonMail", Secret: "pw1"}); err != nil {
		t.Fatal(err)
	}
	if err := v1.SaveFile(vaultPath, false); err != nil {
		t.Fatalf("initial SaveFile failed: %v", err)
	}

	// Open Read-Only: mutations & saves must be rejected.
	roVault, err := OpenFile(vaultPath, "master-pw-1", true)
	if err != nil {
		t.Fatalf("OpenFile read-only failed: %v", err)
	}
	if _, err := roVault.AddSecret(Secret{Name: "Blocked", Secret: "123"}); !errors.Is(err, ErrReadOnlyVault) {
		t.Fatalf("expected ErrReadOnlyVault on AddSecret, got %v", err)
	}
	if err := roVault.SaveFile(vaultPath, false); !errors.Is(err, ErrReadOnlyVault) {
		t.Fatalf("expected ErrReadOnlyVault on SaveFile, got %v", err)
	}
	roVault.Close()

	// Simulate two concurrent sessions (e.g. PC + synced cloud copy) modifying the same file.
	sessionA, err := OpenFile(vaultPath, "master-pw-1", false)
	if err != nil {
		t.Fatal(err)
	}
	sessionB, err := OpenFile(vaultPath, "master-pw-1", false)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := sessionA.AddSecret(Secret{Name: "AddedByA", Secret: "secA"}); err != nil {
		t.Fatal(err)
	}
	if err := sessionA.SaveFile(vaultPath, false); err != nil {
		t.Fatalf("sessionA SaveFile failed: %v", err)
	}

	if _, err := sessionB.AddSecret(Secret{Name: "AddedByB", Secret: "secB"}); err != nil {
		t.Fatal(err)
	}
	err = sessionB.SaveFile(vaultPath, false)
	if !errors.Is(err, ErrVaultModifiedExternally) {
		t.Fatalf("expected ErrVaultModifiedExternally when saving stale sessionB, got %v", err)
	}
	if !strings.Contains(err.Error(), "on-disk rev 3") {
		t.Fatalf("expected conflict message to report remote revision 3, got %q", err.Error())
	}

	// Verify force=true allows intentional overwrite when explicitly requested.
	if err := sessionB.SaveFile(vaultPath, true); err != nil {
		t.Fatalf("SaveFile with force=true failed: %v", err)
	}

	// Password rotation test.
	if err := sessionB.ChangePassword("brand-new-master-pw"); err != nil {
		t.Fatalf("ChangePassword failed: %v", err)
	}
	if err := sessionB.SaveFile(vaultPath, false); err != nil {
		t.Fatalf("SaveFile after ChangePassword failed: %v", err)
	}

	rawAfter, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenBytes(rawAfter, "master-pw-1", false); !errors.Is(err, ErrInvalidPassword) {
		t.Fatalf("old password should no longer unlock rotated vault, got %v", err)
	}
	unlockedNew, err := OpenBytes(rawAfter, "brand-new-master-pw", false)
	if err != nil {
		t.Fatalf("new password failed to unlock rotated vault: %v", err)
	}
	unlockedNew.Close()
}

func TestSearchSortAndResolve(t *testing.T) {
	v, err := New("pw", fastKDF())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = v.AddSecret(Secret{Name: "Zeta Bank", Identity: "bob", Secret: "s1", URL: "https://zeta.example"})
	s2, _ := v.AddSecret(Secret{Name: "Alpha Cloud", Identity: "ops@corp.io", Secret: "s2", URL: "https://alpha.io"})
	_, _ = v.AddSecret(Secret{Name: "beta mail", Identity: "alice", Secret: "s3", URL: "https://mail.beta.org"})

	all := v.ListSecrets("")
	if len(all) != 3 || all[0].Name != "Alpha Cloud" || all[1].Name != "beta mail" || all[2].Name != "Zeta Bank" {
		t.Fatalf("unexpected sort order: %+v", all)
	}

	filtered := v.ListSecrets("CORP.IO")
	if len(filtered) != 1 || filtered[0].ID != s2.ID {
		t.Fatalf("search by identity failed: %+v", filtered)
	}

	byName, err := v.ResolveSecret("alpha")
	if err != nil || byName.ID != s2.ID {
		t.Fatalf("ResolveSecret partial name failed: %v, %+v", err, byName)
	}
	byID, err := v.ResolveSecret("2")
	if err != nil || byID.Name != "Alpha Cloud" {
		t.Fatalf("ResolveSecret numeric ID failed: %v, %+v", err, byID)
	}
}
