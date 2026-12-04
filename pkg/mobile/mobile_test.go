package mobile

import (
	"strings"
	"testing"
)

func TestMobileSessionLifecycle(t *testing.T) {
	sess, err := NewVault("android-master-pass")
	if err != nil {
		t.Fatalf("NewVault failed: %v", err)
	}
	defer sess.Close()

	createdJSON, err := sess.AddSecretJSON(`{"name":"Google","identity":"me@gmail.com","secret":"g-pass","url":"https://accounts.google.com"}`)
	if err != nil {
		t.Fatalf("AddSecretJSON failed: %v", err)
	}
	if !strings.Contains(createdJSON, `"Google"`) {
		t.Fatalf("unexpected createdJSON: %s", createdJSON)
	}

	raw, err := sess.ExportBytes()
	if err != nil {
		t.Fatalf("ExportBytes failed: %v", err)
	}

	// Open in Android's default Read-Only mode.
	roSess, err := OpenVault(raw, "android-master-pass", true)
	if err != nil {
		t.Fatalf("OpenVault failed: %v", err)
	}
	defer roSess.Close()

	if !roSess.IsReadOnly() {
		t.Fatal("expected IsReadOnly() == true")
	}
	if _, err := roSess.AddSecretJSON(`{"name":"Fail","secret":"nope"}`); err == nil {
		t.Fatal("expected AddSecretJSON to fail while read-only")
	}

	// Enable editing explicitly.
	roSess.SetReadOnly(false)
	if _, err := roSess.AddSecretJSON(`{"name":"Samsung Account","secret":"sam-pass"}`); err != nil {
		t.Fatalf("AddSecretJSON after SetReadOnly(false) failed: %v", err)
	}
	if roSess.SecretCount() != 2 {
		t.Fatalf("expected 2 secrets, got %d", roSess.SecretCount())
	}

	conflictJSON, err := roSess.CheckConflictJSON(raw)
	if err != nil {
		t.Fatalf("CheckConflictJSON failed: %v", err)
	}
	if !strings.Contains(conflictJSON, `"has_conflict":false`) {
		t.Fatalf("expected no conflict against original bytes, got %s", conflictJSON)
	}
}
