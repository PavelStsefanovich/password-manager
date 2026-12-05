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

func TestListSecretSummariesJSON(t *testing.T) {
	sess, err := NewVault("android-master-pass")
	if err != nil {
		t.Fatalf("NewVault failed: %v", err)
	}
	defer sess.Close()

	emptyJSON, err := sess.ListSecretSummariesJSON("")
	if err != nil {
		t.Fatalf("ListSecretSummariesJSON(empty) failed: %v", err)
	}
	if emptyJSON != "[]" {
		t.Fatalf("expected [], got %s", emptyJSON)
	}

	_, err = sess.AddSecretJSON(`{"name":"GitHub","identity":"octo@example.com","secret":"top-secret-value","url":"https://github.com","notes":"private recovery note"}`)
	if err != nil {
		t.Fatalf("AddSecretJSON failed: %v", err)
	}

	summaries, err := sess.ListSecretSummariesJSON("github")
	if err != nil {
		t.Fatalf("ListSecretSummariesJSON failed: %v", err)
	}
	if !strings.Contains(summaries, `"GitHub"`) || !strings.Contains(summaries, `"octo@example.com"`) {
		t.Fatalf("expected summary fields in %s", summaries)
	}
	if strings.Contains(summaries, "top-secret-value") || strings.Contains(summaries, "private recovery note") {
		t.Fatalf("summary JSON leaked sensitive secret or notes: %s", summaries)
	}
}

func TestGeneratePassword(t *testing.T) {
	if _, err := GeneratePassword(7, true, true, true, true); err == nil {
		t.Fatal("expected error for length < 8")
	}
	if _, err := GeneratePassword(16, false, false, false, false); err == nil {
		t.Fatal("expected error when no character classes are enabled")
	}

	pw1, err := GeneratePassword(20, true, true, true, true)
	if err != nil {
		t.Fatalf("GeneratePassword failed: %v", err)
	}
	if len(pw1) != 20 {
		t.Fatalf("expected length 20, got %d", len(pw1))
	}
	if !strings.ContainsAny(pw1, pwLower) ||
		!strings.ContainsAny(pw1, pwUpper) ||
		!strings.ContainsAny(pw1, pwDigits) ||
		!strings.ContainsAny(pw1, pwSymbols) {
		t.Fatalf("generated password missing required character class: %q", pw1)
	}

	pw2, err := GeneratePassword(20, true, true, true, true)
	if err != nil {
		t.Fatalf("GeneratePassword second call failed: %v", err)
	}
	if pw1 == pw2 {
		t.Fatalf("expected distinct passwords across calls, got identical %q", pw1)
	}
}
