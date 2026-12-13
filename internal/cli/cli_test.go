package cli

import (
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PavelStsefanovich/password-manager/internal/config"
	"github.com/PavelStsefanovich/password-manager/pkg/vault"
)

func testEnv(stdin string) (Env, *bytes.Buffer, *bytes.Buffer) {
	var out, errBuf bytes.Buffer
	return Env{
		Stdin:  strings.NewReader(stdin),
		Stdout: &out,
		Stderr: &errBuf,
		VaultOpt: []vault.Option{
			vault.WithKDFParams(vault.KDFParams{MemoryKiB: 8 * 1024, Iterations: 1, Parallelism: 1}),
		},
	}, &out, &errBuf
}

func TestCLIEndToEndWorkflow(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(config.EnvConfigDir, filepath.Join(dir, "cfg"))
	vaultPath := filepath.Join(dir, "cli-test.spmv")

	// 1. init
	env, out, errBuf := testEnv("MasterPW#1\n")
	if code := Run([]string{"init", "--vault", vaultPath, "--password-stdin"}, env); code != 0 {
		t.Fatalf("init failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Created vault") {
		t.Fatalf("unexpected init output: %s", out.String())
	}

	// 2. add (using saved config vault path automatically!)
	env, out, errBuf = testEnv("MasterPW#1\nSuperSecretAPIKey123\n")
	if code := Run([]string{
		"add",
		"--name", "Cloudflare",
		"--identity", "admin@site.io",
		"--url", "https://dash.cloudflare.com",
		"--notes", "DNS token",
		"--password-stdin",
		"--secret-stdin",
	}, env); code != 0 {
		t.Fatalf("add failed (%d): %s", code, errBuf.String())
	}

	// 3. list
	env, out, errBuf = testEnv("MasterPW#1\n")
	if code := Run([]string{"list", "--password-stdin"}, env); code != 0 {
		t.Fatalf("list failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Cloudflare") || !strings.Contains(out.String(), "admin@site.io") {
		t.Fatalf("list output missing entry: %s", out.String())
	}

	// 4. get (masked by default, revealed with --field secret)
	env, out, errBuf = testEnv("MasterPW#1\n")
	if code := Run([]string{"get", "Cloudflare", "--password-stdin"}, env); code != 0 {
		t.Fatalf("get masked failed (%d): %s", code, errBuf.String())
	}
	if strings.Contains(out.String(), "SuperSecretAPIKey123") {
		t.Fatalf("get without --show leaked plaintext secret: %s", out.String())
	}

	env, out, errBuf = testEnv("MasterPW#1\n")
	if code := Run([]string{"get", "Cloudflare", "--field", "secret", "--password-stdin"}, env); code != 0 {
		t.Fatalf("get --field secret failed (%d): %s", code, errBuf.String())
	}
	if strings.TrimSpace(out.String()) != "SuperSecretAPIKey123" {
		t.Fatalf("expected raw secret, got %q", out.String())
	}

	// 5. edit
	env, _, errBuf = testEnv("MasterPW#1\nRotatedToken456\n")
	if code := Run([]string{"edit", "1", "--identity", "secops@site.io", "--password-stdin", "--secret-stdin"}, env); code != 0 {
		t.Fatalf("edit failed (%d): %s", code, errBuf.String())
	}

	// 6. passwd
	env, _, errBuf = testEnv("MasterPW#1\nMasterPW#2\n")
	if code := Run([]string{"passwd", "--password-stdin"}, env); code != 0 {
		t.Fatalf("passwd failed (%d): %s", code, errBuf.String())
	}

	// 7. info with new password
	env, out, errBuf = testEnv("MasterPW#2\n")
	if code := Run([]string{"info", "--password-stdin"}, env); code != 0 {
		t.Fatalf("info failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Revision:        4") {
		t.Fatalf("expected Revision 4 (init=1, add=2, edit=3, passwd=4), got:\n%s", out.String())
	}

	// 8. rm
	env, _, errBuf = testEnv("MasterPW#2\n")
	if code := Run([]string{"rm", "1", "--yes", "--password-stdin"}, env); code != 0 {
		t.Fatalf("rm failed (%d): %s", code, errBuf.String())
	}
}

type failingReader struct {
	err error
}

func (f failingReader) Read([]byte) (int, error) {
	return 0, f.err
}

func TestReadWindowsPasswordLine(t *testing.T) {
	tests := []struct {
		name    string
		reader  io.Reader
		want    string
		wantErr error
	}{
		{
			name:   "terminated by CR",
			reader: strings.NewReader("Secret123!\rrest"),
			want:   "Secret123!",
		},
		{
			name:   "terminated by CRLF stops at CR",
			reader: strings.NewReader("Secret123!\r\n"),
			want:   "Secret123!",
		},
		{
			name:   "embedded LF ignored before CR",
			reader: strings.NewReader("ab\ncd\r"),
			want:   "abcd",
		},
		{
			name:   "backspace and DEL including empty buffer",
			reader: strings.NewReader("\b\x7fabc\bd\x7fe\r"),
			want:   "abe",
		},
		{
			name:   "EOF with non-empty input returns bytes and nil",
			reader: strings.NewReader("NoNewline"),
			want:   "NoNewline",
		},
		{
			name:    "EOF on empty input returns io.EOF",
			reader:  strings.NewReader(""),
			wantErr: io.EOF,
		},
		{
			name:    "non-EOF read error returns error",
			reader:  failingReader{err: errors.New("boom")},
			wantErr: errors.New("boom"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readWindowsPasswordLine(tc.reader)
			if tc.wantErr != nil {
				if err == nil {
					t.Fatalf("expected error %v, got nil (bytes=%q)", tc.wantErr, string(got))
				}
				if errors.Is(tc.wantErr, io.EOF) {
					if !errors.Is(err, io.EOF) {
						t.Fatalf("expected io.EOF, got %v", err)
					}
				} else if err.Error() != tc.wantErr.Error() {
					t.Fatalf("expected error %q, got %q", tc.wantErr.Error(), err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("got %q, want %q", string(got), tc.want)
			}
		})
	}
}
