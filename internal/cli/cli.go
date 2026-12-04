package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/PavelStsefanovich/password-manager/internal/config"
	"github.com/PavelStsefanovich/password-manager/internal/version"
	"github.com/PavelStsefanovich/password-manager/pkg/vault"
	"github.com/PavelStsefanovich/password-manager/pkg/vault/legacy"
	"golang.org/x/term"
)

// Env allows injecting standard streams and test KDF options in automated CLI tests.
type Env struct {
	Stdin    io.Reader
	Stdout   io.Writer
	Stderr   io.Writer
	VaultOpt []vault.Option
}

// DefaultEnv returns the standard OS terminal environment.
func DefaultEnv() Env {
	return Env{
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	}
}

// Run executes the CLI with args (excluding argv[0]) and returns a process exit code.
func Run(args []string, env Env) int {
	if env.Stdin == nil {
		env.Stdin = os.Stdin
	}
	if env.Stdout == nil {
		env.Stdout = os.Stdout
	}
	if env.Stderr == nil {
		env.Stderr = os.Stderr
	}

	if len(args) == 0 {
		printUsage(env.Stdout)
		return 0
	}

	cmd := args[0]
	rest := args[1:]

	var err error
	switch cmd {
	case "-h", "--help", "help":
		printUsage(env.Stdout)
		return 0
	case "-v", "--version", "version":
		fmt.Fprintf(env.Stdout, "%s (%s) v%s\n", version.AppDisplayName, version.BinaryName, version.Version)
		return 0
	case "init":
		err = runInit(rest, env)
	case "list", "ls":
		err = runList(rest, env)
	case "get", "show":
		err = runGet(rest, env)
	case "add":
		err = runAdd(rest, env)
	case "edit", "update":
		err = runEdit(rest, env)
	case "rm", "delete":
		err = runRemove(rest, env)
	case "info":
		err = runInfo(rest, env)
	case "passwd":
		err = runPasswd(rest, env)
	case "import-sqlite":
		err = runImportSQLite(rest, env)
	default:
		fmt.Fprintf(env.Stderr, "Error: unknown command %q\n\n", cmd)
		printUsage(env.Stderr)
		return 2
	}

	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(env.Stderr, "Error: %v\n", err)
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `%s v%s — Offline Single-File Password Manager

Usage:
  %s                          Launch Desktop GUI (on Linux & macOS)
  %s <command> [options]      Run in terminal CLI mode

Commands:
  init            Create a new encrypted .spmv vault
  list (ls)       List secrets in a vault (supports --search)
  get (show)      View a secret by ID or name (--show or --field to reveal password)
  add             Add a new secret to a vault
  edit (update)   Update an existing secret by ID or name
  rm (delete)     Delete a secret by ID or name
  info            Show vault metadata, revision, and KDF parameters
  passwd          Change the vault's master password
  import-sqlite   Migrate a legacy v1.x SQLite (.db) vault to .spmv
  version         Print version information
  help            Show this help message

Run "%s <command> --help" for command-specific flags.
`, version.AppDisplayName, version.Version, version.BinaryName, version.BinaryName, version.BinaryName)
}

type readerHelper struct {
	br    *bufio.Reader
	stdin io.Reader
	errW  io.Writer
}

func newReaderHelper(env Env) *readerHelper {
	return &readerHelper{
		br:    bufio.NewReader(env.Stdin),
		stdin: env.Stdin,
		errW:  env.Stderr,
	}
}

func (r *readerHelper) readLine(prompt string) (string, error) {
	if prompt != "" {
		fmt.Fprint(r.errW, prompt)
	}
	line, err := r.br.ReadString('\n')
	if err != nil && (!errors.Is(err, io.EOF) || len(line) == 0) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func (r *readerHelper) readPassword(prompt string, fromStdin bool) (string, error) {
	if fromStdin {
		return r.readLine("")
	}
	if f, ok := r.stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(r.errW, prompt)
		pwBytes, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(r.errW)
		if err != nil {
			return "", err
		}
		pw := string(pwBytes)
		clear(pwBytes)
		return pw, nil
	}
	return r.readLine(prompt)
}

func resolveVaultPath(flagPath string) (string, *config.Config, error) {
	cfg, err := config.Load()
	if err != nil {
		return "", nil, fmt.Errorf("failed to load app config: %w", err)
	}
	chosen := strings.TrimSpace(flagPath)
	if chosen == "" {
		chosen = cfg.VaultPath
	}
	if chosen == "" {
		return "", cfg, errors.New("no vault specified; pass --vault <path.spmv> or open/init a vault first")
	}
	abs, err := filepath.Abs(chosen)
	if err == nil {
		chosen = abs
	}
	return chosen, cfg, nil
}

func ensureSPMVExtension(path string) string {
	if filepath.Ext(path) == "" {
		return path + ".spmv"
	}
	return path
}

func runInit(args []string, env Env) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	vaultFlag := fs.String("vault", "", "Path to new .spmv vault file")
	pwStdin := fs.Bool("password-stdin", false, "Read master password from stdin (single line)")
	overwrite := fs.Bool("overwrite", false, "Overwrite target file if it already exists")
	noSaveCfg := fs.Bool("no-save-config", false, "Do not update default vault path in config.json")
	if err := fs.Parse(args); err != nil {
		return err
	}

	target := strings.TrimSpace(*vaultFlag)
	if target == "" && fs.NArg() > 0 {
		target = strings.TrimSpace(fs.Arg(0))
	}
	if target == "" {
		return errors.New("please provide a target path: spm init <vault.spmv>")
	}
	target = ensureSPMVExtension(target)
	if abs, err := filepath.Abs(target); err == nil {
		target = abs
	}

	if !*overwrite {
		if _, err := os.Stat(target); err == nil {
			return fmt.Errorf("vault file %q already exists (pass --overwrite to replace)", target)
		}
	}

	rh := newReaderHelper(env)
	pw, err := rh.readPassword("New master password: ", *pwStdin)
	if err != nil {
		return err
	}
	if pw == "" {
		return vault.ErrEmptyMasterPassword
	}
	if !*pwStdin {
		confirm, err := rh.readPassword("Confirm master password: ", false)
		if err != nil {
			return err
		}
		if pw != confirm {
			return errors.New("passwords do not match")
		}
	}

	v, err := vault.New(pw, env.VaultOpt...)
	if err != nil {
		return err
	}
	defer v.Close()

	if err := v.SaveFile(target, true); err != nil {
		return err
	}
	if !*noSaveCfg {
		if cfg, err := config.Load(); err == nil {
			_ = cfg.UpdateVaultPath(target)
		}
	}
	fmt.Fprintf(env.Stdout, "Created vault %s (revision %d)\n", target, v.Info().Revision)
	return nil
}

func runList(args []string, env Env) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	vaultFlag := fs.String("vault", "", "Path to .spmv vault file")
	searchFlag := fs.String("search", "", "Case-insensitive filter over name, identity, and URL")
	jsonOut := fs.Bool("json", false, "Output non-sensitive summary as JSON")
	pwStdin := fs.Bool("password-stdin", false, "Read master password from stdin")
	noSaveCfg := fs.Bool("no-save-config", false, "Do not update default vault path in config.json")
	if err := fs.Parse(args); err != nil {
		return err
	}

	vPath, cfg, err := resolveVaultPath(*vaultFlag)
	if err != nil {
		return err
	}
	rh := newReaderHelper(env)
	pw, err := rh.readPassword("Master password: ", *pwStdin)
	if err != nil {
		return err
	}

	v, err := vault.OpenFile(vPath, pw, true)
	if err != nil {
		return err
	}
	defer v.Close()

	if !*noSaveCfg && cfg != nil {
		_ = cfg.UpdateVaultPath(vPath)
	}

	entries := v.ListSecrets(*searchFlag)
	if *jsonOut {
		type summaryItem struct {
			ID        int64     `json:"id"`
			Name      string    `json:"name"`
			Identity  string    `json:"identity"`
			URL       string    `json:"url"`
			UpdatedAt time.Time `json:"updated_at"`
		}
		items := make([]summaryItem, 0, len(entries))
		for _, s := range entries {
			items = append(items, summaryItem{
				ID:        s.ID,
				Name:      s.Name,
				Identity:  s.Identity,
				URL:       s.URL,
				UpdatedAt: s.UpdatedAt,
			})
		}
		enc := json.NewEncoder(env.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(items)
	}

	if len(entries) == 0 {
		fmt.Fprintln(env.Stdout, "No secrets found.")
		return nil
	}

	tw := tabwriter.NewWriter(env.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tIDENTITY\tURL\tUPDATED")
	for _, s := range entries {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n",
			s.ID, s.Name, s.Identity, s.URL, s.UpdatedAt.Local().Format("2006-01-02 15:04"))
	}
	return tw.Flush()
}

func runGet(args []string, env Env) error {
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	vaultFlag := fs.String("vault", "", "Path to .spmv vault file")
	showSecret := fs.Bool("show", false, "Display plaintext secret value")
	fieldFlag := fs.String("field", "", "Print only a single raw field (secret|identity|url|notes|name)")
	jsonOut := fs.Bool("json", false, "Output entry as JSON (respects --show)")
	pwStdin := fs.Bool("password-stdin", false, "Read master password from stdin")
	if err := fs.Parse(cleanPositionalFlags(args, map[string]bool{"--show": true, "-show": true, "--json": true, "-json": true, "--password-stdin": true, "-password-stdin": true})); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: spm get <id-or-name> [--show] [--field secret|identity|url|notes]")
	}
	query := fs.Arg(0)

	vPath, _, err := resolveVaultPath(*vaultFlag)
	if err != nil {
		return err
	}
	rh := newReaderHelper(env)
	pw, err := rh.readPassword("Master password: ", *pwStdin)
	if err != nil {
		return err
	}

	v, err := vault.OpenFile(vPath, pw, true)
	if err != nil {
		return err
	}
	defer v.Close()

	sec, err := v.ResolveSecret(query)
	if err != nil {
		return err
	}

	if *fieldFlag != "" {
		switch strings.ToLower(strings.TrimSpace(*fieldFlag)) {
		case "secret", "password":
			fmt.Fprintln(env.Stdout, sec.Secret)
		case "identity", "username", "user":
			fmt.Fprintln(env.Stdout, sec.Identity)
		case "url":
			fmt.Fprintln(env.Stdout, sec.URL)
		case "notes":
			fmt.Fprintln(env.Stdout, sec.Notes)
		case "name":
			fmt.Fprintln(env.Stdout, sec.Name)
		default:
			return fmt.Errorf("unsupported --field %q (expected secret|identity|url|notes|name)", *fieldFlag)
		}
		return nil
	}

	displaySecret := "******** (pass --show to reveal)"
	if *showSecret {
		displaySecret = sec.Secret
	}

	if *jsonOut {
		outSec := sec
		if !*showSecret {
			outSec.Secret = "********"
		}
		enc := json.NewEncoder(env.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(outSec)
	}

	fmt.Fprintf(env.Stdout, "ID:         %d\n", sec.ID)
	fmt.Fprintf(env.Stdout, "Name:       %s\n", sec.Name)
	fmt.Fprintf(env.Stdout, "Identity:   %s\n", sec.Identity)
	fmt.Fprintf(env.Stdout, "Secret:     %s\n", displaySecret)
	fmt.Fprintf(env.Stdout, "URL:        %s\n", sec.URL)
	fmt.Fprintf(env.Stdout, "Created:    %s\n", sec.CreatedAt.Local().Format(time.RFC3339))
	fmt.Fprintf(env.Stdout, "Updated:    %s\n", sec.UpdatedAt.Local().Format(time.RFC3339))
	if sec.Notes != "" {
		fmt.Fprintf(env.Stdout, "Notes:\n%s\n", sec.Notes)
	}
	return nil
}

func runAdd(args []string, env Env) error {
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	vaultFlag := fs.String("vault", "", "Path to .spmv vault file")
	nameFlag := fs.String("name", "", "Secret name")
	identityFlag := fs.String("identity", "", "Identity / username / email")
	urlFlag := fs.String("url", "", "Associated URL")
	notesFlag := fs.String("notes", "", "Notes")
	secretStdin := fs.Bool("secret-stdin", false, "Read new secret value from stdin (after master password if --password-stdin is also set)")
	pwStdin := fs.Bool("password-stdin", false, "Read master password from stdin")
	forceSave := fs.Bool("force", false, "Force save even if external modification is detected")
	if err := fs.Parse(args); err != nil {
		return err
	}

	vPath, _, err := resolveVaultPath(*vaultFlag)
	if err != nil {
		return err
	}
	rh := newReaderHelper(env)
	pw, err := rh.readPassword("Master password: ", *pwStdin)
	if err != nil {
		return err
	}

	v, err := vault.OpenFile(vPath, pw, false)
	if err != nil {
		return err
	}
	defer v.Close()

	name := strings.TrimSpace(*nameFlag)
	if name == "" {
		name, err = rh.readLine("Name: ")
		if err != nil {
			return err
		}
	}

	identity := *identityFlag
	if identity == "" && !*secretStdin && !*pwStdin {
		identity, err = rh.readLine("Identity (optional): ")
		if err != nil {
			return err
		}
	}

	var secretVal string
	if *secretStdin {
		secretVal, err = rh.readLine("")
		if err != nil {
			return err
		}
	} else {
		secretVal, err = rh.readPassword("Secret: ", false)
		if err != nil {
			return err
		}
	}

	urlVal := *urlFlag
	if urlVal == "" && !*secretStdin && !*pwStdin {
		urlVal, err = rh.readLine("URL (optional): ")
		if err != nil {
			return err
		}
	}

	notesVal := *notesFlag
	if notesVal == "" && !*secretStdin && !*pwStdin {
		notesVal, err = rh.readLine("Notes (optional): ")
		if err != nil {
			return err
		}
	}

	created, err := v.AddSecret(vault.Secret{
		Name:     name,
		Identity: identity,
		Secret:   secretVal,
		URL:      urlVal,
		Notes:    notesVal,
	})
	if err != nil {
		return err
	}
	if err := v.SaveFile(vPath, *forceSave); err != nil {
		return err
	}
	fmt.Fprintf(env.Stdout, "Added secret #%d %q (vault revision %d)\n", created.ID, created.Name, v.Info().Revision)
	return nil
}

func runEdit(args []string, env Env) error {
	fs := flag.NewFlagSet("edit", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	vaultFlag := fs.String("vault", "", "Path to .spmv vault file")
	nameFlag := fs.String("name", "", "Updated secret name")
	identityFlag := fs.String("identity", "", "Updated identity")
	urlFlag := fs.String("url", "", "Updated URL")
	notesFlag := fs.String("notes", "", "Updated notes")
	secretStdin := fs.Bool("secret-stdin", false, "Read updated secret value from stdin")
	promptSecret := fs.Bool("prompt-secret", false, "Prompt interactively for a new secret value")
	pwStdin := fs.Bool("password-stdin", false, "Read master password from stdin")
	forceSave := fs.Bool("force", false, "Force save even if external modification is detected")

	setFlags := map[string]bool{}
	reordered := reorderFlagsFirst(args)
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})

	if fs.NArg() < 1 {
		return errors.New("usage: spm edit <id-or-name> [--name ...] [--identity ...] [--url ...] [--notes ...] [--prompt-secret]")
	}
	query := fs.Arg(0)

	vPath, _, err := resolveVaultPath(*vaultFlag)
	if err != nil {
		return err
	}
	rh := newReaderHelper(env)
	pw, err := rh.readPassword("Master password: ", *pwStdin)
	if err != nil {
		return err
	}

	v, err := vault.OpenFile(vPath, pw, false)
	if err != nil {
		return err
	}
	defer v.Close()

	existing, err := v.ResolveSecret(query)
	if err != nil {
		return err
	}

	if setFlags["name"] {
		existing.Name = *nameFlag
	}
	if setFlags["identity"] {
		existing.Identity = *identityFlag
	}
	if setFlags["url"] {
		existing.URL = *urlFlag
	}
	if setFlags["notes"] {
		existing.Notes = *notesFlag
	}
	if *secretStdin {
		newSec, err := rh.readLine("")
		if err != nil {
			return err
		}
		existing.Secret = newSec
	} else if *promptSecret {
		newSec, err := rh.readPassword("New secret: ", false)
		if err != nil {
			return err
		}
		existing.Secret = newSec
	}

	updated, err := v.UpdateSecret(existing)
	if err != nil {
		return err
	}
	if err := v.SaveFile(vPath, *forceSave); err != nil {
		return err
	}
	fmt.Fprintf(env.Stdout, "Updated secret #%d %q (vault revision %d)\n", updated.ID, updated.Name, v.Info().Revision)
	return nil
}

func runRemove(args []string, env Env) error {
	fs := flag.NewFlagSet("rm", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	vaultFlag := fs.String("vault", "", "Path to .spmv vault file")
	yesFlag := fs.Bool("yes", false, "Skip interactive confirmation")
	pwStdin := fs.Bool("password-stdin", false, "Read master password from stdin")
	forceSave := fs.Bool("force", false, "Force save even if external modification is detected")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: spm rm <id-or-name> [--yes]")
	}
	query := fs.Arg(0)

	vPath, _, err := resolveVaultPath(*vaultFlag)
	if err != nil {
		return err
	}
	rh := newReaderHelper(env)
	pw, err := rh.readPassword("Master password: ", *pwStdin)
	if err != nil {
		return err
	}

	v, err := vault.OpenFile(vPath, pw, false)
	if err != nil {
		return err
	}
	defer v.Close()

	sec, err := v.ResolveSecret(query)
	if err != nil {
		return err
	}

	if !*yesFlag {
		ans, err := rh.readLine(fmt.Sprintf("Delete secret #%d %q? Type 'yes' to confirm: ", sec.ID, sec.Name))
		if err != nil {
			return err
		}
		if strings.ToLower(strings.TrimSpace(ans)) != "yes" {
			return errors.New("deletion cancelled")
		}
	}

	if err := v.DeleteSecret(sec.ID); err != nil {
		return err
	}
	if err := v.SaveFile(vPath, *forceSave); err != nil {
		return err
	}
	fmt.Fprintf(env.Stdout, "Deleted secret #%d %q (vault revision %d)\n", sec.ID, sec.Name, v.Info().Revision)
	return nil
}

func runInfo(args []string, env Env) error {
	fs := flag.NewFlagSet("info", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	vaultFlag := fs.String("vault", "", "Path to .spmv vault file")
	jsonOut := fs.Bool("json", false, "Output VaultInfo as JSON")
	pwStdin := fs.Bool("password-stdin", false, "Read master password from stdin")
	if err := fs.Parse(args); err != nil {
		return err
	}

	vPath, _, err := resolveVaultPath(*vaultFlag)
	if err != nil {
		return err
	}
	rh := newReaderHelper(env)
	pw, err := rh.readPassword("Master password: ", *pwStdin)
	if err != nil {
		return err
	}

	v, err := vault.OpenFile(vPath, pw, true)
	if err != nil {
		return err
	}
	defer v.Close()

	info := v.Info()
	if *jsonOut {
		enc := json.NewEncoder(env.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(info)
	}

	fmt.Fprintf(env.Stdout, "Vault Path:      %s\n", info.SourcePath)
	fmt.Fprintf(env.Stdout, "Format Version:  %d (Schema v%d)\n", info.FormatVersion, info.SchemaVersion)
	fmt.Fprintf(env.Stdout, "Revision:        %d\n", info.Revision)
	fmt.Fprintf(env.Stdout, "Secrets Count:   %d\n", info.SecretCount)
	fmt.Fprintf(env.Stdout, "KDF (Argon2id):  %d KiB memory, %d iterations, %d parallelism\n",
		info.KDF.MemoryKiB, info.KDF.Iterations, info.KDF.Parallelism)
	fmt.Fprintf(env.Stdout, "Created:         %s\n", info.CreatedAt.Local().Format(time.RFC3339))
	fmt.Fprintf(env.Stdout, "Last Updated:    %s\n", info.UpdatedAt.Local().Format(time.RFC3339))
	return nil
}

func runPasswd(args []string, env Env) error {
	fs := flag.NewFlagSet("passwd", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	vaultFlag := fs.String("vault", "", "Path to .spmv vault file")
	pwStdin := fs.Bool("password-stdin", false, "Read current and new password lines from stdin")
	forceSave := fs.Bool("force", false, "Force save even if external modification is detected")
	if err := fs.Parse(args); err != nil {
		return err
	}

	vPath, _, err := resolveVaultPath(*vaultFlag)
	if err != nil {
		return err
	}
	rh := newReaderHelper(env)
	currentPW, err := rh.readPassword("Current master password: ", *pwStdin)
	if err != nil {
		return err
	}

	v, err := vault.OpenFile(vPath, currentPW, false)
	if err != nil {
		return err
	}
	defer v.Close()

	newPW, err := rh.readPassword("New master password: ", *pwStdin)
	if err != nil {
		return err
	}
	if newPW == "" {
		return vault.ErrEmptyMasterPassword
	}
	if !*pwStdin {
		confirmPW, err := rh.readPassword("Confirm new master password: ", false)
		if err != nil {
			return err
		}
		if newPW != confirmPW {
			return errors.New("new passwords do not match")
		}
	}

	if err := v.ChangePassword(newPW); err != nil {
		return err
	}
	if err := v.SaveFile(vPath, *forceSave); err != nil {
		return err
	}
	fmt.Fprintf(env.Stdout, "Master password updated for %s (vault revision %d)\n", vPath, v.Info().Revision)
	return nil
}

func runImportSQLite(args []string, env Env) error {
	fs := flag.NewFlagSet("import-sqlite", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	fromFlag := fs.String("from", "", "Path to legacy v1.x SQLite (.db) vault")
	toFlag := fs.String("to", "", "Destination path for migrated .spmv vault")
	overwrite := fs.Bool("overwrite", false, "Overwrite destination .spmv if it exists")
	pwStdin := fs.Bool("password-stdin", false, "Read legacy master password from stdin")
	if err := fs.Parse(args); err != nil {
		return err
	}

	src := strings.TrimSpace(*fromFlag)
	dst := strings.TrimSpace(*toFlag)
	if src == "" || dst == "" {
		return errors.New("usage: spm import-sqlite --from <legacy.db> --to <new.spmv>")
	}
	dst = ensureSPMVExtension(dst)
	if absDst, err := filepath.Abs(dst); err == nil {
		dst = absDst
	}
	if !*overwrite {
		if _, err := os.Stat(dst); err == nil {
			return fmt.Errorf("destination %q already exists (pass --overwrite to replace)", dst)
		}
	}

	rh := newReaderHelper(env)
	pw, err := rh.readPassword("Master password for legacy .db vault: ", *pwStdin)
	if err != nil {
		return err
	}

	migrated, err := legacy.ImportSQLiteFile(src, pw, env.VaultOpt...)
	if err != nil {
		return err
	}
	defer migrated.Close()

	if err := migrated.SaveFile(dst, true); err != nil {
		return err
	}
	if cfg, err := config.Load(); err == nil {
		_ = cfg.UpdateVaultPath(dst)
	}
	info := migrated.Info()
	fmt.Fprintf(env.Stdout, "Imported %d secret(s) into %s (revision %d)\n", info.SecretCount, dst, info.Revision)
	return nil
}

// cleanPositionalFlags allows boolean flags like `spm get github --show` after positional args.
func cleanPositionalFlags(args []string, boolFlags map[string]bool) []string {
	var flagsPart []string
	var posPart []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flagsPart = append(flagsPart, a)
			if !strings.Contains(a, "=") && !boolFlags[a] && i+1 < len(args) {
				i++
				flagsPart = append(flagsPart, args[i])
			}
		} else {
			posPart = append(posPart, a)
		}
	}
	return append(flagsPart, posPart...)
}

// reorderFlagsFirst moves `-flag value` pairs ahead of positional arguments so standard `flag.FlagSet`
// works ergonomically regardless of whether users write `spm rm 3 --yes` or `spm rm --yes 3`.
func reorderFlagsFirst(args []string) []string {
	boolFlags := map[string]bool{
		"--yes": true, "-yes": true,
		"--force": true, "-force": true,
		"--password-stdin": true, "-password-stdin": true,
		"--secret-stdin": true, "-secret-stdin": true,
		"--prompt-secret": true, "-prompt-secret": true,
	}
	return cleanPositionalFlags(args, boolFlags)
}
