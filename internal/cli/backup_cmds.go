package cli

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"ostiole/internal/audit"
	"ostiole/internal/auth"
	"ostiole/internal/backup"
	"ostiole/internal/diff"
	"ostiole/internal/engine"
	"ostiole/internal/model"
	"ostiole/internal/version"
)

func newBackupCmd(g *globals) *cobra.Command {
	var out, note, passFile string
	var withUsers, encrypt, redact bool
	cmd := &cobra.Command{
		Use:   "backup",
		Short: "Write the configuration to a portable JSON file",
		Long: `Writes the saved configuration, with a little metadata, as JSON. The file
holds every secret the configuration does, WireGuard private keys among
them, so keep it somewhere you would keep a password. With --encrypt it is
locked with a passphrase instead, in the age format, so ` + "`age -d`" + ` opens it
anywhere. With --redact the secrets are left out, which makes a file safe
to share and a restore that asks for them back. With --with-users it also
carries the administrator accounts and their password hashes. A file that is
not redacted also carries the AI assistant's settings and API key, if it has
any.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if withUsers && redact {
				return backup.ErrRedactedUsers
			}
			pass, err := backupPassphrase(cmd, encrypt, passFile)
			if err != nil {
				return err
			}
			cfg, err := g.store().Load()
			if err != nil {
				return err
			}
			opts := backup.Options{Ostiole: version.Version, Note: note, Passphrase: pass, Redact: redact, AI: g.aiStore().Archive()}
			if withUsers {
				as, err := g.accounts()
				if err != nil {
					return err
				}
				opts.Users = as.Users()
			}
			archive, err := backup.Create(cfg, opts)
			if err != nil {
				return err
			}
			raw, err := archive.Bytes()
			if err != nil {
				return err
			}
			if out == "" || out == "-" {
				_, err := cmd.OutOrStdout().Write(raw)
				return err
			}
			// 0600: the file carries tunnel keys and possibly password hashes.
			if err := os.WriteFile(out, raw, 0o600); err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "wrote %s (%d bytes)\n", out, len(raw))
			return nil
		},
	}
	cmd.Flags().StringVarP(&out, "out", "o", "", "file to write, or - for standard output")
	cmd.Flags().StringVar(&note, "note", "", "a line about why this backup was taken")
	cmd.Flags().BoolVar(&withUsers, "with-users", false, "include administrator accounts and password hashes")
	cmd.Flags().BoolVar(&encrypt, "encrypt", false, "lock the file with a passphrase, asked for twice")
	cmd.Flags().StringVar(&passFile, "passphrase-file", "", "read the passphrase from the first line of this file")
	cmd.Flags().BoolVar(&redact, "redact", false, "leave every secret out, for a file that can be shared")
	return cmd
}

// backupPassphrase resolves the passphrase: a file where one was named,
// otherwise the terminal, and nothing at all unless it was asked for.
func backupPassphrase(cmd *cobra.Command, encrypt bool, file string) (string, error) {
	if file != "" {
		return readPassphraseFile(file)
	}
	if !encrypt {
		return "", nil
	}
	if !stdinIsTerminal() {
		return "", errors.New("no terminal to ask on; use --passphrase-file")
	}
	prompt := cmd.ErrOrStderr()
	fmt.Fprint(prompt, "Passphrase: ")
	first, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(prompt)
	if err != nil {
		return "", err
	}
	fmt.Fprint(prompt, "Repeat passphrase: ")
	second, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(prompt)
	if err != nil {
		return "", err
	}
	if string(first) != string(second) {
		return "", errors.New("passphrases do not match")
	}
	if len(first) == 0 {
		return "", errors.New("an empty passphrase encrypts nothing")
	}
	return string(first), nil
}

// readPassphraseFile takes the first line of a file, so a passphrase can
// come out of a secret store without ever being an argument.
func readPassphraseFile(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	line, _, _ := strings.Cut(string(raw), "\n")
	line = strings.TrimRight(line, "\r")
	if line == "" {
		return "", fmt.Errorf("%s holds no passphrase", path)
	}
	return line, nil
}

func newRestoreCmd(g *globals) *cobra.Command {
	var apply, withUsers, withAI, yes, allowLockout bool
	var passFile string
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:   "restore <file>",
		Short: "Read a backup and show, or apply, what it would change",
		Long: `Reads a backup file and reports how it differs from the running
configuration. Nothing changes until you pass --apply, which loads it
through the same confirmation window as a normal apply. With --with-users
the administrator accounts in the backup replace the ones on this router,
which signs everyone out and revokes the tokens the accounts own. With
--with-ai the AI assistant's settings, its endpoint and API key replace
this router's; no call is made to the endpoint.

Over SSH, --apply refuses a backup whose management source list leaves out
the address you are connected from, or changes it when the shell cannot tell
where the session comes from (tmux, screen, mosh, run0); --allow-lockout goes
on anyway.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := os.ReadFile(args[0])
			if err != nil {
				return err
			}
			if raw, err = openBackup(cmd, raw, passFile); err != nil {
				return err
			}
			archive, err := backup.Parse(raw)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			s := archive.Summary()
			fmt.Fprintf(out, "backup of %s taken %s by ostiole %s\n",
				orDash(safePrint(s.Hostname)), s.CreatedAt.Format(time.RFC3339), orDash(safePrint(s.Ostiole)))
			if note := safePrint(s.Note); note != "" {
				fmt.Fprintf(out, "note: %s\n", note)
			}
			fmt.Fprintf(out, "%d zones, %d interfaces, %d rules, %d aliases, %d gateways, %d accounts\n",
				s.Zones, s.Interfaces, s.Rules, s.Aliases, s.Gateways, s.Users)
			if s.Redacted {
				if len(s.Blanked) > 0 {
					fmt.Fprintln(out, "secrets were left out of this backup; fill these in again before you apply:")
					cronsOff := false
					for _, p := range s.Blanked {
						fmt.Fprintln(out, "  "+safePrint(p))
						cronsOff = cronsOff || strings.HasPrefix(p, "crons[") && strings.HasSuffix(p, "].enabled")
					}
					if cronsOff {
						fmt.Fprintln(out, "cron jobs that need them are turned off until you turn them back on")
					}
				} else {
					fmt.Fprintln(out, "secrets were left out of this backup; validation names each one it needs")
				}
			}
			if line := aiSummaryLine(s.AI); line != "" {
				fmt.Fprintln(out, line)
			}

			current, base, err := g.store().LoadSum()
			if err == nil {
				changes, derr := diff.Compare(current, archive.Config)
				if derr != nil {
					return derr
				}
				printChanges(cmd, changes)
			} else {
				fmt.Fprintln(out, "\nnothing is configured yet, so this would be the first configuration")
			}

			if !apply {
				fmt.Fprintln(out, "\nnothing changed; pass --apply to load this backup")
				return nil
			}
			if err := archive.Config.Validate(); err != nil {
				return err
			}
			err = guardSSHSource(savedConfig(g.store()), archive.Config, allowLockout, func(c netip.Addr) string {
				return "add " + c.String() + " to the zone's management sources in the backup"
			})
			if err != nil {
				return err
			}
			if withAI {
				if err := aiRestorable(archive); err != nil {
					return err
				}
			}
			var as *auth.Service
			var tk *auth.Tokens
			if withUsers {
				if err := auth.CheckRestore(archive.Users); err != nil {
					return err
				}
				as, err = g.accounts()
				if err != nil {
					return err
				}
				tk, err = auth.NewTokens(g.configDir)
				if err != nil {
					return err
				}
			}
			if yes {
				timeout = 0
			}
			if timeout > 0 && !stdinIsTerminal() {
				return errors.New("confirmation needs an interactive terminal; use --yes to commit immediately")
			}
			eng, err := g.engine()
			if err != nil {
				return err
			}
			defer g.pushIfRestored(cmd.Context())
			by := audit.ShellActor()
			ctx, stop := signalContext(cmd.Context())
			defer stop()
			res, err := eng.Apply(ctx, archive.Config, engine.ApplyOptions{ConfirmTimeout: timeout, Base: base, By: by})
			if err != nil {
				return err
			}
			// The accounts and settings are written once the configuration has
			// gone in, and been confirmed when it asked to be.
			if res.Pending {
				printWindowNotes(out, res)
				fmt.Fprintf(out, "restored; press Enter within %s to confirm, or it reverts\n", timeout.Truncate(time.Second))
				if err := waitForConfirm(ctx, eng, by, res.Deadline, res.NoFirewallRollback, cmd.InOrStdin(), out); err != nil {
					return err
				}
			}
			if err := restoreAI(g, out, archive, withAI); err != nil {
				if withUsers {
					return fmt.Errorf("the configuration was committed, but the AI settings were not restored and the accounts were left alone: %w", err)
				}
				return fmt.Errorf("the configuration was committed, but the AI settings were not restored: %w", err)
			}
			if withUsers {
				if err := restoreUsers(g, cmd, as, tk, archive.Users); err != nil {
					return fmt.Errorf("the configuration was committed, but the accounts were not restored: %w", err)
				}
			}
			if !res.Pending {
				fmt.Fprintln(out, "restored and committed")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&apply, "apply", false, "load the backup instead of only reporting on it")
	cmd.Flags().StringVar(&passFile, "passphrase-file", "", "read an encrypted backup's passphrase from the first line of this file")
	cmd.Flags().BoolVar(&withUsers, "with-users", false, "also replace the administrator accounts")
	cmd.Flags().BoolVar(&withAI, "with-ai", false, "also replace the AI assistant's settings and API key")
	cmd.Flags().DurationVar(&timeout, "confirm-timeout", 60*time.Second, "how long to wait for confirmation before reverting")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "commit immediately without a confirmation window")
	cmd.Flags().BoolVar(&allowLockout, "allow-lockout", false, allowLockoutHelp)
	run := cmd.RunE
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := run(cmd, args); err != nil {
			return printableError{err}
		}
		return nil
	}
	return cmd
}

// restoreAccounts is a variable so that a test can fail it after the tokens
// have changed, which a real store does not do on cue.
var restoreAccounts = auth.RestoreAccounts

// restoreUsers replaces the accounts with the backup's, revoking the tokens
// they own and ending every session, and records it.
func restoreUsers(g *globals, cmd *cobra.Command, as *auth.Service, tk *auth.Tokens, users []auth.User) error {
	revoked, cleared, err := restoreAccounts(as, tk, users)
	if errors.Is(err, auth.ErrUndoFailed) {
		g.audit().Add(audit.Event{Action: audit.AccountsRestoreFailed, By: audit.ShellActor(), Detail: audit.RestoreFailedDetail(revoked)})
		return fmt.Errorf("restoring the accounts failed, and their tokens could not be put back: the accounts are unchanged, and %d owned token(s) are revoked: %w", revoked, err)
	}
	if err != nil {
		return err
	}
	g.audit().Add(audit.Event{Action: audit.AccountsRestore, By: audit.ShellActor(), Detail: audit.RestoreDetail(len(users), revoked)})
	out := cmd.OutOrStdout()
	if cleared != nil {
		fmt.Fprintf(out, "restored %d account(s) and revoked %d owned token(s)\n", len(users), revoked)
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: the saved sessions could not be ended (%v); remove %s before the daemon starts, or they come back\n",
			cleared, filepath.Join(g.configDir, auth.SessionsFile))
		return nil
	}
	fmt.Fprintf(out, "restored %d account(s) and revoked %d owned token(s); everyone must sign in again\n", len(users), revoked)
	return nil
}

// restoreAI writes the backup's AI assistant settings when asked to, and
// says that it left them alone when not.
func restoreAI(g *globals, out io.Writer, archive *backup.Archive, with bool) error {
	switch {
	case with:
		store := g.aiStore()
		if err := store.Restore(archive.AI); err != nil {
			return fmt.Errorf("restore the AI assistant settings: %w", err)
		}
		got := store.Get()
		g.audit().Add(audit.Event{
			Action: audit.AISettings, By: audit.ShellActor(),
			Detail: audit.AIDetail("restored from a backup", got.Enabled, got.Report, got.SendLogs, got.LogAnalysis, got.Host(), got.Model, audit.AIKeyState(got.Key != "")),
		})
		fmt.Fprintln(out, "restored the AI assistant settings; no call was made to the endpoint")
	case archive.AI != nil:
		fmt.Fprintln(out, "the AI assistant settings in this backup were left alone; pass --with-ai to restore them")
	}
	return nil
}

// aiSummaryLine says what a backup's AI assistant section holds, never the
// key. It is empty for a backup without one.
func aiSummaryLine(s *backup.AISummary) string {
	switch {
	case s == nil:
		return ""
	case s.Invalid:
		return "the AI assistant settings in this backup cannot be read"
	}
	state, key := "off", "without a key"
	if s.Enabled {
		state = "on"
	}
	if s.KeySet {
		key = "with a key"
	}
	line := state
	if s.Model != "" {
		line += ", " + s.Model
	}
	if s.Host != "" {
		if s.Model != "" {
			line += " at " + s.Host
		} else {
			line += ", " + s.Host
		}
	}
	var switches []string
	if s.Report {
		switches = append(switches, "status report summaries")
	}
	if s.SendLogs {
		switches = append(switches, "firewall log lines")
	}
	if s.LogAnalysis {
		switches = append(switches, "log analysis")
	}
	if len(switches) > 0 {
		key += ", " + joinWords(switches) + " on"
		if !s.Enabled {
			key += ", effective only while the assistant is on"
		}
	}
	return fmt.Sprintf("AI assistant settings: %s, %s", line, key)
}

func joinWords(items []string) string {
	if len(items) <= 1 {
		return strings.Join(items, "")
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

// aiRestorable refuses what --with-ai cannot restore, before anything
// changes.
func aiRestorable(a *backup.Archive) error {
	switch {
	case a.AIInvalid:
		return errors.New("the AI assistant settings in this backup cannot be read")
	case a.AI == nil:
		return errors.New("this backup holds no AI assistant settings")
	}
	return nil
}

func newDiffCmd(g *globals) *cobra.Command {
	var from, to string
	cmd := &cobra.Command{
		Use:   "diff",
		Short: "Compare two configurations",
		Long: `Compares configurations and prints what differs. Each side is a revision
id from 'ostiole revisions', the word 'current' for the saved
configuration, or a path to a JSON file or backup.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			left, err := loadSide(g, from)
			if err != nil {
				return fmt.Errorf("--from: %w", err)
			}
			right, err := loadSide(g, to)
			if err != nil {
				return fmt.Errorf("--to: %w", err)
			}
			changes, err := diff.Compare(left, right)
			if err != nil {
				return err
			}
			printChanges(cmd, changes)
			return nil
		},
	}
	cmd.Flags().StringVar(&from, "from", "", "revision id, 'current', or a file (default: the newest revision)")
	cmd.Flags().StringVar(&to, "to", "current", "revision id, 'current', or a file")
	return cmd
}

// openBackup decrypts an encrypted file: from the named file where there
// is one, otherwise by asking, and leaves a plain file as it is.
func openBackup(cmd *cobra.Command, raw []byte, file string) ([]byte, error) {
	if !backup.IsEncrypted(raw) {
		return raw, nil
	}
	pass := ""
	if file != "" {
		p, err := readPassphraseFile(file)
		if err != nil {
			return nil, err
		}
		pass = p
	} else {
		if !stdinIsTerminal() {
			return nil, backup.ErrPassphraseNeeded
		}
		fmt.Fprint(cmd.ErrOrStderr(), "Passphrase: ")
		typed, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(cmd.ErrOrStderr())
		if err != nil {
			return nil, err
		}
		pass = string(typed)
	}
	return backup.Decrypt(raw, pass)
}

// loadSide resolves one side of a comparison: a revision, the saved
// configuration, a backup file, or a plain configuration file.
func loadSide(g *globals, ref string) (*model.Config, error) {
	st := g.store()
	switch ref {
	case "current":
		return st.Load()
	case "":
		revs, err := st.Revisions()
		if err != nil {
			return nil, err
		}
		if len(revs) == 0 {
			return nil, errors.New("there are no revisions to compare against")
		}
		return st.LoadRevision(revs[0].ID)
	}
	if raw, err := os.ReadFile(ref); err == nil {
		if archive, perr := backup.Parse(raw); perr == nil {
			return archive.Config, nil
		}
		return readConfigFile(ref)
	}
	return st.LoadRevision(ref)
}

func printChanges(cmd *cobra.Command, changes []diff.Change) {
	out := cmd.OutOrStdout()
	if len(changes) == 0 {
		fmt.Fprintln(out, "\nno differences")
		return
	}
	fmt.Fprintf(out, "\n%d difference(s):\n", len(changes))
	for _, c := range changes {
		fmt.Fprintln(out, "  "+safePrint(c.String()))
	}
}

func safePrint(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
}

// printableError keeps what a backup file wrote into an error, such as a
// settings key in a validation path, from reaching the terminal as escapes.
type printableError struct{ err error }

func (e printableError) Error() string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || unicode.IsPrint(r) {
			return r
		}
		return -1
	}, e.err.Error())
}

func (e printableError) Unwrap() error { return e.err }

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
