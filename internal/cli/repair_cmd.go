package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"ostiole/internal/install"
	"ostiole/internal/procgroup"
	"ostiole/internal/version"
)

func newRepairCmd(_ *globals) *cobra.Command {
	var yes, dryRun, openvpn, wireless, proxy, noVerify bool
	cmd := &cobra.Command{
		Use:   "repair",
		Short: "Reinstall packages and units the way install does",
		Long: `Runs the install script again with the binary already in place: the
packages a router needs go back on, the units are rewritten, the firewalls
and updaters it replaces come off again. An existing ruleset, configuration
and network handover are left alone.

Run it on a router whose packages were changed by hand, or if the session
dropped during the first install. --openvpn adds OpenVPN, its unit and,
where the kernel lacks it, the data channel module; --wireless adds hostapd,
iw and the firmware for the card in this router; --proxy adds the reverse
proxy sidecar, and --no-verify fetches it without checking the release
signature. Tailscale is installed when it is turned on under VPN › Tailscale.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requireRoot(); err != nil {
				return err
			}
			var args []string
			if yes {
				args = append(args, "--yes")
			}
			if dryRun {
				args = append(args, "--dry-run")
			}
			if openvpn {
				args = append(args, "--with-openvpn")
			}
			if wireless {
				args = append(args, "--with-wireless")
			}
			if proxy {
				args = append(args, "--with-proxy")
			}
			if noVerify {
				args = append(args, "--no-verify")
			}
			return runScript(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), nil, args...)
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "print the plan and change nothing")
	cmd.Flags().BoolVar(&openvpn, "openvpn", false, "install OpenVPN as well, with the kernel's data channel where the distribution has none")
	cmd.Flags().BoolVar(&wireless, "wireless", false, "install what a wifi card needs as well, whether or not this router has one")
	cmd.Flags().BoolVar(&proxy, "proxy", false, "install the reverse proxy as well")
	cmd.Flags().BoolVar(&noVerify, "no-verify", false, "fetch the reverse proxy without checking the release signature (the checksum is still checked)")
	return cmd
}

// pipeWriter hides *os.File from os/exec so a child in a background process
// group writes to a pipe rather than inheriting a controlling terminal fd.
type pipeWriter struct{ w io.Writer }

func (p pipeWriter) Write(b []byte) (int, error) { return p.w.Write(b) }

func wrapPipe(w io.Writer) io.Writer {
	if w == nil {
		return nil
	}
	return pipeWriter{w: w}
}

// runScript runs the embedded install script with the binary already in
// place, env on top of this process's own.
func runScript(ctx context.Context, stdout, stderr io.Writer, env []string, args ...string) error {
	return runScriptWith(ctx, stdout, stderr, env, false, args...)
}

// runScriptOwnGroup runs the embedded install script in its own process group,
// isolated from terminal signals meant for the CLI.
func runScriptOwnGroup(ctx context.Context, stdout, stderr io.Writer, env []string, args ...string) error {
	return runScriptWith(ctx, stdout, stderr, env, true, args...)
}

func runScriptWith(ctx context.Context, stdout, stderr io.Writer, env []string, ownGroup bool, args ...string) error {
	path, err := writeScript()
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(path) }()
	return runScriptFile(ctx, path, stdout, stderr, env, ownGroup, args...)
}

func scriptCommand(ctx context.Context, path string, stdout, stderr io.Writer, env []string, ownGroup bool, args ...string) (*exec.Cmd, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	shArgs := append([]string{path}, args...)
	var sh *exec.Cmd
	if ownGroup {
		sh = procgroup.Command(ctx, "sh", shArgs...)
		stdout, stderr = wrapPipe(stdout), wrapPipe(stderr)
	} else {
		sh = exec.CommandContext(ctx, "sh", shArgs...)
	}
	// The binary is already here, so nothing of ostiole's is fetched; the
	// version is passed anyway, because the sidecar has to match the
	// release this binary came from.
	sh.Env = scriptEnv(os.Environ(), self, env)
	// No stdin: under the documented install the script comes down a
	// pipe that is already at its end, so nothing it runs can read the
	// terminal, and it asks its own question on /dev/tty. Handing it a
	// live terminal here instead is how a package manager that asks
	// something with its output on /dev/null leaves the repair hanging on
	// a question nobody can see.
	sh.Stdout, sh.Stderr, sh.Stdin = stdout, stderr, nil
	return sh, nil
}

func runScriptFile(ctx context.Context, path string, stdout, stderr io.Writer, env []string, ownGroup bool, args ...string) error {
	sh, err := scriptCommand(ctx, path, stdout, stderr, env, ownGroup, args...)
	if err != nil {
		return err
	}
	if err := sh.Run(); err != nil {
		return fmt.Errorf("the install script failed: %w", err)
	}
	return nil
}

// scriptModeVars are the variables that make the script do something other
// than a repair, and answer before the plan: remove what an install left,
// run a Tailscale job, or stop after the binary is placed.
var scriptModeVars = []string{"OSTIOLE_REMOVE", "OSTIOLE_TAILSCALE", "OSTIOLE_NO_INSTALL"}

// scriptEnv is the environment the script runs in: the caller's own, less the
// variables that pick a mode, so that only the Go caller picks one, then what
// runScript sets and env.
func scriptEnv(environ []string, self string, env []string) []string {
	out := make([]string, 0, len(environ)+len(env)+3)
	for _, kv := range environ {
		if name, _, _ := strings.Cut(kv, "="); !slices.Contains(scriptModeVars, name) {
			out = append(out, kv)
		}
	}
	out = append(out, "OSTIOLE_NO_DOWNLOAD=1", "OSTIOLE_BIN_DIR="+filepath.Dir(self), "OSTIOLE_VERSION="+version.Version)
	return append(out, env...)
}

// writeScript puts the embedded installer somewhere sh can read it.
func writeScript() (string, error) {
	f, err := os.CreateTemp("", "ostiole-repair-*.sh")
	if err != nil {
		return "", err
	}
	name := f.Name()
	if _, err := f.WriteString(install.Script); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}
