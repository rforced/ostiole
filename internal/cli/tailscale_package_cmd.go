package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"ostiole/internal/atomicfile"
	"ostiole/internal/install"
	"ostiole/internal/services"
	"ostiole/internal/tailscale"
)

// What a removal says about the tailnet, as package.json and the page keep it.
const (
	logoutOK           = "ok"
	logoutSkipped      = "skipped"
	logoutNotAttempted = "not attempted"
	logoutFailed       = "failed: "
)

const (
	tailscaleStateDir   = "/var/lib/tailscale"
	tailscaleCacheDir   = "/var/cache/tailscale"
	tailscaleLogoutDir  = "/run/ostiole-tailscale-logout"
	tailscalePackageDoc = "package.json"
)

// tsPackageEuid is who the hidden command thinks it runs as; a test sets it,
// so the refusal of anyone else is checked wherever the tests run.
var tsPackageEuid = os.Geteuid

func newTailscalePackageCmd(g *globals) *cobra.Command {
	actions := map[string]func(*tsPackage, context.Context) error{
		"install": (*tsPackage).install,
		"remove":  (*tsPackage).remove,
		"repo":    (*tsPackage).repo,
	}
	return &cobra.Command{
		Use:    "tailscale-package install|remove|repo",
		Short:  "Install or remove Tailscale's package, as the daemon's package job does",
		Hidden: true,
		Args:   cobra.MatchAll(cobra.ExactArgs(1), cobra.OnlyValidArgs),
		// Fixed, so a job's argv never carries a word from anywhere else.
		ValidArgs: []string{"install", "remove", "repo"},
		RunE: func(cmd *cobra.Command, args []string) error {
			if tsPackageEuid() != 0 {
				return errors.New("this command must run as root")
			}
			return actions[args[0]](newTSPackage(g, cmd), cmd.Context())
		},
	}
}

// tsChild is the short-lived tailscaled a removal logs out through.
type tsChild interface {
	// Stop asks the daemon to end, kills it after grace, and waits for it.
	Stop(grace time.Duration)
}

// tsPackage is what one run of the hidden command works with. A test swaps
// every part that would reach the machine it runs on.
type tsPackage struct {
	configDir      string
	stdout, stderr io.Writer

	script     func(ctx context.Context, stdout, stderr io.Writer, env []string, args ...string) error
	run        services.Runner
	find       func(name string) string
	setup      func(ctx context.Context, o services.SetupOptions) error
	removeUnit func(ctx context.Context) error
	spawn      func(ctx context.Context, stderr io.Writer, bin string, args ...string) (tsChild, error)
	// shieldsUp says the turn-off put the node's shields up; forgetShields
	// drops that record, and forgetRelogin drops any pending-relogin record.
	shieldsUp     func() bool
	forgetShields func() error
	forgetRelogin func() error
	now           func() time.Time

	stateDir, cacheDir, runDir string

	socketWait, settleWait, poll, callLimit, stopGrace time.Duration
}

func newTSPackage(g *globals, cmd *cobra.Command) *tsPackage {
	run := install.ExecRunner{}
	ts := services.NewTailscale(g.configDir)
	return &tsPackage{
		configDir: g.configDir,
		stdout:    cmd.OutOrStdout(), stderr: cmd.ErrOrStderr(),
		script: runScript,
		run:    run,
		find:   services.FindTailscaleBinary,
		setup: func(ctx context.Context, o services.SetupOptions) error {
			return services.Setup(ctx, services.New(), o, slog.Default())
		},
		removeUnit: func(ctx context.Context) error {
			return services.RemoveTailscale(ctx, run, "/etc/systemd/system")
		},
		spawn:         spawnTailscaled,
		shieldsUp:     ts.ShieldsUp,
		forgetShields: ts.ForgetShields,
		forgetRelogin: ts.ForgetRelogin,
		now:           time.Now,
		stateDir:      tailscaleStateDir, cacheDir: tailscaleCacheDir, runDir: tailscaleLogoutDir,
		socketWait: 10 * time.Second, settleWait: 10 * time.Second, poll: 250 * time.Millisecond,
		callLimit: 20 * time.Second, stopGrace: 5 * time.Second,
	}
}

// tsPackageFile is package.json: advisory, what the last jobs said.
type tsPackageFile struct {
	Source      string     `json:"source,omitempty"`
	Version     string     `json:"version,omitempty"`
	InstalledAt *time.Time `json:"installedAt,omitempty"`
	LastRemoval *tsRemoval `json:"lastRemoval,omitempty"`
}

// tsRemoval is the last removal. Logout is one of "ok", "skipped", "not
// attempted" and "failed: why", so a page can tell them apart; Reason says why
// a logout was not attempted.
type tsRemoval struct {
	At     time.Time `json:"at"`
	Logout string    `json:"logout"`
	Reason string    `json:"reason,omitempty"`
}

func (p *tsPackage) docPath() string {
	return filepath.Join(services.TailscaleDir(p.configDir), tailscalePackageDoc)
}

// update reads package.json, which a broken or missing file leaves empty,
// applies change and writes it back in one step.
func (p *tsPackage) update(change func(*tsPackageFile)) error {
	var doc tsPackageFile
	if raw, err := os.ReadFile(p.docPath()); err == nil {
		if json.Unmarshal(raw, &doc) != nil {
			doc = tsPackageFile{}
		}
	}
	change(&doc)
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p.docPath()), 0o700); err != nil {
		return err
	}
	return atomicfile.Write(p.docPath(), append(raw, '\n'), 0o600)
}

// mode runs the install script in one of its Tailscale modes, copying what
// it prints to capture as well as to the job's own output.
func (p *tsPackage) mode(ctx context.Context, mode string, capture io.Writer) error {
	out := p.stdout
	if capture != nil {
		out = io.MultiWriter(p.stdout, capture)
	}
	return p.script(ctx, out, p.stderr, []string{"OSTIOLE_TAILSCALE=" + mode, "OSTIOLE_IGNORE_KERNEL=1"})
}

func (p *tsPackage) repo(ctx context.Context) error { return p.mode(ctx, "repo", nil) }

func (p *tsPackage) install(ctx context.Context) error {
	var printed bytes.Buffer
	if err := p.mode(ctx, "install", &printed); err != nil {
		return err
	}
	if p.find("tailscaled") == "" {
		return errors.New("the install script finished but tailscaled is not on this router")
	}
	// The daemon is not restarted: a unit that is running keeps its
	// version until the next restart, and one that is not has nothing to
	// restart.
	if err := p.setup(ctx, services.SetupOptions{Tailscale: true, NoRestart: true, ConfigDir: p.configDir}); err != nil {
		return err
	}
	source, version := scriptValue(printed.String(), "source"), scriptValue(printed.String(), "version")
	return p.update(func(doc *tsPackageFile) {
		at := p.now().UTC()
		doc.Source, doc.Version, doc.InstalledAt = source, version, &at
		// The last removal belongs to a package that is gone. Kept, a
		// later removal that finds no state would copy its word forward.
		doc.LastRemoval = nil
	})
}

// scriptValue is the last `key=value` line the script printed, from the start
// of a line. The script reports at its end, so a package manager's own output
// that looks like one comes before it and loses.
func scriptValue(printed, key string) string {
	value := ""
	for line := range strings.SplitSeq(printed, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimRight(line, " \t\r"), key+"="); ok {
			value = v
		}
	}
	return value
}

// remove takes the private parts first: the daemon stops, the node logs out,
// and the state goes before the package does. Every step tolerates what an
// earlier try already did.
func (p *tsPackage) remove(ctx context.Context) error {
	if p.unitExists(ctx) {
		if out, err := p.run.Run(ctx, "systemctl", "stop", services.TailscaleUnit); err != nil {
			return fmt.Errorf("stop %s: %w: %s", services.TailscaleUnit, err, strings.TrimSpace(string(out)))
		}
	}
	logout, reason := p.logout(ctx)
	if logout == logoutNotAttempted {
		fmt.Fprintf(p.stderr, "the tailnet was not told: %s\n", reason)
	}
	if err := os.RemoveAll(p.stateDir); err != nil {
		return err
	}
	// The records describe this state and end with it.
	if err := p.forgetShields(); err != nil {
		return err
	}
	if p.forgetRelogin != nil {
		if err := p.forgetRelogin(); err != nil {
			return err
		}
	}
	// The package owns the directory itself, and rpm warns when it is gone.
	if err := emptyDir(p.cacheDir); err != nil {
		return err
	}
	if err := p.update(func(doc *tsPackageFile) {
		// A retry that finds no state keeps what the try that deleted it said.
		if logout == "" {
			logout = logoutSkipped
			if doc.LastRemoval != nil && doc.LastRemoval.Logout != "" {
				logout, reason = doc.LastRemoval.Logout, doc.LastRemoval.Reason
			}
		}
		doc.LastRemoval = &tsRemoval{At: p.now().UTC(), Logout: logout, Reason: reason}
	}); err != nil {
		return err
	}
	// From here the package may still be on the router, so a failure leaves
	// the unit and the mask where they are.
	if err := p.mode(ctx, "remove", nil); err != nil {
		return err
	}
	if err := os.RemoveAll(p.cacheDir); err != nil {
		return err
	}
	if err := p.removeUnit(ctx); err != nil {
		return err
	}
	return p.update(func(doc *tsPackageFile) {
		doc.Source, doc.Version, doc.InstalledAt = "", "", nil
	})
}

// emptyDir empties a real directory and deletes anything else at its path,
// without following a symlink.
func emptyDir(dir string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return os.Remove(dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

func (p *tsPackage) unitExists(ctx context.Context) bool {
	_, err := p.run.Run(ctx, "systemctl", "cat", services.TailscaleUnit)
	return err == nil
}

// logout tells the tailnet this node is gone and returns the word for it, and
// for a logout that was not attempted, why. The empty word means there was no
// state to log out of.
func (p *tsPackage) logout(ctx context.Context) (word, reason string) {
	state := filepath.Join(p.stateDir, "tailscaled.state")
	if _, err := os.Stat(state); errors.Is(err, fs.ErrNotExist) {
		return "", ""
	}
	daemon, cli := p.find("tailscaled"), p.find("tailscale")
	if daemon == "" || cli == "" {
		return logoutNotAttempted, "tailscaled is not on this router"
	}
	// The daemon runs in userspace on the live state, and until its own
	// preferences land it would pass a peer's connection to this router's
	// loopback, past nftables. It starts only on a state whose shields the
	// turn-off put up.
	if !p.shieldsUp() {
		return logoutNotAttempted, "the shields were not confirmed up when Tailscale was turned off"
	}
	if err := os.RemoveAll(p.runDir); err != nil {
		return logoutFailed + firstLine(err.Error()), ""
	}
	if err := os.MkdirAll(p.runDir, 0o700); err != nil {
		return logoutFailed + firstLine(err.Error()), ""
	}
	defer func() { _ = os.RemoveAll(p.runDir) }()

	sock := filepath.Join(p.runDir, "tailscaled.sock")
	// Userspace networking, no port, no log upload: nothing but the control
	// connection leaves the box.
	child, err := p.spawn(ctx, p.stderr, daemon, "--state="+state, "--statedir="+p.stateDir,
		"--socket="+sock, "--tun=userspace-networking", "--port=0", "--no-logs-no-support")
	if err != nil {
		return logoutFailed + firstLine(err.Error()), ""
	}
	defer child.Stop(p.stopGrace)
	if !p.waitFor(ctx, func() bool { _, err := os.Stat(sock); return err == nil }, p.socketWait) {
		return logoutFailed + "tailscaled did not come up", ""
	}

	call := func(args ...string) ([]byte, error) {
		cctx, cancel := context.WithTimeout(ctx, p.callLimit)
		defer cancel()
		return p.run.Run(cctx, cli, append([]string{"--socket=" + sock}, args...)...)
	}
	// Nothing reverts a committed removal, so the routes can go too. A node
	// that cannot be shown to forward nothing does not say goodbye.
	if out, err := call("set", "--shields-up=true", "--advertise-routes=", "--advertise-exit-node=false"); err != nil {
		return logoutFailed + failureText(err, out), ""
	}
	var st *tailscale.Status
	var statusErr error
	// A daemon that has only just opened its socket has not read its state
	// yet and says NoState.
	p.waitFor(ctx, func() bool {
		var out []byte
		if out, statusErr = call("status", "--json"); statusErr != nil {
			return false
		}
		st, statusErr = tailscale.ParseStatus(out)
		return statusErr == nil && st.BackendState != tailscale.StateNoState
	}, p.settleWait)
	if statusErr != nil {
		return logoutFailed + firstLine(statusErr.Error()), ""
	}
	switch st.BackendState {
	case tailscale.StateNoState:
		// It never read the state, so whether the node is signed in is
		// not known, and the tailnet may still list it.
		return logoutFailed + "tailscaled did not read its state", ""
	case tailscale.StateNeedsLogin:
		return logoutSkipped, ""
	}
	var out []byte
	for range 2 {
		if out, err = call("logout"); err == nil {
			return logoutOK, ""
		}
	}
	return logoutFailed + failureText(err, out), ""
}

// waitFor polls until ready says yes. It tries once more when time is up.
func (p *tsPackage) waitFor(ctx context.Context, ready func() bool, limit time.Duration) bool {
	deadline := time.Now().Add(limit)
	for {
		if ready() {
			return true
		}
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
		case <-time.After(p.poll):
		}
	}
}

// failureText is the command's own word for what went wrong, one short line.
func failureText(err error, out []byte) string {
	if msg := strings.TrimSpace(string(out)); msg != "" {
		return firstLine(msg)
	}
	return firstLine(err.Error())
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// How a purge stops units, runs the script's repository removal and looks for
// the daemon. A test replaces them.
var (
	purgeRun            services.Runner = install.ExecRunner{}
	purgeScript                         = runScriptOwnGroup
	purgeFindTailscaled                 = services.FindTailscaleBinary
)

// How long a purge waits for a package job that is running: what the daemon
// gives the install and the removal, and how often it looks. A job it has to
// stop is given stop for systemctl to return, which is longer than the 90
// seconds systemd waits for it to answer SIGTERM before it kills it, and then
// gone to be seen ended, after the stop and again after a kill of its own.
// The daemon is given start to come back after a cancel.
var purgeWaits = struct{ install, remove, stop, start, gone, poll time.Duration }{
	15 * time.Minute, 5 * time.Minute, 2 * time.Minute, 30 * time.Second, 15 * time.Second, 2 * time.Second}

// purgeTailscaleRepo takes Ostiole's Tailscale repository and key off the
// router, by running the script's own removal. It touches no network. A
// failure is a warning and the purge goes on. The package stays, so when a
// repository was removed and tailscaled is still here the router is told it
// gets no more updates from Tailscale. A purge that is cancelled returns an
// error that wraps the context's, and leaves a job that runs to finish. The
// removal is not cut off once it has started, since half of it would leave the
// key behind; the error says which side of it the cancel fell on. The daemon
// is started again if it ran, so the router is not left unmanaged.
//
// The daemon stops first, so it starts no job. The jobs outlive it: one
// still running, or one the daemon started a moment before, would write the
// repository back. An install or a removal is given time to end, since
// cutting a package manager off mid-transaction leaves the package database
// to be repaired by hand. The repository job is stopped at once. On dnf it
// runs makecache, rpm -e and rpm --import, but rpm defers SIGTERM to a safe
// point, and the repo-remove that follows takes out whatever was half
// written. Errors from systemctl are ignored: a unit that is not loaded is
// not running.
func purgeTailscaleRepo(ctx context.Context, out, errOut io.Writer) error {
	daemonRan := purgeDaemonActive(ctx)
	cancelled := func(when string) error {
		purgeResumeDaemon(ctx, out, errOut, daemonRan)
		return fmt.Errorf("purge cancelled %s: %w", when, ctx.Err())
	}
	_, _ = purgeRun.Run(ctx, "systemctl", "stop", install.DaemonUnit)
	purgeEndJob(ctx, out, errOut, services.TailscaleInstallUnit, purgeWaits.install)
	purgeEndJob(ctx, out, errOut, services.TailscaleRemoveUnit, purgeWaits.remove)
	if ctx.Err() != nil {
		return cancelled("before it removed anything")
	}
	purgeStopJob(ctx, errOut, services.TailscaleRepoUnit)
	if ctx.Err() != nil {
		return cancelled("before it removed anything")
	}

	var printed bytes.Buffer
	env := []string{"OSTIOLE_TAILSCALE=repo-remove", "OSTIOLE_IGNORE_KERNEL=1"}
	if err := purgeScript(context.WithoutCancel(ctx), &printed, errOut, env); err != nil {
		fmt.Fprintf(errOut, "warning: could not remove Ostiole's Tailscale repository: %v\n", err)
	} else if scriptValue(printed.String(), "repo") == "removed" && purgeFindTailscaled("tailscaled") != "" {
		fmt.Fprintln(out, "Tailscale's package stays. Its repository and key are gone, so it gets no more updates from Tailscale.")
	}
	if ctx.Err() != nil {
		return cancelled("once the Tailscale repository removal had run; nothing else was removed")
	}
	return nil
}

// purgeTailscaleRepoOnSignal is purgeTailscaleRepo with a context that Ctrl-C
// and SIGTERM cancel, so that they end the purge the way a cancel does instead
// of killing the process with the daemon stopped. It covers this step alone:
// what follows removes the router's own setup, and half of that is worse than
// all of it.
func purgeTailscaleRepoOnSignal(parent context.Context, out, errOut io.Writer) error {
	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()
	return purgeTailscaleRepo(ctx, out, errOut)
}

// purgeDaemonActive reports whether the daemon runs.
func purgeDaemonActive(ctx context.Context) bool {
	out, err := purgeRun.Run(ctx, "systemctl", "is-active", install.DaemonUnit)
	return err == nil && strings.TrimSpace(string(out)) == "active"
}

// purgeResumeDaemon starts the daemon again after a purge that stopped it was
// cancelled, and says so. It is not cut off by the cancel it answers.
func purgeResumeDaemon(ctx context.Context, out, errOut io.Writer, ran bool) {
	if !ran {
		return
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), purgeWaits.start)
	defer cancel()
	if o, err := purgeRun.Run(sctx, "systemctl", "start", install.DaemonUnit); err != nil {
		fmt.Fprintf(errOut, "warning: could not start %s again: %s; run: systemctl start %s\n", install.DaemonUnit, failureText(err, o), install.DaemonUnit)
		return
	}
	fmt.Fprintf(out, "%s started again\n", install.DaemonUnit)
}

// purgeEndJob waits up to limit for the job unit to end, and stops it, with a
// warning, only when that runs out. A read that fails does not say the job
// ended: it is read again until it answers or the wait is up. A purge that is
// cancelled returns at once and leaves the job as it is: nothing is about to
// touch the repository, so cutting a package manager off would gain nothing.
func purgeEndJob(ctx context.Context, out, errOut io.Writer, unit string, limit time.Duration) {
	deadline := time.Now().Add(limit)
	announced := false
	for {
		if ctx.Err() != nil {
			return
		}
		if running, err := services.JobUnitRunning(ctx, purgeRun, unit); err == nil && !running {
			return
		}
		// A read the cancel cut short says nothing of the job.
		if ctx.Err() != nil {
			return
		}
		if !announced {
			fmt.Fprintf(out, "waiting for %s to end, up to %s\n", unit, limit)
			announced = true
		}
		if !time.Now().Before(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(purgeWaits.poll):
		}
	}
	fmt.Fprintf(errOut, "warning: %s did not end within %s and was stopped; a package manager cut off mid-transaction may need repairing by hand\n", unit, limit)
	purgeStopJob(ctx, errOut, unit)
}

// purgeStopJob stops a job unit and returns when it no longer runs. It does
// not end on the purge's cancellation, and the repository is not touched
// while a job could still write it: a stop that systemctl did not finish in
// time leaves the unit deactivating, and one that ignores SIGTERM outlives
// it, so the job is killed and waited for. A package manager is given
// systemd's own time to answer SIGTERM first.
func purgeStopJob(ctx context.Context, errOut io.Writer, unit string) {
	live := context.WithoutCancel(ctx)
	sctx, cancel := context.WithTimeout(live, purgeWaits.stop)
	_, _ = purgeRun.Run(sctx, "systemctl", "stop", unit)
	cut := sctx.Err() != nil
	cancel()
	if !cut && purgeWaitEnded(live, unit) {
		return
	}
	fmt.Fprintf(errOut, "warning: %s did not end when it was stopped, so it is killed\n", unit)
	kctx, kcancel := context.WithTimeout(live, purgeWaits.gone)
	_, _ = purgeRun.Run(kctx, "systemctl", "kill", "-s", "SIGKILL", unit)
	kcancel()
	if !purgeWaitEnded(live, unit) {
		fmt.Fprintf(errOut, "warning: %s was not seen to end after it was killed, so it may still write the repository\n", unit)
	}
}

// purgeWaitEnded polls until the job unit reads as ended, or purgeWaits.gone
// is up. A read that fails does not say it ended.
func purgeWaitEnded(ctx context.Context, unit string) bool {
	deadline := time.Now().Add(purgeWaits.gone)
	for {
		if running, err := services.JobUnitRunning(ctx, purgeRun, unit); err == nil && !running {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(purgeWaits.poll)
	}
}

type execChild struct {
	cmd  *exec.Cmd
	done chan struct{}
}

// spawnTailscaled starts the logout daemon as a child of this process.
func spawnTailscaled(ctx context.Context, stderr io.Writer, bin string, args ...string) (tsChild, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdout, cmd.Stderr = stderr, stderr
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	c := &execChild{cmd: cmd, done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(c.done)
	}()
	return c, nil
}

func (c *execChild) Stop(grace time.Duration) {
	_ = c.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-c.done:
	case <-time.After(grace):
		_ = c.cmd.Process.Kill()
		<-c.done
	}
}
