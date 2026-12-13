package services

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/nft"
	"ostiole/internal/store"
	"ostiole/internal/tailscale"
)

// tailscaled paths and names.
const (
	TailscaleUnit = "ostiole-tailscaled.service"
	// TailnetDomain and MagicDNSAddress are where tailnet names are
	// answered. The daemon runs with --accept-dns=false, so dnsmasq is
	// what points at them.
	TailnetDomain   = model.TailnetDomain
	MagicDNSAddress = "100.100.100.100"
	// TailscaleCGNAT is the range every tailnet address comes out of, and
	// the reverse zone MagicDNS answers for.
	TailscaleCGNAT = "100.64.0.0/10"

	tailscaleDistroSvc = "tailscaled.service"
	tailscaleEnvName   = "env"
	tailscalePrefsName = "prefs"
	// tailscaleShieldsName is the file that says the node's shields went up.
	tailscaleShieldsName = "shields-up"
)

// Tailscale runs tailscaled and pushes the preferences an apply decided
// (ADR-0014). The interface, the addresses and the routes are the daemon's;
// what is here is the unit's environment and the preference list.
//
// Logging in is not part of an apply: the node's key lives in tailscaled's
// own state file and never in the model, so an apply never runs `up` and
// never runs `logout`. The package and the logout are the jobs a committed
// apply orders (Committed).
type Tailscale struct {
	// Dir holds the generated files, under the configuration directory.
	Dir string
	// Cmd runs systemctl; default execs it.
	Cmd network.Commander
	// Client pushes the preferences; nil drives the installed binary.
	Client *tailscale.Client
	// LookPath finds tailscaled; nil searches PATH and the sbin directories.
	LookPath func(name string) string

	// readPause is the wait between a failed question about a job unit and
	// the next; zero is the default.
	readPause time.Duration
}

var (
	_ network.Backend = (*Tailscale)(nil)
	_ Preflighter     = (*Tailscale)(nil)
	_ Committer       = (*Tailscale)(nil)
)

// NewTailscale returns a backend writing under configDir.
func NewTailscale(configDir string) *Tailscale {
	return &Tailscale{Dir: TailscaleDir(configDir), Cmd: execCommander{}}
}

// TailscaleDir is where the generated files go for a given configuration
// directory. The unit reads the environment file from here.
func TailscaleDir(configDir string) string {
	if configDir == "" {
		configDir = store.DefaultDir
	}
	return filepath.Join(configDir, "tailscale")
}

func (t *Tailscale) cmd() network.Commander {
	if t.Cmd == nil {
		return execCommander{}
	}
	return t.Cmd
}

func (t *Tailscale) client() *tailscale.Client {
	if t.Client == nil {
		return tailscale.New()
	}
	return t.Client
}

func (t *Tailscale) path(name string) string { return filepath.Join(t.Dir, name) }

func (t *Tailscale) look(name string) string {
	if t.LookPath == nil {
		return lookPath(name)
	}
	return t.LookPath(name)
}

// Name implements network.Backend.
func (t *Tailscale) Name() string { return "tailscale" }

// EnvPath is the EnvironmentFile the unit reads.
func (t *Tailscale) EnvPath() string { return t.path(tailscaleEnvName) }

// Render implements network.Backend. The preferences are written out as
// well as pushed, so a snapshot can tell an apply that changed them from
// one that did not, and the golden test sees them.
func (t *Tailscale) Render(cfg *model.Config) (network.Files, error) {
	files := network.Files{}
	if !nft.TailscaleEnabled(cfg) {
		return files, nil
	}
	in, _ := cfg.TailscaleInterface()
	exitNode := ""
	if gw, ok := cfg.ExitNode(); ok {
		exitNode = gw.ExitNode
	}
	files[tailscaleEnvName] = tailscale.DaemonEnv(*in.Tailscale)
	files[tailscalePrefsName] = strings.Join(tailscale.PrefArgs(*in.Tailscale, exitNode), "\n") + "\n"
	return files, nil
}

// Snapshot implements network.Backend.
func (t *Tailscale) Snapshot() (network.Files, error) {
	files := network.Files{}
	for _, name := range []string{tailscaleEnvName, tailscalePrefsName} {
		raw, err := os.ReadFile(t.path(name))
		switch {
		case err == nil:
			files[name] = string(raw)
		case errors.Is(err, os.ErrNotExist):
		default:
			return nil, err
		}
	}
	return files, nil
}

// errTailscaleBusy is what an apply that changes Tailscale's files says
// while the package is being installed or removed.
var errTailscaleBusy = errors.New("Tailscale is being installed or removed; try again in a minute")

// Preflight implements Preflighter. A missing daemon is no reason to refuse:
// the package follows the setting after the apply is committed. One case is
// refused, as a courtesy, so an apply is not made against an install or a
// removal that is about to change what it needs. The repository job touches
// neither the package nor the unit and is no reason to wait.
func (t *Tailscale) Preflight(ctx context.Context, files network.Files) error {
	current, err := t.Snapshot()
	if err != nil {
		return err
	}
	if !maps.Equal(current, files) && t.pkgJobActive(ctx) {
		return errTailscaleBusy
	}
	return nil
}

// Apply implements network.Backend: write what changed, keep the unit in
// step, and push the preferences. It installs and removes nothing: a
// daemon that is not here, or an install or a removal at work, leaves the
// files written and the unit alone, and Start brings it up later.
func (t *Tailscale) Apply(ctx context.Context, files network.Files) error {
	env, wanted := files[tailscaleEnvName]
	current, err := t.Snapshot()
	if err != nil {
		return err
	}
	if !wanted {
		// A router that never joined a tailnet gets no directory, no file
		// and no systemctl.
		if len(current) == 0 {
			return nil
		}
		return t.withdraw(ctx)
	}
	if err := os.MkdirAll(t.Dir, 0o700); err != nil {
		return err
	}
	t.forgetShields()
	for _, name := range []string{tailscaleEnvName, tailscalePrefsName} {
		if current[name] == files[name] {
			continue
		}
		if err := writeFile(t.path(name), files[name]); err != nil {
			return err
		}
	}
	// A CLI apply can pass preflight just before the daemon starts a job,
	// so one is looked for again here.
	if !t.Installed(ctx) || t.pkgJobActive(ctx) {
		return nil
	}
	// The port and the log flag are the unit's own arguments, so only a
	// change to those is worth dropping the tunnel for.
	return t.bringUp(ctx, current[tailscaleEnvName] != env, files[tailscalePrefsName])
}

// withdraw is the turn-off branch. The engine replays it whenever it undoes a
// turn-on, so it works on a router with no unit and decides nothing: the
// removal is an order a committed apply writes. Shields go up first, because
// a revert replays the whole preference list and the routes the admin console
// approved stay as they are. Whether that call worked is left in a file, for
// the removal job to read: the commit that orders the removal can be another
// process, and long after. The file is written once the daemon is stopped, so
// it never stands beside one that can still take the shields down.
func (t *Tailscale) withdraw(ctx context.Context) error {
	t.forgetShields()
	if t.unitExists(ctx) {
		shieldsUp := false
		if t.Active(ctx) {
			sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			shieldsUp = t.client().Set(sctx, []string{"--shields-up=true"}) == nil
			cancel()
		}
		if err := systemctl(ctx, t.cmd(), "stop "+TailscaleUnit, "disable", "--now", TailscaleUnit); err != nil {
			return err
		}
		if shieldsUp {
			_ = writeFile(t.path(tailscaleShieldsName), "up\n")
		}
	}
	for _, name := range []string{tailscaleEnvName, tailscalePrefsName} {
		if err := os.Remove(t.path(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Start enables and starts the unit and pushes the preferences from the files
// an apply wrote. It does nothing when env is absent or the daemon is not
// installed.
func (t *Tailscale) Start(ctx context.Context) error {
	current, err := t.Snapshot()
	if err != nil {
		return err
	}
	if _, on := current[tailscaleEnvName]; !on || !t.Installed(ctx) {
		return nil
	}
	return t.bringUp(ctx, false, current[tailscalePrefsName])
}

func (t *Tailscale) bringUp(ctx context.Context, restart bool, prefs string) error {
	t.forgetShields()
	if err := systemctl(ctx, t.cmd(), "enable "+TailscaleUnit, "enable", "--now", TailscaleUnit); err != nil {
		return err
	}
	if restart {
		if err := systemctl(ctx, t.cmd(), "restart "+TailscaleUnit, "restart", TailscaleUnit); err != nil {
			return err
		}
	}
	// `tailscale set` works before a login, so this does not wait for one.
	return t.client().Set(ctx, prefLines(prefs))
}

// ShieldsUp reports whether the last turn-off put the node's shields up and
// nothing has taken them down since. Only then is a daemon started on the
// node's state, for the logout, kept from passing a peer's connection to the
// router.
func (t *Tailscale) ShieldsUp() bool {
	_, err := os.Stat(t.path(tailscaleShieldsName))
	return err == nil
}

// forgetShields drops the record: a daemon about to be told its preferences
// brings the shields down, and a turn-off that cannot put them up says so by
// leaving none.
func (t *Tailscale) forgetShields() { _ = t.ForgetShields() }

// ForgetShields drops the record of the shields for the removal job, which
// deletes the node state the record describes.
func (t *Tailscale) ForgetShields() error {
	if err := os.Remove(t.path(tailscaleShieldsName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// prefLines reads back the file Render wrote: one flag per line, so a value
// with a space in it stays one argument.
func prefLines(s string) []string {
	var args []string
	for line := range strings.SplitSeq(s, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			args = append(args, line)
		}
	}
	return args
}

// Installed reports whether the unit exists and tailscaled is on the router:
// a package somebody removed leaves the unit behind.
func (t *Tailscale) Installed(ctx context.Context) bool {
	return t.unitExists(ctx) && t.look("tailscaled") != ""
}

func (t *Tailscale) unitExists(ctx context.Context) bool {
	_, err := t.cmd().Run(ctx, "systemctl", "cat", TailscaleUnit)
	return err == nil
}

// FindTailscaleBinary finds tailscaled or tailscale on PATH, or in the sbin
// directories a package manager puts daemons in. Empty when it is not there.
func FindTailscaleBinary(name string) string { return lookPath(name) }

// Active reports whether the unit is running.
func (t *Tailscale) Active(ctx context.Context) bool {
	out, err := t.cmd().Run(ctx, "systemctl", "is-active", TailscaleUnit)
	return err == nil && strings.TrimSpace(string(out)) == "active"
}
