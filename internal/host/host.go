// Package host is about the operating system underneath Ostiole rather
// than about Ostiole itself: which of the daemons a router runs are
// present, who owns its addresses, and what an older firewall left in the
// kernel.
//
// It reports, clears those leftovers, settles a network handover, and moves
// foreign systemd-networkd files away. Packages and units belong to the
// install script and to `ostiole repair`, which run outside the daemon's
// sandbox, where writing a unit file is possible at all.
package host

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"ostiole/internal/install"
	"ostiole/internal/iptables"
	"ostiole/internal/kernel"
	"ostiole/internal/network"
	"ostiole/internal/sysupdate"
)

// Runner runs a command and returns its combined output.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// Kernel is the nftables side of the leftover sweep, named here as well
// so a caller wiring up these dependencies needs one import and not two.
type Kernel = iptables.Kernel

// Deps are the ways this package reaches the router.
type Deps struct {
	// Root says whether the daemon can act on any of this. Everything is
	// reported either way; a router that is not root gets the page and an
	// explanation instead of buttons.
	Root bool
	// Units answers systemd questions.
	Units install.Systemctl
	// Kernel reads and deletes nftables tables, for the leftovers an
	// older firewall wrote through the nf_tables front end.
	Kernel iptables.Kernel
	// Backend is the network backend the daemon runs with (auto, networkd
	// or none).
	Backend string
	// TableLoaded reports whether Ostiole's ruleset is in the kernel.
	TableLoaded func(ctx context.Context) bool
	// Dir is the configuration directory.
	Dir string
	// Run runs commands; nil means the real ones.
	Run Runner
	// Locate finds a command on the router. nil looks on PATH and in the
	// sbin directories; a test says what this router has without depending
	// on what the machine running it has.
	Locate func(name string) string
	// Proc is where the legacy iptables modules report their tables;
	// empty means /proc/net, and a test points it at a directory of its
	// own for the same reason it sets Locate.
	Proc string
	// FSRoot is the root of the filesystem the distribution's name, the
	// kernel's release and Bluetooth's state are read from; empty means /,
	// and a test points it at a directory of its own for the same reason.
	FSRoot string
	// DeviceState reports whether a kernel device exists and is in use;
	// nil uses network.DeviceState.
	DeviceState func(name string) (exists, inUse bool, err error)
	Log         *slog.Logger
}

// legacy is the iptables side of these dependencies.
func (d Deps) legacy() iptables.Deps {
	return iptables.Deps{Run: d.run(), Kernel: d.Kernel, Locate: d.Locate, Proc: d.Proc}
}

func (d Deps) run() Runner {
	if d.Run == nil {
		return install.ExecRunner{}
	}
	return d.Run
}

func (d Deps) locate(name string) string {
	if d.Locate != nil {
		return d.Locate(name)
	}
	return sysupdate.Locate(name)
}

// UnitState is one systemd unit as this router has it.
type UnitState struct {
	Name    string `json:"name"`
	Active  string `json:"active"`
	Enabled string `json:"enabled"`
}

// NetworkState is who owns the addresses on this router.
type NetworkState struct {
	// Backend is what the daemon runs with.
	Backend string `json:"backend"`
	// Networkd is active, inactive or missing.
	Networkd string `json:"networkd"`
	// Owned is whether Ostiole has taken networking over.
	Owned bool `json:"owned"`
	// Managers are the network managers still running, which is what the
	// handover would retire.
	Managers []string `json:"managers,omitempty"`
	// Pending is whether a handover is waiting to be confirmed, in which
	// case the only thing to do is confirm it or let it revert.
	Pending bool `json:"pending"`
	// Reverting is whether a revert is running: the previous manager, in
	// Managers, is coming back and nothing is left to confirm.
	Reverting bool `json:"reverting,omitempty"`
	// Switching is whether the switch to networkd is still running. The
	// addresses are changing hands, and a confirm has to wait for it to end.
	Switching bool `json:"switching,omitempty"`
	// ForeignUnits lists non-Ostiole systemd-networkd units that are active
	// or shadowed in /etc/systemd/network.
	ForeignUnits []network.ForeignUnit `json:"foreignUnits,omitempty"`
}

// Report is what this router has to say about itself.
type Report struct {
	Root    bool   `json:"root"`
	Distro  string `json:"distro,omitempty"`
	Manager string `json:"manager,omitempty"`
	Kernel  string `json:"kernel,omitempty"`
	// Units are Ostiole's own and the one it hands the network to.
	Units []UnitState `json:"units"`
	// Present is the daemons a router runs, by command name.
	Present map[string]bool `json:"present"`
	Network NetworkState    `json:"network"`
	Legacy  iptables.Report `json:"legacy"`
	// Bluetooth is blocked, loaded, or absent.
	Bluetooth  string `json:"bluetooth,omitempty"`
	Firewalled bool   `json:"firewalled"`
}

// reportedUnits are the units the page shows a badge for.
var reportedUnits = []string{install.DaemonUnit, install.FirewallUnit, install.NetworkdUnit}

// reportedCommands are the daemons Ostiole drives, which the install
// script puts on the router.
var reportedCommands = []string{"nft", "dnsmasq", "unbound", "miniupnpd", "pppd", "tc", "tailscaled",
	"openvpn", "hostapd", "iw", "smartctl", "ostiole-proxy", "chronyd"}

// Commands names them in report order, for a console that lists them.
func Commands() []string { return append([]string(nil), reportedCommands...) }

// managers are the package managers a distribution is recognised by.
var managers = []string{"apt-get", "dnf", "pacman"}

// Status gathers everything, and never fails: a page that cannot say what
// is wrong with a router is worse than a page with gaps in it, and every
// probe here has an answer for "could not tell".
func Status(ctx context.Context, d Deps) Report {
	rep := Report{
		Root:    d.Root,
		Distro:  distro(d),
		Manager: packageManager(d),
		Kernel:  kernelRelease(d),
		Units:   units(ctx, d),
		Present: present(d),
	}
	rep.Bluetooth = install.BluetoothState(d.FSRoot)
	rep.Legacy = iptables.Detect(ctx, d.legacy())
	rep.Network = networkState(ctx, d)
	rep.Firewalled = d.TableLoaded != nil && d.TableLoaded(ctx)
	return rep
}

// distro is what the image calls itself, or "".
func distro(d Deps) string {
	raw, err := os.ReadFile(filepath.Join(d.FSRoot, "/etc/os-release"))
	if err != nil {
		return ""
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if rest, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			return strings.Trim(strings.TrimSpace(rest), `"`)
		}
	}
	return ""
}

// packageManager names the one this router has, or "".
func packageManager(d Deps) string {
	for _, m := range managers {
		if d.locate(m) != "" {
			return m
		}
	}
	return ""
}

// kernelRelease is what `uname -r` prints, read from /proc so it works
// without a shell.
func kernelRelease(d Deps) string {
	raw, err := os.ReadFile(filepath.Join(d.FSRoot, kernel.ReleaseFile))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func units(ctx context.Context, d Deps) []UnitState {
	out := make([]UnitState, 0, len(reportedUnits))
	for _, name := range reportedUnits {
		st := UnitState{Name: name, Active: "unknown", Enabled: "unknown"}
		if d.Units != nil {
			st.Active = install.ActiveState(ctx, d.Units, name)
			st.Enabled = install.EnabledState(ctx, d.Units, name)
		}
		out = append(out, st)
	}
	return out
}

func present(d Deps) map[string]bool {
	out := map[string]bool{}
	for _, name := range reportedCommands {
		out[name] = d.locate(name) != ""
	}
	return out
}

// Waiting reports a handover that networkd holds until it is confirmed or
// the old manager comes back: the addresses are not Ostiole's yet. It is the
// one test a prompt to confirm rests on.
func (n NetworkState) Waiting() bool { return n.Pending && !n.Owned && n.Networkd == "active" }

// Stalled reports a revert timer armed while networkd is not running. There
// is nothing to confirm: the revert puts the previous manager back when the
// timer fires.
func (n NetworkState) Stalled() bool { return n.Pending && !n.Owned && !n.Waiting() }

// NetworkdRuns reports whether networkd is up. A reload leaves it in charge,
// as HandoverHolds counts it.
func NetworkdRuns(ctx context.Context, sc install.Systemctl) bool {
	state := install.ActiveState(ctx, sc, install.NetworkdUnit)
	return state == "active" || state == "reloading"
}

// networkState reports who owns the addressing.
func networkState(ctx context.Context, d Deps) NetworkState {
	st := NetworkState{Backend: d.Backend, Networkd: "unknown"}
	if st.Backend == "" {
		st.Backend = "auto"
	}
	if d.Units != nil {
		switch {
		case !install.HasNetworkd(ctx, d.Units):
			st.Networkd = "missing"
		default:
			st.Networkd = "inactive"
			if NetworkdRuns(ctx, d.Units) {
				st.Networkd = "active"
			}
		}
	}
	// A record alone is not ownership: a revert leaves it behind with the
	// old manager running again, and while one is armed networkd may be
	// about to lose the addresses. The timer is the only record of a
	// handover waiting to be confirmed. It is read once, so the owner and
	// Pending come from the same answer.
	rec, err := install.LoadTakeoverRecord(d.Dir)
	recorded := err == nil && rec != nil && d.Units != nil
	armed := d.Units != nil && install.RevertArmed(ctx, d.Units)
	reverting := d.Units != nil && install.RevertRunning(ctx, d.Units)
	switching := d.Units != nil && !reverting && install.TakeoverRunning(ctx, d.Units)
	held := recorded && install.HandoverHolds(ctx, d.Units, rec.Managers)
	// The managers a revert or a switch is moving the addresses between:
	// the record's, and when it names none, the ones still to retire.
	moving := func() []string {
		if recorded && len(rec.Managers) > 0 {
			return rec.Managers
		}
		return install.NetworkTakeoverTargets(ctx, d.Units)
	}
	switch {
	case reverting:
		st.Managers, st.Reverting = moving(), true
	case switching:
		st.Managers, st.Switching = moving(), true
	case held && !armed:
		st.Owned, st.Managers = true, rec.Managers
	case held:
		// The managers it replaced are masked until the handover is
		// confirmed or reverted, so only the record names them.
		st.Managers = rec.Managers
	case d.Units != nil:
		st.Managers = install.NetworkTakeoverTargets(ctx, d.Units)
	}
	st.Pending = armed && !reverting && !switching
	if d.Backend != "none" && (d.FSRoot != "" || d.Backend != "") {
		if foreign, err := network.InspectForeignUnits(d.FSRoot); err == nil && len(foreign) > 0 {
			st.ForeignUnits = foreign
		}
	}
	return st
}
