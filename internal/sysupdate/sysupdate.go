// Package sysupdate keeps the Linux underneath Ostiole patched. It drives
// the distro's own package manager rather than reimplementing any part of
// it, for the same reason DHCP is dnsmasq and the firewall is nft: the
// tool that owns the package database should be the one that changes it.
//
// Each supported manager has a driver that knows three things — how to
// list what is waiting, how to install it, and whether the router wants a
// reboot afterwards. Nothing here decides *when* to run; that is the
// update mode in the configuration and the cron runner.
package sysupdate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Swappable so tests can describe a router they are not running on.
var (
	environ  = os.Environ
	lookPath = exec.LookPath
	// moduleDir holds one directory per installed kernel, which is how
	// the reboot hint knows a kernel arrived that nothing has booted.
	moduleDir = "/lib/modules"
)

// Package is one pending upgrade.
type Package struct {
	Name string `json:"name"`
	// From is the installed version, where the manager tells us; some
	// only report what is coming.
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
	// Repo is where it comes from, which is often the most useful column
	// on the page.
	Repo string `json:"repo,omitempty"`
	// Security marks an upgrade the publisher flagged as a security fix.
	Security bool `json:"security,omitempty"`
	// Arch is the architecture dnf lists after the name, which its
	// excludes may name too.
	Arch string `json:"arch,omitempty"`
	// OwnRepo marks an upgrade from a repository Ostiole added, which
	// publishes no advisories: security mode installs it anyway.
	OwnRepo bool `json:"ownRepo,omitempty"`
}

// Pending is everything a check found.
type Pending struct {
	Packages []Package `json:"packages"`
	// Security is how many security fixes are waiting. It is usually the
	// number of packages marked Security, but on a manager that groups
	// fixes into patches it counts those instead.
	Security int `json:"security"`
	// OwnRepo is how many of the packages come from a repository Ostiole
	// added.
	OwnRepo int `json:"ownRepo"`
	// Note explains a distro quirk worth showing beside the numbers.
	Note string `json:"note,omitempty"`
}

// Runner runs a command and returns its combined output; swapped for a
// fake in tests.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// okRunner is a Runner that can be told which non-zero statuses are a
// command's ordinary answers ("updates are waiting", "nothing to do"), so
// systemd does not log each run as a failed unit.
type okRunner interface {
	RunOK(ctx context.Context, ok []int, name string, args ...string) ([]byte, error)
}

// runOK runs a command whose statuses in ok are answers, not failures. A
// status in ok may come back as 0, so a caller must take both.
func runOK(ctx context.Context, run Runner, ok []int, name string, args ...string) ([]byte, error) {
	if r, is := run.(okRunner); is {
		return r.RunOK(ctx, ok, name, args...)
	}
	return run.Run(ctx, name, args...)
}

// ExecRunner runs real commands, with a predictable locale so the output
// this package parses is the output it was written against.
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = commandEnv()
	return cmd.CombinedOutput()
}

// commandEnv is the environment every package manager command runs with:
// C locale so the output is parseable, and no prompts for apt.
func commandEnv() []string {
	return append(environ(), "LC_ALL=C", "LANG=C", "DEBIAN_FRONTEND=noninteractive")
}

// hostRunner runs a command on the host rather than inside the daemon's
// sandbox.
//
// ostiole.service is hardened: ProtectSystem=strict makes everything
// outside ReadWritePaths read-only, and PrivateTmp gives it a /tmp of
// its own. Every package manager needs to write somewhere under /var —
// dnf to /var/log/dnf.log and /var/cache/dnf, apt to /var/lib/apt/lists
// — so a check run as a child of the daemon fails with "Read-only file
// system" before it reads a single package. A transient unit has no
// sandbox, which is where these tools belong.
//
// Getting the output back is the awkward part, and two obvious routes
// are dead ends:
//
//   - `systemd-run --pipe` hands our own descriptors to systemd, and when
//     those are the pipes Go reads a command's output through, the bus
//     call is dropped: "Failed to start transient service unit:
//     Connection reset by peer".
//   - `--property=StandardOutput=file:` cannot write where the daemon can
//     write. Under SELinux a transient service may open var_lib_t and
//     var_run_t but not etc_t, which is where /etc/ostiole lives, nor
//     user_tmp_t. It fails with 209/STDOUT before the command runs.
//
// So the command keeps the journal it writes to anyway, tagged with a
// syslog identifier of our own so that reading it back gets the command's
// output and not systemd's commentary about the unit. `--wait` returns
// the command's exit status, which is what tells a real failure from an
// answer such as dnf's "100 means updates are waiting".
type hostRunner struct {
	inner Runner
	// seq keeps unit names apart, because a scheduled check and one
	// somebody asked for can be in flight at the same time.
	seq *atomic.Int64
}

// commandTag marks the journal entries that are a command's own output.
const commandTag = "ostiole-cmd"

// cmdStopGrace is a command unit's TimeoutStopSec. systemd waits that long
// after SIGTERM and again after SIGKILL, so cmdStopTimeout covers it twice.
const cmdStopGrace = 4 * time.Second

// cmdStopTimeout bounds the stop of a command whose context ended.
const cmdStopTimeout = 2*cmdStopGrace + 2*time.Second

// Run implements Runner.
func (h hostRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return h.RunOK(ctx, nil, name, args...)
}

// RunOK implements okRunner. systemd-run --wait returns 0 for a status in
// ok, the way it does for any status SuccessExitStatus lists.
func (h hostRunner) RunOK(ctx context.Context, ok []int, name string, args ...string) ([]byte, error) {
	unit := fmt.Sprintf("%s-%d-%d", commandTag, os.Getpid(), h.seq.Add(1))
	argv := []string{
		"--unit=" + unit, "--wait", "--collect", "--quiet",
		"--property=SyslogIdentifier=" + commandTag,
		"--property=TimeoutStopSec=" + strconv.Itoa(int(cmdStopGrace.Seconds())),
	}
	if len(ok) > 0 {
		codes := make([]string, len(ok))
		for i, c := range ok {
			codes[i] = strconv.Itoa(c)
		}
		argv = append(argv, "--property=SuccessExitStatus="+strings.Join(codes, " "))
	}
	argv = append(argv,
		"--setenv=LC_ALL=C", "--setenv=LANG=C", "--setenv=DEBIAN_FRONTEND=noninteractive",
		"--", name)
	said, runErr := h.inner.Run(ctx, "systemd-run", append(argv, args...)...)
	if ctx.Err() != nil {
		// systemd-run was killed with its context, and the command runs on in
		// its unit. A check holds the package manager lock until it returns,
		// so the command must not outlast it.
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cmdStopTimeout)
		_, _ = h.inner.Run(stopCtx, "systemctl", "stop", unit+".service")
		cancel()
	}

	// journald writes when it gets round to it, and the command has
	// already exited, so ask it to catch up before reading.
	_, _ = h.inner.Run(ctx, "journalctl", "--sync")
	// The pid in the unit name repeats across boots, so only this boot's
	// journal is ours.
	out, err := h.inner.Run(ctx, "journalctl", "-b", "-u", unit+".service",
		"SYSLOG_IDENTIFIER="+commandTag, "-o", "cat", "--no-pager")
	if err != nil || len(bytes.TrimSpace(out)) == 0 {
		// It printed nothing, or the journal could not be read: whatever
		// systemd-run itself said is the only account of what happened.
		return said, runErr
	}
	return out, runErr
}

// Driver is one package manager.
type Driver interface {
	// Name is the command, e.g. "dnf".
	Name() string
	// SecurityCapable reports whether this manager can install security
	// fixes alone. Arch ships one rolling stream and cannot.
	SecurityCapable() bool
	// Check lists what is waiting, marking the security fixes.
	Check(ctx context.Context, run Runner) (Pending, error)
	// UpgradeArgv is the command that installs. pending comes from a
	// fresh Check, which is what a manager without a security switch of
	// its own upgrades by name instead.
	UpgradeArgv(security bool, exclude []string, pending Pending) []string
	// RebootRequired reports whether the router wants restarting, and why.
	RebootRequired(ctx context.Context, run Runner) (bool, string)
}

// Drivers are the managers Ostiole knows, in the order they are looked
// for on PATH.
func Drivers() []Driver {
	return []Driver{dnf{}, apt{}, pacman{}}
}

// ErrNoManager means this router has no package manager Ostiole can drive.
var ErrNoManager = errors.New("no supported package manager was found (dnf, apt-get, pacman)")

// SecurityUnavailable explains, in the words the page uses, why security
// updates cannot be separated out on this router.
func SecurityUnavailable(d Driver) string {
	return d.Name() + " has no security-only channel; choose All or Manual"
}

// Detect finds the package manager on this router. A name selects one
// explicitly, for a router with two installed and for tests.
func Detect(name string) (Driver, error) {
	for _, d := range Drivers() {
		if name != "" {
			if d.Name() != name {
				continue
			}
			return d, nil
		}
		if _, err := lookPath(d.Name()); err == nil {
			return d, nil
		}
	}
	if name != "" {
		return nil, errors.New(name + " is not a package manager Ostiole can drive")
	}
	return nil, ErrNoManager
}

// exitCode digs the status out of a command error. A command that could
// not be started at all reports -1, which no package manager returns.
func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var coded interface{ ExitCode() int }
	if errors.As(err, &coded) {
		return coded.ExitCode()
	}
	return -1
}

// lines splits output into trimmed, non-empty lines.
func lines(out []byte) []string {
	var keep []string
	for l := range strings.SplitSeq(string(out), "\n") {
		if l = strings.TrimRight(l, "\r"); strings.TrimSpace(l) != "" {
			keep = append(keep, l)
		}
	}
	return keep
}

// countSecurity is the usual meaning of Pending.Security: the packages
// the manager flagged.
func countSecurity(pkgs []Package) int {
	n := 0
	for _, p := range pkgs {
		if p.Security {
			n++
		}
	}
	return n
}

// sortPackages puts security fixes first and then sorts by name, so the
// rows that matter are the rows you see without scrolling.
func sortPackages(pkgs []Package) {
	sort.SliceStable(pkgs, func(i, j int) bool {
		if pkgs[i].Security != pkgs[j].Security {
			return pkgs[i].Security
		}
		return pkgs[i].Name < pkgs[j].Name
	})
}

// names lists the package names, for the managers that upgrade by name.
func names(pkgs []Package) []string {
	out := make([]string, 0, len(pkgs))
	for _, p := range pkgs {
		out = append(out, p.Name)
	}
	return out
}

// excluded reports whether a package is on the never-upgrade list. An
// entry may be a glob — "kernel*" holds back every kernel package — which
// is the spelling dnf's --exclude and pacman's --ignore already accept, so
// one list means the same thing whoever honours it. A pattern that does
// not compile is compared as a literal name rather than thrown away.
func excluded(name string, exclude []string) bool {
	for _, e := range exclude {
		if e == name {
			return true
		}
		if ok, err := path.Match(e, name); err == nil && ok {
			return true
		}
	}
	return false
}

// HeldSecurity names the waiting security packages the never-upgrade list
// holds back, once each, in the order they are stored.
func (p Pending) HeldSecurity(exclude []string) []string {
	var out []string
	for _, pkg := range p.Packages {
		if pkg.Security && pkg.held(exclude) && !slices.Contains(out, pkg.Name) {
			out = append(out, pkg.Name)
		}
	}
	return out
}

// held reports whether the never-upgrade list holds this package back. dnf
// matches an exclude against name, name.arch, name-version,
// name-version-release and name-version-release.arch, so a package that
// came with an arch is matched the same way. The other managers match the
// name alone.
func (p Package) held(exclude []string) bool {
	if excluded(p.Name, exclude) {
		return true
	}
	if p.Arch == "" {
		return false
	}
	specs := []string{p.Name + "." + p.Arch}
	evr := p.To
	if i := strings.Index(evr, ":"); i >= 0 {
		evr = evr[i+1:]
	}
	if evr != "" {
		version, release, hasRelease := evr, "", false
		if i := strings.LastIndex(evr, "-"); i >= 0 {
			version, release, hasRelease = evr[:i], evr[i+1:], true
		}
		specs = append(specs, p.Name+"-"+version)
		if hasRelease {
			specs = append(specs, p.Name+"-"+version+"-"+release, p.Name+"-"+version+"-"+release+"."+p.Arch)
		}
	}
	return slices.ContainsFunc(specs, func(spec string) bool { return excluded(spec, exclude) })
}

// keepWanted drops the excluded packages and, when security is asked
// for, everything that is neither a security fix nor from a repository
// Ostiole added.
func keepWanted(pkgs []Package, security bool, exclude []string) []Package {
	out := make([]Package, 0, len(pkgs))
	for _, p := range pkgs {
		if excluded(p.Name, exclude) || (security && !p.Security && !p.OwnRepo) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// kernelRebootHint compares the running kernel with the module
// directories on disk. It is a heuristic, and says so in its answer, but
// it works the same on every distro and catches the case that matters:
// a kernel was installed and nothing has booted it yet.
func kernelRebootHint(ctx context.Context, run Runner) (bool, string) {
	out, err := run.Run(ctx, "uname", "-r")
	running := strings.TrimSpace(string(out))
	if err != nil || running == "" {
		return false, ""
	}
	entries, err := os.ReadDir(moduleDir)
	if err != nil {
		return false, ""
	}
	installed := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			installed = append(installed, e.Name())
		}
	}
	newest := ""
	for _, v := range installed {
		if v == running {
			continue
		}
		if compareKernel(v, running) > 0 && (newest == "" || compareKernel(v, newest) > 0) {
			newest = v
		}
	}
	if newest == "" {
		return false, ""
	}
	return true, "kernel " + newest + " is installed but " + running + " is running"
}

// compareKernel orders two kernel releases by their leading numbers,
// which is as much as "6.12.0-55.el10.x86_64" and "6.12.0-50.el10.x86_64"
// need to be told apart.
func compareKernel(a, b string) int {
	an, bn := kernelNumbers(a), kernelNumbers(b)
	for i := 0; i < len(an) && i < len(bn); i++ {
		if an[i] != bn[i] {
			if an[i] > bn[i] {
				return 1
			}
			return -1
		}
	}
	switch {
	case len(an) > len(bn):
		return 1
	case len(an) < len(bn):
		return -1
	}
	return strings.Compare(a, b)
}

func kernelNumbers(v string) []int {
	var out []int
	cur := strings.Builder{}
	flush := func() {
		if cur.Len() == 0 {
			return
		}
		if n, err := strconv.Atoi(cur.String()); err == nil {
			out = append(out, n)
		}
		cur.Reset()
	}
	for _, r := range v {
		if r >= '0' && r <= '9' {
			cur.WriteRune(r)
			continue
		}
		flush()
		// Anything past the distro suffix is noise for ordering.
		if r == '.' || r == '-' || r == '_' {
			continue
		}
		break
	}
	flush()
	return out
}

// CheckTimeout bounds a check. Refreshing metadata over a slow line is
// normal; waiting five minutes for it is not.
const CheckTimeout = 3 * time.Minute

// UpgradeTimeout bounds an install. A distro upgrade on a small router can
// genuinely take a while.
const UpgradeTimeout = time.Hour
