package sysupdate

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
)

// dnf drives Fedora, RHEL and everything rebuilt from it. It is the one
// manager where the security channel is a flag rather than a trick:
// `dnf upgrade --security` is exactly what it says.
type dnf struct{}

func (dnf) Name() string          { return "dnf" }
func (dnf) SecurityCapable() bool { return true }

// dnfPending is the exit status check-update uses for "there is
// something waiting". Zero means nothing to do; anything else is a
// genuine failure.
const dnfPending = 100

// noCountme turns off the weekly ping that tells a mirror how many
// routers of this age exist. It is a global option, so it goes before the
// command, where both dnf 4 and dnf 5 take it.
const noCountme = "--setopt=*.countme=0"

func (d dnf) Check(ctx context.Context, run Runner) (Pending, error) {
	// --refresh so a weekly check does not report what the metadata
	// happened to say last time.
	all, err := d.checkUpdate(ctx, run, []string{"--refresh"}, nil)
	if err != nil {
		return Pending{}, err
	}
	// The second pass reads the metadata the first one just downloaded.
	sec, err := d.checkUpdate(ctx, run, []string{"--cacheonly"}, []string{"--security"})
	if err != nil {
		return Pending{}, err
	}
	secure := map[string]bool{}
	for _, p := range sec {
		secure[p.Name] = true
	}
	for i := range all {
		all[i].Security = secure[all[i].Name]
	}
	d.fillInstalled(ctx, run, all)
	sortPackages(all)
	return Pending{Packages: all, Security: countSecurity(all)}, nil
}

// checkUpdate runs one pass of check-update. The global options go
// before the command and the command's own after it, which is the one
// arrangement both dnf 4 and dnf 5 accept.
func (d dnf) checkUpdate(ctx context.Context, run Runner, global, extra []string) ([]Package, error) {
	argv := append([]string{"-q", noCountme}, global...)
	argv = append(argv, "check-update")
	argv = append(argv, extra...)
	out, err := runOK(ctx, run, []int{dnfPending}, d.Name(), argv...)
	switch code := exitCode(err); code {
	case 0, dnfPending:
		return parseDNFCheck(out), nil
	default:
		return nil, fmt.Errorf("dnf check-update: %w: %s", err, tail(out))
	}
}

// parseDNFCheck reads the three-column listing. A long package name is
// printed on a line of its own with the version indented under it, so a
// lone name is remembered until the rest of its row arrives.
func parseDNFCheck(out []byte) []Package {
	var pkgs []Package
	pending, pendingArch := "", ""
	for _, line := range lines(out) {
		fields := strings.Fields(line)
		switch {
		case len(fields) == 0:
			continue
		// Everything from here down is about packages being replaced,
		// not upgraded, and repeats what is already listed above.
		case strings.EqualFold(fields[0], "Obsoleting"):
			return pkgs
		case strings.HasPrefix(line, " ") && pending != "" && len(fields) == 2:
			pkgs = append(pkgs, Package{Name: pending, Arch: pendingArch, To: fields[0], Repo: fields[1]})
			pending, pendingArch = "", ""
		case len(fields) == 1:
			pending, pendingArch = splitArch(fields[0])
			if pendingArch == "" {
				pending = ""
			}
		// A row is exactly three columns and starts with name.arch.
		// Anything else is dnf talking about its metadata or a skipped
		// repository, not about a package.
		case len(fields) == 3:
			pending, pendingArch = "", ""
			if name, arch := splitArch(fields[0]); arch != "" {
				pkgs = append(pkgs, Package{Name: name, Arch: arch, To: fields[1], Repo: fields[2]})
			}
		}
	}
	return pkgs
}

// rpmArches are the suffixes check-update puts on a package name. They
// are stripped so "kernel" on the exclude list matches the row that
// dnf calls "kernel.x86_64".
var rpmArches = map[string]bool{
	"x86_64": true, "aarch64": true, "noarch": true, "i686": true,
	"armv7hl": true, "s390x": true, "ppc64le": true, "src": true,
	"riscv64": true, "ppc64": true, "loongarch64": true, "i386": true, "i586": true,
}

func splitArch(name string) (string, string) {
	if i := strings.LastIndex(name, "."); i > 0 && rpmArches[name[i+1:]] {
		return name[:i], name[i+1:]
	}
	return name, ""
}

// maxQueryNames bounds the argument list of the version lookup. A router
// with more pending packages than this is mid-distro-upgrade, and the
// installed column is the least of its worries.
const maxQueryNames = 200

// fillInstalled asks rpm what is installed now, because check-update
// only reports what is coming and "6.12.0-55" alone does not tell you
// whether it matters.
func (d dnf) fillInstalled(ctx context.Context, run Runner, pkgs []Package) {
	if len(pkgs) == 0 || len(pkgs) > maxQueryNames {
		return
	}
	argv := append([]string{"-q", "--qf", "%{NAME} %{EVR}\\n"}, names(pkgs)...)
	out, err := run.Run(ctx, "rpm", argv...)
	if err != nil && len(out) == 0 {
		return
	}
	installed := map[string]string{}
	for _, line := range lines(out) {
		fields := strings.Fields(line)
		if len(fields) != 2 || strings.Contains(line, "not installed") {
			continue
		}
		installed[fields[0]] = fields[1]
	}
	for i := range pkgs {
		pkgs[i].From = installed[pkgs[i].Name]
	}
}

func (d dnf) UpgradeArgv(security bool, exclude []string, _ Pending) []string {
	argv := []string{d.Name(), noCountme, "-y", "upgrade"}
	if security {
		argv = append(argv, "--security")
	}
	for _, e := range exclude {
		argv = append(argv, "--exclude="+e)
	}
	return argv
}

func (d dnf) RebootRequired(ctx context.Context, run Runner) (bool, string) {
	// With every repository disabled dnf answers from the rpm database
	// alone, and dnf 5 judges by its list of core packages rather than by
	// advisories. Otherwise dnf 5 first loads each repository's file lists,
	// which check-update never downloads: a cache-only run fails on every
	// router, and one allowed to fetch them fails at boot on DNS.
	//
	// "Reboot is required" exits 1, and so does a missing plugin, so the
	// status says nothing and only the text counts. A 1 is no failure for
	// systemd to log while a reboot waits.
	out, err := runOK(ctx, run, []int{1}, d.Name(), noCountme, "--disablerepo=*", "needs-restarting", "-r")
	switch {
	case strings.Contains(string(out), "Reboot is required"):
		return true, "core libraries or services were updated since the last boot"
	case strings.Contains(string(out), "Reboot should not be necessary"):
		return false, ""
	}
	slog.Warn("dnf needs-restarting gave no answer, so only a newer kernel counts as a reason to reboot", "err", err, "output", tail(out))
	return kernelRebootHint(ctx, run)
}

// tail keeps the end of a failed command's output, which is where the
// reason is.
func tail(out []byte) string {
	s := strings.TrimSpace(string(out))
	if len(s) > 400 {
		s = "…" + s[len(s)-400:]
	}
	return s
}
