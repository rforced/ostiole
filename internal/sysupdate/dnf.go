package sysupdate

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
)

// dnf drives Fedora, RHEL and everything rebuilt from it. It is the one
// manager where the security channel is a flag rather than a trick:
// `dnf upgrade --security` is exactly what it says.
type dnf struct {
	// probeTimeout overrides dnfProbeTimeout in tests.
	probeTimeout time.Duration
}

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

// Each repository probe has a bound of its own, so a host that drops packets
// cannot use up the check's time.
const (
	dnfProbeOpt     = "--setopt=timeout=10"
	dnfProbeTimeout = 20 * time.Second
)

func (d dnf) probeLimit() time.Duration {
	if d.probeTimeout > 0 {
		return d.probeTimeout
	}
	return dnfProbeTimeout
}

func (d dnf) Check(ctx context.Context, run Runner) (Pending, error) {
	return d.checkOwn(ctx, run, nil)
}

func (d dnf) checkOwn(ctx context.Context, run Runner, ids []string) (Pending, error) {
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
	unread, err := d.unreadable(ctx, run, ids)
	if err != nil {
		return Pending{}, err
	}
	all, sec = d.markOwn(all, ids), d.markOwn(sec, ids)
	secure := map[string]bool{}
	for _, p := range sec {
		secure[p.Name] = true
	}
	for i := range all {
		all[i].Security = secure[all[i].Name]
	}
	d.fillInstalled(ctx, run, all)
	sortPackages(all)
	return Pending{Packages: all, Security: countSecurity(all), OwnRepo: countOwn(all), Note: unreadableNote(unread)}, nil
}

func (dnf) ownIDs(ids []string) []string { return ids }

// markOwn flags the rows that come from a repository Ostiole added. With
// Tailscale's repository registered, a `tailscale` row from any other
// repository is dropped: when Tailscale's repository could not be loaded,
// that is the distribution's build, which Ostiole will not install.
func (dnf) markOwn(pkgs []Package, ids []string) []Package {
	if len(ids) == 0 {
		return pkgs
	}
	ours := slices.Contains(ids, tailscaleRepo)
	out := make([]Package, 0, len(pkgs))
	for _, p := range pkgs {
		if ours && p.Name == "tailscale" && p.Repo != tailscaleRepo {
			continue
		}
		p.OwnRepo = slices.Contains(ids, p.Repo)
		out = append(out, p)
	}
	return out
}

// unreadable names the registered repositories whose metadata cannot be
// fetched and verified now. Their files skip them when that fails, and a
// quiet check-update says nothing about it, so each is asked on its own with
// the skip turned off. Neither runner gives dnf a terminal, so a key it would
// ask to import fails at once: one a check cannot import is a repository it
// cannot read.
//
// Only a repository that is enabled is asked: --repo turns on one the owner
// turned off, and one whose file is gone always fails.
func (d dnf) unreadable(ctx context.Context, run Runner, ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	enabled, err := d.enabled(ctx, run)
	switch {
	case ctx.Err() != nil:
		return nil, fmt.Errorf("dnf repolist: %w", ctx.Err())
	case err != nil:
		slog.Warn("dnf could not list its enabled repositories, so the ones Ostiole added are not asked whether they can be read", "err", err)
		return nil, nil
	}
	var bad []string
	for _, id := range ids {
		if !enabled[id] {
			continue
		}
		pctx, cancel := context.WithTimeout(ctx, d.probeLimit())
		_, err := run.Run(pctx, d.Name(), "-q", noCountme, dnfProbeOpt, "--repo="+id, "--setopt="+id+".skip_if_unavailable=0", "--refresh", "makecache")
		cancel()
		switch {
		case ctx.Err() != nil:
			return nil, fmt.Errorf("dnf makecache --repo=%s: %w", id, ctx.Err())
		case err != nil:
			bad = append(bad, id)
		}
	}
	return bad, nil
}

// enabled is the set of repository ids dnf has turned on. repolist reads the
// repository files only, never their metadata. The header's first word is
// "repo", which names no repository Ostiole adds.
func (d dnf) enabled(ctx context.Context, run Runner) (map[string]bool, error) {
	out, err := run.Run(ctx, d.Name(), "-q", noCountme, "repolist", "--enabled")
	if err != nil {
		return nil, err
	}
	ids := map[string]bool{}
	for line := range strings.Lines(string(out)) {
		if f := strings.Fields(line); len(f) > 0 {
			ids[f[0]] = true
		}
	}
	return ids, nil
}

func (dnf) ownExcludes(ids []string) []string {
	if slices.Contains(ids, tailscaleRepo) {
		return []string{"tailscale"}
	}
	return nil
}

func (dnf) mainHasWork(security bool, pending Pending) bool {
	return !security || pending.Security > 0
}

// OwnRepoArgvs installs what waits in the repositories Ostiole added, each
// in a command of its own so that one repository lagging or failing cannot
// hold another back. Tailscale's repository is made mandatory for its
// command: a repository that cannot be read is an error, and Tailscale
// stays as it is. ELRepo has its own only in security mode, since the main
// command of "all" mode covers it.
func (d dnf) OwnRepoArgvs(security bool, exclude []string, pending Pending) [][]string {
	var tailscale, elrepo []string
	for _, p := range pending.Packages {
		if !p.OwnRepo || p.held(exclude) {
			continue
		}
		spec := p.Name
		if p.Arch != "" {
			spec += "." + p.Arch
		}
		switch {
		case p.Repo == tailscaleRepo:
			tailscale = append(tailscale, spec)
		case p.Repo == elrepoRepo && security:
			elrepo = append(elrepo, spec)
		}
	}
	var argvs [][]string
	if len(tailscale) > 0 {
		argv := []string{d.Name(), noCountme, "--setopt=" + tailscaleRepo + ".skip_if_unavailable=0", "-y", "upgrade"}
		argvs = append(argvs, append(append(argv, tailscale...), excludeFlags(exclude)...))
	}
	if len(elrepo) > 0 {
		argv := []string{d.Name(), noCountme, "-y", "upgrade"}
		argvs = append(argvs, append(append(argv, elrepo...), excludeFlags(exclude)...))
	}
	return argvs
}

// excludeFlags is the never-upgrade list as dnf's own option. A held package
// is not named by a command of ours, but dnf can still pull it in as a
// dependency of one that is.
func excludeFlags(exclude []string) []string {
	flags := make([]string, 0, len(exclude))
	for _, e := range exclude {
		flags = append(flags, "--exclude="+e)
	}
	return flags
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

// parseDNFCheck reads the three-column listing. A column too long for its
// width pushes the rest of the row onto the next line, indented: after the
// name, or after the version. A row begun is remembered until the rest of it
// arrives.
func parseDNFCheck(out []byte) []Package {
	var pkgs []Package
	var row Package
	for _, line := range lines(out) {
		fields := strings.Fields(line)
		rest := strings.HasPrefix(line, " ") && row.Name != ""
		switch {
		case len(fields) == 0:
			continue
		// Everything from here down is about packages being replaced,
		// not upgraded, and repeats what is already listed above.
		case strings.EqualFold(fields[0], "Obsoleting"):
			return pkgs
		case rest && row.To == "" && len(fields) == 2:
			row.To, row.Repo = fields[0], fields[1]
		case rest && row.To == "" && len(fields) == 1:
			row.To = fields[0]
		case rest && len(fields) == 1:
			row.Repo = fields[0]
		// A row is at most three columns and starts with name.arch.
		// Anything else is dnf talking about its metadata or a skipped
		// repository, not about a package.
		case len(fields) <= 3:
			row = Package{}
			if name, arch := splitArch(fields[0]); arch != "" {
				row = Package{Name: name, Arch: arch}
				if len(fields) > 1 {
					row.To = fields[1]
				}
				if len(fields) > 2 {
					row.Repo = fields[2]
				}
			}
		default:
			row = Package{}
		}
		if row.Repo != "" {
			pkgs = append(pkgs, row)
			row = Package{}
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
	return append(argv, excludeFlags(exclude)...)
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
