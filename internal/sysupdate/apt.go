package sysupdate

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// apt drives Debian and Ubuntu. There is no `--security` switch here:
// the security archive is a separate origin, and apt tells you which
// origin an upgrade comes from when you ask it to simulate one. That is
// the same fact `unattended-upgrades` keys off, without needing it
// installed.
type apt struct{}

func (apt) Name() string          { return "apt-get" }
func (apt) SecurityCapable() bool { return true }

// rebootRequiredFile is Debian's flag that something wants a restart.
var rebootRequiredFile = "/run/reboot-required"

// aptConfirm keeps a package that ships a changed config file from
// stopping an unattended upgrade with a prompt: keep what is on the router.
var aptConfirm = []string{
	"-o", "Dpkg::Options::=--force-confold",
	"-o", "Dpkg::Options::=--force-confdef",
}

func (a apt) Check(ctx context.Context, run Runner) (Pending, error) {
	return a.checkOwn(ctx, run, nil)
}

func (a apt) checkOwn(ctx context.Context, run Runner, ids []string) (Pending, error) {
	// A stale index reports nothing waiting, which is the one wrong
	// answer this page must never give. A refresh that fails is still
	// worth simulating against what we have.
	refreshed, _ := run.Run(ctx, a.Name(), "-q", "update")
	out, err := run.Run(ctx, a.Name(), "-q", "-s", "upgrade", "--with-new-pkgs")
	if err != nil {
		return Pending{}, fmt.Errorf("apt-get -s upgrade: %w: %s", err, tail(out))
	}
	pkgs := parseAptSimulate(out)
	pending := Pending{}
	if slices.Contains(ids, tailscaleRepo) {
		markTailscale(ctx, run, pkgs)
		if failedFetch(refreshed, tailscaleHost) {
			pending.Note = unreadableNote([]string{tailscaleRepo})
		}
	}
	sortPackages(pkgs)
	pending.Packages, pending.Security, pending.OwnRepo = pkgs, countSecurity(pkgs), countOwn(pkgs)
	return pending, nil
}

// tailscaleHost is where Tailscale's repository lives. Ostiole's source file
// reads https://pkgs.tailscale.com/stable/<distribution>.
const tailscaleHost = "pkgs.tailscale.com"

// Where apt reads its sources, swapped by tests.
var (
	aptSourcesList = "/etc/apt/sources.list"
	aptSourcesDir  = "/etc/apt/sources.list.d"
)

// ostioleAptSource is the file Ostiole's install script writes for
// Tailscale's repository.
const ostioleAptSource = "ostiole-tailscale.sources"

// markTailscale flags the packages whose candidate version comes from
// Tailscale's repository and from nowhere else. The origin in a simulated
// upgrade names the Release file's label, which any repository can claim, so
// the source is read from apt-cache policy, which prints the URI the version
// is served from. When the command fails nothing is marked: a hand-added
// repository must never be taken for Ostiole's.
func markTailscale(ctx context.Context, run Runner, pkgs []Package) {
	if len(pkgs) == 0 {
		return
	}
	out, err := run.Run(ctx, "apt-cache", append([]string{"policy"}, names(pkgs)...)...)
	if err != nil {
		return
	}
	table := parseAptPolicy(out)
	for i, p := range pkgs {
		uris := table[p.Name][p.To]
		pkgs[i].OwnRepo = len(uris) > 0 && !slices.ContainsFunc(uris, func(uri string) bool {
			return !strings.HasPrefix(strings.ToLower(uri), "https://"+tailscaleHost+"/")
		})
	}
}

// parseAptPolicy reads `apt-cache policy`: for each package, the URIs each
// version is served from, keyed by the version.
//
//	tailscale:
//	  Installed: 1.106.3
//	  Candidate: 1.106.5
//	  Version table:
//	     1.106.5 500
//	        500 https://pkgs.tailscale.com/stable/debian trixie/main amd64 Packages
//	 *** 1.106.3 500
//	        500 https://pkgs.tailscale.com/stable/debian trixie/main amd64 Packages
//	        100 /var/lib/dpkg/status
//
// A version line and its source lines differ in how far they are indented,
// and the installed version's line has "***" in that space.
func parseAptPolicy(out []byte) map[string]map[string][]string {
	table := map[string]map[string][]string{}
	var name, version string
	versionCol, inTable := -1, false
	for _, line := range lines(out) {
		if line[0] != ' ' {
			name, version, versionCol, inTable = "", "", -1, false
			if head, ok := strings.CutSuffix(line, ":"); ok && !strings.ContainsAny(head, " \t") {
				name = head
			}
			continue
		}
		rest := strings.TrimLeft(line, " ")
		if !inTable {
			inTable = rest == "Version table:"
			continue
		}
		if r, ok := strings.CutPrefix(rest, "***"); ok {
			rest = strings.TrimLeft(r, " ")
		}
		fields, col := strings.Fields(rest), len(line)-len(rest)
		switch {
		case name == "" || len(fields) == 0:
		case versionCol < 0 || col == versionCol:
			versionCol, version = col, fields[0]
			if table[name] == nil {
				table[name] = map[string][]string{}
			}
		case col > versionCol && len(fields) >= 2:
			table[name][version] = append(table[name][version], fields[1])
		}
	}
	return table
}

// failedFetch reports whether apt-get update said it could not fetch or
// verify something from host: a line that apt opens with Err:, W: or E:.
func failedFetch(out []byte, host string) bool {
	for _, line := range lines(out) {
		line = strings.TrimSpace(line)
		if (strings.HasPrefix(line, "Err:") || strings.HasPrefix(line, "W:") || strings.HasPrefix(line, "E:")) &&
			strings.Contains(strings.ToLower(line), host) {
			return true
		}
	}
	return false
}

// otherTailscaleSource reports whether any apt source apart from Ostiole's
// own names Tailscale's host. Its updates are those of a repository somebody
// added by hand, and not Ostiole's to install. It reads what apt reads and
// what install.sh's tailscale_other_source reads, by the same rules: the main
// file and the .list and .sources files beside it, the host in any case, and
// no commented line. A file that cannot be read counts, because it might.
func otherTailscaleSource() bool {
	if namesTailscale(aptSourcesList) {
		return true
	}
	entries, err := os.ReadDir(aptSourcesDir)
	if err != nil {
		return !errors.Is(err, fs.ErrNotExist)
	}
	for _, e := range entries {
		name := e.Name()
		if name == ostioleAptSource || e.IsDir() || (!strings.HasSuffix(name, ".list") && !strings.HasSuffix(name, ".sources")) {
			continue
		}
		if namesTailscale(filepath.Join(aptSourcesDir, name)) {
			return true
		}
	}
	return false
}

// namesTailscale reports whether a source file mentions Tailscale's host on a
// line that is not a comment.
func namesTailscale(path string) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return !errors.Is(err, fs.ErrNotExist)
	}
	for line := range strings.SplitSeq(strings.ToLower(string(raw)), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") && strings.Contains(line, tailscaleHost) {
			return true
		}
	}
	return false
}

// ownIDs counts Tailscale's repository only while Ostiole's own source file is
// there to be read from, and no other source names the same host.
func (apt) ownIDs(ids []string) []string {
	if !slices.Contains(ids, tailscaleRepo) || otherTailscaleSource() {
		return nil
	}
	if st, err := os.Stat(filepath.Join(aptSourcesDir, ostioleAptSource)); err != nil || !st.Mode().IsRegular() {
		return nil
	}
	return []string{tailscaleRepo}
}

func (apt) ownExcludes([]string) []string { return nil }

func (apt) mainHasWork(bool, Pending) bool { return true }

// OwnRepoArgvs is empty: one command names both kinds of update.
func (apt) OwnRepoArgvs(bool, []string, Pending) [][]string { return nil }

// parseAptSimulate reads the Inst lines of a simulated upgrade:
//
//	Inst libssl3 [3.0.11-1~deb12u2] (3.0.13-1~deb12u1 Debian-Security:12/stable-security [amd64])
//
// The origin in the parentheses is what marks a security upgrade.
func parseAptSimulate(out []byte) []Package {
	var pkgs []Package
	for _, line := range lines(out) {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "Inst ")
		if !ok {
			continue
		}
		name, rest, _ := strings.Cut(strings.TrimSpace(rest), " ")
		if name == "" {
			continue
		}
		p := Package{Name: name}
		rest = strings.TrimSpace(rest)
		if after, found := strings.CutPrefix(rest, "["); found {
			if version, remainder, ok := strings.Cut(after, "]"); ok {
				p.From, rest = version, strings.TrimSpace(remainder)
			}
		}
		if open := strings.Index(rest, "("); open >= 0 {
			inner := rest[open+1:]
			if end := strings.Index(inner, ")"); end >= 0 {
				inner = inner[:end]
			}
			// The trailing [arch] is not worth a column.
			if bracket := strings.Index(inner, "["); bracket >= 0 {
				inner = inner[:bracket]
			}
			to, origin, _ := strings.Cut(strings.TrimSpace(inner), " ")
			p.To = to
			p.Repo = strings.TrimSpace(origin)
			p.Security = strings.Contains(strings.ToLower(p.Repo), "security")
		}
		pkgs = append(pkgs, p)
	}
	return pkgs
}

func (a apt) UpgradeArgv(security bool, exclude []string, pending Pending) []string {
	argv := append([]string{a.Name(), "-y"}, aptConfirm...)
	if !security && len(exclude) == 0 {
		return append(argv, "upgrade", "--with-new-pkgs")
	}
	// apt has nothing to exclude with and no security switch, so the
	// list is spelled out. Naming packages also means an upgrade can
	// never remove one.
	wanted := keepWanted(pending.Packages, security, exclude)
	if len(wanted) == 0 {
		return nil
	}
	argv = append(argv, "install", "--only-upgrade")
	return append(argv, names(wanted)...)
}

func (a apt) RebootRequired(ctx context.Context, run Runner) (bool, string) {
	if _, err := os.Stat(rebootRequiredFile); err != nil {
		return kernelRebootHint(ctx, run)
	}
	reason := "a package on this router asked for a reboot"
	if raw, err := os.ReadFile(rebootRequiredFile + ".pkgs"); err == nil {
		if pkgs := lines(raw); len(pkgs) > 0 {
			reason = "updated and waiting on a reboot: " + strings.Join(pkgs, ", ")
		}
	}
	return true, reason
}
