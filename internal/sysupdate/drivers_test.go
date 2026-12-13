package sysupdate

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fakeExit is a command that ran and failed, the way exec reports it.
type fakeExit int

func (f fakeExit) Error() string { return fmt.Sprintf("exit status %d", int(f)) }
func (f fakeExit) ExitCode() int { return int(f) }

// fakeRunner answers the commands a driver runs from a table keyed by the
// whole command line, so a test reads as the transcript of a session.
type fakeRunner struct {
	// mu guards the lot: a reattached update reads these from its own
	// goroutine while the test changes what the router is saying.
	mu    sync.Mutex
	out   map[string]string
	code  map[string]int
	calls []string
	// clears has a stop that works take a transient unit away, as systemd
	// does.
	clears bool
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	// A command whose context is done is not run, as exec does it.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	line := strings.TrimSpace(name + " " + strings.Join(args, " "))
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, line)
	// A command that stepped outside the sandbox is answered by what it
	// runs, so the tables below read as the commands they are about. The
	// transcript keeps the whole line, for the tests that care how it
	// got there.
	key := unwrapped(line)
	out := []byte(f.out[key])
	if code := f.code[key]; code != 0 && !successFor(line, code) {
		return out, fakeExit(code)
	}
	if unit, ok := strings.CutPrefix(key, "systemctl stop "); ok && f.clears {
		if f.out == nil {
			f.out = map[string]string{}
		}
		f.out[showOf(unit)] = unitAbsent
	}
	return out, nil
}

// successFor reports whether a systemd-run line lists code in
// SuccessExitStatus, which systemd-run then returns as 0.
func successFor(line string, code int) bool {
	_, rest, ok := strings.Cut(line, "--property=SuccessExitStatus=")
	if !ok || !strings.HasPrefix(line, "systemd-run ") {
		return false
	}
	for _, f := range strings.Fields(rest) {
		if strings.HasPrefix(f, "--") {
			break
		}
		if f == strconv.Itoa(code) {
			return true
		}
	}
	return false
}

// unwrapped strips a `systemd-run … -- ` prefix.
func unwrapped(line string) string {
	if !strings.HasPrefix(line, "systemd-run ") {
		return line
	}
	_, cmd, ok := strings.Cut(line, " -- ")
	if !ok {
		return line
	}
	return cmd
}

// say makes the router answer a command with this output from now on.
func (f *fakeRunner) say(line, out string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.out == nil {
		f.out = map[string]string{}
	}
	f.out[line] = out
}

func (f *fakeRunner) ran(line string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.calls, line)
}

func (f *fakeRunner) ranWithout(want, guard string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.Contains(c, want) && !strings.Contains(c, guard) {
			return c
		}
	}
	return ""
}

// ranMatching reports whether one command line contains all of these.
func (f *fakeRunner) ranMatching(parts ...string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		all := true
		for _, p := range parts {
			all = all && strings.Contains(c, p)
		}
		if all {
			return true
		}
	}
	return false
}

func (f *fakeRunner) transcript() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.calls, "\n")
}

func (f *fakeRunner) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func byName(pkgs []Package) map[string]Package {
	out := map[string]Package{}
	for _, p := range pkgs {
		out[p.Name] = p
	}
	return out
}

func TestDNFCheck(t *testing.T) {
	t.Parallel()
	d := dnf{}
	run := &fakeRunner{
		out: map[string]string{
			"dnf -q --setopt=*.countme=0 --refresh check-update":              fixture(t, "dnf-check-update.txt"),
			"dnf -q --setopt=*.countme=0 --cacheonly check-update --security": fixture(t, "dnf-check-update-security.txt"),
			// The version lookup asks for every pending package at once,
			// in the order check-update listed them.
			"rpm -q --qf %{NAME} %{EVR}\\n NetworkManager-libnm bash kernel kernel-core openssl-libs tzdata": fixture(t, "rpm-installed.txt"),
		},
		code: map[string]int{
			"dnf -q --setopt=*.countme=0 --refresh check-update":              dnfPending,
			"dnf -q --setopt=*.countme=0 --cacheonly check-update --security": dnfPending,
		},
	}

	got, err := d.Check(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Packages) != 6 {
		t.Fatalf("parsed %d packages, want 6: %+v", len(got.Packages), got.Packages)
	}
	if got.Security != 3 {
		t.Errorf("security = %d, want 3", got.Security)
	}
	// Security fixes sort first, so the rows that matter are visible
	// without scrolling.
	for _, p := range got.Packages[:3] {
		if !p.Security {
			t.Errorf("%s is not marked security but sorted with them", p.Name)
		}
	}
	idx := byName(got.Packages)
	// A name too long for its column is printed on a line of its own.
	if wrapped := idx["NetworkManager-libnm"]; wrapped.To != "1:1.52.0-3.el10" || wrapped.Repo != "appstream" {
		t.Errorf("wrapped row = %+v", wrapped)
	}
	if k := idx["kernel"]; k.From != "6.12.0-50.el10" || k.To != "6.12.0-55.el10" {
		t.Errorf("kernel = %+v, want the installed version filled in", k)
	}
	// The arch is kept, for the excludes that name it, on a wrapped row too.
	if idx["kernel"].Arch != "x86_64" || idx["tzdata"].Arch != "noarch" || idx["NetworkManager-libnm"].Arch != "x86_64" {
		t.Errorf("arches = %q, %q, %q", idx["kernel"].Arch, idx["tzdata"].Arch, idx["NetworkManager-libnm"].Arch)
	}
	if _, ok := idx["grub2-tools"]; ok {
		t.Error("obsoleted packages were parsed as upgrades")
	}
	if _, ok := idx["Last"]; ok {
		t.Error("the metadata expiration line was parsed as a package")
	}
	// tzdata is not installed, so rpm says so rather than a version.
	if tz := idx["tzdata"]; tz.From != "" {
		t.Errorf("tzdata from = %q, want empty", tz.From)
	}
}

// The fixture is made up: dnf's warnings arrive on a run that exits 0 or 100
// when a repository is skipped, and some of them are three words long or
// a lone word with a dot in it.
func TestParseDNFCheckIgnoresWarnings(t *testing.T) {
	t.Parallel()
	got := parseDNFCheck([]byte(fixture(t, "dnf-check-update-warnings.txt")))
	var names []string
	for _, p := range got {
		names = append(names, p.Name)
	}
	if want := []string{"bash", "tzdata", "NetworkManager-libnm"}; !slices.Equal(names, want) {
		t.Fatalf("parsed %v, want %v", names, want)
	}
	if wrapped := got[2]; wrapped.Arch != "x86_64" || wrapped.To != "1:1.52.0-3.el10" || wrapped.Repo != "appstream" {
		t.Errorf("wrapped row = %+v", wrapped)
	}
}

// A lone name waits for the indented rest of its row, and only for it: any
// other line between the two means the rest belongs to something else.
func TestParseDNFCheckForgetsALoneNameAtAnyOtherLine(t *testing.T) {
	t.Parallel()
	const rest = "                                1:1.52.0-3.el10                 appstream\n"
	for name, between := range map[string]string{
		"nothing":                  "",
		"a four-word warning":      "Waiting for process lock held by another\n",
		"a two-word warning":       "Metadata expired\n",
		"a line that is not a row": "Last metadata expiration check: 0:05:00 ago on Sat Dec 12\n",
	} {
		got := parseDNFCheck([]byte("NetworkManager-libnm.x86_64\n" + between + rest))
		if want := between == ""; (len(got) == 1) != want || len(got) > 1 {
			t.Errorf("%s: parsed %+v", name, got)
		}
	}
}

// A long version pushes the repository onto the next line, indented, and a
// long name can push the version and the repository onto a line each. Either
// way the row is completed, and only by the indented rest of it.
func TestParseDNFCheckCompletesARowWrappedAfterItsVersion(t *testing.T) {
	t.Parallel()
	want := Package{Name: "kernel-modules-extra-matched", Arch: "x86_64", To: "6.12.0-55.40.1.el10_0.longer.release", Repo: "baseos"}
	for name, out := range map[string]string{
		"after the version": "kernel-modules-extra-matched.x86_64 6.12.0-55.40.1.el10_0.longer.release\n" +
			"                                                               baseos\n",
		"after the name and the version": "kernel-modules-extra-matched.x86_64\n" +
			"                                6.12.0-55.40.1.el10_0.longer.release\n" +
			"                                                               baseos\n",
	} {
		got := parseDNFCheck([]byte(out + "bash.x86_64                     5.2.26-4.el10                   baseos\n"))
		if len(got) != 2 || got[0] != want || got[1].Name != "bash" {
			t.Errorf("%s: parsed %+v", name, got)
		}
	}
	for name, out := range map[string]string{
		"not indented":         "kernel.x86_64 6.12.0-55.el10\nbaseos\n",
		"a warning in between": "kernel.x86_64 6.12.0-55.el10\nMetadata expired\n    baseos\n",
	} {
		if got := parseDNFCheck([]byte(out)); len(got) != 0 {
			t.Errorf("%s: parsed %+v", name, got)
		}
	}
}

func TestDNFUpgradeArgv(t *testing.T) {
	t.Parallel()
	d := dnf{}
	all := d.UpgradeArgv(false, nil, Pending{})
	if strings.Join(all, " ") != "dnf --setopt=*.countme=0 -y upgrade" {
		t.Errorf("all = %v", all)
	}
	sec := d.UpgradeArgv(true, []string{"kernel", "kernel-core"}, Pending{})
	if want := "dnf --setopt=*.countme=0 -y upgrade --security --exclude=kernel --exclude=kernel-core"; strings.Join(sec, " ") != want {
		t.Errorf("security = %v", sec)
	}
	// A glob is dnf's own spelling, so it is handed over untouched rather
	// than expanded here — where it would only match what is waiting.
	glob := d.UpgradeArgv(false, []string{"kernel*"}, Pending{})
	if want := "dnf --setopt=*.countme=0 -y upgrade --exclude=kernel*"; strings.Join(glob, " ") != want {
		t.Errorf("glob = %v", glob)
	}
}

// The never-upgrade list may hold globs. dnf and pacman match them
// themselves; for the managers that are told which packages to install,
// the matching happens here.
func TestExcludeMatchesGlobs(t *testing.T) {
	t.Parallel()
	pending := Pending{Packages: []Package{
		{Name: "kernel"}, {Name: "kernel-core"}, {Name: "kernel-modules"},
		{Name: "bash"}, {Name: "openssl-libs"}, {Name: "gcc-c++"},
	}}
	kept := names(keepWanted(pending.Packages, false, []string{"kernel*"}))
	if strings.Join(kept, " ") != "bash openssl-libs gcc-c++" {
		t.Errorf("kept %v, want every kernel package held back", kept)
	}
	// apt names what it installs, so the glob decides there too.
	line := strings.Join(apt{}.UpgradeArgv(false, []string{"kernel*"}, pending), " ")
	if strings.Contains(line, "kernel") {
		t.Errorf("apt upgraded a kernel package anyway: %q", line)
	}
}

// The cases are in testdata so the web UI's copy of excluded, which marks
// a waiting package never upgraded, is held to the same answers. A plain
// name matches only itself, and a pattern that will not compile is
// compared as the literal it is.
func TestExcludedMatchesNamesAndGlobs(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("testdata/excluded.json")
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Cases []struct {
			Name     string   `json:"name"`
			Exclude  []string `json:"exclude"`
			Excluded bool     `json:"excluded"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	for _, tc := range table.Cases {
		if got := excluded(tc.Name, tc.Exclude); got != tc.Excluded {
			t.Errorf("excluded(%q, %q) = %v, want %v", tc.Name, tc.Exclude, got, tc.Excluded)
		}
	}
}

func TestDNFRebootRequired(t *testing.T) {
	t.Parallel()
	d := dnf{}
	run := &fakeRunner{
		out:  map[string]string{"dnf --setopt=*.countme=0 --disablerepo=* needs-restarting -r": "Core libraries or services have been updated since boot-up:\n  * systemd\n\nReboot is required to fully utilize these updates."},
		code: map[string]int{"dnf --setopt=*.countme=0 --disablerepo=* needs-restarting -r": 1},
	}
	if need, why := d.RebootRequired(t.Context(), run); !need || why == "" {
		t.Errorf("RebootRequired = %v, %q", need, why)
	}

	clean := &fakeRunner{out: map[string]string{"dnf --setopt=*.countme=0 --disablerepo=* needs-restarting -r": "No core libraries or services have been updated since boot-up.\nReboot should not be necessary."}}
	if need, _ := d.RebootRequired(t.Context(), clean); need {
		t.Error("reported a reboot when dnf said none was needed")
	}
	if clean.ran("uname -r") {
		t.Errorf("dnf's own no was second-guessed:\n%s", clean.transcript())
	}

	// A router without the plugin exits 1 as well, so the text is what
	// keeps it from claiming every router needs rebooting.
	missing := &fakeRunner{
		out:  map[string]string{"dnf --setopt=*.countme=0 --disablerepo=* needs-restarting -r": "No such command: needs-restarting. Please use /usr/bin/dnf --help"},
		code: map[string]int{"dnf --setopt=*.countme=0 --disablerepo=* needs-restarting -r": 1},
	}
	if need, _ := d.RebootRequired(t.Context(), missing); need {
		t.Error("a missing plugin was read as a reboot request")
	}
	if !missing.ran("uname -r") {
		t.Errorf("a failed check did not fall back to the kernel comparison:\n%s", missing.transcript())
	}
}

func TestAptCheckAndUpgrade(t *testing.T) {
	t.Parallel()
	a := apt{}
	run := &fakeRunner{out: map[string]string{
		"apt-get -q -s upgrade --with-new-pkgs": fixture(t, "apt-simulate.txt"),
	}}
	got, err := a.Check(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}
	if !run.ran("apt-get -q update") {
		t.Error("the index was not refreshed, so the answer could be stale")
	}
	if len(got.Packages) != 4 {
		t.Fatalf("parsed %d packages: %+v", len(got.Packages), got.Packages)
	}
	if got.Security != 2 {
		t.Errorf("security = %d, want 2", got.Security)
	}
	idx := byName(got.Packages)
	if p := idx["libssl3"]; !p.Security || p.From != "3.0.11-1~deb12u2" || p.To != "3.0.14-1~deb12u2" {
		t.Errorf("libssl3 = %+v", p)
	}
	if p := idx["libssl3"]; p.Repo != "Debian-Security:12/stable-security" {
		t.Errorf("libssl3 repo = %q", p.Repo)
	}
	// A package with no installed version still parses, and its several
	// origins do not swallow the architecture into the version.
	if p := idx["linux-image-amd64"]; p.From != "" || p.To != "6.1.99-1" || !p.Security {
		t.Errorf("linux-image-amd64 = %+v", p)
	}
	if p := idx["base-files"]; p.Security {
		t.Error("a stable origin was read as security")
	}

	// Nothing to exclude and everything wanted: the plain upgrade.
	if line := strings.Join(a.UpgradeArgv(false, nil, got), " "); !strings.HasSuffix(line, "upgrade --with-new-pkgs") {
		t.Errorf("all = %q", line)
	}
	// apt has no security switch, so the fixes are named.
	line := strings.Join(a.UpgradeArgv(true, nil, got), " ")
	if !strings.Contains(line, "install --only-upgrade libssl3 linux-image-amd64") {
		t.Errorf("security = %q", line)
	}
	if strings.Contains(line, "base-files") {
		t.Error("a non-security package was named in a security upgrade")
	}
	// An exclude list narrows the same command.
	line = strings.Join(a.UpgradeArgv(false, []string{"linux-image-amd64"}, got), " ")
	if strings.Contains(line, "linux-image-amd64") {
		t.Errorf("excluded package upgraded anyway: %q", line)
	}
	// Excluding everything leaves nothing to run.
	if argv := a.UpgradeArgv(true, []string{"libssl3", "linux-image-amd64"}, got); argv != nil {
		t.Errorf("argv = %v, want nothing to do", argv)
	}
}

func TestPacmanRefusesSecurity(t *testing.T) {
	t.Parallel()
	for _, d := range []Driver{pacman{}} {
		if d.SecurityCapable() {
			t.Errorf("%s claims a security channel it does not have", d.Name())
		}
		if argv := d.UpgradeArgv(true, nil, Pending{}); argv != nil {
			t.Errorf("%s security argv = %v, want nothing at all", d.Name(), argv)
		}
		if msg := SecurityUnavailable(d); !strings.Contains(msg, "All or Manual") {
			t.Errorf("%s explanation = %q", d.Name(), msg)
		}
	}
}

// runDirect runs the driver's name rather than argv[0].
func TestUpgradeArgvStartsWithName(t *testing.T) {
	t.Parallel()
	pending := Pending{Packages: []Package{{Name: "bash"}}}
	for _, d := range Drivers() {
		if argv := d.UpgradeArgv(false, []string{"kernel*"}, pending); len(argv) == 0 || argv[0] != d.Name() {
			t.Errorf("%s argv = %v, want it to start with %q", d.Name(), argv, d.Name())
		}
	}
}

// Not parallel: it swaps lookPath, which every parallel test that detects
// a manager or locates a command reads.
func TestPacmanCheck(t *testing.T) {
	p := pacman{}
	// checkupdates is the tool an Arch router is expected to have, and the
	// one that never touches the real database.
	restore := lookPath
	lookPath = func(name string) (string, error) {
		if name == "checkupdates" {
			return "/usr/bin/checkupdates", nil
		}
		return "", os.ErrNotExist
	}
	defer func() { lookPath = restore }()

	run := &fakeRunner{out: map[string]string{"checkupdates": fixture(t, "pacman-checkupdates.txt")}}
	got, err := p.Check(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Packages) != 2 || got.Security != 0 {
		t.Fatalf("got %+v", got)
	}
	if k := byName(got.Packages)["linux"]; k.From != "6.12.3.arch1-1" || k.To != "6.12.8.arch1-1" {
		t.Errorf("linux = %+v", k)
	}
	if line := strings.Join(p.UpgradeArgv(false, []string{"linux"}, got), " "); line != "pacman -Syu --noconfirm --ignore linux" {
		t.Errorf("argv = %q", line)
	}
	// --ignore glob-matches the way IgnorePkg does, so a pattern goes
	// over as written.
	if line := strings.Join(p.UpgradeArgv(false, []string{"linux*"}, got), " "); line != "pacman -Syu --noconfirm --ignore linux*" {
		t.Errorf("glob argv = %q", line)
	}
	// Nothing waiting exits 2, which is not a failure, and not one for
	// systemd to log either.
	empty := &fakeRunner{code: map[string]int{"checkupdates": 2}}
	if _, err := p.Check(t.Context(), empty); err != nil {
		t.Errorf("an up-to-date router reported an error: %v", err)
	}
	if _, err := p.Check(t.Context(), hostRunner{inner: empty, seq: &cmdSeq}); err != nil {
		t.Errorf("an up-to-date router reported an error on the host: %v", err)
	}
	if !empty.ranMatching("--property=SuccessExitStatus=2 ", "-- checkupdates") {
		t.Errorf("checkupdates' 2 is not a success for systemd:\n%s", empty.transcript())
	}
}

// Not parallel: it swaps lookPath, which every parallel test that detects
// a manager or locates a command reads.
func TestPacmanCheckWithoutCheckupdates(t *testing.T) {
	restore := lookPath
	lookPath = func(string) (string, error) { return "", os.ErrNotExist }
	defer func() { lookPath = restore }()

	scratch := t.TempDir()
	p := pacman{}.useScratch(scratch)
	run := &fakeRunner{code: map[string]int{}}
	// -Qu exits 1 when nothing is out of date: an answer, not a failure
	// for systemd to log.
	run.code["pacman -Qu --dbpath "+scratch] = 1
	if _, err := p.Check(t.Context(), hostRunner{inner: run, seq: &cmdSeq}); err != nil {
		t.Fatal(err)
	}
	if !run.ranMatching("--property=SuccessExitStatus=1 ", "-- pacman -Qu") {
		t.Errorf("-Qu's 1 is not a success for systemd:\n%s", run.transcript())
	}
	// The metadata still has to be fetched, or the answer is whatever the
	// database happened to say last time.
	if !run.ranMatching("pacman -Sy", "--dbpath "+scratch) {
		t.Error("the metadata was not synced, so the answer could be stale")
	}
	// A sync that names no database is a sync of the real one, which
	// leaves the router one step from a partial upgrade: how an Arch
	// install breaks.
	if line := run.ranWithout("-Sy", "--dbpath"); line != "" {
		t.Errorf("the real package database was synced: %q", line)
	}
	if !run.ranMatching("pacman -Qu", "--dbpath "+scratch) {
		t.Error("the throwaway database was not the one queried")
	}
}

func TestKernelRebootHint(t *testing.T) {
	dir := t.TempDir()
	for _, v := range []string{"6.12.0-50.el10.x86_64", "6.12.0-55.el10.x86_64"} {
		if err := os.Mkdir(filepath.Join(dir, v), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	restore := moduleDir
	moduleDir = dir
	defer func() { moduleDir = restore }()

	run := &fakeRunner{out: map[string]string{"uname -r": "6.12.0-50.el10.x86_64\n"}}
	need, why := kernelRebootHint(t.Context(), run)
	if !need || !strings.Contains(why, "6.12.0-55") {
		t.Errorf("hint = %v, %q", need, why)
	}

	booted := &fakeRunner{out: map[string]string{"uname -r": "6.12.0-55.el10.x86_64\n"}}
	if need, _ := kernelRebootHint(t.Context(), booted); need {
		t.Error("asked for a reboot into the kernel already running")
	}
}

func TestSplitArch(t *testing.T) {
	t.Parallel()
	for in, want := range map[string][2]string{
		"kernel.x86_64":        {"kernel", "x86_64"},
		"tzdata.noarch":        {"tzdata", "noarch"},
		"python3.12.aarch64":   {"python3.12", "aarch64"},
		"python3.12":           {"python3.12", ""},
		"NetworkManager-libnm": {"NetworkManager-libnm", ""},
	} {
		if name, arch := splitArch(in); name != want[0] || arch != want[1] {
			t.Errorf("splitArch(%q) = %q, %q, want %q, %q", in, name, arch, want[0], want[1])
		}
	}
}

func TestDetect(t *testing.T) {
	t.Parallel()
	if _, err := Detect("nix-env"); err == nil {
		t.Error("accepted a package manager Ostiole cannot drive")
	}
	d, err := Detect("pacman")
	if err != nil || d.Name() != "pacman" {
		t.Errorf("Detect(pacman) = %v, %v", d, err)
	}
}
