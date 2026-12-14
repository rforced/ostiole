package sysupdate

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestMain points the registry and apt's sources at a directory of their
// own, so no test reads the router it runs on.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "sysupdate-test")
	if err != nil {
		panic(err)
	}
	AddedReposFile = filepath.Join(dir, "added-repos")
	aptSourcesList = filepath.Join(dir, "sources.list")
	aptSourcesDir = filepath.Join(dir, "sources.list.d")
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// registry makes the router's registry say this, until the test ends. A test
// that calls it must not be parallel.
func registry(t *testing.T, body string) {
	t.Helper()
	old := AddedReposFile
	AddedReposFile = filepath.Join(t.TempDir(), "added-repos")
	t.Cleanup(func() { AddedReposFile = old })
	if body != "-" {
		if err := os.WriteFile(AddedReposFile, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// aptSources makes apt's sources hold these files, until the test ends. The
// file named "sources.list" is the main one. A test that calls it must not be
// parallel.
func aptSources(t *testing.T, files map[string]string) {
	t.Helper()
	dir := t.TempDir()
	oldList, oldDir := aptSourcesList, aptSourcesDir
	aptSourcesList, aptSourcesDir = filepath.Join(dir, "sources.list"), filepath.Join(dir, "sources.list.d")
	t.Cleanup(func() { aptSourcesList, aptSourcesDir = oldList, oldDir })
	if err := os.Mkdir(aptSourcesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		path := filepath.Join(aptSourcesDir, name)
		if name == "sources.list" {
			path = aptSourcesList
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// A fixture that is not a capture says so on its first line, a comment no
// parser reads, so nobody takes it for what a package manager prints.
func TestFixturesSayWhereTheyCameFrom(t *testing.T) {
	t.Parallel()
	const madeUp, captured = "# Made up", "# Captured"
	for name, prefix := range map[string]string{
		"apt-simulate-tailscale.txt":        madeUp,
		"apt-policy-tailscale.txt":          madeUp,
		"apt-update-ok.txt":                 madeUp,
		"apt-update-tailscale-down.txt":     captured,
		"apt-update-tailscale-unsigned.txt": captured,
		"dnf-check-update-own.txt":          madeUp,
		"dnf-check-update-own-security.txt": madeUp,
	} {
		if text := fixture(t, name); !strings.HasPrefix(text, prefix) {
			t.Errorf("%s does not open with %q", name, prefix)
		}
	}
}

func TestAddedReposKeepsOnlyWhatIsOnTheCompiledList(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       []string
	}{
		{"missing", "-", nil},
		{"empty", "", nil},
		{"distribution repositories", "baseos\nappstream\nepel\nupdates\n", nil},
		{"a line that only holds the id", "ostiole-tailscale-extra\nelrepo-kernel\n# elrepo\n", nil},
		{"both, in the page's order", "elrepo\n bogus \nostiole-tailscale\nelrepo\n", []string{"ostiole-tailscale", "elrepo"}},
		{"windows line ends", "elrepo\r\n", []string{"elrepo"}},
	} {
		registry(t, tc.body)
		if got := addedRepos(); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestStatusNamesTheOwnRepositoriesAndNeverNull(t *testing.T) {
	withSystemd(t, false)
	for _, tc := range []struct {
		manager, body, want string
	}{
		{"dnf", "-", `"ownRepos":[]`},
		{"dnf", "baseos\n", `"ownRepos":[]`},
		{"dnf", "elrepo\nostiole-tailscale\n", `"ownRepos":["Tailscale","ELRepo"]`},
		{"pacman", "ostiole-tailscale\n", `"ownRepos":[]`},
	} {
		registry(t, tc.body)
		m := New(Options{PackageManager: tc.manager, StateDir: t.TempDir(), Run: &fakeRunner{}, Root: true, Direct: true, Log: discard()})
		raw, err := json.Marshal(m.Status())
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), tc.want) {
			t.Errorf("%s with %q: %s, want %s", tc.manager, tc.body, raw, tc.want)
		}
	}
}

const (
	dnfRefresh  = "dnf -q --setopt=*.countme=0 --refresh check-update"
	dnfSecurity = "dnf -q --setopt=*.countme=0 --cacheonly check-update --security"
	dnfRepolist = "dnf -q --setopt=*.countme=0 repolist --enabled"
)

// bothEnabled is repolist on a router with both repositories turned on.
const bothEnabled = "repo id                    repo name\n" +
	"baseos                     Rocky Linux 10 - BaseOS\n" +
	"elrepo                     ELRepo.org Community Enterprise Linux Repository - el10\n" +
	"ostiole-tailscale          Tailscale stable\n"

// The dnf listings behind these are made up from the shapes the plan
// describes. Every probe works unless a test makes it fail.
func dnfOwn(refresh, security string) *fakeRunner {
	run := &fakeRunner{
		out:  map[string]string{dnfRefresh: refresh, dnfSecurity: security, dnfRepolist: bothEnabled},
		code: map[string]int{},
	}
	if refresh != "" {
		run.code[dnfRefresh] = dnfPending
	}
	if security != "" {
		run.code[dnfSecurity] = dnfPending
	}
	return run
}

func TestDNFMarksWhatComesFromAnOwnRepository(t *testing.T) {
	t.Parallel()
	d := dnf{}
	run := dnfOwn(fixture(t, "dnf-check-update-own.txt"), fixture(t, "dnf-check-update-own-security.txt"))

	got, err := d.checkOwn(t.Context(), run, []string{"ostiole-tailscale", "elrepo"})
	if err != nil {
		t.Fatal(err)
	}
	idx := byName(got.Packages)
	if len(got.Packages) != 4 || !idx["tailscale"].OwnRepo || !idx["kmod-ovpn"].OwnRepo || idx["bash"].OwnRepo || idx["openssl-libs"].OwnRepo {
		t.Errorf("marked %+v", got.Packages)
	}
	if got.OwnRepo != 2 || got.Security != 1 || got.Note != "" {
		t.Errorf("pending = %+v", got)
	}

	// Only the ids the registry holds count.
	got, err = d.checkOwn(t.Context(), run, []string{"elrepo"})
	if err != nil {
		t.Fatal(err)
	}
	if idx := byName(got.Packages); idx["tailscale"].OwnRepo || !idx["kmod-ovpn"].OwnRepo || got.OwnRepo != 1 {
		t.Errorf("with ELRepo alone: %+v", got.Packages)
	}
	got, err = d.Check(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}
	if got.OwnRepo != 0 || slices.ContainsFunc(got.Packages, func(p Package) bool { return p.OwnRepo }) {
		t.Errorf("with no registry: %+v", got)
	}
}

// dnfProbe is the command that asks one repository whether it can be read.
func dnfProbe(id string) string {
	return "dnf -q --setopt=*.countme=0 --setopt=timeout=10 --repo=" + id + " --setopt=" + id + ".skip_if_unavailable=0 --refresh makecache"
}

func TestDNFDropsADistributionBuildOfTailscale(t *testing.T) {
	t.Parallel()
	d := dnf{}
	// Tailscale's repository could not be read, so the listing holds the
	// distribution's build, which is a security fix there as well.
	const listing = "bash.x86_64                     5.2.26-4.el10                   baseos\n" +
		"tailscale.x86_64                1.76.6-1.el10                   appstream\n"
	run := dnfOwn(listing, "tailscale.x86_64 1.76.6-1.el10 appstream\n")
	run.code[dnfProbe(tailscaleRepo)] = 1
	got, err := d.checkOwn(t.Context(), run, []string{"ostiole-tailscale"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Packages) != 1 || got.Packages[0].Name != "bash" || got.Security != 0 || got.OwnRepo != 0 {
		t.Errorf("pending = %+v", got)
	}
	if want := "Tailscale's repository could not be read at the last check, so its updates are not listed."; got.Note != want {
		t.Errorf("note = %q", got.Note)
	}

	// Without the registry line the row is what it always was.
	got, err = d.checkOwn(t.Context(), run, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Packages) != 2 || got.Note != "" {
		t.Errorf("with no registry: %+v", got)
	}
}

// A quiet check-update says nothing about a repository it skipped, and dnf 5
// never names one, so each registered repository is asked on its own after
// the refresh, with its skip turned off and no -y. A probe that fails is the
// note; only the registered repositories are asked.
func TestDNFNotesARepositoryWhoseProbeFails(t *testing.T) {
	t.Parallel()
	d := dnf{}
	both := []string{"ostiole-tailscale", "elrepo"}
	for _, tc := range []struct {
		name        string
		ids, failed []string
		want        string
	}{
		{"both readable", both, nil, ""},
		{"ELRepo unreadable", both, []string{"elrepo"}, "ELRepo's repository could not be read at the last check, so its updates are not listed."},
		{"both unreadable", both, both, "Tailscale's repository could not be read at the last check, so its updates are not listed. " +
			"ELRepo's repository could not be read at the last check, so its updates are not listed."},
		{"not registered", nil, both, ""},
	} {
		run := dnfOwn(fixture(t, "dnf-check-update-own.txt"), fixture(t, "dnf-check-update-own-security.txt"))
		for _, id := range tc.failed {
			run.code[dnfProbe(id)] = 1
		}
		got, err := d.checkOwn(t.Context(), run, tc.ids)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got.Note != tc.want || len(got.Packages) != 4 {
			t.Errorf("%s: note %q with %d packages, want %q", tc.name, got.Note, len(got.Packages), tc.want)
		}
		refreshed := slices.Index(run.calls, dnfRefresh)
		for _, id := range ownRepoOrder {
			asked := slices.Index(run.calls, dnfProbe(id))
			if (asked >= 0) != slices.Contains(tc.ids, id) || asked >= 0 && asked < refreshed {
				t.Errorf("%s: %s asked at %d, refresh at %d:\n%s", tc.name, id, asked, refreshed, run.transcript())
			}
		}
		if run.ranMatching("makecache", "-y") {
			t.Errorf("%s: a probe would import a key unasked:\n%s", tc.name, run.transcript())
		}
	}
}

// --repo turns on a repository the owner turned off, and one whose file is
// gone always fails, so only what repolist calls enabled is asked. A repolist
// that fails asks nothing rather than everything.
func TestDNFAsksOnlyAnEnabledRepository(t *testing.T) {
	t.Parallel()
	both := []string{"ostiole-tailscale", "elrepo"}
	for _, tc := range []struct {
		name     string
		repolist string
		failed   bool
		asked    []string
	}{
		{"both enabled", bothEnabled, false, both},
		{"ELRepo turned off or gone", "repo id   repo name\nbaseos    BaseOS\nostiole-tailscale Tailscale stable\n", false, []string{"ostiole-tailscale"}},
		{"neither enabled", "repo id   repo name\nbaseos    BaseOS\n", false, nil},
		{"repolist fails", "", true, nil},
	} {
		run := dnfOwn(fixture(t, "dnf-check-update-own.txt"), fixture(t, "dnf-check-update-own-security.txt"))
		run.out[dnfRepolist] = tc.repolist
		if tc.failed {
			run.code[dnfRepolist] = 1
		}
		for _, id := range both {
			run.code[dnfProbe(id)] = 1
		}
		got, err := (dnf{}).checkOwn(t.Context(), run, both)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		for _, id := range both {
			if asked := slices.Contains(run.calls, dnfProbe(id)); asked != slices.Contains(tc.asked, id) {
				t.Errorf("%s: %s asked = %v:\n%s", tc.name, id, asked, run.transcript())
			}
		}
		if wantNote := len(tc.asked) > 0; (got.Note != "") != wantNote {
			t.Errorf("%s: note %q", tc.name, got.Note)
		}
	}
}

// A probe the check's time limit cuts short says nothing about the
// repository: the check fails rather than say it could not be read.
func TestDNFProbeEndsWithTheCheck(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	inner := dnfOwn(fixture(t, "dnf-check-update-own.txt"), "")
	run := &sequencedRunner{inner: inner, before: func(line string) {
		if strings.HasSuffix(line, " makecache") {
			cancel()
		}
	}}
	if got, err := (dnf{}).checkOwn(ctx, run, []string{"ostiole-tailscale"}); !errors.Is(err, context.Canceled) {
		t.Errorf("check cut short in its probe = %+v, %v, want the context's error", got, err)
	}
}

type probeBlockRunner struct {
	inner     Runner
	blockRepo string
	deadline  time.Duration
}

func (r *probeBlockRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if slices.Contains(args, "makecache") {
		if dl, ok := ctx.Deadline(); ok {
			r.deadline = time.Until(dl)
		}
		if r.blockRepo != "" && slices.Contains(args, "--repo="+r.blockRepo) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
	}
	return r.inner.Run(ctx, name, args...)
}

func TestDNFProbeTimeoutSetsNoteAndContinues(t *testing.T) {
	t.Parallel()
	both := []string{"ostiole-tailscale", "elrepo"}

	// Default probe deadline stays well inside CheckTimeout.
	checkBound := &probeBlockRunner{inner: dnfOwn(fixture(t, "dnf-check-update-own.txt"), fixture(t, "dnf-check-update-own-security.txt"))}
	outer, cancel := context.WithTimeout(t.Context(), CheckTimeout)
	defer cancel()
	if _, err := (dnf{}).checkOwn(outer, checkBound, []string{"ostiole-tailscale"}); err != nil {
		t.Fatalf("checkOwn = %v", err)
	}
	if checkBound.deadline <= 0 || checkBound.deadline > dnfProbeTimeout {
		t.Errorf("probe deadline = %v, want within %v", checkBound.deadline, dnfProbeTimeout)
	}

	// A blackholed repo times out its own probe, sets the note and lets the check finish.
	inner := dnfOwn(fixture(t, "dnf-check-update-own.txt"), fixture(t, "dnf-check-update-own-security.txt"))
	run := &probeBlockRunner{inner: inner, blockRepo: "ostiole-tailscale"}
	got, err := (dnf{probeTimeout: 10 * time.Millisecond}).checkOwn(outer, run, both)
	if err != nil {
		t.Fatalf("checkOwn with timed-out probe = %v", err)
	}
	if want := "Tailscale's repository could not be read at the last check, so its updates are not listed."; got.Note != want {
		t.Errorf("note = %q, want %q", got.Note, want)
	}
	if len(got.Packages) != 4 {
		t.Errorf("packages = %d, want 4", len(got.Packages))
	}
	if !slices.Contains(inner.calls, dnfProbe("elrepo")) {
		t.Errorf("second repository was not probed after the first timed out:\n%s", inner.transcript())
	}
}

func TestDNFOwnRepoCommands(t *testing.T) {
	t.Parallel()
	d := dnf{}
	pending := Pending{Packages: []Package{
		{Name: "bash", Arch: "x86_64", Repo: "baseos", Security: true},
		{Name: "kmod-ovpn", Arch: "x86_64", Repo: "elrepo", OwnRepo: true},
		{Name: "tailscale", Arch: "x86_64", Repo: "ostiole-tailscale", OwnRepo: true},
	}}
	join := func(argvs [][]string) string {
		var lines []string
		for _, a := range argvs {
			lines = append(lines, strings.Join(a, " "))
		}
		return strings.Join(lines, "\n")
	}
	const tailscale = "dnf --setopt=*.countme=0 --setopt=ostiole-tailscale.skip_if_unavailable=0 -y upgrade tailscale.x86_64"
	const elrepo = "dnf --setopt=*.countme=0 -y upgrade kmod-ovpn.x86_64"

	if got, want := join(d.OwnRepoArgvs(true, nil, pending)), tailscale+"\n"+elrepo; got != want {
		t.Errorf("security:\n%s\nwant\n%s", got, want)
	}
	// The main command of "all" mode already takes ELRepo's.
	if got := join(d.OwnRepoArgvs(false, nil, pending)); got != tailscale {
		t.Errorf("all:\n%s", got)
	}
	// Held packages are named nowhere, by name, glob or arch, and every
	// command hands the list to dnf, which would otherwise pull a held
	// package in as a dependency.
	if got, want := join(d.OwnRepoArgvs(true, []string{"tailscale"}, pending)), elrepo+" --exclude=tailscale"; got != want {
		t.Errorf("tailscale held:\n%s\nwant\n%s", got, want)
	}
	if got := join(d.OwnRepoArgvs(true, []string{"kmod-*", "tailscale.x86_64"}, pending)); got != "" {
		t.Errorf("both held:\n%s", got)
	}
	held := []string{"kernel*", "iproute"}
	flags := " --exclude=kernel* --exclude=iproute"
	if got, want := join(d.OwnRepoArgvs(true, held, pending)), tailscale+flags+"\n"+elrepo+flags; got != want {
		t.Errorf("kernel held:\n%s\nwant\n%s", got, want)
	}
	if got, want := join(d.OwnRepoArgvs(false, held, pending)), tailscale+flags; got != want {
		t.Errorf("kernel held, all mode:\n%s\nwant\n%s", got, want)
	}
	// A row that was not marked is not ours.
	pending.Packages[2].OwnRepo = false
	if got := join(d.OwnRepoArgvs(true, nil, pending)); got != elrepo {
		t.Errorf("unmarked:\n%s", got)
	}
	if got := d.OwnRepoArgvs(true, nil, Pending{}); got != nil {
		t.Errorf("nothing waiting: %v", got)
	}

	if got := d.ownExcludes([]string{"ostiole-tailscale", "elrepo"}); !slices.Equal(got, []string{"tailscale"}) {
		t.Errorf("excludes = %v", got)
	}
	if got := d.ownExcludes([]string{"elrepo"}); got != nil {
		t.Errorf("excludes with ELRepo alone = %v", got)
	}
}

// dnfManager is a dnf router with the registry set, a check that finds
// these rows, and every upgrade command answered with success.
func dnfManager(t *testing.T, registryBody, refresh, security string) (*Manager, *fakeRunner) {
	t.Helper()
	withSystemd(t, false)
	registry(t, registryBody)
	run := dnfOwn(refresh, security)
	run.say("dnf --setopt=*.countme=0 --disablerepo=* needs-restarting -r", "Reboot should not be necessary.")
	m := New(Options{PackageManager: "dnf", StateDir: t.TempDir(), Run: run, Root: true, Direct: true, Log: discard()})
	return m, run
}

// upgrades lists the install commands a run made, in order.
func upgrades(run *fakeRunner) []string {
	run.mu.Lock()
	defer run.mu.Unlock()
	var out []string
	for _, c := range run.calls {
		if strings.Contains(c, " -y upgrade") {
			out = append(out, c)
		}
	}
	return out
}

const (
	mainSecurity = "dnf --setopt=*.countme=0 -y upgrade --security --exclude=tailscale"
	tailscaleCmd = "dnf --setopt=*.countme=0 --setopt=ostiole-tailscale.skip_if_unavailable=0 -y upgrade tailscale.x86_64"
	elrepoCmd    = "dnf --setopt=*.countme=0 -y upgrade kmod-ovpn.x86_64"
)

func TestDNFSecurityModeInstallsFromOwnRepositories(t *testing.T) {
	own := fixture(t, "dnf-check-update-own.txt")
	secure := fixture(t, "dnf-check-update-own-security.txt")

	// A security fix, Tailscale and ELRepo: three commands, in that order.
	m, run := dnfManager(t, "ostiole-tailscale\nelrepo\n", own, secure)
	if _, err := m.Apply(t.Context(), true, nil); err != nil {
		t.Fatal(err)
	}
	if got, want := upgrades(run), []string{mainSecurity, tailscaleCmd, elrepoCmd}; !slices.Equal(got, want) {
		t.Errorf("commands:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if st := m.Status(); st.LastError != "" || !strings.Contains(st.LastOutput, "$ "+tailscaleCmd) || st.Running {
		t.Errorf("record = %q %q running %v", st.LastError, st.LastOutput, st.Running)
	}

	// Nothing but Tailscale waits: its command alone, and the main one,
	// which has nothing to do, does not run.
	m, run = dnfManager(t, "ostiole-tailscale\n", "tailscale.x86_64 1.80.2-1 ostiole-tailscale\n", "")
	if _, err := m.Apply(t.Context(), true, nil); err != nil {
		t.Fatal(err)
	}
	if got := upgrades(run); !slices.Equal(got, []string{tailscaleCmd}) {
		t.Errorf("only Tailscale waits: %v", got)
	}
	if st := m.Status(); strings.Contains(st.LastOutput, "$ ") {
		t.Errorf("one command's output got a heading: %q", st.LastOutput)
	}

	// Nothing waits at all.
	m, run = dnfManager(t, "ostiole-tailscale\nelrepo\n", "", "")
	out, err := m.Apply(t.Context(), true, nil)
	if err != nil || out != "nothing to install" || len(upgrades(run)) != 0 {
		t.Errorf("nothing waiting: %q, %v, %v", out, err, upgrades(run))
	}

	// Tailscale is on the never-upgrade list: no command for it, no error.
	m, run = dnfManager(t, "ostiole-tailscale\nelrepo\n", own, secure)
	if _, err := m.Apply(t.Context(), true, []string{"tailscale"}); err != nil {
		t.Fatal(err)
	}
	if got, want := upgrades(run), []string{mainSecurity, elrepoCmd + " --exclude=tailscale"}; !slices.Equal(got, want) {
		t.Errorf("tailscale held:\n%s", strings.Join(got, "\n"))
	}

	// A held kernel stays held in every command, so an ELRepo module that
	// needs a newer one cannot drag it in.
	m, run = dnfManager(t, "ostiole-tailscale\nelrepo\n", own, secure)
	if _, err := m.Apply(t.Context(), true, []string{"kernel*"}); err != nil {
		t.Fatal(err)
	}
	const held = " --exclude=kernel*"
	mainHeld := "dnf --setopt=*.countme=0 -y upgrade --security" + held + " --exclude=tailscale"
	if got, want := upgrades(run), []string{mainHeld, tailscaleCmd + held, elrepoCmd + held}; !slices.Equal(got, want) {
		t.Errorf("kernel held:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// A router that never had the registry line is driven as before.
	m, run = dnfManager(t, "-", own, secure)
	if _, err := m.Apply(t.Context(), true, nil); err != nil {
		t.Fatal(err)
	}
	if got := upgrades(run); !slices.Equal(got, []string{"dnf --setopt=*.countme=0 -y upgrade --security"}) {
		t.Errorf("without a registry: %v", got)
	}
}

func TestDNFAFailingOwnCommandDoesNotHideTheOthers(t *testing.T) {
	own := fixture(t, "dnf-check-update-own.txt")
	secure := fixture(t, "dnf-check-update-own-security.txt")

	m, run := dnfManager(t, "ostiole-tailscale\nelrepo\n", own, secure)
	run.code[elrepoCmd] = 1
	run.say(elrepoCmd, "Error: Failed to download metadata for repo 'elrepo'")
	run.say(tailscaleCmd, "Upgraded: tailscale-1.80.2-1.x86_64")
	out, err := m.Apply(t.Context(), true, nil)
	if err == nil || !strings.Contains(err.Error(), "dnf") {
		t.Errorf("err = %v, want the ELRepo failure", err)
	}
	if got := upgrades(run); len(got) != 3 {
		t.Errorf("commands = %v", got)
	}
	if !strings.Contains(out, "Upgraded: tailscale-1.80.2-1.x86_64") || !strings.Contains(out, "Failed to download metadata for repo 'elrepo'") {
		t.Errorf("output = %q", out)
	}
	if st := m.Status(); st.LastError == "" || !strings.Contains(st.LastOutput, "Upgraded: tailscale") {
		t.Errorf("record = %q %q", st.LastError, st.LastOutput)
	}

	// Tailscale's own failing (its repository cannot be read) is an error
	// that leaves the rest standing.
	m, run = dnfManager(t, "ostiole-tailscale\nelrepo\n", own, secure)
	run.code[tailscaleCmd] = 1
	_, err = m.Apply(t.Context(), true, nil)
	if err == nil || !run.ran(elrepoCmd) {
		t.Errorf("err = %v, elrepo ran %v", err, run.ran(elrepoCmd))
	}
}

func TestDNFAllModeExcludesTailscaleFromTheMainCommand(t *testing.T) {
	own := fixture(t, "dnf-check-update-own.txt")
	m, run := dnfManager(t, "ostiole-tailscale\nelrepo\n", own, "")
	if _, err := m.Apply(t.Context(), false, []string{"bash"}); err != nil {
		t.Fatal(err)
	}
	want := []string{"dnf --setopt=*.countme=0 -y upgrade --exclude=bash --exclude=tailscale", tailscaleCmd + " --exclude=bash"}
	if got := upgrades(run); !slices.Equal(got, want) {
		t.Errorf("commands:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// The administrator's own line for it is not repeated.
	m, run = dnfManager(t, "ostiole-tailscale\n", own, "")
	if _, err := m.Apply(t.Context(), false, []string{"tailscale"}); err != nil {
		t.Fatal(err)
	}
	if got := upgrades(run); len(got) != 1 || got[0] != "dnf --setopt=*.countme=0 -y upgrade --exclude=tailscale" {
		t.Errorf("tailscale held: %v", got)
	}

	// Without the registry nothing is excluded.
	m, run = dnfManager(t, "-", own, "")
	if _, err := m.Apply(t.Context(), false, nil); err != nil {
		t.Fatal(err)
	}
	if got := upgrades(run); !slices.Equal(got, []string{"dnf --setopt=*.countme=0 -y upgrade"}) {
		t.Errorf("without a registry: %v", got)
	}
}

func TestScheduledSecurityRunCountsWhatOwnRepositoriesHold(t *testing.T) {
	// No security fix waits, but Tailscale does: the run installs it.
	m, run := dnfManager(t, "ostiole-tailscale\n", "tailscale.x86_64 1.80.2-1 ostiole-tailscale\nbash.x86_64 5.2.26-4.el10 baseos\n", "")
	if _, err := m.RunScheduled(t.Context(), ModeSecurity, nil); err != nil {
		t.Fatal(err)
	}
	if got := upgrades(run); !slices.Equal(got, []string{tailscaleCmd}) {
		t.Errorf("commands = %v", got)
	}

	// The same listing, with the registry gone, installs nothing.
	m, run = dnfManager(t, "-", "tailscale.x86_64 1.80.2-1 ostiole-tailscale\nbash.x86_64 5.2.26-4.el10 baseos\n", "")
	out, err := m.RunScheduled(t.Context(), ModeSecurity, nil)
	if err != nil || !strings.Contains(out, "nothing installed") || len(upgrades(run)) != 0 {
		t.Errorf("out = %q, err = %v, commands = %v", out, err, upgrades(run))
	}

	// The checks say how many come from repositories Ostiole added.
	m, _ = dnfManager(t, "ostiole-tailscale\nelrepo\n", fixture(t, "dnf-check-update-own.txt"), "")
	out, err = m.CheckScheduled(t.Context())
	if err != nil || !strings.HasSuffix(out, ", 2 from repositories Ostiole added") {
		t.Errorf("out = %q, err = %v", out, err)
	}
	m, _ = dnfManager(t, "-", fixture(t, "dnf-check-update-own.txt"), "")
	if out, _ = m.CheckScheduled(t.Context()); strings.Contains(out, "Ostiole added") {
		t.Errorf("out = %q", out)
	}
}

func TestPacmanNeverTakesAnOwnRepository(t *testing.T) {
	withSystemd(t, false)
	registry(t, "ostiole-tailscale\nelrepo\n")
	m := New(Options{PackageManager: "pacman", StateDir: t.TempDir(), Run: &fakeRunner{}, Root: true, Direct: true, Log: discard()})
	if ids := m.ownIDs(); ids != nil {
		t.Errorf("ids = %v", ids)
	}
	if st := m.Status(); len(st.OwnRepos) != 0 {
		t.Errorf("own repos = %v", st.OwnRepos)
	}
}

const aptPolicyCmd = "apt-cache policy libssl3 tailscale tzdata"

// aptRunner is an apt router whose upgrade lists what the fixture does, and
// whose apt-cache policy says this.
func aptRunner(t *testing.T, update, policy string) *fakeRunner {
	t.Helper()
	return &fakeRunner{out: map[string]string{
		"apt-get -q -s upgrade --with-new-pkgs": fixture(t, "apt-simulate-tailscale.txt"),
		"apt-get -q update":                     update,
		aptPolicyCmd:                            policy,
	}}
}

func TestAptMarksAndInstallsTailscaleInSecurityMode(t *testing.T) {
	t.Parallel()
	a := apt{}
	run := aptRunner(t, fixture(t, "apt-update-ok.txt"), fixture(t, "apt-policy-tailscale.txt"))
	got, err := a.checkOwn(t.Context(), run, []string{"ostiole-tailscale"})
	if err != nil {
		t.Fatal(err)
	}
	idx := byName(got.Packages)
	if !idx["tailscale"].OwnRepo || idx["libssl3"].OwnRepo || idx["tzdata"].OwnRepo || got.OwnRepo != 1 || got.Security != 1 || got.Note != "" {
		t.Errorf("pending = %+v", got)
	}

	// One command, as before, naming both kinds and nothing else.
	line := strings.Join(a.UpgradeArgv(true, nil, got), " ")
	if !strings.HasSuffix(line, "install --only-upgrade libssl3 tailscale") {
		t.Errorf("security = %q", line)
	}
	// The never-upgrade list still wins.
	line = strings.Join(a.UpgradeArgv(true, []string{"tailscale"}, got), " ")
	if !strings.HasSuffix(line, "install --only-upgrade libssl3") {
		t.Errorf("tailscale held = %q", line)
	}
	if argv := a.UpgradeArgv(true, []string{"tailscale", "libssl3"}, got); argv != nil {
		t.Errorf("everything held = %v", argv)
	}
	// In "all" mode a held package is left out of the list the same way.
	line = strings.Join(a.UpgradeArgv(false, []string{"tailscale"}, got), " ")
	if !strings.HasSuffix(line, "install --only-upgrade libssl3 tzdata") {
		t.Errorf("all mode, tailscale held = %q", line)
	}
	// Without a registry line the same row is not ours, and apt-cache is not asked.
	run = aptRunner(t, fixture(t, "apt-update-ok.txt"), fixture(t, "apt-policy-tailscale.txt"))
	got, err = a.Check(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}
	if got.OwnRepo != 0 || strings.Contains(strings.Join(a.UpgradeArgv(true, nil, got), " "), "tailscale") || run.ranMatching("apt-cache") {
		t.Errorf("with no registry: %+v\n%s", got, run.transcript())
	}
}

// What marks a package is the URI its candidate is served from, which a Release
// file cannot choose: the simulated origin reads Tailscale:pkgs.tailscale.com
// in every case below.
func TestAptMarksOnlyWhatPkgsTailscaleComServes(t *testing.T) {
	t.Parallel()
	a := apt{}
	base := fixture(t, "apt-policy-tailscale.txt")
	const source = "https://pkgs.tailscale.com/stable/debian"
	const candidate = "     1.106.5 500\n        500 " + source + " trixie/main amd64 Packages\n"
	policyWith := func(candidateLines string) string {
		if !strings.Contains(base, candidate) {
			t.Fatal("the fixture changed")
		}
		return strings.Replace(base, candidate, "     1.106.5 500\n"+candidateLines, 1)
	}
	for _, tc := range []struct {
		name, policy string
		fail         bool
		want         bool
	}{
		{"served by Tailscale", base, false, true},
		{"served by a mirror", policyWith("        500 https://mirror.example.com/tailscale/debian trixie/main amd64 Packages\n"), false, false},
		{"served by both", policyWith("        500 " + source + " trixie/main amd64 Packages\n        500 https://mirror.example.com/tailscale/debian trixie/main amd64 Packages\n"), false, false},
		{"served over http", policyWith("        500 http://pkgs.tailscale.com/stable/debian trixie/main amd64 Packages\n"), false, false},
		{"a longer host name", policyWith("        500 https://pkgs.tailscale.com.example.com/stable/debian trixie/main amd64 Packages\n"), false, false},
		{"a user in front of the host", policyWith("        500 https://pkgs.tailscale.com@mirror.example.com/stable/debian trixie/main amd64 Packages\n"), false, false},
		{"in capitals", policyWith("        500 HTTPS://PKGS.TAILSCALE.COM/stable/debian trixie/main amd64 Packages\n"), false, true},
		{"no answer", "", false, false},
		{"the command failed", base, true, false},
	} {
		run := aptRunner(t, fixture(t, "apt-update-ok.txt"), tc.policy)
		if tc.fail {
			run.code = map[string]int{aptPolicyCmd: 1}
		}
		got, err := a.checkOwn(t.Context(), run, []string{"ostiole-tailscale"})
		if err != nil {
			t.Fatal(err)
		}
		if own := byName(got.Packages)["tailscale"].OwnRepo; own != tc.want || got.OwnRepo != map[bool]int{true: 1}[tc.want] {
			t.Errorf("%s: marked %v (count %d), want %v", tc.name, own, got.OwnRepo, tc.want)
		}
	}
}

func TestParseAptPolicyReadsEveryVersionsSources(t *testing.T) {
	t.Parallel()
	got := parseAptPolicy([]byte(fixture(t, "apt-policy-tailscale.txt") +
		"N: a note from apt itself\nlibc6:i386:\n  Installed: (none)\n  Candidate: 2.41-1\n  Version table:\n     2.41-1 500\n        500 http://deb.example.com/debian trixie/main i386 Packages\n"))
	const ts = "https://pkgs.tailscale.com/stable/debian"
	for pkg, want := range map[string]map[string][]string{
		"tailscale":  {"1.106.5": {ts}, "1.106.4": {ts}, "1.106.3": {ts, "/var/lib/dpkg/status"}},
		"libssl3":    {"3.0.14-1~deb12u2": {"http://deb.debian.org/debian-security"}, "3.0.11-1~deb12u2": {"http://deb.debian.org/debian", "/var/lib/dpkg/status"}},
		"libc6:i386": {"2.41-1": {"http://deb.example.com/debian"}},
	} {
		if len(got[pkg]) != len(want) {
			t.Errorf("%s: %v, want %v", pkg, got[pkg], want)
			continue
		}
		for version, uris := range want {
			if !slices.Equal(got[pkg][version], uris) {
				t.Errorf("%s %s: %v, want %v", pkg, version, got[pkg][version], uris)
			}
		}
	}
	if len(got) != 4 {
		t.Errorf("packages = %d, want 4: %v", len(got), got)
	}
	if got := parseAptPolicy(nil); len(got) != 0 {
		t.Errorf("nothing: %v", got)
	}
}

func TestAptOwnsTailscaleOnlyWithItsOwnSourceAndNoOther(t *testing.T) {
	own := "Types: deb\nURIs: https://pkgs.tailscale.com/stable/debian\nSuites: trixie\nComponents: main\nSigned-By: /usr/share/keyrings/ostiole-tailscale.asc\n"
	hand := "deb [signed-by=/usr/share/keyrings/tailscale-archive-keyring.gpg] https://pkgs.tailscale.com/stable/debian trixie main\n"
	a := apt{}
	ids := []string{"ostiole-tailscale", "elrepo"}
	yes := []string{"ostiole-tailscale"}

	for _, tc := range []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"only Ostiole's own file", map[string]string{"ostiole-tailscale.sources": own}, yes},
		{"no sources at all", nil, nil},
		{"Ostiole's file is gone", map[string]string{"docker.list": "deb https://download.docker.com/linux/debian trixie stable\n"}, nil},
		{"a list file by hand", map[string]string{"ostiole-tailscale.sources": own, "tailscale.list": hand}, nil},
		{"a sources file by hand", map[string]string{"ostiole-tailscale.sources": own, "mine.sources": "URIs: https://pkgs.tailscale.com/stable/debian\n"}, nil},
		{"the same, in capitals", map[string]string{"ostiole-tailscale.sources": own, "x.sources": "URIs: HTTPS://PKGS.TAILSCALE.COM/stable/debian\n"}, nil},
		{"the main sources.list", map[string]string{"ostiole-tailscale.sources": own, "sources.list": "deb https://pkgs.tailscale.com/stable/debian trixie main\n"}, nil},
		{"a comment in the main sources.list", map[string]string{"ostiole-tailscale.sources": own, "sources.list": "# deb https://pkgs.tailscale.com/stable/debian trixie main\n"}, yes},
		{"a comment in a list file", map[string]string{"ostiole-tailscale.sources": own, "old.list": "  # " + hand + "deb http://deb.debian.org/debian trixie main\n"}, yes},
		{"a comment in a sources file", map[string]string{"ostiole-tailscale.sources": own, "old.sources": "# URIs: https://pkgs.tailscale.com/stable/debian\nURIs: https://deb.debian.org/debian\n"}, yes},
		{"the host after a comment line", map[string]string{"ostiole-tailscale.sources": own, "old.list": "# off\n" + hand}, nil},
		{"a file apt does not read", map[string]string{"ostiole-tailscale.sources": own, "tailscale.list.bak": hand, "mine.disabled": hand, "mine.sources.save": hand}, yes},
		{"other sources", map[string]string{"ostiole-tailscale.sources": own, "docker.list": "deb https://download.docker.com/linux/debian trixie stable\n"}, yes},
	} {
		aptSources(t, tc.files)
		if got := a.ownIDs(ids); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	if got := a.ownIDs(nil); got != nil {
		t.Errorf("no registry: %v", got)
	}
	if got := a.ownIDs([]string{"elrepo"}); got != nil {
		t.Errorf("ELRepo alone: %v", got)
	}

	// Ostiole's file must be a file.
	aptSources(t, nil)
	if err := os.Mkdir(filepath.Join(aptSourcesDir, "ostiole-tailscale.sources"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := a.ownIDs(ids); got != nil {
		t.Errorf("a directory in its place: %v", got)
	}

	// A source that cannot be read might name Tailscale, so it counts. A link
	// to a directory fails to read whoever the test runs as.
	unreadable := t.TempDir()
	aptSources(t, map[string]string{"ostiole-tailscale.sources": own})
	if err := os.Symlink(unreadable, filepath.Join(aptSourcesDir, "locked.list")); err != nil {
		t.Fatal(err)
	}
	if got := a.ownIDs(ids); got != nil {
		t.Errorf("an unreadable source: %v", got)
	}
	aptSources(t, map[string]string{"ostiole-tailscale.sources": own})
	if err := os.Symlink(unreadable, aptSourcesList); err != nil {
		t.Fatal(err)
	}
	if got := a.ownIDs(ids); got != nil {
		t.Errorf("an unreadable sources.list: %v", got)
	}
}

func TestAptManagerMarksOnlyWhileTheRegistryAndSourcesAgree(t *testing.T) {
	own := "URIs: https://pkgs.tailscale.com/stable/debian\n"
	run := aptRunner(t, fixture(t, "apt-update-ok.txt"), fixture(t, "apt-policy-tailscale.txt"))
	withSystemd(t, false)
	newManager := func() *Manager {
		return New(Options{PackageManager: "apt-get", StateDir: t.TempDir(), Run: run, Root: true, Direct: true, Log: discard()})
	}

	registry(t, "ostiole-tailscale\n")
	aptSources(t, map[string]string{"ostiole-tailscale.sources": own})
	m := newManager()
	if _, err := m.CheckNow(t.Context()); err != nil {
		t.Fatal(err)
	}
	if st := m.Status(); st.Pending.OwnRepo != 1 || !slices.Equal(st.OwnRepos, []string{"Tailscale"}) {
		t.Errorf("status = %+v %v", st.Pending, st.OwnRepos)
	}
	// Security mode installs it with the security fix, in one command.
	run.say("apt-get -y -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef install --only-upgrade libssl3 tailscale", "done")
	out, err := m.Apply(t.Context(), true, nil)
	if err != nil || out != "done" {
		t.Errorf("security install = %q, %v", out, err)
	}

	for name, files := range map[string]map[string]string{
		"a hand-added source": {"ostiole-tailscale.sources": own, "tailscale.list": "deb https://pkgs.tailscale.com/stable/debian trixie main\n"},
		"Ostiole's file gone": nil,
	} {
		aptSources(t, files)
		run = aptRunner(t, fixture(t, "apt-update-ok.txt"), fixture(t, "apt-policy-tailscale.txt"))
		m = newManager()
		if _, err := m.CheckNow(t.Context()); err != nil {
			t.Fatal(err)
		}
		if st := m.Status(); st.Pending.OwnRepo != 0 || len(st.OwnRepos) != 0 || run.ranMatching("apt-cache") {
			t.Errorf("%s: %+v %v\n%s", name, st.Pending, st.OwnRepos, run.transcript())
		}
	}
}

func TestAptNotesATailscaleRepositoryItCouldNotRead(t *testing.T) {
	t.Parallel()
	a := apt{}
	const note = "Tailscale's repository could not be read at the last check, so its updates are not listed."
	for _, tc := range []struct {
		name, update string
		ids          []string
		want         string
	}{
		{"unreachable", fixture(t, "apt-update-tailscale-down.txt"), []string{"ostiole-tailscale"}, note},
		{"not signed", fixture(t, "apt-update-tailscale-unsigned.txt"), []string{"ostiole-tailscale"}, note},
		{"healthy", fixture(t, "apt-update-ok.txt"), []string{"ostiole-tailscale"}, ""},
		{"another repository failed", "Err:2 http://deb.debian.org/debian bookworm InRelease\n  Could not resolve 'deb.debian.org'\nW: Failed to fetch http://deb.debian.org/debian/dists/bookworm/InRelease\n", []string{"ostiole-tailscale"}, ""},
		{"not registered", fixture(t, "apt-update-tailscale-down.txt"), nil, ""},
	} {
		run := aptRunner(t, tc.update, fixture(t, "apt-policy-tailscale.txt"))
		got, err := a.checkOwn(t.Context(), run, tc.ids)
		if err != nil || got.Note != tc.want {
			t.Errorf("%s: note %q, err %v, want %q", tc.name, got.Note, err, tc.want)
		}
	}
}

func TestWithExcludesLeavesTheCallersListAlone(t *testing.T) {
	t.Parallel()
	list := make([]string, 1, 8)
	list[0] = "bash"
	got := withExcludes(list, []string{"tailscale", "bash"})
	if !slices.Equal(got, []string{"bash", "tailscale"}) || !slices.Equal(list[:2], []string{"bash", ""}) {
		t.Errorf("got %v, list %v", got, list[:2])
	}
}
