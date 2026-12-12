package sysupdate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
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
)

// The fixtures behind these are made up from the shapes the plan describes:
// the outage and signature output waits on the lead's containers.
func dnfOwn(refresh, security string) *fakeRunner {
	run := &fakeRunner{
		out:  map[string]string{dnfRefresh: refresh, dnfSecurity: security},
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

func TestDNFDropsADistributionBuildOfTailscale(t *testing.T) {
	t.Parallel()
	d := dnf{}
	for name, down := range map[string]string{
		"dnf 4": fixture(t, "dnf-check-update-tailscale-down-dnf4.txt"),
		"dnf 5": fixture(t, "dnf-check-update-tailscale-down-dnf5.txt"),
	} {
		// The same row is a security fix there, which must not be counted.
		run := dnfOwn(down, "tailscale.x86_64 1.76.6-1.el10 appstream\n")
		got, err := d.checkOwn(t.Context(), run, []string{"ostiole-tailscale"})
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Packages) != 1 || got.Packages[0].Name != "bash" || got.Security != 0 || got.OwnRepo != 0 {
			t.Errorf("%s: pending = %+v", name, got)
		}
		if want := "Tailscale's repository could not be read at the last check, so its updates are not listed."; got.Note != want {
			t.Errorf("%s: note = %q", name, got.Note)
		}

		// Without the registry line the row is what it always was.
		got, err = d.checkOwn(t.Context(), run, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Packages) != 2 || got.Note != "" {
			t.Errorf("%s: with no registry: %+v", name, got)
		}
	}
}

func TestDNFNotesOnlyARepositoryThatFailed(t *testing.T) {
	t.Parallel()
	d := dnf{}
	for _, tc := range []struct {
		name, out string
		ids       []string
		want      []string
	}{
		{"a healthy listing", fixture(t, "dnf-check-update-own.txt"), []string{"ostiole-tailscale", "elrepo"}, nil},
		{"another repository failed", "Error: Failed to download metadata for repo 'epel': Cannot download repomd.xml\n", []string{"ostiole-tailscale", "elrepo"}, nil},
		{"an id inside a longer one", "Ignoring repositories: elrepo-kernel\n", []string{"elrepo"}, nil},
		{"ELRepo skipped", "Ignoring repositories: elrepo\n", []string{"ostiole-tailscale", "elrepo"}, []string{"elrepo"}},
		{"both", "Ignoring repositories: ostiole-tailscale, elrepo\n", []string{"ostiole-tailscale", "elrepo"}, []string{"ostiole-tailscale", "elrepo"}},
		{"not registered", "Ignoring repositories: ostiole-tailscale\n", nil, nil},
	} {
		if got := d.skipped([]byte(tc.out), tc.ids); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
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

func TestAptMarksAndInstallsTailscaleInSecurityMode(t *testing.T) {
	t.Parallel()
	a := apt{}
	run := &fakeRunner{out: map[string]string{
		"apt-get -q -s upgrade --with-new-pkgs": fixture(t, "apt-simulate-tailscale.txt"),
		"apt-get -q update":                     fixture(t, "apt-update-ok.txt"),
	}}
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
	// Without a registry line the same row is not ours.
	got, err = a.Check(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}
	if got.OwnRepo != 0 || strings.Contains(strings.Join(a.UpgradeArgv(true, nil, got), " "), "tailscale") {
		t.Errorf("with no registry: %+v", got)
	}
}

func TestAptAHandAddedTailscaleSourceUnmarksIt(t *testing.T) {
	own := "Types: deb\nURIs: https://pkgs.tailscale.com/stable/debian\nSuites: bookworm\nComponents: main\nSigned-By: /usr/share/keyrings/ostiole-tailscale.asc\n"
	hand := "deb [signed-by=/usr/share/keyrings/tailscale-archive-keyring.gpg] https://pkgs.tailscale.com/stable/debian bookworm main\n"
	a := apt{}
	ids := []string{"ostiole-tailscale", "elrepo"}

	for _, tc := range []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"only Ostiole's own file", map[string]string{"ostiole-tailscale.sources": own}, []string{"ostiole-tailscale"}},
		{"no sources at all", nil, []string{"ostiole-tailscale"}},
		{"a list file by hand", map[string]string{"ostiole-tailscale.sources": own, "tailscale.list": hand}, nil},
		{"the same, in capitals", map[string]string{"x.sources": "URIs: HTTPS://PKGS.TAILSCALE.COM/stable/debian\n"}, nil},
		{"the main sources.list", map[string]string{"ostiole-tailscale.sources": own, "sources.list": "# deb https://pkgs.tailscale.com/stable/debian bookworm main\n"}, nil},
		{"other sources", map[string]string{"ostiole-tailscale.sources": own, "docker.list": "deb https://download.docker.com/linux/debian bookworm stable\n"}, []string{"ostiole-tailscale"}},
	} {
		aptSources(t, tc.files)
		if got := a.ownIDs(ids); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	if got := a.ownIDs(nil); got != nil {
		t.Errorf("no registry: %v", got)
	}
	// A source that cannot be read might name it, so it counts.
	aptSources(t, map[string]string{"locked.list": "deb http://example.com/debian bookworm main\n"})
	if err := os.Chmod(filepath.Join(aptSourcesDir, "locked.list"), 0); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		if got := a.ownIDs(ids); got != nil {
			t.Errorf("an unreadable source: %v", got)
		}
	}
}

func TestAptManagerMarksOnlyWhileTheRegistryAndSourcesAgree(t *testing.T) {
	own := "URIs: https://pkgs.tailscale.com/stable/debian\n"
	run := &fakeRunner{out: map[string]string{
		"apt-get -q -s upgrade --with-new-pkgs": fixture(t, "apt-simulate-tailscale.txt"),
		"apt-get -q update":                     fixture(t, "apt-update-ok.txt"),
	}}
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

	aptSources(t, map[string]string{"ostiole-tailscale.sources": own, "tailscale.list": "deb https://pkgs.tailscale.com/stable/debian bookworm main\n"})
	m = newManager()
	if _, err := m.CheckNow(t.Context()); err != nil {
		t.Fatal(err)
	}
	if st := m.Status(); st.Pending.OwnRepo != 0 || len(st.OwnRepos) != 0 {
		t.Errorf("with a hand-added source: %+v %v", st.Pending, st.OwnRepos)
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
		run := &fakeRunner{out: map[string]string{
			"apt-get -q -s upgrade --with-new-pkgs": fixture(t, "apt-simulate-tailscale.txt"),
			"apt-get -q update":                     tc.update,
		}}
		got, err := a.checkOwn(t.Context(), run, tc.ids)
		if err != nil || got.Note != tc.want {
			t.Errorf("%s: note %q, err %v, want %q", tc.name, got.Note, err, tc.want)
		}
	}
}

func TestFromAptLabelReadsEveryOrigin(t *testing.T) {
	t.Parallel()
	for repo, want := range map[string]bool{
		"Tailscale:stable": true,
		"Debian-Security:12/stable-security, Tailscale:stable": true,
		"Debian:12.6/stable":  false,
		"Tailscale":           false,
		"NotTailscale:stable": false,
		"":                    false,
	} {
		if got := fromAptLabel(repo, "Tailscale"); got != want {
			t.Errorf("%q = %v, want %v", repo, got, want)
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
