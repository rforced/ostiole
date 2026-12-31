package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"ostiole/internal/procgroup/procgrouptest"
	"ostiole/internal/services"
)

const (
	fakeTailscaled = "/usr/sbin/tailscaled"
	fakeTailscale  = "/usr/bin/tailscale"
)

// tsFixture is a removal or an install on a machine that is not there: every
// command is a line in events, and the directories are temporary.
type tsFixture struct {
	t      *testing.T
	p      *tsPackage
	ts     *services.Tailscale // the backend whose shields record the removal drops
	tmp    string
	events []string

	unit         bool     // the ostiole-tailscaled unit exists
	stopErr      error    // systemctl stop fails
	noSocket     bool     // the logout daemon never opens its socket
	states       []string // BackendState answers, the last repeated
	statusErr    error
	setErr       error
	logoutErrs   []error // one per logout call; nil past the end
	scriptErr    error
	removeErr    error
	printed      string // what the install script prints
	haveTailsc   bool
	haveTailscd  bool
	shieldsDown  bool     // the turn-off did not put the shields up
	stateAtStop  *bool    // whether the state file existed when the child was stopped
	stateAtShell *bool    // whether it existed when the script ran
	cacheAtShell []string // what the cache directory held then, or nil without one
	setupOpts    []services.SetupOptions
	scriptEnv    [][]string
	logouts      int
}

func newTSFixture(t *testing.T) *tsFixture {
	t.Helper()
	tmp := t.TempDir()
	f := &tsFixture{t: t, tmp: tmp, unit: true, states: []string{"Running"}, haveTailsc: true, haveTailscd: true}
	f.ts = services.NewTailscale(filepath.Join(tmp, "etc"))
	f.p = &tsPackage{
		configDir: filepath.Join(tmp, "etc"),
		stdout:    io.Discard, stderr: io.Discard,
		script: f.script,
		run:    fakeRun{f},
		find: func(name string) string {
			switch {
			case name == "tailscaled" && f.haveTailscd:
				return fakeTailscaled
			case name == "tailscale" && f.haveTailsc:
				return fakeTailscale
			}
			return ""
		},
		setup: func(_ context.Context, o services.SetupOptions) error {
			f.log("setup")
			f.setupOpts = append(f.setupOpts, o)
			return nil
		},
		removeUnit: func(context.Context) error {
			f.log("remove-unit")
			return f.removeErr
		},
		spawn:         f.spawn,
		shieldsUp:     func() bool { return !f.shieldsDown },
		forgetShields: f.ts.ForgetShields,
		forgetRelogin: f.ts.ForgetRelogin,
		now:           func() time.Time { return time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC) },

		stateDir: filepath.Join(tmp, "lib"), cacheDir: filepath.Join(tmp, "cache"), runDir: filepath.Join(tmp, "run"),
		socketWait: 30 * time.Millisecond, settleWait: 30 * time.Millisecond, poll: time.Millisecond,
		callLimit: time.Second, stopGrace: time.Second,
	}
	return f
}

func (f *tsFixture) log(line string) {
	f.events = append(f.events, strings.NewReplacer(f.tmp, "$TMP").Replace(line))
}

func (f *tsFixture) writeState() {
	f.t.Helper()
	for _, dir := range []string{f.p.stateDir, f.p.cacheDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			f.t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(f.p.stateDir, "tailscaled.state"), []byte("key"), 0o600); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.p.cacheDir, "derpmap"), []byte("x"), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *tsFixture) stateExists() bool {
	_, err := os.Stat(filepath.Join(f.p.stateDir, "tailscaled.state"))
	return err == nil
}

func (f *tsFixture) script(_ context.Context, stdout, _ io.Writer, env []string, args ...string) error {
	if len(args) != 0 {
		f.t.Errorf("the script was given arguments: %v", args)
	}
	var mode string
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, "OSTIOLE_TAILSCALE="); ok {
			mode = v
		}
	}
	f.scriptEnv = append(f.scriptEnv, env)
	f.log("script " + mode)
	exists := f.stateExists()
	f.stateAtShell = &exists
	f.cacheAtShell = nil
	if entries, err := os.ReadDir(f.p.cacheDir); err == nil {
		f.cacheAtShell = []string{}
		for _, e := range entries {
			f.cacheAtShell = append(f.cacheAtShell, e.Name())
		}
	}
	_, _ = io.WriteString(stdout, f.printed)
	return f.scriptErr
}

type fakeChild struct{ f *tsFixture }

func (c fakeChild) Stop(time.Duration) {
	c.f.log("child-stop")
	exists := c.f.stateExists()
	c.f.stateAtStop = &exists
}

func (f *tsFixture) spawn(_ context.Context, _ io.Writer, bin string, args ...string) (tsChild, error) {
	f.log("spawn " + bin + " " + strings.Join(args, " "))
	if !f.noSocket {
		if err := os.WriteFile(filepath.Join(f.p.runDir, "tailscaled.sock"), nil, 0o600); err != nil {
			f.t.Fatal(err)
		}
	}
	return fakeChild{f}, nil
}

// fakeRun answers systemctl and the tailscale command.
type fakeRun struct{ f *tsFixture }

func (r fakeRun) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f := r.f
	f.log(name + " " + strings.Join(args, " "))
	switch name {
	case "systemctl":
		switch args[0] {
		case "cat":
			if f.unit {
				return []byte("[Unit]"), nil
			}
			return nil, errors.New("no such unit")
		case "stop":
			return []byte("stop failed\n"), f.stopErr
		}
	case fakeTailscale:
		switch args[1] {
		case "set":
			return []byte("set said no\n"), f.setErr
		case "status":
			if f.statusErr != nil {
				return nil, f.statusErr
			}
			state := f.states[0]
			if len(f.states) > 1 {
				f.states = f.states[1:]
			}
			return []byte(`{"BackendState":"` + state + `"}`), nil
		case "logout":
			var err error
			if f.logouts < len(f.logoutErrs) {
				err = f.logoutErrs[f.logouts]
			}
			f.logouts++
			return []byte("logout said no\nsecond line\n"), err
		}
	}
	return nil, nil
}

func (f *tsFixture) doc() tsPackageFile {
	f.t.Helper()
	raw, err := os.ReadFile(f.p.docPath())
	if err != nil {
		f.t.Fatal(err)
	}
	var doc tsPackageFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		f.t.Fatal(err)
	}
	return doc
}

func TestTailscalePackageRemoveStepsInOrder(t *testing.T) {
	f := newTSFixture(t)
	f.writeState()
	if err := f.p.remove(t.Context()); err != nil {
		t.Fatal(err)
	}
	sock := "--socket=$TMP/run/tailscaled.sock"
	want := []string{
		"systemctl cat ostiole-tailscaled.service",
		"systemctl stop ostiole-tailscaled.service",
		"spawn " + fakeTailscaled + " --state=$TMP/lib/tailscaled.state --statedir=$TMP/lib " + sock +
			" --tun=userspace-networking --port=0 --no-logs-no-support",
		fakeTailscale + " " + sock + " set --shields-up=true --advertise-routes= --advertise-exit-node=false",
		fakeTailscale + " " + sock + " status --json",
		fakeTailscale + " " + sock + " logout",
		"child-stop",
		"script remove",
		"remove-unit",
	}
	if !slices.Equal(f.events, want) {
		t.Errorf("steps:\n%s\nwant:\n%s", strings.Join(f.events, "\n"), strings.Join(want, "\n"))
	}
	// The child is gone before the state is, and the state is gone before the
	// package is touched.
	if f.stateAtStop == nil || !*f.stateAtStop {
		t.Error("the state was deleted before the logout daemon had stopped")
	}
	if f.stateAtShell == nil || *f.stateAtShell {
		t.Error("the state was still there when the package was removed")
	}
	// The package's own directory stays for its removal, emptied.
	if f.cacheAtShell == nil || len(f.cacheAtShell) != 0 {
		t.Errorf("the cache held %v when the package was removed, want an empty directory", f.cacheAtShell)
	}
	for _, dir := range []string{f.p.stateDir, f.p.cacheDir, f.p.runDir} {
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s survived: %v", dir, err)
		}
	}
	if !slices.Contains(f.scriptEnv[0], "OSTIOLE_IGNORE_KERNEL=1") {
		t.Errorf("the script ran with the kernel check on: %v", f.scriptEnv[0])
	}
	doc := f.doc()
	if doc.LastRemoval == nil || doc.LastRemoval.Logout != "ok" || !doc.LastRemoval.At.Equal(f.p.now()) {
		t.Errorf("lastRemoval = %+v", doc.LastRemoval)
	}
}

// The record that the shields went up describes the state the removal deletes,
// so it goes with it, and a retry that finds no state clears one that is left.
func TestTailscalePackageRemoveDropsTheShieldsRecord(t *testing.T) {
	record := func(t *testing.T, f *tsFixture) {
		t.Helper()
		if err := os.MkdirAll(f.ts.Dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(f.ts.Dir, "shields-up"), []byte("up\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if !f.ts.ShieldsUp() {
			t.Fatal("the record was not written")
		}
	}
	t.Run("with the state", func(t *testing.T) {
		f := newTSFixture(t)
		f.writeState()
		record(t, f)
		if err := os.WriteFile(filepath.Join(f.ts.Dir, "relogin.json"), []byte(`{"invocation":"inv-1","key":"k1"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := f.p.remove(t.Context()); err != nil {
			t.Fatal(err)
		}
		if f.ts.ShieldsUp() {
			t.Error("the record outlived the state it described")
		}
		if _, err := os.Stat(filepath.Join(f.ts.Dir, "relogin.json")); !os.IsNotExist(err) {
			t.Errorf("relogin.json outlived the removal: %v", err)
		}
	})
	t.Run("on a retry with no state", func(t *testing.T) {
		f := newTSFixture(t)
		record(t, f)
		if err := f.p.remove(t.Context()); err != nil {
			t.Fatal(err)
		}
		if f.ts.ShieldsUp() {
			t.Error("a stale record survived a removal")
		}
	})
	t.Run("a record that cannot be dropped stops the removal before the package", func(t *testing.T) {
		f := newTSFixture(t)
		f.writeState()
		f.p.forgetShields = func() error { return errors.New("read-only file system") }
		if err := f.p.remove(t.Context()); err == nil || !strings.Contains(err.Error(), "read-only") {
			t.Fatalf("remove = %v", err)
		}
		if slices.Contains(f.events, "script remove") || slices.Contains(f.events, "remove-unit") {
			t.Errorf("the package was touched: %v", f.events)
		}
	})
}

func TestTailscalePackageRemoveWithoutTheUnitDoesNotStopIt(t *testing.T) {
	f := newTSFixture(t)
	f.unit = false
	if err := f.p.remove(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, e := range f.events {
		if strings.HasPrefix(e, "systemctl stop") {
			t.Errorf("stopped a unit that is not there: %v", f.events)
		}
	}
}

func TestTailscalePackageLogoutWords(t *testing.T) {
	boom := errors.New("exit status 1")
	for _, tc := range []struct {
		name   string
		setup  func(*tsFixture)
		want   string // the start of the recorded word
		logout int    // logout calls made
		spawn  bool   // the logout daemon was started
		reason string // part of why a logout was not attempted
	}{
		{"logged in", func(*tsFixture) {}, "ok", 1, true, ""},
		{"never logged in", func(f *tsFixture) { f.states = []string{"NeedsLogin"} }, "skipped", 0, true, ""},
		{"a daemon that never reads its state", func(f *tsFixture) { f.states = []string{"NoState"} }, "failed: tailscaled did not read its state", 0, true, ""},
		{"a daemon still reading its state", func(f *tsFixture) { f.states = []string{"NoState", "NoState", "Running"} }, "ok", 1, true, ""},
		{"stopped but holding a key", func(f *tsFixture) { f.states = []string{"Stopped"} }, "ok", 1, true, ""},
		{"one try fails", func(f *tsFixture) { f.logoutErrs = []error{boom} }, "ok", 2, true, ""},
		{"both tries fail", func(f *tsFixture) { f.logoutErrs = []error{boom, boom} }, "failed: logout said no", 2, true, ""},
		{"the shields cannot go up", func(f *tsFixture) { f.setErr = boom }, "failed: set said no", 0, true, ""},
		{"the status cannot be read", func(f *tsFixture) { f.statusErr = boom }, "failed: exit status 1", 0, true, ""},
		{"the daemon never opens its socket", func(f *tsFixture) { f.noSocket = true }, "failed: tailscaled did not come up", 0, true, ""},
		{"no tailscaled", func(f *tsFixture) { f.haveTailscd = false }, "not attempted", 0, false, "tailscaled is not on this router"},
		{"no tailscale", func(f *tsFixture) { f.haveTailsc = false }, "not attempted", 0, false, "tailscaled is not on this router"},
		{"the shields were not confirmed up", func(f *tsFixture) { f.shieldsDown = true }, "not attempted", 0, false, "shields were not confirmed up"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTSFixture(t)
			f.writeState()
			tc.setup(f)
			if err := f.p.remove(t.Context()); err != nil {
				t.Fatalf("a logout that went wrong stopped the removal: %v", err)
			}
			if got := f.doc().LastRemoval.Logout; !strings.HasPrefix(got, tc.want) {
				t.Errorf("logout = %q, want %q", got, tc.want)
			} else if strings.Contains(got, "\n") || strings.Contains(got, "second line") {
				t.Errorf("logout word is more than one line: %q", got)
			}
			if got := f.doc().LastRemoval.Reason; !strings.Contains(got, tc.reason) || (tc.reason == "") != (got == "") {
				t.Errorf("reason = %q, want one with %q", got, tc.reason)
			}
			if f.logouts != tc.logout {
				t.Errorf("logout called %d times, want %d", f.logouts, tc.logout)
			}
			if spawned := slices.ContainsFunc(f.events, func(e string) bool { return strings.HasPrefix(e, "spawn ") }); spawned != tc.spawn {
				t.Errorf("logout daemon started = %v, want %v", spawned, tc.spawn)
			}
			if tc.spawn && !slices.Contains(f.events, "child-stop") {
				t.Error("the logout daemon was left running")
			}
			// Whatever the logout said, the state goes and the package follows.
			if f.stateExists() {
				t.Error("the node key survived")
			}
			if !slices.Contains(f.events, "script remove") || !slices.Contains(f.events, "remove-unit") {
				t.Errorf("the removal stopped short: %v", f.events)
			}
		})
	}
}

// With no word that the shields went up the daemon is never started on the
// node's state. The state still goes and the package still follows, and the
// job says why the tailnet was not told, once in its output and in
// package.json, where a retry that finds no state keeps it.
func TestTailscalePackageSaysWhyTheTailnetWasNotTold(t *testing.T) {
	f := newTSFixture(t)
	f.writeState()
	f.shieldsDown = true
	var stderr bytes.Buffer
	f.p.stderr = &stderr
	f.scriptErr = errors.New("the package manager refused")
	if err := f.p.remove(t.Context()); err == nil {
		t.Fatal("a failed script step was not an error")
	}
	if got := stderr.String(); !strings.Contains(got, "the tailnet was not told") || !strings.Contains(got, "shields were not confirmed up") {
		t.Errorf("job output = %q", got)
	}
	first := f.doc().LastRemoval
	if first.Logout != "not attempted" || !strings.Contains(first.Reason, "shields") {
		t.Fatalf("lastRemoval = %+v", first)
	}

	f.scriptErr = nil
	if err := f.p.remove(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.doc().LastRemoval; got.Logout != first.Logout || got.Reason != first.Reason {
		t.Errorf("the retry replaced %+v with %+v", first, got)
	}
}

// The page tells the three ways a node was left in the tailnet apart by the
// word in package.json, so each is a word of its own.
func TestTailscalePackageLastRemovalWordsTellTheCasesApart(t *testing.T) {
	for name, tc := range map[string]struct {
		setup func(*tsFixture)
		word  string
	}{
		"skipped":       {func(f *tsFixture) { f.states = []string{"NeedsLogin"} }, "skipped"},
		"failed":        {func(f *tsFixture) { f.states = []string{"NoState"} }, "failed: tailscaled did not read its state"},
		"not attempted": {func(f *tsFixture) { f.shieldsDown = true }, "not attempted"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newTSFixture(t)
			f.writeState()
			tc.setup(f)
			if err := f.p.remove(t.Context()); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(f.p.docPath())
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				LastRemoval map[string]string `json:"lastRemoval"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			if doc.LastRemoval["logout"] != tc.word {
				t.Errorf("lastRemoval = %v, want the word %q", doc.LastRemoval, tc.word)
			}
		})
	}
}

func TestTailscalePackageSetsShieldsBeforeTheLogout(t *testing.T) {
	f := newTSFixture(t)
	f.writeState()
	if err := f.p.remove(t.Context()); err != nil {
		t.Fatal(err)
	}
	set, logout := -1, -1
	for i, e := range f.events {
		switch {
		case strings.HasSuffix(e, " set --shields-up=true --advertise-routes= --advertise-exit-node=false"):
			set = i
		case strings.HasSuffix(e, " logout"):
			logout = i
		}
	}
	if set < 0 || logout < 0 || set > logout {
		t.Errorf("set at %d, logout at %d: %v", set, logout, f.events)
	}
}

func TestTailscalePackageRetryKeepsTheEarlierLogoutWord(t *testing.T) {
	f := newTSFixture(t)
	f.writeState()
	f.logoutErrs = []error{errors.New("x"), errors.New("x")}
	f.scriptErr = errors.New("the package manager refused")
	if err := f.p.remove(t.Context()); err == nil {
		t.Fatal("a failed script step was not an error")
	}
	first := f.doc().LastRemoval
	if first == nil || !strings.HasPrefix(first.Logout, "failed: ") {
		t.Fatalf("first try recorded %+v", first)
	}

	// The retry finds the state gone, the unit still there, and the script
	// working.
	f.scriptErr, f.events = nil, nil
	f.p.now = func() time.Time { return first.At.Add(time.Hour) }
	if err := f.p.remove(t.Context()); err != nil {
		t.Fatal(err)
	}
	got := f.doc().LastRemoval
	if got.Logout != first.Logout {
		t.Errorf("the retry replaced %q with %q", first.Logout, got.Logout)
	}
	if !got.At.Equal(first.At.Add(time.Hour)) {
		t.Errorf("the retry did not stamp itself: %v", got.At)
	}
	for _, e := range f.events {
		if strings.HasPrefix(e, "spawn ") {
			t.Errorf("a logout was tried again with no state: %v", f.events)
		}
	}

	t.Run("and says skipped when no try said anything", func(t *testing.T) {
		f := newTSFixture(t)
		if err := f.p.remove(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := f.doc().LastRemoval.Logout; got != "skipped" {
			t.Errorf("logout = %q, want skipped", got)
		}
	})
}

// The package may still be on the router when the script fails, so the unit
// and the mask are left, and the failure is the command's exit status.
func TestTailscalePackageRemoveFailureLeavesTheUnit(t *testing.T) {
	f := newTSFixture(t)
	f.writeState()
	f.scriptErr = errors.New("the install script failed: exit status 1")
	err := f.p.remove(t.Context())
	if err == nil || !strings.Contains(err.Error(), "the install script failed") {
		t.Fatalf("err = %v", err)
	}
	if slices.Contains(f.events, "remove-unit") {
		t.Errorf("the unit went with a package that may still be here: %v", f.events)
	}
	if f.stateExists() {
		t.Error("the state was kept for a retry that could not log out anyway")
	}
	if f.doc().LastRemoval == nil {
		t.Error("the logout's word was not recorded before the script ran")
	}
}

func TestTailscalePackageRemoveFailureOfTheUnitRemovalIsTheExitStatus(t *testing.T) {
	f := newTSFixture(t)
	f.removeErr = errors.New("daemon-reload: failed")
	if err := f.p.remove(t.Context()); err == nil {
		t.Fatal("a failed unit removal was not an error")
	}
}

// A daemon that will not stop may be holding the state open, so nothing is
// logged out, deleted or removed.
func TestTailscalePackageRemoveStopsBeforeTouchingAnything(t *testing.T) {
	f := newTSFixture(t)
	f.writeState()
	f.stopErr = errors.New("exit status 1")
	err := f.p.remove(t.Context())
	if err == nil || !strings.Contains(err.Error(), "stop failed") {
		t.Fatalf("err = %v", err)
	}
	if !f.stateExists() {
		t.Error("the state was deleted under a daemon that did not stop")
	}
	if len(f.events) != 2 {
		t.Errorf("steps after a failed stop: %v", f.events)
	}
}

func TestTailscalePackageRemoveTwiceIsFine(t *testing.T) {
	f := newTSFixture(t)
	f.writeState()
	for range 2 {
		if err := f.p.remove(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.doc().LastRemoval.Logout; got != "ok" {
		t.Errorf("logout = %q, want the first run's word", got)
	}
}

func TestTailscalePackageInstall(t *testing.T) {
	t.Run("sets up the unit and records the source", func(t *testing.T) {
		f := newTSFixture(t)
		f.printed = "adding the repository\nsource=tailscale\nversion=1.106.5\n"
		first := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
		if err := f.p.update(func(d *tsPackageFile) {
			d.LastRemoval = &tsRemoval{At: first, Logout: "ok"}
		}); err != nil {
			t.Fatal(err)
		}
		if err := f.p.install(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(f.events, []string{"script install", "setup"}) {
			t.Errorf("steps = %v", f.events)
		}
		if got := f.scriptEnv[0]; !slices.Contains(got, "OSTIOLE_IGNORE_KERNEL=1") || !slices.Contains(got, "OSTIOLE_TAILSCALE=install") {
			t.Errorf("script env = %v", got)
		}
		if len(f.setupOpts) != 1 {
			t.Fatalf("setup ran %d times", len(f.setupOpts))
		}
		want := services.SetupOptions{Tailscale: true, NoRestart: true, ConfigDir: f.p.configDir}
		if f.setupOpts[0] != want {
			t.Errorf("setup options = %+v, want only Tailscale and NoRestart: %+v", f.setupOpts[0], want)
		}
		doc := f.doc()
		if doc.Source != "tailscale" || doc.Version != "1.106.5" || doc.InstalledAt == nil || !doc.InstalledAt.Equal(f.p.now()) {
			t.Errorf("package.json = %+v", doc)
		}
		if doc.LastRemoval != nil {
			t.Errorf("the last removal outlived an install: %+v", doc.LastRemoval)
		}
	})
	t.Run("a script that fails sets nothing up", func(t *testing.T) {
		f := newTSFixture(t)
		f.scriptErr = errors.New("the install script failed")
		if err := f.p.install(t.Context()); err == nil {
			t.Fatal("no error")
		}
		if slices.Contains(f.events, "setup") {
			t.Errorf("setup ran after a failed script: %v", f.events)
		}
		if _, err := os.Stat(f.p.docPath()); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("package.json written for a failed install: %v", err)
		}
	})
	t.Run("a script that leaves no daemon is a failure", func(t *testing.T) {
		f := newTSFixture(t)
		f.haveTailscd = false
		err := f.p.install(t.Context())
		if err == nil || !strings.Contains(err.Error(), "tailscaled is not on this router") {
			t.Fatalf("err = %v", err)
		}
		if slices.Contains(f.events, "setup") {
			t.Errorf("setup ran with no daemon: %v", f.events)
		}
	})
	t.Run("an existing package's source is recorded as the script says", func(t *testing.T) {
		f := newTSFixture(t)
		f.printed = "source=existing\nversion=1.80.0\n"
		if err := f.p.install(t.Context()); err != nil {
			t.Fatal(err)
		}
		if doc := f.doc(); doc.Source != "existing" || doc.Version != "1.80.0" {
			t.Errorf("package.json = %+v", doc)
		}
	})
}

// A removal that finds no state to log out of keeps what an earlier try of
// the same removal said, but not what a removal before an install said.
func TestTailscalePackageInstallEndsTheLastRemovalsWord(t *testing.T) {
	f := newTSFixture(t)
	f.writeState()
	f.states = []string{"Running"}
	f.logoutErrs = []error{errors.New("x"), errors.New("x")}
	if err := f.p.remove(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.doc().LastRemoval.Logout; !strings.HasPrefix(got, "failed: ") {
		t.Fatalf("logout = %q", got)
	}
	if err := f.p.install(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Turned on, never signed in, turned off again: no state, no word of its own.
	if err := f.p.remove(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.doc().LastRemoval.Logout; got != "skipped" {
		t.Errorf("logout = %q, want skipped and not the word of the removal before the install", got)
	}
}

func TestTailscalePackageRepo(t *testing.T) {
	f := newTSFixture(t)
	if err := f.p.repo(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.events, []string{"script repo"}) {
		t.Errorf("steps = %v", f.events)
	}
	if !slices.Contains(f.scriptEnv[0], "OSTIOLE_IGNORE_KERNEL=1") {
		t.Errorf("script env = %v", f.scriptEnv[0])
	}
	f.scriptErr = errors.New("rpm --import failed")
	if err := f.p.repo(t.Context()); err == nil {
		t.Error("a failed repository job was not an error")
	}
}

func TestScriptValue(t *testing.T) {
	out := "noise source=ignored\n  version=0.0.1\nversion=1.2.3 \nsource=tailscale\r\n"
	if got := scriptValue(out, "source"); got != "tailscale" {
		t.Errorf("source = %q", got)
	}
	if got := scriptValue(out, "version"); got != "1.2.3" {
		t.Errorf("version = %q: an indented line is not the script's", got)
	}
	if got := scriptValue(out, "repo"); got != "" {
		t.Errorf("repo = %q", got)
	}
}

// A package manager's output comes before what the script reports at its
// end, so a line of it that looks like a report must not win.
func TestScriptValueTakesTheLastLine(t *testing.T) {
	out := "Setting up tailscale\nsource=ignored\nversion=0.0.1\nunpacking\nsource=tailscale\nversion=1.106.5\n"
	if got := scriptValue(out, "source"); got != "tailscale" {
		t.Errorf("source = %q", got)
	}
	if got := scriptValue(out, "version"); got != "1.106.5" {
		t.Errorf("version = %q", got)
	}

	f := newTSFixture(t)
	f.printed = "source=ignored\nversion=0.0.1\nsource=tailscale\nversion=1.106.5\n"
	if err := f.p.install(t.Context()); err != nil {
		t.Fatal(err)
	}
	if doc := f.doc(); doc.Source != "tailscale" || doc.Version != "1.106.5" {
		t.Errorf("package.json = %+v", doc)
	}
}

func TestTailscalePackageCommand(t *testing.T) {
	root := newRootCmd()
	cmd, _, err := root.Find([]string{"tailscale-package"})
	if err != nil || cmd.Name() != "tailscale-package" {
		t.Fatalf("not registered: %v", err)
	}
	if !cmd.Hidden {
		t.Error("the job's command shows in the help")
	}

	for _, args := range [][]string{
		{"tailscale-package"},
		{"tailscale-package", "purge"},
		{"tailscale-package", "install", "remove"},
	} {
		c := newRootCmd()
		c.SetArgs(args)
		c.SetOut(io.Discard)
		c.SetErr(io.Discard)
		if err := c.Execute(); err == nil {
			t.Errorf("%v ran", args)
		}
	}

	// Whoever runs the tests, a plain user is refused before anything runs.
	prev := tsPackageEuid
	t.Cleanup(func() { tsPackageEuid = prev })
	tsPackageEuid = func() int { return 1000 }
	for _, action := range []string{"install", "remove", "repo"} {
		c := newRootCmd()
		c.SetArgs([]string{"tailscale-package", action})
		c.SetOut(io.Discard)
		c.SetErr(io.Discard)
		if err := c.Execute(); err == nil || !strings.Contains(err.Error(), "must run as root") {
			t.Errorf("%s as a plain user: %v", action, err)
		}
	}
}

// A daemon that ignores the request to end is killed once the wait is up, and
// Stop does not return before it is gone.
func TestSpawnedTailscaledIsStoppedWithABoundedWait(t *testing.T) {
	ready := filepath.Join(t.TempDir(), "ready")
	child, err := spawnTailscaled(t.Context(), io.Discard, "/bin/sh", "-c", "trap '' TERM; : > "+ready+"; exec sleep 60")
	if err != nil {
		t.Fatal(err)
	}
	for range 500 {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	pid := child.(*execChild).cmd.Process.Pid
	start := time.Now()
	child.Stop(150 * time.Millisecond)
	if took := time.Since(start); took < 100*time.Millisecond || took > 10*time.Second {
		t.Errorf("Stop took %v", took)
	}
	if err := syscall.Kill(pid, 0); err == nil {
		t.Error("the child is still running")
	}

	// One that does end is not made to wait out the grace.
	quick, err := spawnTailscaled(t.Context(), io.Discard, "/bin/sh", "-c", "exec sleep 60")
	if err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	quick.Stop(30 * time.Second)
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("a daemon that ends on request took %v", took)
	}
}

// Not parallel: it swaps what the purge runs and looks for.
func TestPurgeTailscaleRepo(t *testing.T) {
	type run struct {
		printed string
		err     error
		daemon  string
		// busy is how many times a job unit reads as running; -1 is for good.
		busy map[string]int
		// unread is how many times a read of a job unit fails; -1 is for good.
		unread map[string]int
		// hang and immortal are the units a stop does not end, and a kill does not.
		hang, immortal map[string]bool
		// cancelOn is the step after which the purge is cancelled, "" for never.
		cancelOn string
		// daemonUp is whether ostiole.service runs when the purge begins, and
		// startFails whether starting it again fails.
		daemonUp, startFails bool
	}
	type result struct {
		out, errOut string
		env         []string
		events      []string
		err         error
		// scriptCancelled is whether the script's context was cancelled while it ran.
		scriptCancelled bool
		// startCancelled is whether the daemon was started on a cancelled context.
		startCancelled bool
	}
	do := func(t *testing.T, r run) result {
		t.Helper()
		prevRun, prevScript, prevFind, prevWaits := purgeRun, purgeScript, purgeFindTailscaled, purgeWaits
		t.Cleanup(func() {
			purgeRun, purgeScript, purgeFindTailscaled, purgeWaits = prevRun, prevScript, prevFind, prevWaits
		})
		purgeWaits.install, purgeWaits.remove, purgeWaits.poll = 5*time.Second, 30*time.Millisecond, time.Millisecond
		purgeWaits.stop, purgeWaits.gone = 20*time.Millisecond, 40*time.Millisecond
		var res result
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		note := func(e string) {
			res.events = append(res.events, e)
			if e == r.cancelOn {
				cancel()
			}
		}
		sys := &purgeSystemctl{busy: r.busy, unread: r.unread, hang: r.hang, immortal: r.immortal, log: note,
			daemonUp: r.daemonUp, startFails: r.startFails}
		purgeRun = sys
		purgeScript = func(sctx context.Context, stdout, _ io.Writer, e []string, args ...string) error {
			note("script")
			res.scriptCancelled = sctx.Err() != nil
			res.env = e
			if len(args) != 0 {
				t.Errorf("the script was given arguments: %v", args)
			}
			_, _ = io.WriteString(stdout, r.printed)
			return r.err
		}
		purgeFindTailscaled = func(name string) string {
			if name != "tailscaled" {
				t.Errorf("looked for %q", name)
			}
			return r.daemon
		}
		var o, e bytes.Buffer
		res.err = purgeTailscaleRepo(ctx, &o, &e)
		res.out, res.errOut = o.String(), e.String()
		res.startCancelled = sys.startCancelled
		if res.err != nil && r.cancelOn == "" {
			t.Errorf("an uncancelled purge returned %v", res.err)
		}
		return res
	}
	const sentence = "Tailscale's package stays. Its repository and key are gone, so it gets no more updates from Tailscale.\n"
	count := func(events []string, want string) (n int) {
		for _, e := range events {
			if e == want {
				n++
			}
		}
		return n
	}

	t.Run("a repository removed while the package stays", func(t *testing.T) {
		res := do(t, run{printed: "repo=removed\n", daemon: fakeTailscaled})
		if res.out != sentence || res.errOut != "" {
			t.Errorf("out = %q, err = %q", res.out, res.errOut)
		}
		for _, want := range []string{"OSTIOLE_TAILSCALE=repo-remove", "OSTIOLE_IGNORE_KERNEL=1"} {
			if !slices.Contains(res.env, want) {
				t.Errorf("env %v lacks %s", res.env, want)
			}
		}
	})
	t.Run("the daemon stops first, and with no job running nothing else is cut off", func(t *testing.T) {
		res := do(t, run{printed: "repo=removed\n", daemon: fakeTailscaled})
		want := []string{
			"stop ostiole.service",
			"show ostiole-tailscale-install",
			"show ostiole-tailscale-remove",
			"stop ostiole-tailscale-repo",
			"show ostiole-tailscale-repo",
			"script",
		}
		if !slices.Equal(res.events, want) {
			t.Errorf("steps:\n%s\nwant:\n%s", strings.Join(res.events, "\n"), strings.Join(want, "\n"))
		}
	})
	t.Run("a job that is running is waited for, not stopped", func(t *testing.T) {
		res := do(t, run{printed: "repo=removed\n", daemon: fakeTailscaled,
			busy: map[string]int{"ostiole-tailscale-install": 3}})
		if res.events[0] != "stop ostiole.service" || res.events[len(res.events)-1] != "script" {
			t.Errorf("steps = %v", res.events)
		}
		if n := count(res.events, "show ostiole-tailscale-install"); n != 4 {
			t.Errorf("the unit was read %d times, want 4 (3 running, then one that sees it ended)", n)
		}
		if slices.Contains(res.events, "stop ostiole-tailscale-install") {
			t.Errorf("a running install was stopped: %v", res.events)
		}
		if !strings.Contains(res.out, "waiting for ostiole-tailscale-install to end") || res.errOut != "" {
			t.Errorf("out = %q, err = %q", res.out, res.errOut)
		}
	})
	t.Run("a job that does not end is stopped, with a warning, and the repository still goes", func(t *testing.T) {
		res := do(t, run{printed: "repo=removed\n", daemon: fakeTailscaled,
			busy: map[string]int{"ostiole-tailscale-remove": -1}})
		stop := slices.Index(res.events, "stop ostiole-tailscale-remove")
		if stop < 0 || stop > slices.Index(res.events, "script") || res.events[len(res.events)-1] != "script" {
			t.Errorf("steps = %v", res.events)
		}
		if !strings.HasPrefix(res.errOut, "warning: ostiole-tailscale-remove did not end within 30ms") {
			t.Errorf("err = %q", res.errOut)
		}
		if res.out == "" || !strings.HasSuffix(res.out, sentence) {
			t.Errorf("out = %q", res.out)
		}
	})
	t.Run("a read that fails is read again, not taken for the end of the job", func(t *testing.T) {
		res := do(t, run{printed: "repo=removed\n", daemon: fakeTailscaled,
			unread: map[string]int{"ostiole-tailscale-install": 2}})
		if n := count(res.events, "show ostiole-tailscale-install"); n != 3 {
			t.Errorf("the unit was read %d times, want 3 (two that failed, then one that saw it ended)", n)
		}
		if slices.Contains(res.events, "stop ostiole-tailscale-install") || res.events[len(res.events)-1] != "script" {
			t.Errorf("steps = %v", res.events)
		}
		if !strings.Contains(res.out, "waiting for ostiole-tailscale-install to end") || res.errOut != "" {
			t.Errorf("out = %q, err = %q", res.out, res.errOut)
		}
	})
	t.Run("a read that never works is a job that does not end", func(t *testing.T) {
		res := do(t, run{printed: "repo=removed\n", daemon: fakeTailscaled,
			unread: map[string]int{"ostiole-tailscale-remove": -1}})
		stop := slices.Index(res.events, "stop ostiole-tailscale-remove")
		if stop < 0 || stop > slices.Index(res.events, "script") || res.events[len(res.events)-1] != "script" {
			t.Errorf("steps = %v", res.events)
		}
		if !strings.HasPrefix(res.errOut, "warning: ostiole-tailscale-remove did not end within 30ms") {
			t.Errorf("err = %q", res.errOut)
		}
	})
	t.Run("the repository job is stopped at once, not waited for", func(t *testing.T) {
		res := do(t, run{daemon: fakeTailscaled, busy: map[string]int{"ostiole-tailscale-repo": -1}})
		stop, read := slices.Index(res.events, "stop ostiole-tailscale-repo"), slices.Index(res.events, "show ostiole-tailscale-repo")
		if count(res.events, "stop ostiole-tailscale-repo") != 1 || stop < 0 || read < stop || res.errOut != "" {
			t.Errorf("steps = %v, err = %q", res.events, res.errOut)
		}
		if slices.ContainsFunc(res.events, func(e string) bool { return strings.HasPrefix(e, "kill ") }) {
			t.Errorf("a job that ended on the stop was killed: %v", res.events)
		}
	})
	// systemctl is cut off at the limit while systemd goes on waiting for the
	// job to answer SIGTERM, so the unit is still there when the stop returns.
	t.Run("a stop that is cut off is followed by a kill, and the repository waits for the unit to be gone", func(t *testing.T) {
		for _, unit := range []string{"ostiole-tailscale-remove", "ostiole-tailscale-repo"} {
			res := do(t, run{printed: "repo=removed\n", daemon: fakeTailscaled,
				busy: map[string]int{unit: -1}, hang: map[string]bool{unit: true}})
			stop := slices.Index(res.events, "stop "+unit)
			kill := slices.Index(res.events, "kill -s SIGKILL "+unit)
			if stop < 0 || kill < stop || res.events[len(res.events)-1] != "script" {
				t.Fatalf("%s: steps = %v", unit, res.events)
			}
			// It is read as ended after the kill, and only then does the script run.
			ended := slices.Index(res.events[kill:], "show "+unit)
			if ended < 0 || kill+ended > slices.Index(res.events, "script") {
				t.Errorf("%s: no read of the unit between the kill and the script: %v", unit, res.events)
			}
			if !strings.Contains(res.errOut, "warning: "+unit+" did not end when it was stopped, so it is killed") ||
				strings.Contains(res.errOut, "not seen to end") {
				t.Errorf("%s: err = %q", unit, res.errOut)
			}
			if !strings.HasSuffix(res.out, sentence) {
				t.Errorf("%s: out = %q", unit, res.out)
			}
		}
	})
	t.Run("a job that outlives the kill is said to, and the repository still goes", func(t *testing.T) {
		const unit = "ostiole-tailscale-repo"
		res := do(t, run{printed: "repo=removed\n", daemon: fakeTailscaled,
			busy: map[string]int{unit: -1}, hang: map[string]bool{unit: true}, immortal: map[string]bool{unit: true}})
		kill := slices.Index(res.events, "kill -s SIGKILL "+unit)
		if kill < 0 || count(res.events[kill:], "show "+unit) < 2 || res.events[len(res.events)-1] != "script" {
			t.Fatalf("steps = %v", res.events)
		}
		if !strings.Contains(res.errOut, "warning: "+unit+" was not seen to end after it was killed") {
			t.Errorf("err = %q", res.errOut)
		}
	})
	// A Ctrl-C leaves the repository where it is and ends the purge, before
	// anything else of it is removed. A package job that runs is not cut off
	// for it, and a job nobody saw running is not warned of.
	t.Run("a purge cancelled while it waits leaves the jobs as they are and returns the error", func(t *testing.T) {
		for _, tc := range []struct {
			on   string
			busy map[string]int
		}{
			{"stop ostiole.service", map[string]int{"ostiole-tailscale-remove": -1}},
			{"show ostiole-tailscale-install", map[string]int{"ostiole-tailscale-install": -1}},
			{"show ostiole-tailscale-remove", map[string]int{"ostiole-tailscale-remove": -1}},
		} {
			res := do(t, run{printed: "repo=removed\n", daemon: fakeTailscaled, busy: tc.busy, cancelOn: tc.on})
			if !errors.Is(res.err, context.Canceled) {
				t.Errorf("cancelled on %q: err = %v", tc.on, res.err)
			}
			if slices.Contains(res.events, "script") || strings.Contains(res.out, sentence) {
				t.Errorf("cancelled on %q: the script ran: steps %v, out %q", tc.on, res.events, res.out)
			}
			for _, e := range res.events {
				if strings.HasPrefix(e, "stop ostiole-tailscale") || strings.HasPrefix(e, "kill ") {
					t.Errorf("cancelled on %q: %q, a job was cut off: %v", tc.on, e, res.events)
				}
			}
			if res.errOut != "" {
				t.Errorf("cancelled on %q: err = %q, want nothing", tc.on, res.errOut)
			}
		}
		// Cancelled while the install job runs, the removal is not even looked at.
		res := do(t, run{daemon: fakeTailscaled, busy: map[string]int{"ostiole-tailscale-install": -1}, cancelOn: "show ostiole-tailscale-install"})
		if slices.Contains(res.events, "show ostiole-tailscale-remove") {
			t.Errorf("went on to the removal: %v", res.events)
		}
	})
	t.Run("a cancel before the removal says nothing was removed", func(t *testing.T) {
		res := do(t, run{printed: "repo=removed\n", daemon: fakeTailscaled, cancelOn: "show ostiole-tailscale-repo"})
		if res.err == nil || !strings.HasPrefix(res.err.Error(), "purge cancelled before it removed anything: ") || !errors.Is(res.err, context.Canceled) {
			t.Errorf("err = %v", res.err)
		}
	})
	// The removal that has started is let finish: stopped halfway it leaves the
	// key behind. What it did is said, whichever way it ended.
	t.Run("a cancel once the removal started lets it finish and says it ran", func(t *testing.T) {
		for _, tc := range []struct {
			name, printed string
			err           error
			out, errOut   string
		}{
			{"removed", "repo=removed\n", nil, sentence, ""},
			{"nothing to remove", "", nil, "", ""},
			{"failed", "", errors.New("the install script failed: exit status 1"), "", "warning: could not remove Ostiole's Tailscale repository: the install script failed: exit status 1\n"},
		} {
			res := do(t, run{printed: tc.printed, err: tc.err, daemon: fakeTailscaled, cancelOn: "script"})
			if res.scriptCancelled {
				t.Errorf("%s: the script ran on the cancelled context", tc.name)
			}
			if res.err == nil || !strings.HasPrefix(res.err.Error(), "purge cancelled once the Tailscale repository removal had run; nothing else was removed: ") ||
				!errors.Is(res.err, context.Canceled) {
				t.Errorf("%s: err = %v", tc.name, res.err)
			}
			if !strings.HasSuffix(res.out, tc.out) || res.errOut != tc.errOut {
				t.Errorf("%s: out = %q, err = %q", tc.name, res.out, res.errOut)
			}
		}
	})
	// The daemon was stopped so it starts no job, and a purge that ends there
	// leaves it stopped for nobody to notice, unless it is started again.
	t.Run("a cancelled purge starts the daemon again, on a live context, and says so", func(t *testing.T) {
		for _, on := range []string{"stop ostiole.service", "show ostiole-tailscale-remove", "stop ostiole-tailscale-repo", "script"} {
			res := do(t, run{printed: "repo=removed\n", daemon: fakeTailscaled, daemonUp: true, cancelOn: on})
			stop, start := slices.Index(res.events, "stop ostiole.service"), slices.Index(res.events, "start ostiole.service")
			if stop < 0 || start < stop || res.startCancelled {
				t.Errorf("cancelled on %q: steps %v, started on a cancelled context: %v", on, res.events, res.startCancelled)
			}
			if !strings.HasSuffix(res.out, "ostiole.service started again\n") || res.errOut != "" {
				t.Errorf("cancelled on %q: out = %q, err = %q", on, res.out, res.errOut)
			}
		}
	})
	t.Run("a daemon that did not run is not started", func(t *testing.T) {
		res := do(t, run{daemon: fakeTailscaled, cancelOn: "stop ostiole.service"})
		if res.err == nil || slices.Contains(res.events, "start ostiole.service") || strings.Contains(res.out, "started again") {
			t.Errorf("err = %v, steps %v, out %q", res.err, res.events, res.out)
		}
	})
	t.Run("a daemon that does not start is a warning with the command, and the cancel still returns", func(t *testing.T) {
		res := do(t, run{daemon: fakeTailscaled, daemonUp: true, startFails: true, cancelOn: "stop ostiole.service"})
		if !errors.Is(res.err, context.Canceled) || strings.Contains(res.out, "started again") ||
			!strings.Contains(res.errOut, "warning: could not start ostiole.service again: Job for ostiole.service failed.; run: systemctl start ostiole.service\n") {
			t.Errorf("err = %v, out %q, stderr %q", res.err, res.out, res.errOut)
		}
	})
	t.Run("a purge that is not cancelled leaves the daemon stopped", func(t *testing.T) {
		res := do(t, run{printed: "repo=removed\n", daemon: fakeTailscaled, daemonUp: true})
		if slices.Contains(res.events, "start ostiole.service") || strings.Contains(res.out, "started again") {
			t.Errorf("steps %v, out %q", res.events, res.out)
		}
	})
	t.Run("a repository removed and no daemon", func(t *testing.T) {
		if res := do(t, run{printed: "repo=removed\n"}); res.out != "" {
			t.Errorf("out = %q", res.out)
		}
	})
	t.Run("nothing to remove: Arch, or a router on its distribution's package", func(t *testing.T) {
		res := do(t, run{daemon: fakeTailscaled})
		if res.out != "" || res.errOut != "" {
			t.Errorf("out = %q, err = %q", res.out, res.errOut)
		}
	})
	t.Run("a failure is a warning and says nothing of the repository", func(t *testing.T) {
		res := do(t, run{printed: "repo=removed\n", err: errors.New("the install script failed: exit status 1"), daemon: fakeTailscaled})
		if res.out != "" {
			t.Errorf("out = %q", res.out)
		}
		if !strings.HasPrefix(res.errOut, "warning: ") || !strings.Contains(res.errOut, "exit status 1") {
			t.Errorf("err = %q", res.errOut)
		}
	})
}

// Ctrl-C and SIGTERM end the purge like a cancel: a job that runs is left
// alone, the daemon is started again and the error comes back, where the
// process used to die with the daemon stopped. Not parallel: it swaps what the
// purge runs, and it signals the test binary, which the purge has taken
// the signals of by then.
func TestPurgeTailscaleRepoOnSignal(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			prevRun, prevScript, prevWaits := purgeRun, purgeScript, purgeWaits
			t.Cleanup(func() { purgeRun, purgeScript, purgeWaits = prevRun, prevScript, prevWaits })
			purgeWaits.poll, purgeWaits.install = time.Millisecond, time.Minute
			var events []string
			var sent bool
			purgeRun = &purgeSystemctl{busy: map[string]int{"ostiole-tailscale-install": -1}, daemonUp: true,
				log: func(e string) {
					events = append(events, e)
					if e == "show ostiole-tailscale-install" && !sent {
						sent = true
						if err := syscall.Kill(os.Getpid(), sig); err != nil {
							t.Error(err)
						}
					}
				}}
			purgeScript = func(context.Context, io.Writer, io.Writer, []string, ...string) error {
				events = append(events, "script")
				return nil
			}
			var out, errOut bytes.Buffer
			done := make(chan error, 1)
			go func() { done <- purgeTailscaleRepoOnSignal(t.Context(), &out, &errOut) }()
			var err error
			select {
			case err = <-done:
			case <-time.After(30 * time.Second):
				t.Fatal("the purge went on waiting for the job after the signal")
			}
			if !errors.Is(err, context.Canceled) || !strings.HasPrefix(err.Error(), "purge cancelled before it removed anything: ") {
				t.Errorf("err = %v", err)
			}
			if slices.Contains(events, "script") || slices.Contains(events, "stop ostiole-tailscale-install") || !slices.Contains(events, "start ostiole.service") {
				t.Errorf("steps = %v", events)
			}
			if errOut.Len() != 0 || !strings.HasSuffix(out.String(), "ostiole.service started again\n") {
				t.Errorf("out = %q, err = %q", out.String(), errOut.String())
			}
		})
	}
}

// purgeSystemctl answers a purge's systemctl. A stop of a unit that is not
// loaded fails, as one does, and a stop of a unit that runs ends it. A job
// unit reads as running for as many questions as busy says.
type purgeSystemctl struct {
	busy map[string]int
	// unread is how many reads of a job unit fail with no output, as when
	// systemd's bus is gone for a moment.
	unread map[string]int
	// hang lists the units a stop does not end: systemctl waits on the job
	// until it is cut off, and only a kill ends it, except for an immortal
	// unit, which nothing ends.
	hang, immortal map[string]bool
	// daemonUp is whether ostiole.service runs: a stop ends it and a start
	// brings it back, unless startFails.
	daemonUp, startFails bool
	startCancelled       bool
	log                  func(string)
}

func (r *purgeSystemctl) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name != "systemctl" || len(args) < 2 {
		return nil, errors.New("not systemctl")
	}
	unit := args[len(args)-1]
	switch args[0] {
	case "show":
		r.log(args[0] + " " + args[1])
		if n := r.unread[args[1]]; n != 0 {
			if n > 0 {
				r.unread[args[1]] = n - 1
			}
			return nil, errors.New("Failed to connect to bus")
		}
		if n := r.busy[args[1]]; n != 0 {
			if n > 0 {
				r.busy[args[1]] = n - 1
			}
			return []byte("ActiveState=activating\nSubState=start\n"), nil
		}
		return []byte("ActiveState=active\nSubState=exited\n"), nil
	case "is-active":
		if r.daemonUp {
			return []byte("active\n"), nil
		}
		return []byte("inactive\n"), errors.New("exit status 3")
	case "start":
		r.log(args[0] + " " + args[1])
		r.startCancelled = ctx.Err() != nil
		if r.startFails {
			return []byte("Job for ostiole.service failed.\n"), errors.New("exit status 1")
		}
		r.daemonUp = true
		return nil, nil
	case "stop":
		r.log(args[0] + " " + args[1])
		if unit == "ostiole.service" {
			r.daemonUp = false
		}
		if r.hang[unit] {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if r.busy[unit] != 0 {
			r.busy[unit] = 0
			return nil, nil
		}
	case "kill":
		r.log(strings.Join(args, " "))
		if r.busy[unit] != 0 && !r.immortal[unit] {
			r.busy[unit] = 0
			return nil, nil
		}
		return nil, nil
	default:
		r.log(args[0] + " " + args[1])
	}
	return []byte("Unit not loaded.\n"), errors.New("exit status 5")
}

// purgeProbe reads a job unit as running until it is stopped, and notes the
// context each stop of it gets.
type purgeProbe struct {
	reads  int
	cancel func()
	// cancelOn is the read at which the purge is cancelled; 0 is never.
	cancelOn int
	stops    []probedStop
	stopped  bool
}

type probedStop struct {
	cancelled bool
	left      time.Duration
	deadline  bool
}

func (p *purgeProbe) Run(ctx context.Context, _ string, args ...string) ([]byte, error) {
	switch args[0] {
	case "show":
		if p.stopped {
			return []byte("ActiveState=inactive\nSubState=dead\n"), nil
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p.reads++
		if p.reads == p.cancelOn {
			p.cancel()
		}
		return []byte("ActiveState=activating\nSubState=start\n"), nil
	case "stop":
		d, ok := ctx.Deadline()
		p.stops = append(p.stops, probedStop{ctx.Err() != nil, time.Until(d), ok})
		p.stopped = true
	}
	return nil, nil
}

// A purge that is cancelled leaves a job that runs to finish, and says nothing
// of a job it did not see running. Not parallel: it swaps what the purge runs.
func TestPurgeEndJobWhenCancelled(t *testing.T) {
	prevRun, prevWaits := purgeRun, purgeWaits
	t.Cleanup(func() { purgeRun, purgeWaits = prevRun, prevWaits })
	purgeWaits.poll, purgeWaits.stop, purgeWaits.gone = time.Millisecond, time.Minute, time.Second

	for _, tc := range []struct {
		name     string
		cancelOn int // the read after which it is cancelled; 0 is before the first
		reads    int
	}{
		{"before the first read", 0, 0},
		{"while it waits", 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			probe := &purgeProbe{cancel: cancel, cancelOn: tc.cancelOn}
			if tc.cancelOn == 0 {
				cancel()
			}
			purgeRun = probe
			var out, errOut bytes.Buffer
			start := time.Now()
			purgeEndJob(ctx, &out, &errOut, "ostiole-tailscale-install", time.Hour)
			if took := time.Since(start); took > 10*time.Second {
				t.Errorf("waited %v on a cancelled purge", took)
			}
			if probe.reads != tc.reads {
				t.Errorf("the unit was read %d times, want %d", probe.reads, tc.reads)
			}
			if len(probe.stops) != 0 {
				t.Errorf("the job was stopped %d times, want never", len(probe.stops))
			}
			if errOut.Len() != 0 {
				t.Errorf("err = %q, want nothing", errOut.String())
			}
		})
	}
}

// The cache is emptied in place for the package to remove, but a link there
// goes without its target being touched, and a file there goes too.
func TestEmptyDirLeavesALinkedDirectoryAlone(t *testing.T) {
	tmp := t.TempDir()
	target := filepath.Join(tmp, "elsewhere")
	if err := os.MkdirAll(filepath.Join(target, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "keep"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(tmp, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(tmp, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{link, file, filepath.Join(tmp, "absent")} {
		if err := emptyDir(p); err != nil {
			t.Fatalf("emptyDir(%s): %v", p, err)
		}
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s survived: %v", p, err)
		}
	}
	if entries, _ := os.ReadDir(target); len(entries) != 2 {
		t.Fatalf("the link's target lost entries: %v", entries)
	}
	if err := emptyDir(target); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(target); err != nil || len(entries) != 0 {
		t.Errorf("the directory was not emptied: %v %v", entries, err)
	}
}

// Not parallel: reads package-level purgeScript that other purge tests swap.
func TestRunScriptOwnGroupStartsChildInItsOwnGroup(t *testing.T) {
	if reflect.ValueOf(purgeScript).Pointer() != reflect.ValueOf(runScriptOwnGroup).Pointer() {
		t.Error("purgeScript does not use runScriptOwnGroup")
	}
	var out, errOut bytes.Buffer
	if err := runScriptFile(t.Context(), procgrouptest.Script(t), &out, &errOut, nil, true); err != nil {
		t.Fatal(err)
	}
	procgrouptest.WantOwnGroup(t, out.Bytes())
}

func TestRunScriptOwnGroupPipesFileOutputs(t *testing.T) {
	t.Parallel()
	f, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })

	sh, err := scriptCommand(t.Context(), procgrouptest.Script(t), nil, f, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if sh.SysProcAttr == nil || !sh.SysProcAttr.Setpgid {
		t.Error("own-group script did not set Setpgid")
	}
	if sh.Stdout != nil {
		t.Errorf("nil stdout was wrapped as %T, want nil", sh.Stdout)
	}
	if _, isFile := sh.Stderr.(*os.File); isFile {
		t.Error("stderr remained *os.File, which would pass a tty fd to a background group")
	}

	script := filepath.Join(t.TempDir(), "write-err.sh")
	if err := os.WriteFile(script, []byte("echo hi >&2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runScriptFile(t.Context(), script, nil, f, nil, true); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(got)) != "hi" {
		t.Errorf("stderr = %q, want hi", got)
	}
}

func TestRunScriptSharesCallersGroupForRepair(t *testing.T) {
	t.Parallel()
	sh, err := scriptCommand(t.Context(), procgrouptest.Script(t), nil, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if sh.SysProcAttr != nil && sh.SysProcAttr.Setpgid {
		t.Error("repair script set Setpgid, which would break /dev/tty prompts")
	}
	var out, errOut bytes.Buffer
	if err := runScriptFile(t.Context(), procgrouptest.Script(t), &out, &errOut, nil, false); err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(out.String())
	if len(fields) != 2 {
		t.Fatalf("output = %q, want pid and pgid", out.String())
	}
	group, err := strconv.Atoi(fields[1])
	if err != nil {
		t.Fatal(err)
	}
	if group != syscall.Getpgrp() {
		t.Errorf("repair child group = %d, want caller's %d", group, syscall.Getpgrp())
	}
}
