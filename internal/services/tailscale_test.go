package services

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/nft"
	"ostiole/internal/tailscale"
)

// The daemon's environment and the preference list are golden-tested on
// the inputs that join a tailnet; the rest must produce no files at all.
func TestRenderTailscaleGolden(t *testing.T) {
	t.Parallel()
	inputs, _ := filepath.Glob("testdata/*.json")
	for _, in := range inputs {
		name := strings.TrimSuffix(filepath.Base(in), ".json")
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := loadConfig(t, in)
			files, err := (&Tailscale{Dir: "/etc/ostiole/tailscale"}).Render(cfg)
			if err != nil {
				t.Fatal(err)
			}
			golden := strings.TrimSuffix(in, ".json") + ".tailscale"
			if !nft.TailscaleEnabled(cfg) {
				if len(files) != 0 {
					t.Fatalf("no tailnet but rendered %v", files.Names())
				}
				return
			}
			got := files.String()
			if *update {
				if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("missing golden (run with -update): %v", err)
			}
			if got != string(want) {
				t.Errorf("mismatch (run with -update to accept)\n--- got ---\n%s", got)
			}
		})
	}
}

// setRunner records what `tailscale set` was given.
type setRunner struct {
	args  []string
	calls [][]string
	err   error
}

func (s *setRunner) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	s.args = args
	s.calls = append(s.calls, args)
	return nil, s.err
}

func (s *setRunner) Stream(context.Context, string, ...string) (io.ReadCloser, func() error, error) {
	return nil, nil, errors.New("not used")
}

func tailscaleBackend(t *testing.T) (*Tailscale, *fakeCmd, *setRunner) {
	t.Helper()
	cmd := &fakeCmd{installed: true}
	run := &setRunner{}
	return &Tailscale{
		Dir: t.TempDir(), Cmd: cmd,
		Client:   &tailscale.Client{Bin: "tailscale", Run: run},
		LookPath: func(string) string { return "/usr/sbin/tailscaled" },
	}, cmd, run
}

// jobCmd answers systemctl's question about the job units: running says
// which of them are mid-run, and every other one has finished and stayed,
// as a oneshot unit with RemainAfterExit does. unread is how many questions
// about a unit get no answer, as when systemd drops its bus; -1 is for good.
type jobCmd struct {
	*fakeCmd
	running map[string]bool
	unread  map[string]int
}

func (j *jobCmd) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name == "systemctl" && len(args) > 1 && args[0] == "show" {
		j.calls = append(j.calls, append([]string{name}, args...))
		if n := j.unread[args[1]]; n != 0 {
			if n > 0 {
				j.unread[args[1]] = n - 1
			}
			return []byte("Failed to connect to bus: No such file or directory\n"), errors.New("exit status 1")
		}
		if j.running[args[1]] {
			return []byte("ActiveState=activating\nSubState=start\n"), nil
		}
		return []byte("ActiveState=active\nSubState=exited\n"), nil
	}
	return j.fakeCmd.Run(ctx, name, args...)
}

func tailscaleBackendWithJobs(t *testing.T, running ...string) (*Tailscale, *jobCmd, *setRunner) {
	t.Helper()
	ts, cmd, run := tailscaleBackend(t)
	jc := &jobCmd{fakeCmd: cmd, running: map[string]bool{}, unread: map[string]int{}}
	for _, unit := range running {
		jc.running[unit] = true
	}
	ts.Cmd = jc
	return ts, jc, run
}

// tailscaled writes only its own directories and opens only the tun device.
func TestTailscaleUnitIsSandboxed(t *testing.T) {
	t.Parallel()
	sandboxed(t, TailscaleUnitContent("/usr/sbin/tailscaled", "/etc/ostiole/tailscale"),
		"CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE",
		"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
		"DevicePolicy=closed", "DeviceAllow=/dev/net/tun rw", "StateDirectory=tailscale")
}

func TestTailscaleApplyStartsTheUnitAndPushesThePreferences(t *testing.T) {
	t.Parallel()
	ts, cmd, run := tailscaleBackend(t)
	files, err := ts.Render(loadConfig(t, "testdata/tailscale.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.Apply(t.Context(), files); err != nil {
		t.Fatal(err)
	}
	if !cmd.has("systemctl", "enable", "--now", TailscaleUnit) {
		t.Errorf("unit not enabled: %v", cmd.calls)
	}
	if !cmd.has("systemctl", "restart", TailscaleUnit) {
		t.Errorf("a first apply did not start the daemon: %v", cmd.calls)
	}
	argv := strings.Join(run.args, " ")
	for _, want := range []string{"set", "--netfilter-mode=off", "--hostname=gateway",
		"--advertise-routes=192.168.1.0/24", "--advertise-exit-node=true"} {
		if !strings.Contains(argv, want) {
			t.Errorf("missing %s in %s", want, argv)
		}
	}
	if raw, err := os.ReadFile(ts.EnvPath()); err != nil || !strings.Contains(string(raw), "PORT=41641") {
		t.Errorf("env file = %q, %v", raw, err)
	}

	// A second apply of the same configuration leaves the tunnel up.
	cmd.calls = nil
	if err := ts.Apply(t.Context(), files); err != nil {
		t.Fatal(err)
	}
	if cmd.has("systemctl", "restart", TailscaleUnit) {
		t.Errorf("an unchanged apply restarted the daemon: %v", cmd.calls)
	}
}

// Only the unit's own arguments are worth dropping the tunnel for. A
// preference is pushed to the running daemon instead.
func TestTailscaleRestartsOnlyOnAnEnvChange(t *testing.T) {
	t.Parallel()
	ts, cmd, _ := tailscaleBackend(t)
	cfg := loadConfig(t, "testdata/tailscale.json")
	files, err := ts.Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.Apply(t.Context(), files); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		edit    func(*model.Tailscale)
		restart bool
	}{
		{"a route", func(ts *model.Tailscale) { ts.AdvertiseRoutes = []string{"10.0.0.0/8"} }, false},
		{"the port", func(ts *model.Tailscale) { ts.Port = 3478 }, true},
		{"log uploads", func(ts *model.Tailscale) { ts.LogUploads = true }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := loadConfig(t, "testdata/tailscale.json")
			in, _ := next.TailscaleInterface()
			tc.edit(in.Tailscale)
			files, err := ts.Render(next)
			if err != nil {
				t.Fatal(err)
			}
			cmd.calls = nil
			if err := ts.Apply(t.Context(), files); err != nil {
				t.Fatal(err)
			}
			if got := cmd.has("systemctl", "restart", TailscaleUnit); got != tc.restart {
				t.Errorf("restarted = %v, want %v: %v", got, tc.restart, cmd.calls)
			}
			// Put it back so the next case starts from the fixture.
			if err := ts.Apply(t.Context(), mustRender(t, ts, cfg)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func mustRender(t *testing.T, ts *Tailscale, cfg *model.Config) network.Files {
	t.Helper()
	files, err := ts.Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// Leaving the tailnet stops the unit and takes the files away. A router
// that never joined one gets no systemctl at all.
func TestTailscaleApplyRemoval(t *testing.T) {
	t.Parallel()
	ts, cmd, _ := tailscaleBackend(t)
	if err := ts.Apply(t.Context(), mustRender(t, ts, loadConfig(t, "testdata/tailscale.json"))); err != nil {
		t.Fatal(err)
	}
	cmd.calls = nil
	if err := ts.Apply(t.Context(), network.Files{}); err != nil {
		t.Fatal(err)
	}
	if !cmd.has("systemctl", "disable", "--now", TailscaleUnit) {
		t.Errorf("unit not stopped: %v", cmd.calls)
	}
	if _, err := os.Stat(ts.EnvPath()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("env file survived removal: %v", err)
	}

	cmd.calls = nil
	if err := ts.Apply(t.Context(), network.Files{}); err != nil {
		t.Fatal(err)
	}
	if len(cmd.calls) != 0 {
		t.Errorf("a router with no tailnet was touched: %v", cmd.calls)
	}
}

// dnsmasq is what sends tailnet names to MagicDNS, because the daemon is
// told to leave resolv.conf alone.
func TestDnsmasqForwardsTailnetNames(t *testing.T) {
	t.Parallel()
	d := &Dnsmasq{Dir: DefaultDir, Leases: LeaseFile, Resolv: ResolvConf}
	files, err := d.Render(loadConfig(t, "testdata/tailscale.json"))
	if err != nil {
		t.Fatal(err)
	}
	got := files.String()
	for _, want := range []string{
		"server=/ts.net/100.100.100.100\n",
		// dnsmasq makes it a zone per /16 of the /10, 64 to 127, and asks
		// MagicDNS for them over bogus-priv.
		"rev-server=100.64.0.0/10,100.100.100.100\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q:\n%s", want, got)
		}
	}
}

// Turning Tailscale on installs nothing inside an apply: with no daemon on
// the router the files are written and nothing is started, and the apply
// succeeds.
func TestTailscaleApplyWithoutTheDaemonWritesTheFilesOnly(t *testing.T) {
	t.Parallel()
	for name, set := range map[string]func(*Tailscale, *fakeCmd){
		"no unit":   func(_ *Tailscale, cmd *fakeCmd) { cmd.installed = false },
		"no binary": func(ts *Tailscale, _ *fakeCmd) { ts.LookPath = func(string) string { return "" } },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ts, cmd, run := tailscaleBackend(t)
			set(ts, cmd)
			files := mustRender(t, ts, loadConfig(t, "testdata/tailscale.json"))
			if err := ts.Preflight(t.Context(), files); err != nil {
				t.Errorf("Preflight refused a missing daemon: %v", err)
			}
			if err := ts.Apply(t.Context(), files); err != nil {
				t.Fatal(err)
			}
			if !ts.Applied() {
				t.Error("the env file was not written")
			}
			for _, c := range cmd.calls {
				if slices.Contains(c, "enable") || slices.Contains(c, "restart") || slices.Contains(c, "start") {
					t.Errorf("something was started: %v", cmd.calls)
				}
			}
			if len(run.calls) != 0 {
				t.Errorf("preferences pushed to a daemon that is not there: %v", run.calls)
			}
		})
	}
}

// A job at work owns the package manager and is about to change the unit, so
// an apply that slipped past preflight writes its files and starts nothing.
func TestTailscaleApplyDuringAJobStartsNothing(t *testing.T) {
	t.Parallel()
	ts, cmd, run := tailscaleBackendWithJobs(t, TailscaleRemoveUnit)
	files := mustRender(t, ts, loadConfig(t, "testdata/tailscale.json"))
	if err := ts.Apply(t.Context(), files); err != nil {
		t.Fatal(err)
	}
	if !ts.Applied() {
		t.Error("the env file was not written")
	}
	if cmd.has("systemctl", "enable", "--now", TailscaleUnit) || len(run.calls) != 0 {
		t.Errorf("a job was running and the apply started the daemon: %v %v", cmd.calls, run.calls)
	}
}

// A look that gets no answer is not a look that found nothing: systemd drops
// its bus while a package transaction runs. The files are written and the
// daemon is left alone, as with a job at work.
func TestTailscaleApplyWithAnUnreadJobStartsNothing(t *testing.T) {
	t.Parallel()
	ts, jc, run := tailscaleBackendWithJobs(t)
	ts.readPause = time.Nanosecond
	jc.unread[TailscaleRemoveUnit] = -1
	files := mustRender(t, ts, loadConfig(t, "testdata/tailscale.json"))
	if err := ts.Apply(t.Context(), files); err != nil {
		t.Fatal(err)
	}
	if !ts.Applied() {
		t.Error("the env file was not written")
	}
	if jc.has("systemctl", "enable", "--now", TailscaleUnit) || len(run.calls) != 0 {
		t.Errorf("the job could not be read and the apply started the daemon: %v %v", jc.calls, run.calls)
	}
}

// pushOwed reads the word an apply left for the runner; empty when none.
func pushOwed(t *testing.T, ts *Tailscale) string {
	t.Helper()
	raw, err := os.ReadFile(ts.path(tailscalePushName))
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(raw))
}

// An apply that skips its push because a job unit could not be read must not
// fail, and leaves the push for the runner, with the restart a change of env
// owes. A later skip adds to that and never takes the restart away.
func TestTailscaleApplySkippedOnAnUnreadJobOwesItsPush(t *testing.T) {
	t.Parallel()
	ts, jc, _ := tailscaleBackendWithJobs(t)
	ts.readPause = time.Nanosecond
	jc.unread[TailscaleRemoveUnit] = -1
	cfg := loadConfig(t, "testdata/tailscale.json")
	files := mustRender(t, ts, cfg)
	if err := ts.Apply(t.Context(), files); err != nil {
		t.Fatal(err)
	}
	if got := pushOwed(t, ts); got != "restart" {
		t.Fatalf("after a changed env the word is %q, want restart", got)
	}
	// Only the preferences change this time: the restart stays owed.
	next := loadConfig(t, "testdata/tailscale.json")
	in, _ := next.TailscaleInterface()
	in.Tailscale.AdvertiseRoutes = []string{"10.0.0.0/8"}
	if err := ts.Apply(t.Context(), mustRender(t, ts, next)); err != nil {
		t.Fatal(err)
	}
	if got := pushOwed(t, ts); got != "restart" {
		t.Errorf("after a skip that changed only the preferences the word is %q, want restart", got)
	}
	if jc.has("systemctl", "enable", "--now", TailscaleUnit) {
		t.Errorf("the daemon was started: %v", jc.calls)
	}
}

// A skip that changes only the preferences owes the push and no restart.
func TestTailscaleApplySkippedOnAnUnreadJobOwesNoRestartForPreferences(t *testing.T) {
	t.Parallel()
	ts, jc, _ := tailscaleBackendWithJobs(t)
	ts.readPause = time.Nanosecond
	cfg := loadConfig(t, "testdata/tailscale.json")
	if err := ts.Apply(t.Context(), mustRender(t, ts, cfg)); err != nil {
		t.Fatal(err)
	}
	if got := pushOwed(t, ts); got != "" {
		t.Fatalf("a push that worked left %q", got)
	}
	jc.unread[TailscaleInstallUnit] = -1
	in, _ := cfg.TailscaleInterface()
	in.Tailscale.AdvertiseRoutes = []string{"10.0.0.0/8"}
	if err := ts.Apply(t.Context(), mustRender(t, ts, cfg)); err != nil {
		t.Fatal(err)
	}
	if got := pushOwed(t, ts); got != "push" {
		t.Errorf("the word is %q, want push", got)
	}
}

// A job that reads as running is a job: the install order a turn-on commit
// writes brings the daemon up after it, and nothing is owed.
func TestTailscaleApplyDuringAJobOwesNothing(t *testing.T) {
	t.Parallel()
	ts, _, _ := tailscaleBackendWithJobs(t, TailscaleRemoveUnit)
	if err := ts.Apply(t.Context(), mustRender(t, ts, loadConfig(t, "testdata/tailscale.json"))); err != nil {
		t.Fatal(err)
	}
	if got := pushOwed(t, ts); got != "" {
		t.Errorf("a job at work left %q", got)
	}
}

// Nor is anything owed when there is no daemon to push to.
func TestTailscaleApplyWithoutTheDaemonOwesNothing(t *testing.T) {
	t.Parallel()
	ts, cmd, _ := tailscaleBackend(t)
	cmd.installed = false
	if err := ts.Apply(t.Context(), mustRender(t, ts, loadConfig(t, "testdata/tailscale.json"))); err != nil {
		t.Fatal(err)
	}
	if got := pushOwed(t, ts); got != "" {
		t.Errorf("a missing daemon left %q", got)
	}
}

// What a skip left is paid by the next apply that can read the units, with
// the restart even though its own files are equal to what is on disk.
func TestTailscaleApplyPaysAPushOwed(t *testing.T) {
	t.Parallel()
	ts, jc, run := tailscaleBackendWithJobs(t)
	ts.readPause = time.Nanosecond
	files := mustRender(t, ts, loadConfig(t, "testdata/tailscale.json"))
	jc.unread[TailscaleInstallUnit] = -1
	if err := ts.Apply(t.Context(), files); err != nil {
		t.Fatal(err)
	}
	jc.unread[TailscaleInstallUnit] = 0
	jc.calls = nil
	if err := ts.Apply(t.Context(), files); err != nil {
		t.Fatal(err)
	}
	if !jc.has("systemctl", "restart", TailscaleUnit) || len(run.calls) != 1 {
		t.Errorf("the owed restart and push were not made: %v %v", jc.calls, run.calls)
	}
	if got := pushOwed(t, ts); got != "" {
		t.Errorf("the push was made and %q is left", got)
	}
}

// Push makes what a skipped apply left, and only that.
func TestTailscalePush(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T, word string) (*Tailscale, *fakeCmd, *setRunner) {
		t.Helper()
		ts, cmd, run := tailscaleBackend(t)
		for name, body := range mustRender(t, ts, loadConfig(t, "testdata/tailscale.json")) {
			if err := os.WriteFile(ts.path(name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if word != "" {
			if err := os.WriteFile(ts.path(tailscalePushName), []byte(word+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return ts, cmd, run
	}
	t.Run("nothing owed", func(t *testing.T) {
		t.Parallel()
		ts, cmd, run := setup(t, "")
		if tried, err := ts.Push(t.Context()); tried || err != nil {
			t.Errorf("Push = %v, %v", tried, err)
		}
		if len(cmd.calls) != 0 || len(run.calls) != 0 {
			t.Errorf("something ran: %v %v", cmd.calls, run.calls)
		}
	})
	t.Run("a restart for a running daemon", func(t *testing.T) {
		t.Parallel()
		ts, cmd, run := setup(t, "restart")
		cmd.active = true
		if tried, err := ts.Push(t.Context()); !tried || err != nil {
			t.Fatalf("Push = %v, %v", tried, err)
		}
		if !cmd.has("systemctl", "restart", TailscaleUnit) || len(run.calls) != 1 {
			t.Errorf("the restart and the push were not made: %v %v", cmd.calls, run.calls)
		}
		if got := pushOwed(t, ts); got != "" {
			t.Errorf("%q is left", got)
		}
	})
	t.Run("a restart for a stopped daemon is its start", func(t *testing.T) {
		t.Parallel()
		ts, cmd, run := setup(t, "restart")
		if tried, err := ts.Push(t.Context()); !tried || err != nil {
			t.Fatalf("Push = %v, %v", tried, err)
		}
		if !cmd.has("systemctl", "enable", "--now", TailscaleUnit) || cmd.has("systemctl", "restart", TailscaleUnit) || len(run.calls) != 1 {
			t.Errorf("the daemon was not started once: %v %v", cmd.calls, run.calls)
		}
		if got := pushOwed(t, ts); got != "" {
			t.Errorf("%q is left", got)
		}
	})
	t.Run("preferences only", func(t *testing.T) {
		t.Parallel()
		ts, cmd, run := setup(t, "push")
		cmd.active = true
		if tried, err := ts.Push(t.Context()); !tried || err != nil {
			t.Fatalf("Push = %v, %v", tried, err)
		}
		if cmd.has("systemctl", "restart", TailscaleUnit) || len(run.calls) != 1 {
			t.Errorf("a push of the preferences restarted the daemon: %v %v", cmd.calls, run.calls)
		}
	})
	t.Run("a restart that fails stays owed", func(t *testing.T) {
		t.Parallel()
		ts, cmd, run := setup(t, "restart")
		cmd.active = true
		ts.Cmd = restartFailsCmd{cmd}
		if tried, err := ts.Push(t.Context()); !tried || err == nil {
			t.Fatalf("Push = %v, %v, want a failed try", tried, err)
		}
		if len(run.calls) != 0 {
			t.Errorf("pushed past a failed restart: %v", run.calls)
		}
		if got := pushOwed(t, ts); got != "restart" {
			t.Errorf("the word is %q", got)
		}
	})
	// The daemon already runs on the new env, so the retry pushes and does
	// not drop the tunnel again.
	t.Run("a push that fails after the restart stays owed without it", func(t *testing.T) {
		t.Parallel()
		ts, cmd, run := setup(t, "restart")
		cmd.active = true
		run.err = errors.New("socket not ready")
		if tried, err := ts.Push(t.Context()); !tried || err == nil {
			t.Fatalf("Push = %v, %v, want a failed try", tried, err)
		}
		if got := pushOwed(t, ts); got != "push" {
			t.Errorf("the word is %q, want push", got)
		}
		cmd.calls, run.err = nil, nil
		if tried, err := ts.Push(t.Context()); !tried || err != nil {
			t.Fatalf("retry: Push = %v, %v", tried, err)
		}
		if cmd.has("systemctl", "restart", TailscaleUnit) {
			t.Errorf("the retry restarted the daemon again: %v", cmd.calls)
		}
		if got := pushOwed(t, ts); got != "" {
			t.Errorf("%q is left", got)
		}
	})
	t.Run("no daemon to push to keeps it for the install", func(t *testing.T) {
		t.Parallel()
		ts, cmd, _ := setup(t, "restart")
		cmd.installed = false
		if tried, err := ts.Push(t.Context()); tried || err != nil {
			t.Errorf("Push = %v, %v", tried, err)
		}
		if got := pushOwed(t, ts); got != "restart" {
			t.Errorf("the word is %q", got)
		}
	})
	t.Run("Tailscale no longer applied forgets it", func(t *testing.T) {
		t.Parallel()
		ts, cmd, run := setup(t, "restart")
		if err := os.Remove(ts.EnvPath()); err != nil {
			t.Fatal(err)
		}
		if tried, err := ts.Push(t.Context()); tried || err != nil {
			t.Errorf("Push = %v, %v", tried, err)
		}
		if got := pushOwed(t, ts); got != "" {
			t.Errorf("%q is left", got)
		}
		if len(cmd.calls) != 0 || len(run.calls) != 0 {
			t.Errorf("something ran: %v %v", cmd.calls, run.calls)
		}
	})
}

// A turn-off has nothing left to push.
func TestTailscaleApplyOffForgetsAPushOwed(t *testing.T) {
	t.Parallel()
	ts, jc, _ := tailscaleBackendWithJobs(t)
	ts.readPause = time.Nanosecond
	jc.unread[TailscaleInstallUnit] = -1
	if err := ts.Apply(t.Context(), mustRender(t, ts, loadConfig(t, "testdata/tailscale.json"))); err != nil {
		t.Fatal(err)
	}
	if pushOwed(t, ts) == "" {
		t.Fatal("no push was owed to begin with")
	}
	if err := ts.Apply(t.Context(), network.Files{}); err != nil {
		t.Fatal(err)
	}
	if got := pushOwed(t, ts); got != "" {
		t.Errorf("a turn-off left %q", got)
	}
}

// The daemon started by Start runs the files as they are now, so what is owed
// is paid; one that is running still gets its restart.
func TestTailscaleStartPaysAPushOwed(t *testing.T) {
	t.Parallel()
	for _, active := range []bool{false, true} {
		t.Run(fmt.Sprintf("active=%v", active), func(t *testing.T) {
			t.Parallel()
			ts, cmd, _ := tailscaleBackend(t)
			files := mustRender(t, ts, loadConfig(t, "testdata/tailscale.json"))
			for name, body := range files {
				if err := os.WriteFile(ts.path(name), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := ts.owePush(true); err != nil {
				t.Fatal(err)
			}
			cmd.active = active
			if err := ts.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := cmd.has("systemctl", "restart", TailscaleUnit); got != active {
				t.Errorf("restarted = %v, want %v: %v", got, active, cmd.calls)
			}
			if got := pushOwed(t, ts); got != "" {
				t.Errorf("Start left %q", got)
			}
		})
	}
}

// A blip on the second look does not cost the apply its start: the question is
// put again, and the job it finds is not there.
func TestTailscaleApplyAsksAgainAfterAFailedLook(t *testing.T) {
	t.Parallel()
	ts, jc, run := tailscaleBackendWithJobs(t)
	ts.readPause = time.Nanosecond
	jc.unread[TailscaleInstallUnit] = 2
	files := mustRender(t, ts, loadConfig(t, "testdata/tailscale.json"))
	if err := ts.Apply(t.Context(), files); err != nil {
		t.Fatal(err)
	}
	if !jc.has("systemctl", "enable", "--now", TailscaleUnit) || len(run.calls) != 1 {
		t.Errorf("the daemon was not brought up: %v %v", jc.calls, run.calls)
	}
}

func TestTailscalePreflightRefusesAChangeItCannotLookAt(t *testing.T) {
	t.Parallel()
	ts, jc, _ := tailscaleBackendWithJobs(t)
	ts.readPause = time.Nanosecond
	cfg := loadConfig(t, "testdata/tailscale.json")
	if err := ts.Apply(t.Context(), mustRender(t, ts, cfg)); err != nil {
		t.Fatal(err)
	}
	jc.unread[TailscaleInstallUnit] = -1
	if err := ts.Preflight(t.Context(), network.Files{}); err == nil {
		t.Error("a change was let through while the install unit could not be read")
	}
	if err := ts.Preflight(t.Context(), mustRender(t, ts, cfg)); err != nil {
		t.Errorf("no change was refused: %v", err)
	}
}

// Preflight turns away only a change to Tailscale's files, and only while the
// package is installed or removed.
func TestTailscalePreflightRefusesOnlyAChangeDuringAJob(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		running []string
		change  bool
		refused bool
	}{
		{"a change during an install", []string{TailscaleInstallUnit}, true, true},
		{"a change during a removal", []string{TailscaleRemoveUnit}, true, true},
		{"a change during a repository job", []string{TailscaleRepoUnit}, true, false},
		{"no change during a job", []string{TailscaleRemoveUnit}, false, false},
		{"a change with no job", nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ts, _, _ := tailscaleBackendWithJobs(t, tc.running...)
			cfg := loadConfig(t, "testdata/tailscale.json")
			if err := ts.Apply(t.Context(), mustRender(t, ts, cfg)); err != nil {
				t.Fatal(err)
			}
			next := mustRender(t, ts, cfg)
			if tc.change {
				next = network.Files{}
			}
			err := ts.Preflight(t.Context(), next)
			if tc.refused != (err != nil) {
				t.Errorf("Preflight = %v, refused should be %v", err, tc.refused)
			}
			if tc.refused && !strings.Contains(err.Error(), "being installed or removed") {
				t.Errorf("message = %q", err)
			}
		})
	}
}

// The repository job rewrites a key, so a change to the preferences or the
// port goes through, and is pushed, while it runs.
func TestTailscaleApplyDuringTheRepositoryJobPushesThePreferences(t *testing.T) {
	t.Parallel()
	ts, cmd, run := tailscaleBackendWithJobs(t, TailscaleRepoUnit)
	files := mustRender(t, ts, loadConfig(t, "testdata/tailscale.json"))
	if err := ts.Preflight(t.Context(), files); err != nil {
		t.Fatalf("Preflight = %v", err)
	}
	if err := ts.Apply(t.Context(), files); err != nil {
		t.Fatal(err)
	}
	if !cmd.has("systemctl", "enable", "--now", TailscaleUnit) || !cmd.has("systemctl", "restart", TailscaleUnit) || len(run.calls) != 1 {
		t.Errorf("the apply did not bring the daemon up: %v %v", cmd.calls, run.calls)
	}
}

func TestTailscaleInstalledNeedsTheUnitAndTheBinary(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		unit bool
		bin  string
		want bool
	}{
		{"both", true, "/usr/bin/tailscaled", true},
		{"only under sbin", true, "/usr/sbin/tailscaled", true},
		{"the unit of a removed package", true, "", false},
		{"the binary and no unit", false, "/usr/sbin/tailscaled", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ts, cmd, _ := tailscaleBackend(t)
			cmd.installed = tc.unit
			ts.LookPath = func(name string) string {
				if name != "tailscaled" {
					t.Errorf("looked for %q", name)
				}
				return tc.bin
			}
			if got := ts.Installed(t.Context()); got != tc.want {
				t.Errorf("Installed = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestTailscaleStart(t *testing.T) {
	t.Parallel()
	t.Run("brings the daemon up with the preferences an apply wrote", func(t *testing.T) {
		t.Parallel()
		ts, cmd, run := tailscaleBackend(t)
		cmd.installed = false // an apply made before the package was here
		if err := ts.Apply(t.Context(), mustRender(t, ts, loadConfig(t, "testdata/tailscale.json"))); err != nil {
			t.Fatal(err)
		}
		cmd.installed, cmd.calls = true, nil
		if err := ts.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !cmd.has("systemctl", "enable", "--now", TailscaleUnit) {
			t.Errorf("unit not started: %v", cmd.calls)
		}
		if cmd.has("systemctl", "restart", TailscaleUnit) {
			t.Errorf("Start restarted a daemon it had just started: %v", cmd.calls)
		}
		if argv := strings.Join(run.args, " "); !strings.Contains(argv, "--advertise-routes=192.168.1.0/24") {
			t.Errorf("preferences not pushed: %q", argv)
		}
	})
	t.Run("does nothing without env", func(t *testing.T) {
		t.Parallel()
		ts, cmd, run := tailscaleBackend(t)
		if err := ts.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		if len(cmd.calls) != 0 || len(run.calls) != 0 {
			t.Errorf("commands run: %v %v", cmd.calls, run.calls)
		}
	})
	t.Run("does nothing while the daemon is not installed", func(t *testing.T) {
		t.Parallel()
		ts, cmd, run := tailscaleBackend(t)
		if err := ts.Apply(t.Context(), mustRender(t, ts, loadConfig(t, "testdata/tailscale.json"))); err != nil {
			t.Fatal(err)
		}
		ts.LookPath = func(string) string { return "" }
		cmd.calls, run.calls = nil, nil
		if err := ts.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		if cmd.has("systemctl", "enable", "--now", TailscaleUnit) || len(run.calls) != 0 {
			t.Errorf("started with no daemon: %v %v", cmd.calls, run.calls)
		}
	})
}

// The engine replays the turn-off branch whenever it undoes a turn-on, and on
// a router whose package never arrived there is no unit to stop.
func TestTailscaleApplyOffWithNoUnit(t *testing.T) {
	t.Parallel()
	ts, cmd, run := tailscaleBackend(t)
	cmd.installed = false
	if err := ts.Apply(t.Context(), mustRender(t, ts, loadConfig(t, "testdata/tailscale.json"))); err != nil {
		t.Fatal(err)
	}
	cmd.calls = nil
	if err := ts.Apply(t.Context(), network.Files{}); err != nil {
		t.Fatal(err)
	}
	for _, c := range cmd.calls {
		if c[1] != "cat" {
			t.Errorf("systemctl was asked to do %v with no unit", c)
		}
	}
	if len(run.calls) != 0 {
		t.Errorf("shields were put up on a daemon that is not there: %v", run.calls)
	}
	if ts.Applied() {
		t.Error("env survived")
	}
	if _, err := os.Stat(ts.path(tailscalePrefsName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("prefs survived: %v", err)
	}
	if orders, err := LoadTailscaleOrders(ts.Dir); err != nil || !orders.Empty() {
		t.Errorf("orders = %+v, %v", orders, err)
	}
}

// A turn-on that is reverted replays the turn-off branch on a router that has
// the package. Nothing in an apply writes an order, so nothing is removed.
func TestTailscaleRevertedTurnOnLeavesNoOrder(t *testing.T) {
	t.Parallel()
	ts, _, _ := tailscaleBackend(t)
	if err := ts.Apply(t.Context(), mustRender(t, ts, loadConfig(t, "testdata/tailscale.json"))); err != nil {
		t.Fatal(err)
	}
	if err := ts.Apply(t.Context(), network.Files{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(ts.Dir, tailscaleOrdersName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an apply wrote an order file: %v", err)
	}
}

// Shields go up before the unit stops, only when it is running, and a
// failure of the call does not fail the apply.
func TestTailscaleTurnOffPutsShieldsUpFirst(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		active bool
		setErr error
		shield bool
	}{
		{"unit running", true, nil, true},
		{"unit running and the call fails", true, errors.New("socket gone"), true},
		{"unit stopped", false, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ts, cmd, run := tailscaleBackend(t)
			if err := ts.Apply(t.Context(), mustRender(t, ts, loadConfig(t, "testdata/tailscale.json"))); err != nil {
				t.Fatal(err)
			}
			cmd.active, run.calls, run.err = tc.active, nil, tc.setErr
			shieldsBeforeStop := false
			cmd.onRun = func(_ string, args []string) {
				if slices.Equal(args, []string{"disable", "--now", TailscaleUnit}) {
					shieldsBeforeStop = len(run.calls) == 1
				}
			}
			if err := ts.Apply(t.Context(), network.Files{}); err != nil {
				t.Fatalf("a failing shields-up call failed the apply: %v", err)
			}
			if tc.shield {
				if want := []string{"set", "--shields-up=true"}; len(run.calls) != 1 || !slices.Equal(run.calls[0], want) {
					t.Errorf("tailscale calls = %v, want %v", run.calls, want)
				}
				if !shieldsBeforeStop {
					t.Error("the unit was stopped before shields went up")
				}
			} else if len(run.calls) != 0 {
				t.Errorf("tailscale called with the unit stopped: %v", run.calls)
			}
			if !cmd.has("systemctl", "disable", "--now", TailscaleUnit) {
				t.Errorf("unit not stopped: %v", cmd.calls)
			}
			// What the removal job reads: the shields went up, or nobody knows.
			if got, want := ts.ShieldsUp(), tc.shield && tc.setErr == nil; got != want {
				t.Errorf("ShieldsUp = %v, want %v", got, want)
			}
		})
	}
}

// restartFailsCmd is a systemctl that cannot restart the unit.
type restartFailsCmd struct{ *fakeCmd }

func (r restartFailsCmd) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name == "systemctl" && len(args) > 0 && args[0] == "restart" {
		r.calls = append(r.calls, append([]string{name}, args...))
		return []byte("Job failed\n"), errors.New("exit status 1")
	}
	return r.fakeCmd.Run(ctx, name, args...)
}

// disableFailsCmd is a systemctl that cannot stop the unit.
type disableFailsCmd struct{ *fakeCmd }

func (d disableFailsCmd) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name == "systemctl" && len(args) > 0 && args[0] == "disable" {
		d.calls = append(d.calls, append([]string{name}, args...))
		return []byte("Failed to disable unit\n"), errors.New("exit status 1")
	}
	return d.fakeCmd.Run(ctx, name, args...)
}

// The record says the daemon is stopped with its shields up, so it is written
// after the stop worked: a stop that fails, or one a login races, leaves none.
func TestTailscaleShieldsRecordFollowsTheStop(t *testing.T) {
	t.Parallel()
	t.Run("written after the unit is stopped", func(t *testing.T) {
		t.Parallel()
		ts, cmd, _ := tailscaleBackend(t)
		if err := ts.Apply(t.Context(), mustRender(t, ts, loadConfig(t, "testdata/tailscale.json"))); err != nil {
			t.Fatal(err)
		}
		cmd.active = true
		sawRecord := false
		cmd.onRun = func(_ string, args []string) {
			if slices.Equal(args, []string{"disable", "--now", TailscaleUnit}) {
				sawRecord = ts.ShieldsUp()
			}
		}
		if err := ts.Apply(t.Context(), network.Files{}); err != nil {
			t.Fatal(err)
		}
		if sawRecord {
			t.Error("the record was there before the unit was stopped")
		}
		if !ts.ShieldsUp() {
			t.Error("no record after the stop")
		}
	})
	t.Run("not written when the stop fails", func(t *testing.T) {
		t.Parallel()
		ts, cmd, run := tailscaleBackend(t)
		if err := ts.Apply(t.Context(), mustRender(t, ts, loadConfig(t, "testdata/tailscale.json"))); err != nil {
			t.Fatal(err)
		}
		cmd.active, run.calls = true, nil
		ts.Cmd = disableFailsCmd{cmd}
		err := ts.Apply(t.Context(), network.Files{})
		if err == nil || !strings.Contains(err.Error(), "disable") {
			t.Fatalf("Apply = %v, want the failed stop", err)
		}
		if want := []string{"set", "--shields-up=true"}; len(run.calls) != 1 || !slices.Equal(run.calls[0], want) {
			t.Errorf("tailscale calls = %v, want %v", run.calls, want)
		}
		if ts.ShieldsUp() {
			t.Error("a record says the shields are up beside a daemon that was not stopped")
		}
	})
}

// The record is of the latest turn-off: a failed call or a stopped daemon
// wipes what an earlier one left, and an apply that starts the daemon, which
// sets its shields down, wipes it too.
func TestTailscaleShieldsRecordFollowsTheLatestChange(t *testing.T) {
	t.Parallel()
	stale := func(t *testing.T, ts *Tailscale) {
		t.Helper()
		if err := os.WriteFile(ts.path(tailscaleShieldsName), []byte("up\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	on := func(t *testing.T, ts *Tailscale) {
		t.Helper()
		if err := ts.Apply(t.Context(), mustRender(t, ts, loadConfig(t, "testdata/tailscale.json"))); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("a call that fails", func(t *testing.T) {
		t.Parallel()
		ts, cmd, run := tailscaleBackend(t)
		on(t, ts)
		stale(t, ts)
		cmd.active, run.err = true, errors.New("socket gone")
		if err := ts.Apply(t.Context(), network.Files{}); err != nil {
			t.Fatal(err)
		}
		if ts.ShieldsUp() {
			t.Error("the record outlived a call that failed")
		}
	})
	t.Run("a daemon that is not running", func(t *testing.T) {
		t.Parallel()
		ts, cmd, _ := tailscaleBackend(t)
		on(t, ts)
		stale(t, ts)
		cmd.active = false
		if err := ts.Apply(t.Context(), network.Files{}); err != nil {
			t.Fatal(err)
		}
		if ts.ShieldsUp() {
			t.Error("the record outlived a daemon that was not running")
		}
	})
	t.Run("a turn-on", func(t *testing.T) {
		t.Parallel()
		ts, cmd, _ := tailscaleBackend(t)
		on(t, ts)
		cmd.active = true
		if err := ts.Apply(t.Context(), network.Files{}); err != nil || !ts.ShieldsUp() {
			t.Fatalf("shields not recorded: %v", err)
		}
		// An undo of that turn-off replays the previous files.
		on(t, ts)
		if ts.ShieldsUp() {
			t.Error("the record outlived an apply that turned Tailscale on")
		}
	})
	t.Run("Start", func(t *testing.T) {
		t.Parallel()
		ts, _, _ := tailscaleBackend(t)
		on(t, ts)
		stale(t, ts)
		if err := ts.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		if ts.ShieldsUp() {
			t.Error("the record outlived a Start")
		}
	})
	t.Run("a router that never joined a tailnet has none", func(t *testing.T) {
		t.Parallel()
		ts, _, _ := tailscaleBackend(t)
		if ts.ShieldsUp() {
			t.Error("a record out of nowhere")
		}
	})
}

func TestTailscaleForgetShields(t *testing.T) {
	t.Parallel()
	ts, _, _ := tailscaleBackend(t)
	if err := ts.ForgetShields(); err != nil {
		t.Errorf("no record: %v", err)
	}
	if err := os.WriteFile(ts.path(tailscaleShieldsName), []byte("up\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ts.ForgetShields(); err != nil || ts.ShieldsUp() {
		t.Errorf("ForgetShields = %v, record still there: %v", err, ts.ShieldsUp())
	}
}

// Not parallel: it swaps where the package's own unit file is looked for.
func TestRemoveTailscale(t *testing.T) {
	stock := filepath.Join(t.TempDir(), "tailscaled.service")
	orig := stockTailscaleUnits
	stockTailscaleUnits = []string{stock}
	t.Cleanup(func() { stockTailscaleUnits = orig })

	units := t.TempDir()
	unit := filepath.Join(units, TailscaleUnit)
	dropin := filepath.Join(units, TailscaleUnit+".d", "local.conf")
	for path, body := range map[string]string{unit: "[Unit]\n", dropin: "[Service]\n"} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cmd := &fakeCmd{}
	if err := RemoveTailscale(t.Context(), cmd, units); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(unit); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the unit file is still there: %v", err)
	}
	if _, err := os.Stat(dropin); err != nil {
		t.Errorf("the drop-in directory was touched: %v", err)
	}
	for _, want := range [][]string{
		{"systemctl", "unmask", tailscaleDistroSvc},
		{"systemctl", "daemon-reload"},
	} {
		if !cmd.has(want...) {
			t.Errorf("missing %v in %v", want, cmd.calls)
		}
	}

	t.Run("again, with nothing left", func(t *testing.T) {
		if err := RemoveTailscale(t.Context(), &fakeCmd{}, units); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("the mask stays while the package's unit file is here", func(t *testing.T) {
		if err := os.WriteFile(stock, []byte("[Unit]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := &fakeCmd{}
		if err := RemoveTailscale(t.Context(), cmd, units); err != nil {
			t.Fatal(err)
		}
		if cmd.has("systemctl", "unmask", tailscaleDistroSvc) {
			t.Errorf("unmasked a unit whose file is still on the router: %v", cmd.calls)
		}
		if !cmd.has("systemctl", "daemon-reload") {
			t.Errorf("systemd was not reloaded: %v", cmd.calls)
		}
	})
}
