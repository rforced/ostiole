package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ostiole/internal/audit"
	"ostiole/internal/backup"
	"ostiole/internal/engine"
	"ostiole/internal/model"
	"ostiole/internal/nft"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/store"
)

// slowRunner loads rulesets like the fake, taking delay over each, the
// way a router's revert takes seconds.
type slowRunner struct {
	*nfttest.Fake
	mu    sync.Mutex
	delay time.Duration
}

func (s *slowRunner) Apply(ctx context.Context, rs string) error {
	s.mu.Lock()
	d := s.delay
	s.mu.Unlock()
	time.Sleep(d)
	return s.Fake.Apply(ctx, rs)
}

// slowRevert loads the first two rulesets at once, the confirmed one and the
// unconfirmed one, and takes a second over each after, which is how the
// window's undo goes on a router. It counts loads rather than being told
// when to slow down, so that it cannot be too late.
type slowRevert struct {
	*slowRunner
	loads atomic.Int32
}

func (s *slowRevert) Apply(ctx context.Context, rs string) error {
	if s.loads.Add(1) > 2 {
		time.Sleep(time.Second)
	}
	return s.slowRunner.Apply(ctx, rs)
}

// At the deadline `ostiole apply` waits for the engine to go back before it
// returns, since the process exits right after. It used to return half a
// second after the deadline, which left a slow revert half done and its
// record behind. The wait also ignores the signals that end a session, so it
// is not parallel, and the watch is taken first, since that is what clears
// an earlier test's ignore.
func TestTheConfirmDeadlineWaitsForTheRevert(t *testing.T) {
	_, stop := signalContext(context.Background())
	defer stop()
	st := store.New(t.TempDir())
	run := &slowRevert{slowRunner: &slowRunner{Fake: &nfttest.Fake{}}}
	eng := engine.New(st, run, nil, slog.New(slog.DiscardHandler))
	ctx := context.Background()
	router := func(hostname string) *model.Config {
		return model.Starter(model.StarterOptions{Hostname: hostname, LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	}
	if _, err := eng.Apply(ctx, router("saved"), engine.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	res, err := eng.Apply(ctx, router("unconfirmed"), engine.ApplyOptions{ConfirmTimeout: 50 * time.Millisecond})
	if err != nil || !res.Pending {
		t.Fatalf("apply with a window: %+v, %v", res, err)
	}

	nobody, typing := io.Pipe()
	defer func() { _ = typing.Close() }()
	var said strings.Builder
	err = waitForConfirm(ctx, eng, audit.ShellActor(), res.Deadline, false, nobody, &said)
	if err == nil || !strings.Contains(err.Error(), "not confirmed in time; reverted") {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(said.String(), "not confirmed in time; reverting...") {
		t.Errorf("the wait said %q before the revert, which takes seconds", said.String())
	}
	for _, sig := range sessionSignals {
		if !signal.Ignored(sig.(syscall.Signal)) {
			t.Errorf("%v is not ignored while the revert runs", sig)
		}
	}
	applied := run.Applied()
	if len(applied) != 3 || applied[2] != applied[0] {
		t.Errorf("returned with %d rulesets loaded, want the saved one back as the third", len(applied))
	}
	if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the record of the apply is still there (%v)", err)
	}
}

// brokenWriter fails every write, as a terminal does after the session
// that held it has hung up, and counts them.
type brokenWriter struct{ writes atomic.Int32 }

func (b *brokenWriter) Write([]byte) (int, error) {
	b.writes.Add(1)
	return 0, syscall.EIO
}

// checkRunner is a runner whose check honours the context it is given.
type checkRunner struct {
	*slowRunner
	onCheck func()
}

func (c *checkRunner) Check(ctx context.Context, _ string) error {
	if c.onCheck != nil {
		c.onCheck()
	}
	return ctx.Err()
}

// applyHook runs onApply as each ruleset goes in, after the apply has been
// recorded, and refuses to load one on a context that is cancelled, as nft
// run with it would.
type applyHook struct {
	*slowRunner
	onApply func()
}

func (a *applyHook) Apply(ctx context.Context, rs string) error {
	if a.onApply != nil {
		a.onApply()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return a.slowRunner.Apply(ctx, rs)
}

func routerConfig(hostname string) *model.Config {
	return model.Starter(model.StarterOptions{Hostname: hostname, LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
}

// confirmedRouter is an engine with one configuration confirmed, over the
// runner given; log is where the engine writes what it logs.
func confirmedRouter(t *testing.T, run nft.Runner, log io.Writer) (*engine.Engine, *store.Store) {
	t.Helper()
	st := store.New(t.TempDir())
	eng := engine.New(st, run, nil, slog.New(slog.NewTextHandler(log, nil)))
	if _, err := eng.Apply(context.Background(), routerConfig("saved"), engine.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	return eng, st
}

func wantReverted(t *testing.T, run *slowRunner, st *store.Store, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "interrupted; reverted") {
		t.Fatalf("err = %v", err)
	}
	applied := run.Applied()
	if len(applied) != 3 || applied[2] != applied[0] {
		t.Errorf("returned with %d rulesets loaded, want the saved one back as the third", len(applied))
	}
	if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the record of the apply is still there (%v)", err)
	}
}

// signalling is a reader that says when something has started reading it,
// and then waits for its input to close.
type signalling struct {
	started chan struct{}
	once    sync.Once
	*io.PipeReader
}

func (s *signalling) Read(p []byte) (int, error) {
	s.once.Do(func() { close(s.started) })
	return s.PipeReader.Read(p)
}

// A dropped session sends SIGHUP to a process that sits in the window. It
// has to go back, finish going back, and not trip on the terminal being
// gone: neither the line it prints nor the engine's log can be written.
// Not parallel: the signal goes to the whole test process. The revert leaves
// the signals ignored, for good, as os/signal has no way back; the tests
// that follow do not depend on them.
func TestASignalInTheConfirmWindowRevertsBeforeReturning(t *testing.T) {
	run := &slowRunner{Fake: &nfttest.Fake{}}
	gone := &brokenWriter{}
	eng, st := confirmedRouter(t, run, gone)
	res, err := eng.Apply(context.Background(), routerConfig("unconfirmed"), engine.ApplyOptions{ConfirmTimeout: time.Minute})
	if err != nil || !res.Pending {
		t.Fatalf("apply with a window: %+v, %v", res, err)
	}
	run.mu.Lock()
	run.delay = 300 * time.Millisecond
	run.mu.Unlock()

	before := gone.writes.Load()
	ctx, stop := signalContext(context.Background())
	defer stop()
	pipe, typing := io.Pipe()
	defer func() { _ = typing.Close() }()
	in := &signalling{started: make(chan struct{}), PipeReader: pipe}
	done := make(chan error, 1)
	go func() {
		done <- waitForConfirm(ctx, eng, audit.ShellActor(), res.Deadline, false, in, gone)
	}()
	<-in.started
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		wantReverted(t, run, st, err)
	case <-time.After(10 * time.Second):
		t.Fatal("still waiting after SIGHUP")
	}
	if n := gone.writes.Load() - before; n < 2 {
		t.Errorf("%d writes to the terminal were tried, want the notice and the engine's log of the revert", n)
	}
	for _, sig := range sessionSignals {
		if !signal.Ignored(sig.(syscall.Signal)) {
			t.Errorf("%v is not ignored while the revert runs", sig)
		}
	}
}

// Enter was typed, or is waiting in the terminal, when the signal came: the
// apply is not confirmed. Not parallel for the same reason as above.
func TestAnEnterBehindASignalDoesNotConfirm(t *testing.T) {
	run := &slowRunner{Fake: &nfttest.Fake{}}
	eng, st := confirmedRouter(t, run, io.Discard)
	res, err := eng.Apply(context.Background(), routerConfig("unconfirmed"), engine.ApplyOptions{ConfirmTimeout: time.Minute})
	if err != nil || !res.Pending {
		t.Fatalf("apply with a window: %+v, %v", res, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = waitForConfirm(ctx, eng, audit.ShellActor(), res.Deadline, false, strings.NewReader("\n"), io.Discard)
	wantReverted(t, run, st, err)
	if cfg, err := st.Load(); err != nil || cfg.System.Hostname != "saved" {
		t.Errorf("the saved configuration = %v, %v; the unconfirmed one was committed", cfg, err)
	}
}

// lateCtx reports its cancellation through Err and never through Done, which
// is the instant in waitForConfirm between the Enter being read and the
// apply being confirmed: the signal has come, and the select has already
// chosen the Enter.
type lateCtx struct {
	context.Context
	cancelled atomic.Bool
}

func (c *lateCtx) Err() error {
	if c.cancelled.Load() {
		return context.Canceled
	}
	return nil
}

// cancelling cancels its context as it is read, and then has Enter come.
type cancelling struct{ ctx *lateCtx }

func (c cancelling) Read(p []byte) (int, error) {
	c.ctx.cancelled.Store(true)
	return copy(p, "\n"), nil
}

// A signal that comes between the Enter and the confirmation is not
// overruled by the Enter. Not parallel, for the same reason as above.
func TestASignalAfterTheEnterDoesNotConfirm(t *testing.T) {
	run := &slowRunner{Fake: &nfttest.Fake{}}
	eng, st := confirmedRouter(t, run, io.Discard)
	res, err := eng.Apply(context.Background(), routerConfig("unconfirmed"), engine.ApplyOptions{ConfirmTimeout: time.Minute})
	if err != nil || !res.Pending {
		t.Fatalf("apply with a window: %+v, %v", res, err)
	}
	ctx := &lateCtx{Context: context.Background()}
	err = waitForConfirm(ctx, eng, audit.ShellActor(), res.Deadline, false, cancelling{ctx}, io.Discard)
	wantReverted(t, run, st, err)
	if cfg, err := st.Load(); err != nil || cfg.System.Hostname != "saved" {
		t.Errorf("the saved configuration = %v, %v; the unconfirmed one was committed", cfg, err)
	}
}

// Once the router is being changed the apply finishes whatever the context
// does, so a signal that comes then leaves the window open, and the wait
// that follows reverts it. Not parallel, as the wait ignores the signals
// that end a session for the whole process.
func TestASignalAfterTheApplyBeganStillReverts(t *testing.T) {
	hook := &applyHook{slowRunner: &slowRunner{Fake: &nfttest.Fake{}}}
	eng, st := confirmedRouter(t, hook, io.Discard)
	ctx, cancel := context.WithCancel(context.Background())
	hook.onApply = cancel
	res, err := eng.Apply(ctx, routerConfig("unconfirmed"), engine.ApplyOptions{ConfirmTimeout: time.Minute})
	if err != nil || !res.Pending {
		t.Fatalf("apply whose caller left once it had begun: %+v, %v", res, err)
	}
	hook.onApply = nil
	nobody, typing := io.Pipe()
	defer func() { _ = typing.Close() }()
	err = waitForConfirm(ctx, eng, audit.ShellActor(), res.Deadline, false, nobody, io.Discard)
	wantReverted(t, hook.slowRunner, st, err)
}

// failingRevert loads the first two rulesets like the fake, which are the
// confirmed one and the unconfirmed one, and refuses every one after, which
// is how the window's own undo fails.
type failingRevert struct {
	*slowRunner
	loads atomic.Int32
}

func (f *failingRevert) Apply(ctx context.Context, rs string) error {
	if f.loads.Add(1) > 2 {
		return errors.New("nft refused the ruleset")
	}
	return f.slowRunner.Apply(ctx, rs)
}

// lapsedAndFailed is an engine whose window has closed and whose undo
// failed, the unconfirmed ruleset still loaded.
func lapsedAndFailed(t *testing.T) (*engine.Engine, time.Time) {
	t.Helper()
	run := &failingRevert{slowRunner: &slowRunner{Fake: &nfttest.Fake{}}}
	eng, _ := confirmedRouter(t, run, io.Discard)
	res, err := eng.Apply(context.Background(), routerConfig("unconfirmed"), engine.ApplyOptions{ConfirmTimeout: 20 * time.Millisecond})
	if err != nil || !res.Pending {
		t.Fatalf("apply with a window: %+v, %v", res, err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if st, _ := eng.Status(context.Background()); st.Pending == nil {
			return eng, res.Deadline
		}
		if time.Now().After(deadline) {
			t.Fatal("the window never lapsed")
		}
	}
}

// The window's own timer got to the revert first and it failed: a signal
// that finds nothing pending reports that, and does not say the router went
// back.
func TestASignalAfterAFailedExpiryReportsTheFailure(t *testing.T) {
	eng, deadline := lapsedAndFailed(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := waitForConfirm(ctx, eng, audit.ShellActor(), deadline, false, strings.NewReader(""), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "going back failed") || strings.Contains(err.Error(), "reverted to the previous") {
		t.Errorf("err = %v, want the failed revert reported", err)
	}
}

// Enter pressed as the window's undo failed finds nothing to confirm; what
// comes back is how the undo went, not that nothing is pending. The
// deadline given is an hour away, so only the Enter can end the wait.
func TestAnEnterAfterAFailedExpiryReportsTheFailure(t *testing.T) {
	eng, _ := lapsedAndFailed(t)
	err := waitForConfirm(context.Background(), eng, audit.ShellActor(), time.Now().Add(time.Hour), false, strings.NewReader("\n"), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "not confirmed in time, and going back failed") {
		t.Errorf("err = %v, want the failed revert reported", err)
	}
}

// And when the undo had worked, Enter is told it was too late.
func TestAnEnterAfterTheWindowLapsedSaysSo(t *testing.T) {
	run := &slowRunner{Fake: &nfttest.Fake{}}
	eng, _ := confirmedRouter(t, run, io.Discard)
	res, err := eng.Apply(context.Background(), routerConfig("unconfirmed"), engine.ApplyOptions{ConfirmTimeout: 20 * time.Millisecond})
	if err != nil || !res.Pending {
		t.Fatalf("apply with a window: %+v, %v", res, err)
	}
	if err := eng.Lapse(); err != nil {
		t.Fatal(err)
	}
	err = waitForConfirm(context.Background(), eng, audit.ShellActor(), time.Now().Add(time.Hour), false, strings.NewReader("\n"), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "not confirmed in time; reverted") {
		t.Errorf("err = %v", err)
	}
}

// When another apply has replaced the record before the deadline, Lapse
// skips the undo and waitForConfirm says another apply holds the router,
// leaving that record on disk.
func TestADeadlineAfterAnotherApplyTookOverSaysSo(t *testing.T) {
	run := &slowRunner{Fake: &nfttest.Fake{}}
	eng, st := confirmedRouter(t, run, io.Discard)
	res, err := eng.Apply(context.Background(), routerConfig("unconfirmed"), engine.ApplyOptions{ConfirmTimeout: 100 * time.Millisecond})
	if err != nil || !res.Pending {
		t.Fatalf("apply with a window: %+v, %v", res, err)
	}
	other := `{"id":"other-apply","pid":1,"boot":"other","config":"other"}`
	if err := st.WriteState(store.PendingFile, []byte(other)); err != nil {
		t.Fatal(err)
	}
	nobody, typing := io.Pipe()
	defer func() { _ = typing.Close() }()
	err = waitForConfirm(context.Background(), eng, audit.ShellActor(), res.Deadline, false, nobody, io.Discard)
	want := "not confirmed in time; it had already been undone, and another apply now holds the router"
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
	if raw, err := st.ReadState(store.PendingFile); err != nil || string(raw) != other {
		t.Errorf("pending.json = %q, %v; want %q untouched", raw, err, other)
	}
}

// A signal during the check, which honours its context, stops the apply
// before it has loaded anything or written a record.
func TestASignalDuringTheCheckChangesNothing(t *testing.T) {
	t.Parallel()
	run := &checkRunner{slowRunner: &slowRunner{Fake: &nfttest.Fake{}}}
	eng, st := confirmedRouter(t, run, io.Discard)
	ctx, cancel := context.WithCancel(context.Background())
	run.onCheck = cancel
	_, err := eng.Apply(ctx, routerConfig("unconfirmed"), engine.ApplyOptions{ConfirmTimeout: time.Minute})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if n := len(run.Applied()); n != 1 {
		t.Errorf("%d rulesets loaded, want only the saved one", n)
	}
	if _, err := st.ReadState(store.PendingFile); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a record of the apply was left (%v)", err)
	}
}

// Output to a closed pipe on stderr, as logging does during a revert, must
// not end the process with SIGPIPE while the signals are watched. Not
// parallel: it swaps file descriptor 2.
func TestABrokenStderrDoesNotKillTheRevert(t *testing.T) {
	_, stop := signalContext(context.Background())
	defer stop()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	saved, err := syscall.Dup(syscall.Stderr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Close(saved) }()
	if err := syscall.Dup3(int(w.Fd()), syscall.Stderr, 0); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := syscall.Dup3(saved, syscall.Stderr, 0); err != nil {
			t.Errorf("stderr is not back: %v", err)
		}
	}()
	if _, werr := os.Stderr.WriteString("x"); !errors.Is(werr, syscall.EPIPE) {
		t.Errorf("write error = %v, want EPIPE", werr)
	}
}

// Ctrl-Z must not stop the process in the window, or the timer that goes
// back at the deadline stops with it. The test is the child it starts,
// since a process that is stopped cannot report that it was.
func TestCtrlZDoesNotStopTheWindow(t *testing.T) {
	if os.Getenv("OSTIOLE_TEST_STOP_CHILD") == "1" {
		_, stop := signalContext(context.Background())
		defer stop()
		if err := syscall.Kill(os.Getpid(), syscall.SIGTSTP); err != nil {
			t.Fatal(err)
		}
		time.Sleep(300 * time.Millisecond)
		fmt.Println("still running")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCtrlZDoesNotStopTheWindow$")
	cmd.Env = append(os.Environ(), "OSTIOLE_TEST_STOP_CHILD=1")
	// In a group of its own, so that it is not in an orphaned one, where the
	// kernel throws SIGTSTP away and the test would pass with no watch at all.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "still running") {
		t.Fatalf("the child did not run on after SIGTSTP: %v\n%s", err, out)
	}
}

func TestApplyPrintsUnappliedAndNoFirewallRollbackNotes(t *testing.T) {
	oldTTY := stdinIsTerminal
	stdinIsTerminal = func() bool { return true }
	t.Cleanup(func() { stdinIsTerminal = oldTTY })
	t.Setenv("SSH_CONNECTION", "")

	runApply := func(t *testing.T, eng *engine.Engine, dir string) string {
		t.Helper()
		g := &globals{configDir: dir, eng: eng}
		cmd := newApplyCmd(g)
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetIn(strings.NewReader("\n"))
		cmd.SetArgs([]string{"--confirm-timeout", "10s", "--allow-lockout"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("apply: %v\n%s", err, out.String())
		}
		return out.String()
	}

	t.Run("no confirmed copy prints NoFirewallRollback warning", func(t *testing.T) {
		dir := t.TempDir()
		st := store.New(dir)
		c := routerConfig("fresh-init")
		rs, err := nft.Render(c)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Save(c, rs, store.Author{Unapplied: true}); err != nil {
			t.Fatal(err)
		}
		eng := engine.New(st, &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
		out := runApply(t, eng, dir)
		want := "warning: no confirmed configuration is kept; if you do not confirm, this window puts back the network, services and shaping files, but not the firewall or the router's own settings"
		if !strings.Contains(out, want) {
			t.Errorf("output lacks warning %q:\n%s", want, out)
		}
		if strings.Contains(out, "note: saved configuration was not applied") {
			t.Errorf("output unexpectedly printed StoreUnapplied note alongside NoFirewallRollback warning:\n%s", out)
		}
	})

	t.Run("unapplied with confirmed copy prints StoreUnapplied note", func(t *testing.T) {
		dir := t.TempDir()
		st := store.New(dir)
		eng := engine.New(st, &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
		if _, err := eng.Apply(context.Background(), routerConfig("committed"), engine.ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		fromInit := routerConfig("from-init")
		rs, err := nft.Render(fromInit)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Save(fromInit, rs, store.Author{Unapplied: true}); err != nil {
			t.Fatal(err)
		}
		out := runApply(t, eng, dir)
		want := "note: saved configuration was not applied; reverting restores the last confirmed firewall, while the saved file stays on disk"
		if !strings.Contains(out, want) {
			t.Errorf("output lacks note %q:\n%s", want, out)
		}
		if strings.Contains(out, "warning: no confirmed configuration is kept") {
			t.Errorf("output unexpectedly printed NoFirewallRollback warning:\n%s", out)
		}
	})
}

func TestWaitForConfirmNoFirewallRollbackOutcomeLines(t *testing.T) {
	const wantClause = "but not the firewall or the router's own settings"

	openWindow := func(t *testing.T, timeout time.Duration) (*engine.Engine, time.Time) {
		t.Helper()
		dir := t.TempDir()
		st := store.New(dir)
		c := routerConfig("fresh-init")
		rs, err := nft.Render(c)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Save(c, rs, store.Author{Unapplied: true}); err != nil {
			t.Fatal(err)
		}
		eng := engine.New(st, &slowRunner{Fake: &nfttest.Fake{}}, nil, slog.New(slog.DiscardHandler))
		res, err := eng.Apply(context.Background(), routerConfig("next"), engine.ApplyOptions{ConfirmTimeout: timeout})
		if err != nil || !res.Pending || !res.NoFirewallRollback {
			t.Fatalf("Apply = %+v, %v; want pending with NoFirewallRollback", res, err)
		}
		return eng, res.Deadline
	}

	t.Run("lapse", func(t *testing.T) {
		eng, deadline := openWindow(t, 20*time.Millisecond)
		nobody, typing := io.Pipe()
		defer func() { _ = typing.Close() }()
		err := waitForConfirm(context.Background(), eng, audit.ShellActor(), deadline, true, nobody, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "not confirmed in time;") || !strings.Contains(err.Error(), wantClause) || strings.Contains(err.Error(), "previous ruleset") {
			t.Fatalf("err = %v, want lapse without previous ruleset claim", err)
		}
	})

	t.Run("interrupt", func(t *testing.T) {
		eng, deadline := openWindow(t, time.Minute)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := waitForConfirm(ctx, eng, audit.ShellActor(), deadline, true, strings.NewReader(""), io.Discard)
		if err == nil || !strings.Contains(err.Error(), "interrupted;") || !strings.Contains(err.Error(), wantClause) || strings.Contains(err.Error(), "previous ruleset") {
			t.Fatalf("err = %v, want interrupt without previous ruleset claim", err)
		}
	})

	t.Run("input closed", func(t *testing.T) {
		eng, deadline := openWindow(t, time.Minute)
		err := waitForConfirm(context.Background(), eng, audit.ShellActor(), deadline, true, strings.NewReader(""), io.Discard)
		if err == nil || !strings.Contains(err.Error(), "input closed before confirmation;") || !strings.Contains(err.Error(), wantClause) || strings.Contains(err.Error(), "previous ruleset") {
			t.Fatalf("err = %v, want input-closed without previous ruleset claim", err)
		}
	})
}

func TestRestoreAndUnusedPrintNoFirewallRollbackNotes(t *testing.T) {
	oldTTY := stdinIsTerminal
	stdinIsTerminal = func() bool { return true }
	t.Cleanup(func() { stdinIsTerminal = oldTTY })
	t.Setenv("SSH_CONNECTION", "")

	const want = "warning: no confirmed configuration is kept; if you do not confirm, this window puts back the network, services and shaping files, but not the firewall or the router's own settings"

	t.Run("restore", func(t *testing.T) {
		dir := t.TempDir()
		st := store.New(dir)
		c := routerConfig("fresh-init")
		rs, err := nft.Render(c)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Save(c, rs, store.Author{Unapplied: true}); err != nil {
			t.Fatal(err)
		}
		archive, err := backup.Create(routerConfig("from-backup"), backup.Options{})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := archive.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		bpath := filepath.Join(t.TempDir(), "backup.json")
		if err := os.WriteFile(bpath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		g := &globals{configDir: dir, eng: engine.New(st, &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))}
		cmd := newRestoreCmd(g)
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetIn(strings.NewReader("\n"))
		cmd.SetArgs([]string{bpath, "--apply", "--confirm-timeout", "10s", "--allow-lockout"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("restore: %v\n%s", err, out.String())
		}
		if !strings.Contains(out.String(), want) {
			t.Errorf("restore output lacks warning %q:\n%s", want, out.String())
		}
	})

	t.Run("unused", func(t *testing.T) {
		dir := t.TempDir()
		st := store.New(dir)
		c := routerConfig("fresh-init")
		c.Aliases = []model.Alias{{Name: "spare_hosts", Type: model.AliasHosts, Entries: []string{"203.0.113.0/24"}}}
		rs, err := nft.Render(c)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Save(c, rs, store.Author{Unapplied: true}); err != nil {
			t.Fatal(err)
		}
		g := &globals{configDir: dir, eng: engine.New(st, &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))}
		cmd := newUnusedCmd(g)
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetIn(strings.NewReader("\n"))
		cmd.SetArgs([]string{"--remove", "--confirm-timeout", "10s"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("unused: %v\n%s", err, out.String())
		}
		if !strings.Contains(out.String(), want) {
			t.Errorf("unused output lacks warning %q:\n%s", want, out.String())
		}
	})
}
