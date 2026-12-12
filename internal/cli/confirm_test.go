package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ostiole/internal/audit"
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

// At the deadline `ostiole apply` waits for the engine to go back before it
// returns, since the process exits right after. It used to return half a
// second after the deadline, which left a slow revert half done and its
// record behind.
func TestTheConfirmDeadlineWaitsForTheRevert(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	run := &slowRunner{Fake: &nfttest.Fake{}}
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
	run.mu.Lock()
	run.delay = time.Second
	run.mu.Unlock()

	nobody, typing := io.Pipe()
	defer func() { _ = typing.Close() }()
	err = waitForConfirmation(ctx, eng, audit.ShellActor(), res.Deadline, nobody, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "not confirmed in time; reverted") {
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

// onApply runs as each ruleset goes in, after the apply has been recorded.
type applyHook struct {
	*slowRunner
	onApply func()
}

func (a *applyHook) Apply(ctx context.Context, rs string) error {
	if a.onApply != nil {
		a.onApply()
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

// resetSignals gives the signals goBack ignored back to their default
// action once the test is over.
func resetSignals(t *testing.T) {
	t.Helper()
	t.Cleanup(func() { signal.Reset(sessionSignals...) })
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
// Not parallel: the signal goes to the whole test process.
func TestASignalInTheConfirmWindowRevertsBeforeReturning(t *testing.T) {
	resetSignals(t)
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
		done <- waitForConfirmation(ctx, eng, audit.ShellActor(), res.Deadline, in, gone)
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
	resetSignals(t)
	run := &slowRunner{Fake: &nfttest.Fake{}}
	eng, st := confirmedRouter(t, run, io.Discard)
	res, err := eng.Apply(context.Background(), routerConfig("unconfirmed"), engine.ApplyOptions{ConfirmTimeout: time.Minute})
	if err != nil || !res.Pending {
		t.Fatalf("apply with a window: %+v, %v", res, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = waitForConfirmation(ctx, eng, audit.ShellActor(), res.Deadline, strings.NewReader("\n"), io.Discard)
	wantReverted(t, run, st, err)
	if cfg, err := st.Load(); err != nil || cfg.System.Hostname != "saved" {
		t.Errorf("the saved configuration = %v, %v; the unconfirmed one was committed", cfg, err)
	}
}

// Once the router is being changed the apply finishes whatever the context
// does, so a signal that comes then leaves the window open, and the wait
// that follows reverts it.
func TestASignalAfterTheApplyBeganStillReverts(t *testing.T) {
	t.Parallel()
	resetSignals(t)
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
	err = waitForConfirmation(ctx, eng, audit.ShellActor(), res.Deadline, nobody, io.Discard)
	wantReverted(t, hook.slowRunner, st, err)
}

// failingRevert loads rulesets like the fake until it is told to fail them.
type failingRevert struct {
	*slowRunner
	fail atomic.Bool
}

func (f *failingRevert) Apply(ctx context.Context, rs string) error {
	if f.fail.Load() {
		return errors.New("nft refused the ruleset")
	}
	return f.slowRunner.Apply(ctx, rs)
}

// The window's own timer got to the revert first and it failed: a signal
// that finds nothing pending reports that, and does not say the router went
// back.
func TestASignalAfterAFailedExpiryReportsTheFailure(t *testing.T) {
	t.Parallel()
	resetSignals(t)
	run := &failingRevert{slowRunner: &slowRunner{Fake: &nfttest.Fake{}}}
	eng, _ := confirmedRouter(t, run, io.Discard)
	res, err := eng.Apply(context.Background(), routerConfig("unconfirmed"), engine.ApplyOptions{ConfirmTimeout: 150 * time.Millisecond})
	if err != nil || !res.Pending {
		t.Fatalf("apply with a window: %+v, %v", res, err)
	}
	run.fail.Store(true)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if st, _ := eng.Status(context.Background()); st.Pending == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the window never lapsed")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = waitForConfirmation(ctx, eng, audit.ShellActor(), res.Deadline, strings.NewReader(""), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "going back failed") || strings.Contains(err.Error(), "reverted to the previous") {
		t.Errorf("err = %v, want the failed revert reported", err)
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
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCtrlZDoesNotStopTheWindow$")
	cmd.Env = append(os.Environ(), "OSTIOLE_TEST_STOP_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "still running") {
		t.Fatalf("the child did not run on after SIGTSTP: %v\n%s", err, out)
	}
}
