package tailscale

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClassify(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		msg  string
		want msgClass
	}{
		{
			"removed 404",
			"Received error: PollNetMap: initial fetch failed 404: node not found",
			msgRemoved,
		},
		{
			"removed 404 with trailing detail",
			"Received error: PollNetMap: initial fetch failed 404: node not found (more)",
			msgRemoved,
		},
		{
			"section 1 timeout excerpt",
			`Received error: PollNetMap: Post "https://controlplane.tailscale.com/machine/map": dial tcp 192.0.2.1:443: i/o timeout`,
			msgOther,
		},
		{
			"500 body holding 404 node not found",
			"Received error: PollNetMap: initial fetch failed 500: upstream 404 node not found",
			msgOther,
		},
		{
			"section 1 health ok excerpt",
			"health(warnable=not-in-map-poll): ok",
			msgOther,
		},
		{
			"register req",
			"control: RegisterReq: onode= node=[abc]",
			msgLogin,
		},
		{
			"switching ipn state",
			"Switching ipn state NoState -> Starting (WantRunning=true, nm=true)",
			msgLogin,
		},
		{
			"active login",
			"active login: alice@example.com",
			msgLogin,
		},
		{
			"unrelated line",
			"magicsock: derp-1 connected",
			msgIgnore,
		},
	}
	for _, tc := range cases {
		if got := classify(tc.msg); got != tc.want {
			t.Errorf("%s: classify(%q) = %v, want %v", tc.name, tc.msg, got, tc.want)
		}
	}
}

type fakeJournalLine struct {
	cursor  string
	message any // string, []byte, nil, etc.
}

func formatJournalLine(l fakeJournalLine) string {
	m := map[string]any{"__CURSOR": l.cursor}
	if l.message != nil {
		m["MESSAGE"] = l.message
	}
	raw, _ := json.Marshal(m)
	return string(raw)
}

type watchRig struct {
	mu       sync.Mutex
	now      time.Time
	cfg      Expect
	pkg      Expect
	status   *Status
	statErr  error
	inv      string
	invErr   error
	invBlock chan struct{}

	// journal holds lines per invocation, oldest first.
	journal     map[string][]fakeJournalLine
	jErr        error
	jStreamRaw  *string // overrides journal output when non-nil
	jBlock      chan struct{}
	jCancelSeen atomic.Bool
	jStderr     string

	statBlock chan struct{}

	calls [][]string

	pending *memPendingStore
	watcher *Watcher
}

type memPendingStore struct {
	mu     sync.Mutex
	p      Pending
	has    bool
	saves  []Pending
	forget int
	saveEr error
}

func (m *memPendingStore) Load() (Pending, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.p, m.has
}

func (m *memPendingStore) Save(p Pending) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.saveEr != nil {
		return m.saveEr
	}
	m.p, m.has = p, true
	m.saves = append(m.saves, p)
	return nil
}

func (m *memPendingStore) Forget() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.p, m.has = Pending{}, false
	m.forget++
	return nil
}

func newWatchRig() *watchRig {
	r := &watchRig{
		now:     time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
		cfg:     ExpectYes,
		pkg:     ExpectYes,
		inv:     "inv-1",
		journal: map[string][]fakeJournalLine{"inv-1": {{cursor: "c0", message: "started"}}},
		pending: &memPendingStore{},
	}
	r.watcher = &Watcher{
		Client:  &Client{Bin: "tailscale", Run: r},
		Config:  func() Expect { r.mu.Lock(); defer r.mu.Unlock(); return r.cfg },
		Package: func(context.Context) Expect { r.mu.Lock(); defer r.mu.Unlock(); return r.pkg },
		Unit:    "ostiole-tailscaled.service",
		Cmd:     r,
		Pending: r.pending,
		Now:     func() time.Time { r.mu.Lock(); defer r.mu.Unlock(); return r.now },
		Log:     slog.New(slog.DiscardHandler),
	}
	return r
}

func (r *watchRig) advance(d time.Duration) {
	r.mu.Lock()
	r.now = r.now.Add(d)
	r.mu.Unlock()
}

func (r *watchRig) poll(t *testing.T) Link {
	t.Helper()
	r.watcher.poll(t.Context())
	return r.watcher.Link()
}

func (r *watchRig) appendLine(cursor string, msg any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.journal[r.inv] = append(r.journal[r.inv], fakeJournalLine{cursor: cursor, message: msg})
}

func (r *watchRig) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	r.calls = append(r.calls, append([]string{name}, args...))
	if name == "tailscale" {
		block := r.statBlock
		st, err := r.status, r.statErr
		r.mu.Unlock()
		if block != nil {
			select {
			case <-block:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if err != nil {
			return nil, err
		}
		raw, _ := json.Marshal(st)
		return raw, nil
	}
	if name == "systemctl" {
		block := r.invBlock
		inv, err := r.inv, r.invErr
		r.mu.Unlock()
		if block != nil {
			select {
			case <-block:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if err != nil {
			return nil, err
		}
		return []byte(inv + "\n"), nil
	}
	r.mu.Unlock()
	return nil, errors.New("unexpected Run: " + name)
}

func (r *watchRig) Stream(ctx context.Context, name string, args ...string) (io.ReadCloser, func() error, error) {
	r.mu.Lock()
	r.calls = append(r.calls, append([]string{name}, args...))
	if name != "journalctl" {
		r.mu.Unlock()
		return nil, nil, errors.New("unexpected Stream: " + name)
	}
	block := r.jBlock
	jErr := r.jErr
	rawOverride := r.jStreamRaw
	stderr := r.jStderr

	var inv, after string
	lines1 := false
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "_SYSTEMD_INVOCATION_ID="):
			inv = strings.TrimPrefix(a, "_SYSTEMD_INVOCATION_ID=")
		case strings.HasPrefix(a, "--after-cursor="):
			after = strings.TrimPrefix(a, "--after-cursor=")
		case a == "--lines=1":
			lines1 = true
		}
	}
	entries := slices.Clone(r.journal[inv])
	r.mu.Unlock()

	if block != nil {
		pr, pw := io.Pipe()
		go func() {
			select {
			case <-block:
				_ = pw.Close()
			case <-ctx.Done():
				r.jCancelSeen.Store(true)
				_ = pw.CloseWithError(ctx.Err())
			}
		}()
		return pr, func() error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return jErr
		}, nil
	}

	if rawOverride != nil {
		pr, pw := io.Pipe()
		go func() {
			defer pw.Close()
			s := *rawOverride
			const chunk = 64 << 10
			for len(s) > 0 {
				if ctx.Err() != nil {
					r.jCancelSeen.Store(true)
					return
				}
				n := min(len(s), chunk)
				if _, err := io.WriteString(pw, s[:n]); err != nil {
					if ctx.Err() != nil {
						r.jCancelSeen.Store(true)
					}
					return
				}
				s = s[n:]
			}
		}()
		return pr, func() error {
			if ctx.Err() != nil {
				r.jCancelSeen.Store(true)
				return ctx.Err()
			}
			return jErr
		}, nil
	}

	var out strings.Builder
	if lines1 {
		if len(entries) > 0 {
			out.WriteString(formatJournalLine(entries[len(entries)-1]))
			out.WriteByte('\n')
		}
	} else {
		found := after == ""
		for _, e := range entries {
			if found {
				out.WriteString(formatJournalLine(e))
				out.WriteByte('\n')
			} else if e.cursor == after {
				found = true
			}
		}
	}

	// Simulate stderr never entering stdout (only attached to wait error when err != nil).
	return io.NopCloser(strings.NewReader(out.String())), func() error {
		if jErr != nil {
			if stderr != "" {
				return errors.New(jErr.Error() + ": " + stderr)
			}
			return jErr
		}
		return nil
	}, nil
}

func onlineStatus() *Status {
	return &Status{BackendState: StateRunning, Self: &Peer{Online: true, PublicKey: "k1"}}
}

func offlineStatus(key string) *Status {
	return &Status{BackendState: StateRunning, Self: &Peer{Online: false, PublicKey: key}}
}

func stateStatus(state, key string) *Status {
	return &Status{BackendState: state, Self: &Peer{Online: false, PublicKey: key}}
}

const msg404 = "Received error: PollNetMap: initial fetch failed 404: node not found"

func TestWatcherStateMachineTransitions(t *testing.T) {
	t.Parallel()

	t.Run("hiccup under 30s stays ok", func(t *testing.T) {
		t.Parallel()
		r := newWatchRig()
		r.status = onlineStatus()
		if got := r.poll(t); got.State != LinkOK || got.Since != nil {
			t.Fatalf("online = %+v", got)
		}
		r.status = offlineStatus("k1")
		r.advance(10 * time.Second)
		if got := r.poll(t); got.State != LinkOK {
			t.Fatalf("at 0s offline = %+v, want ok during grace", got)
		}
		r.advance(20 * time.Second)
		if got := r.poll(t); got.State != LinkOK {
			t.Fatalf("at 20s offline = %+v, want ok during grace", got)
		}
		r.status = onlineStatus()
		r.advance(5 * time.Second)
		if got := r.poll(t); got.State != LinkOK {
			t.Fatalf("recovered = %+v", got)
		}
	})

	t.Run("outage then removal then recovery", func(t *testing.T) {
		t.Parallel()
		r := newWatchRig()
		r.status = onlineStatus()
		r.poll(t)

		r.advance(10 * time.Second)
		dropAt := r.now
		r.status = offlineStatus("k1")
		r.poll(t) // takes mark c0

		r.advance(30 * time.Second)
		got := r.poll(t) // first pass: no 404 yet
		if got.State != LinkCutOff || got.Since == nil || !got.Since.Equal(dropAt) {
			t.Fatalf("at 30s = %+v, want cut-off since %v", got, dropAt)
		}

		// 404 lands after mark, picked up on next 30s pass.
		r.appendLine("c1", msg404)
		r.advance(30 * time.Second)
		got = r.poll(t)
		if got.State != LinkRemoved || got.Since == nil || !got.Since.Equal(dropAt) {
			t.Fatalf("at 60s = %+v, want removed since %v", got, dropAt)
		}

		// Recovers immediately on first online poll.
		r.status = onlineStatus()
		r.advance(10 * time.Second)
		got = r.poll(t)
		if got.State != LinkOK || got.Since != nil {
			t.Fatalf("back online = %+v, want ok", got)
		}
	})

	t.Run("NeedsLogin from first poll", func(t *testing.T) {
		t.Parallel()
		r := newWatchRig()
		first := r.now
		r.status = stateStatus(StateNeedsLogin, "")
		if got := r.poll(t); got.State != "" {
			t.Fatalf("at 0s = %+v, want empty during grace", got)
		}
		r.advance(30 * time.Second)
		got := r.poll(t)
		if got.State != LinkNeedsLogin || got.Since == nil || !got.Since.Equal(first) {
			t.Fatalf("at 30s = %+v, want needs-login since %v", got, first)
		}
	})

	t.Run("unbroken Since through unanswered poll, NoState and NeedsLogin", func(t *testing.T) {
		t.Parallel()
		r := newWatchRig()
		r.status = onlineStatus()
		r.poll(t)

		r.advance(10 * time.Second)
		dropAt := r.now
		r.status = offlineStatus("k1")
		r.poll(t)

		r.advance(30 * time.Second)
		r.appendLine("c1", msg404)
		if got := r.poll(t); got.State != LinkRemoved || !got.Since.Equal(dropAt) {
			t.Fatalf("removed = %+v", got)
		}

		// Unanswered poll breaks stretch -> cut-off, same Since.
		r.advance(10 * time.Second)
		r.statErr = errors.New("socket closed")
		if got := r.poll(t); got.State != LinkCutOff || !got.Since.Equal(dropAt) {
			t.Fatalf("unanswered = %+v, want cut-off with same Since", got)
		}

		// NoState -> cut-off, same Since.
		r.advance(10 * time.Second)
		r.statErr = nil
		r.status = stateStatus(StateNoState, "")
		if got := r.poll(t); got.State != LinkCutOff || !got.Since.Equal(dropAt) {
			t.Fatalf("NoState = %+v, want cut-off with same Since", got)
		}

		// NeedsLogin -> needs-login, same Since.
		r.advance(10 * time.Second)
		r.status = stateStatus(StateNeedsLogin, "")
		if got := r.poll(t); got.State != LinkNeedsLogin || !got.Since.Equal(dropAt) {
			t.Fatalf("NeedsLogin = %+v, want needs-login with same Since", got)
		}
	})

	t.Run("Stopped, NeedsMachineAuth and Package Hold are quiet on healthy node and continue an open run", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name  string
			apply func(r *watchRig)
		}{
			{"Stopped", func(r *watchRig) { r.status = stateStatus(StateStopped, ""); r.pkg = ExpectYes }},
			{"NeedsMachineAuth", func(r *watchRig) { r.status = stateStatus(StateNeedsMachineAuth, ""); r.pkg = ExpectYes }},
			{"Package Hold", func(r *watchRig) { r.status = offlineStatus("k1"); r.pkg = ExpectHold }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				r := newWatchRig()
				tc.apply(r)
				if got := r.poll(t); got.State != "" {
					t.Fatalf("healthy poll 1 = %+v, want empty", got)
				}
				r.advance(60 * time.Second)
				if got := r.poll(t); got.State != "" {
					t.Fatalf("healthy after 60s = %+v, want empty (no run)", got)
				}

				// Now open a run and verify the quiet state continues it.
				r.status = offlineStatus("k1")
				r.pkg = ExpectYes
				dropAt := r.now
				r.poll(t)
				r.advance(30 * time.Second)
				if got := r.poll(t); got.State != LinkCutOff || !got.Since.Equal(dropAt) {
					t.Fatalf("opened run = %+v", got)
				}
				r.advance(10 * time.Second)
				tc.apply(r)
				if got := r.poll(t); got.State != LinkCutOff || !got.Since.Equal(dropAt) {
					t.Fatalf("during open run = %+v, want cut-off with same Since", got)
				}
			})
		}
	})

	t.Run("Config No clears immediately; Config Hold skips poll and runs nothing", func(t *testing.T) {
		t.Parallel()
		r := newWatchRig()
		r.status = offlineStatus("k1")
		r.poll(t)
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkCutOff {
			t.Fatalf("cut-off = %+v", got)
		}

		callsBefore := len(r.calls)
		r.cfg = ExpectHold
		r.advance(10 * time.Second)
		if got := r.poll(t); got.State != LinkCutOff {
			t.Fatalf("after Config Hold = %+v, want unchanged cut-off", got)
		}
		if len(r.calls) != callsBefore {
			t.Errorf("Config Hold ran commands: %v", r.calls[callsBefore:])
		}

		r.cfg = ExpectNo
		r.advance(10 * time.Second)
		if got := r.poll(t); got.State != LinkOff || got.Since != nil {
			t.Fatalf("Config No = %+v, want off", got)
		}
		if len(r.calls) != callsBefore {
			t.Errorf("Config No ran commands: %v", r.calls[callsBefore:])
		}
	})

	t.Run("Package No needs two consecutive polls to declare off", func(t *testing.T) {
		t.Parallel()
		r := newWatchRig()
		r.status = offlineStatus("k1")
		dropAt := r.now
		r.poll(t)
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkCutOff {
			t.Fatalf("cut-off = %+v", got)
		}

		// First No counts as Hold: continues run.
		r.pkg = ExpectNo
		r.advance(10 * time.Second)
		if got := r.poll(t); got.State != LinkCutOff || !got.Since.Equal(dropAt) {
			t.Fatalf("first Package No = %+v, want unchanged cut-off", got)
		}
		// Back to Yes resets the counter.
		r.pkg = ExpectYes
		r.advance(10 * time.Second)
		if got := r.poll(t); got.State != LinkCutOff {
			t.Fatalf("Package Yes = %+v", got)
		}
		// Two consecutive No polls -> off.
		r.pkg = ExpectNo
		r.advance(10 * time.Second)
		if got := r.poll(t); got.State != LinkCutOff {
			t.Fatalf("first of two No = %+v", got)
		}
		r.advance(10 * time.Second)
		if got := r.poll(t); got.State != LinkOff || got.Since != nil {
			t.Fatalf("second consecutive No = %+v, want off", got)
		}
	})

	t.Run("online for 50s keeps Since; online for 70s ends run for new Since", func(t *testing.T) {
		t.Parallel()
		r := newWatchRig()
		r.status = offlineStatus("k1")
		firstSince := r.now
		r.poll(t)
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkCutOff || !got.Since.Equal(firstSince) {
			t.Fatalf("cut-off = %+v", got)
		}

		// Online for 50s -> still same run on drop.
		r.status = onlineStatus()
		r.advance(10 * time.Second)
		if got := r.poll(t); got.State != LinkOK {
			t.Fatalf("online 0s = %+v", got)
		}
		r.advance(50 * time.Second)
		if got := r.poll(t); got.State != LinkOK {
			t.Fatalf("online 50s = %+v", got)
		}
		r.status = offlineStatus("k1")
		r.advance(10 * time.Second)
		if got := r.poll(t); got.State != LinkCutOff || !got.Since.Equal(firstSince) {
			t.Fatalf("drop after 50s online = %+v, want same Since %v", got, firstSince)
		}

		// Online for 70s -> run ends, next drop opens a new run.
		r.status = onlineStatus()
		r.advance(10 * time.Second)
		r.poll(t)
		r.advance(70 * time.Second)
		r.poll(t)

		r.status = offlineStatus("k1")
		r.advance(10 * time.Second)
		secondSince := r.now
		if got := r.poll(t); got.State != LinkOK {
			t.Fatalf("new run grace = %+v, want ok", got)
		}
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkCutOff || !got.Since.Equal(secondSince) {
			t.Fatalf("new run after grace = %+v, want new Since %v", got, secondSince)
		}
	})
}

func TestWatcherJournalRules(t *testing.T) {
	t.Parallel()

	t.Run("old 404 before first look is never classified; never uses since/until; always uses after-cursor", func(t *testing.T) {
		t.Parallel()
		r := newWatchRig()
		// Pre-populate journal with old 404s before watcher's first look.
		r.journal["inv-1"] = []fakeJournalLine{
			{cursor: "old1", message: msg404},
			{cursor: "old2", message: msg404},
		}
		r.status = offlineStatus("k1")
		r.poll(t) // takes mark old2 (must NOT classify old2)

		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkCutOff {
			t.Fatalf("with only old 404s = %+v, want cut-off", got)
		}

		// Verify argv rules across all journalctl calls so far.
		sawAfterCursor := false
		for _, call := range r.calls {
			if call[0] != "journalctl" {
				continue
			}
			for _, arg := range call {
				if strings.HasPrefix(arg, "--since") || strings.HasPrefix(arg, "--until") {
					t.Errorf("forbidden time filter in %v", call)
				}
				if arg == "--after-cursor=old2" {
					sawAfterCursor = true
				}
			}
		}
		if !sawAfterCursor {
			t.Errorf("no pass used --after-cursor=old2: %v", r.calls)
		}

		// Now append a fresh 404 after mark -> removed.
		r.appendLine("new1", msg404)
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkRemoved {
			t.Fatalf("after fresh 404 = %+v, want removed", got)
		}
	})

	t.Run("404 followed by RegisterReq voids proof; non-string MESSAGE skipped", func(t *testing.T) {
		t.Parallel()
		r := newWatchRig()
		r.status = offlineStatus("k1")
		r.poll(t)
		r.appendLine("c1", msg404)
		r.appendLine("c2", []int{65, 66, 67}) // binary MESSAGE skipped
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkRemoved {
			t.Fatalf("after 404 + binary line = %+v, want removed", got)
		}
		r.appendLine("c3", msg404)
		r.appendLine("c4", "control: RegisterReq: starting")
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkCutOff {
			t.Fatalf("after RegisterReq = %+v, want cut-off", got)
		}
	})

	t.Run("proof expires after 90s; timed-out read keeps proof for 90s and no longer", func(t *testing.T) {
		t.Parallel()
		r := newWatchRig()
		r.status = offlineStatus("k1")
		r.poll(t)
		r.appendLine("c1", msg404)
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkRemoved {
			t.Fatalf("proof at 30s = %+v, want removed", got)
		}

		// Timeout on next pass at 60s -> proof still valid (30s old <= 90s).
		r.jErr = context.DeadlineExceeded
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkRemoved {
			t.Fatalf("timeout at 60s = %+v, want removed (proof 30s old)", got)
		}
		// At 120s (90s old) -> still valid.
		r.advance(60 * time.Second)
		if got := r.poll(t); got.State != LinkRemoved {
			t.Fatalf("at 90s proof age = %+v, want removed", got)
		}
		// At 121s (91s old) -> expired.
		r.advance(1 * time.Second)
		if got := r.poll(t); got.State != LinkCutOff {
			t.Fatalf("at 91s proof age = %+v, want cut-off", got)
		}
	})

	t.Run("one timeout keeps after-cursor while two consecutive timeouts drop mark for fresh lines=1", func(t *testing.T) {
		t.Parallel()
		r := newWatchRig()
		r.status = offlineStatus("k1")
		r.poll(t) // mark c0
		r.appendLine("c1", msg404)
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkRemoved {
			t.Fatalf("proof at 30s = %+v, want removed", got)
		}

		// First timeout at 60s keeps mark/read and proof.
		r.jErr = context.DeadlineExceeded
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkRemoved {
			t.Fatalf("after 1st timeout = %+v, want removed", got)
		}
		// 10s later (not due for pass yet): must NOT re-mark (--lines=1) after only 1 timeout.
		callsBefore := len(r.calls)
		r.advance(10 * time.Second)
		r.poll(t)
		for _, call := range r.calls[callsBefore:] {
			if call[0] == "journalctl" {
				t.Errorf("unexpected journalctl after 1st timeout: %v", call)
			}
		}

		// Second consecutive timeout at 90s uses --after-cursor=c1 and then drops mark/read
		// while keeping proof aging (60s old <= 90s).
		callsBefore = len(r.calls)
		r.advance(20 * time.Second)
		if got := r.poll(t); got.State != LinkRemoved {
			t.Fatalf("after 2nd timeout = %+v, want removed (proof still 60s old)", got)
		}
		sawCursor := false
		for _, call := range r.calls[callsBefore:] {
			if call[0] == "journalctl" && slices.Contains(call, "--after-cursor=c1") {
				sawCursor = true
			}
		}
		if !sawCursor {
			t.Errorf("2nd timeout pass did not use --after-cursor=c1: %v", r.calls[callsBefore:])
		}

		// Very next poll (10s later, 100s total) immediately takes a fresh --lines=1 mark,
		// and proof still stays alive through 120s (90s after 30s).
		r.jErr = nil
		r.appendLine("c2", "tail")
		callsBefore = len(r.calls)
		r.advance(10 * time.Second)
		if got := r.poll(t); got.State != LinkRemoved {
			t.Fatalf("fresh mark poll at 100s = %+v, want removed (proof 70s old)", got)
		}
		sawMark := false
		for _, call := range r.calls[callsBefore:] {
			if call[0] == "journalctl" && slices.Contains(call, "--lines=1") {
				sawMark = true
			}
		}
		if !sawMark {
			t.Errorf("poll after 2nd timeout did not take fresh --lines=1 mark: %v", r.calls[callsBefore:])
		}
	})

	t.Run("key change and invocation change take a new mark and void old proof", func(t *testing.T) {
		t.Parallel()
		r := newWatchRig()
		r.status = offlineStatus("k1")
		r.poll(t)
		r.appendLine("c1", msg404)
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkRemoved {
			t.Fatalf("removed = %+v", got)
		}

		// Key change breaks stretch and takes a new mark -> cut-off.
		r.status = offlineStatus("k2")
		r.advance(10 * time.Second)
		if got := r.poll(t); got.State != LinkCutOff {
			t.Fatalf("after key change = %+v, want cut-off", got)
		}

		// Re-establish proof on k2.
		r.appendLine("c2", msg404)
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkRemoved {
			t.Fatalf("removed on k2 = %+v", got)
		}

		// Invocation change at next pass voids old proof and takes new mark.
		r.inv = "inv-2"
		r.journal["inv-2"] = []fakeJournalLine{{cursor: "i2-c0", message: msg404}}
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkCutOff {
			t.Fatalf("after invocation change = %+v, want cut-off (mark line ignored)", got)
		}
	})

	t.Run("stream over 1 MiB cancels command, voids proof and takes new mark", func(t *testing.T) {
		t.Parallel()
		r := newWatchRig()
		r.status = offlineStatus("k1")
		r.poll(t)
		r.appendLine("c1", msg404)
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkRemoved {
			t.Fatalf("before burst = %+v, want removed", got)
		}

		// Over 1 MiB burst on next pass.
		big := strings.Repeat(formatJournalLine(fakeJournalLine{cursor: "cx", message: msg404})+"\n", 15000)
		if len(big) <= 1<<20 {
			t.Fatalf("test fixture too small: %d", len(big))
		}
		r.jStreamRaw = &big
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkCutOff {
			t.Fatalf("after over-cap read = %+v, want cut-off (proof voided)", got)
		}
		if !r.jCancelSeen.Load() {
			t.Error("over-cap read did not cancel the command context")
		}
		// Clear override, verify watcher can recover with a fresh mark + fresh 404.
		r.jStreamRaw = nil
		r.appendLine("c-tail", "after burst")
		r.advance(10 * time.Second)
		r.poll(t) // takes fresh mark if needed
		r.appendLine("c-fresh", msg404)
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkRemoved {
			t.Fatalf("after recovery from cap = %+v, want removed", got)
		}
	})

	t.Run("rejected cursor error drops mark and next poll takes fresh mark; stderr ignored", func(t *testing.T) {
		t.Parallel()
		r := newWatchRig()
		r.status = offlineStatus("k1")
		r.poll(t)

		// Pass fails with non-timeout error and 404 text on stderr.
		r.jErr = errors.New("exit status 1: cursor rejected")
		r.jStderr = msg404
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkCutOff {
			t.Fatalf("rejected cursor with 404 on stderr = %+v, want cut-off", got)
		}

		// Clear error: next poll (10s later) immediately takes a fresh mark!
		r.jErr = nil
		r.jStderr = ""
		r.appendLine("c-mark", "marker")
		r.advance(10 * time.Second)
		r.poll(t)

		r.appendLine("c-new404", msg404)
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkRemoved {
			t.Fatalf("after re-mark + fresh 404 = %+v, want removed", got)
		}
	})
}

func TestWatcherExecDeadlines(t *testing.T) {
	t.Parallel()
	// Verify SelfStatus, systemctl show, and journalctl each respect execTimeout
	// by verifying the context passed to Runner carries a deadline <= execTimeout.
	r := newWatchRig()
	var deadlines []time.Duration
	orig := r.watcher.Client.Run
	r.watcher.Client.Run = deadlineCheckRunner{inner: orig, onCall: func(ctx context.Context) {
		dl, ok := ctx.Deadline()
		if !ok {
			t.Error("SelfStatus called without deadline")
			return
		}
		deadlines = append(deadlines, time.Until(dl))
	}}
	r.watcher.Cmd = deadlineCheckRunner{inner: r, onCall: func(ctx context.Context) {
		dl, ok := ctx.Deadline()
		if !ok {
			t.Error("Cmd called without deadline")
			return
		}
		deadlines = append(deadlines, time.Until(dl))
	}}
	r.status = offlineStatus("k1")
	r.poll(t)
	if len(deadlines) < 3 {
		t.Fatalf("expected SelfStatus + systemctl + journalctl deadlines, got %d", len(deadlines))
	}
	for i, d := range deadlines {
		if d <= 0 || d > execTimeout+time.Second {
			t.Errorf("deadline[%d] = %v, want <= %v", i, d, execTimeout)
		}
	}

	// Blocking SelfStatus, systemctl show, and journalctl each get cut at cmdTimeout.
	t.Run("blocking SelfStatus becomes no answer", func(t *testing.T) {
		t.Parallel()
		r := newWatchRig()
		r.watcher.cmdTimeout = 20 * time.Millisecond
		r.status = onlineStatus()
		r.poll(t)
		r.statBlock = make(chan struct{})
		t.Cleanup(func() { close(r.statBlock) })

		r.advance(10 * time.Second)
		if got := r.poll(t); got.State != LinkOK {
			t.Fatalf("first blocking poll = %+v, want ok during grace", got)
		}
		r.advance(cutOffGrace)
		if got := r.poll(t); got.State != LinkCutOff {
			t.Fatalf("blocking SelfStatus past grace = %+v, want cut-off", got)
		}
	})

	t.Run("blocking systemctl show and journalctl are cut at timeout", func(t *testing.T) {
		t.Parallel()
		r := newWatchRig()
		r.watcher.cmdTimeout = 20 * time.Millisecond
		r.status = offlineStatus("k1")
		r.invBlock = make(chan struct{})
		r.poll(t)
		close(r.invBlock)
		r.invBlock = nil

		// Next poll gets mark normally, then block journalctl on the 30s pass.
		r.advance(10 * time.Second)
		r.poll(t)
		r.jBlock = make(chan struct{})
		t.Cleanup(func() { close(r.jBlock) })
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkCutOff {
			t.Fatalf("blocking journalctl pass = %+v, want cut-off", got)
		}
		if !r.jCancelSeen.Load() {
			t.Error("blocking journalctl context was not cancelled on timeout")
		}
	})
}

type deadlineCheckRunner struct {
	inner  Runner
	onCall func(context.Context)
}

func (d deadlineCheckRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	d.onCall(ctx)
	return d.inner.Run(ctx, name, args...)
}

func (d deadlineCheckRunner) Stream(ctx context.Context, name string, args ...string) (io.ReadCloser, func() error, error) {
	d.onCall(ctx)
	return d.inner.Stream(ctx, name, args...)
}

func TestWatcherReloginAndPendingLifecycle(t *testing.T) {
	t.Parallel()

	t.Run("Relogin refused when not removed; settle(false) drops; settle(true) persists", func(t *testing.T) {
		t.Parallel()
		r := newWatchRig()
		r.status = offlineStatus("k1")
		r.poll(t)
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkCutOff {
			t.Fatalf("cut-off = %+v", got)
		}
		if settle, ok := r.watcher.Relogin(); ok || settle != nil {
			t.Fatalf("Relogin on cut-off = %v, want false", ok)
		}

		// Reach removed.
		r.appendLine("c1", msg404)
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkRemoved {
			t.Fatalf("removed = %+v", got)
		}

		// settle(false) drops pending and writes nothing.
		settle, ok := r.watcher.Relogin()
		if !ok {
			t.Fatal("Relogin on removed = false")
		}
		settle(false)
		if len(r.pending.saves) != 0 {
			t.Errorf("settle(false) saved: %+v", r.pending.saves)
		}

		// settle(true) saves pending.
		settle, ok = r.watcher.Relogin()
		if !ok {
			t.Fatal("second Relogin on removed = false")
		}
		settle(true)
		if len(r.pending.saves) != 1 || r.pending.saves[0] != (Pending{Invocation: "inv-1", Key: "k1"}) {
			t.Fatalf("saved = %+v", r.pending.saves)
		}

		// RegisterReq + Switching ipn state void proof, then NoState & Starting:
		// pending keeps removed until new key or online.
		r.appendLine("c2", "control: RegisterReq: start")
		r.appendLine("c3", "Switching ipn state NoState -> Starting")
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkRemoved {
			t.Fatalf("after RegisterReq with pending = %+v, want removed", got)
		}
		r.status = stateStatus(StateNoState, "")
		r.advance(10 * time.Second)
		if got := r.poll(t); got.State != LinkRemoved {
			t.Fatalf("NoState with pending = %+v, want removed", got)
		}
		r.status = stateStatus(StateStarting, "k1")
		r.advance(10 * time.Second)
		if got := r.poll(t); got.State != LinkRemoved {
			t.Fatalf("Starting with pending = %+v, want removed", got)
		}
		// Unanswered poll never yields removed from pending, and keeps pending.
		r.statErr = errors.New("socket closed")
		r.advance(10 * time.Second)
		if got := r.poll(t); got.State != LinkCutOff {
			t.Fatalf("unanswered with pending = %+v, want cut-off", got)
		}
		if !r.pending.has {
			t.Error("unanswered poll cleared pending on disk")
		}
		// Back to Starting -> removed again.
		r.statErr = nil
		r.status = stateStatus(StateStarting, "")
		r.advance(10 * time.Second)
		if got := r.poll(t); got.State != LinkRemoved {
			t.Fatalf("Starting after unanswered = %+v, want removed", got)
		}
	})

	t.Run("settle(false) after proof expires downgrades to cut-off and logs", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		r := newWatchRig()
		r.watcher.Log = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
		r.status = offlineStatus("k1")
		dropAt := r.now
		r.poll(t)
		r.appendLine("c1", msg404)
		r.advance(30 * time.Second)
		if got := r.poll(t); got.State != LinkRemoved {
			t.Fatalf("removed = %+v", got)
		}
		settle, ok := r.watcher.Relogin()
		if !ok {
			t.Fatal("Relogin failed")
		}
		// Move into Starting so proof is cleared and only uncommitted pending holds removed.
		r.status = stateStatus(StateStarting, "")
		r.advance(10 * time.Second)
		if got := r.poll(t); got.State != LinkRemoved {
			t.Fatalf("Starting with pending = %+v, want removed", got)
		}
		buf.Reset()
		settle(false)
		got := r.watcher.Link()
		if got.State != LinkCutOff || got.Since == nil || !got.Since.Equal(dropAt) {
			t.Fatalf("after settle(false) = %+v, want cut-off since %v", got, dropAt)
		}
		if !strings.Contains(buf.String(), `msg="tailscale link"`) || !strings.Contains(buf.String(), "state=cut-off") {
			t.Errorf("missing downgrade log:\n%s", buf.String())
		}
	})

	t.Run("pending cleared in memory and on disk by each trigger", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			trigger   func(r *watchRig)
			wantState string
		}{
			{"new key", func(r *watchRig) { r.status = offlineStatus("k2") }, LinkCutOff},
			{"new invocation", func(r *watchRig) { r.inv = "inv-2" }, LinkCutOff},
			{"NeedsLogin", func(r *watchRig) { r.status = stateStatus(StateNeedsLogin, "") }, LinkNeedsLogin},
			{"online", func(r *watchRig) { r.status = onlineStatus() }, LinkOK},
			{"off", func(r *watchRig) { r.cfg = ExpectNo }, LinkOff},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				r := newWatchRig()
				r.status = offlineStatus("k1")
				r.poll(t)
				r.appendLine("c1", msg404)
				r.advance(30 * time.Second)
				r.poll(t)
				settle, ok := r.watcher.Relogin()
				if !ok {
					t.Fatal("Relogin failed")
				}
				settle(true)
				// Move to Starting so proof is cleared and only pending holds removed.
				r.status = stateStatus(StateStarting, "")
				r.advance(10 * time.Second)
				if got := r.poll(t); got.State != LinkRemoved {
					t.Fatalf("with pending = %+v", got)
				}

				tc.trigger(r)
				r.advance(10 * time.Second)
				if got := r.poll(t); got.State != tc.wantState {
					t.Fatalf("after %s = %+v, want %q", tc.name, got, tc.wantState)
				}
				if r.pending.has || r.pending.forget == 0 {
					t.Errorf("pending not forgotten on disk: has=%v forget=%d", r.pending.has, r.pending.forget)
				}
			})
		}
	})

	t.Run("fresh watcher loading stored pending", func(t *testing.T) {
		t.Parallel()
		t.Run("same invocation and key gives removed at first poll", func(t *testing.T) {
			t.Parallel()
			r := newWatchRig()
			r.pending.p = Pending{Invocation: "inv-1", Key: "k1"}
			r.pending.has = true
			r.status = offlineStatus("k1")
			if got := r.poll(t); got.State != LinkRemoved || got.Since == nil {
				t.Fatalf("first poll = %+v, want removed immediately", got)
			}
			if !r.pending.has {
				t.Error("matching pending was removed")
			}
		})
		t.Run("different invocation gives cut-off and removes file", func(t *testing.T) {
			t.Parallel()
			r := newWatchRig()
			r.pending.p = Pending{Invocation: "inv-old", Key: "k1"}
			r.pending.has = true
			r.status = offlineStatus("k1")
			r.poll(t)
			if r.pending.has || r.pending.forget == 0 {
				t.Errorf("stale invocation pending not removed: has=%v forget=%d", r.pending.has, r.pending.forget)
			}
			r.advance(30 * time.Second)
			if got := r.poll(t); got.State != LinkCutOff {
				t.Fatalf("after grace = %+v, want cut-off", got)
			}
		})
		t.Run("different key gives cut-off and removes file", func(t *testing.T) {
			t.Parallel()
			r := newWatchRig()
			r.pending.p = Pending{Invocation: "inv-1", Key: "k-old"}
			r.pending.has = true
			r.status = offlineStatus("k-new")
			r.poll(t)
			if r.pending.has || r.pending.forget == 0 {
				t.Errorf("stale key pending not removed: has=%v forget=%d", r.pending.has, r.pending.forget)
			}
			r.advance(30 * time.Second)
			if got := r.poll(t); got.State != LinkCutOff {
				t.Fatalf("after grace = %+v, want cut-off", got)
			}
		})
	})
}
