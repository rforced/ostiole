package cli

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ostiole/internal/audit"
	"ostiole/internal/engine"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/nft"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/store"
)

func TestTheDaemonPrunesOnlyWithNoApplyAround(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		g    engine.Glance
		want bool
	}{
		{engine.Glance{Idle: engine.IdleRan}, true},
		{engine.Glance{Idle: engine.IdleRan, Unapplied: true}, false},
		{engine.Glance{Busy: true}, false},
		{engine.Glance{Idle: engine.IdlePending}, false},
		{engine.Glance{Idle: engine.IdleUnfinished}, false},
	} {
		if got := canPrune(c.g); got != c.want {
			t.Errorf("%+v: %v, want %v", c.g, got, c.want)
		}
	}
}

type recordingSetLoader struct {
	calls       int
	ctxErr      error
	hasDeadline bool
}

func (l *recordingSetLoader) LoadSets(ctx context.Context, _ func(cfg *model.Config) string) error {
	l.calls++
	l.ctxErr = ctx.Err()
	_, l.hasDeadline = ctx.Deadline()
	return nil
}

func TestPushFeedSetsWithNilLoaderAndCancelledContext(t *testing.T) {
	t.Parallel()
	g := &globals{configDir: t.TempDir()}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	g.pushFeedSetsWith(cancelled, nil)

	loader := &recordingSetLoader{}
	g.pushFeedSetsWith(cancelled, loader)
	if loader.calls != 1 {
		t.Fatalf("LoadSets calls = %d, want 1", loader.calls)
	}
	if loader.ctxErr != nil {
		t.Errorf("LoadSets context err = %v, want nil", loader.ctxErr)
	}
	if !loader.hasDeadline {
		t.Error("LoadSets context has no deadline")
	}
}

func TestLoadPushesFeedSetsForSavedAndRenderedNotFallback(t *testing.T) {
	t.Parallel()

	t.Run("saved", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		st := store.New(dir)
		cfg := routerConfig("fw")
		rs, err := nft.Render(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Save(cfg, rs, store.Author{}); err != nil {
			t.Fatal(err)
		}
		pushes := 0
		g := &globals{
			configDir: dir,
			eng:       engine.New(st, &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler)),
			pushFeeds: func(context.Context) { pushes++ },
		}
		cmd := newLoadCmd(g)
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(nil)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("load saved: %v\n%s", err, out.String())
		}
		if pushes != 1 {
			t.Errorf("pushes = %d, want 1", pushes)
		}
	})

	t.Run("rendered", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		st := store.New(dir)
		cfg := routerConfig("fw")
		if _, err := st.Save(cfg, "", store.Author{}); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dir, store.RulesetFile)); err != nil {
			t.Fatal(err)
		}
		pushes := 0
		g := &globals{
			configDir: dir,
			eng:       engine.New(st, &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler)),
			pushFeeds: func(context.Context) { pushes++ },
		}
		cmd := newLoadCmd(g)
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(nil)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("load rendered: %v\n%s", err, out.String())
		}
		if !strings.Contains(out.String(), "rendered again") {
			t.Errorf("output = %q, want rendered again", out.String())
		}
		if pushes != 1 {
			t.Errorf("pushes = %d, want 1", pushes)
		}
	})

	t.Run("fallback", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		st := store.New(dir)
		pushes := 0
		g := &globals{
			configDir: dir,
			eng:       engine.New(st, &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler)),
			pushFeeds: func(context.Context) { pushes++ },
		}
		cmd := newLoadCmd(g)
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(nil)
		err := cmd.Execute()
		if err == nil || !strings.Contains(err.Error(), "fallback") {
			t.Fatalf("load fallback err = %v, want fallback error", err)
		}
		if pushes != 0 {
			t.Errorf("pushes = %d, want 0", pushes)
		}
	})
}

// Not parallel: waitForConfirm ignores session signals while reverting.
func TestConfirmWindowPushesFeedSetsOnUndoAndNotOnConfirm(t *testing.T) {
	newEngine := func(t *testing.T) (*globals, *engine.Engine, *int) {
		t.Helper()
		st := store.New(t.TempDir())
		pushes := 0
		eng := engine.New(st, &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
		g := &globals{
			configDir: st.Dir,
			eng:       eng,
			pushFeeds: func(context.Context) { pushes++ },
		}
		g.noteRestores(eng)
		if _, err := eng.Apply(context.Background(), routerConfig("saved"), engine.ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		return g, eng, &pushes
	}

	t.Run("interrupted", func(t *testing.T) {
		g, eng, pushes := newEngine(t)
		res, err := eng.Apply(context.Background(), routerConfig("unconfirmed"), engine.ApplyOptions{ConfirmTimeout: time.Minute})
		if err != nil || !res.Pending {
			t.Fatalf("apply: %+v, %v", res, err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err = waitForConfirm(ctx, eng, audit.ShellActor(), res.Deadline, false, strings.NewReader(""), io.Discard)
		g.pushIfRestored(ctx)
		if err == nil || !strings.Contains(err.Error(), "reverted") {
			t.Fatalf("err = %v, want revert error", err)
		}
		if *pushes != 1 {
			t.Errorf("pushes = %d, want 1", *pushes)
		}
	})

	t.Run("lapsed", func(t *testing.T) {
		g, eng, pushes := newEngine(t)
		res, err := eng.Apply(context.Background(), routerConfig("unconfirmed"), engine.ApplyOptions{ConfirmTimeout: 20 * time.Millisecond})
		if err != nil || !res.Pending {
			t.Fatalf("apply: %+v, %v", res, err)
		}
		nobody, typing := io.Pipe()
		defer func() { _ = typing.Close() }()
		err = waitForConfirm(context.Background(), eng, audit.ShellActor(), res.Deadline, false, nobody, io.Discard)
		g.pushIfRestored(context.Background())
		if err == nil || !strings.Contains(err.Error(), "reverted") {
			t.Fatalf("err = %v, want lapse revert error", err)
		}
		if *pushes != 1 {
			t.Errorf("pushes = %d, want 1", *pushes)
		}
	})

	t.Run("confirmed", func(t *testing.T) {
		g, eng, pushes := newEngine(t)
		res, err := eng.Apply(context.Background(), routerConfig("confirmed"), engine.ApplyOptions{ConfirmTimeout: time.Minute})
		if err != nil || !res.Pending {
			t.Fatalf("apply: %+v, %v", res, err)
		}
		if err := waitForConfirm(context.Background(), eng, audit.ShellActor(), res.Deadline, false, strings.NewReader("\n"), io.Discard); err != nil {
			t.Fatalf("confirm: %v", err)
		}
		g.pushIfRestored(context.Background())
		if *pushes != 0 {
			t.Errorf("pushes = %d, want 0", *pushes)
		}
	})
}

func TestAutoNetworkWiresHandoverInFlight(t *testing.T) {
	t.Parallel()
	g := &globals{netBackend: "auto"}
	b, err := g.network()
	if err != nil {
		t.Fatal(err)
	}
	a, ok := b.(*network.Auto)
	if !ok {
		t.Fatalf("network() = %T, want *network.Auto", b)
	}
	if a.HandoverInFlight == nil {
		t.Error("Auto.HandoverInFlight is nil")
	}
}
