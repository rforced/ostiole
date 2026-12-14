package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/nft"
	"ostiole/internal/services"
	"ostiole/internal/store"
	"ostiole/internal/sysctl"
)

func TestHealSysctlSkipsCrossProcessPendingRecord(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	calls := &hostCalls{}
	kernel := &kernelFake{
		hostCalls: calls,
		now:       kernelOwn,
		drift:     []sysctl.Drift{{Key: "net/ipv4/ip_forward", Found: "0", Want: "1"}},
	}
	e, _ := hostEngine(t, st, calls, kernel)
	ctx := context.Background()

	saved := cfg("saved")
	saved.System.ConntrackMax = 131072
	if _, err := e.Apply(ctx, saved, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	calls.take()

	pendingRec := record{
		ID:     "cli-apply",
		PID:    os.Getpid(),
		Boot:   bootID(),
		Since:  time.Now().UTC(),
		Config: "other",
	}
	raw, err := json.Marshal(pendingRec)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WriteState(store.PendingFile, raw); err != nil {
		t.Fatal(err)
	}

	moved, err := e.HealSysctl()
	if err != nil {
		t.Fatalf("HealSysctl with uncommitted record: %v", err)
	}
	if len(moved) != 0 {
		t.Errorf("HealSysctl moved = %+v, want empty", moved)
	}
	if got := calls.take(); len(got) != 0 {
		t.Errorf("HealSysctl called kernel with uncommitted record: %q", got)
	}

	committedRec := record{
		ID:        "cli-committed",
		PID:       os.Getpid(),
		Boot:      bootID(),
		Since:     time.Now().UTC(),
		Config:    digest(saved),
		Confirmed: true,
	}
	raw, err = json.Marshal(committedRec)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WriteState(store.PendingFile, raw); err != nil {
		t.Fatal(err)
	}

	moved, err = e.HealSysctl()
	if err != nil {
		t.Fatalf("HealSysctl with committed record: %v", err)
	}
	if len(moved) != 1 {
		t.Errorf("HealSysctl moved = %+v, want 1 drift", moved)
	}
	if got := calls.take(); len(got) != 1 || got[0] != "heal 131072" {
		t.Errorf("HealSysctl calls with committed record = %q, want [heal 131072]", got)
	}
}

func TestLoadSerializesWithRetime(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	frDaemon := &fakeRunner{}
	clock := &offsetClock{offset: 7200}
	daemon := New(st, frDaemon, nil, slog.New(slog.DiscardHandler)).WithTimezone(clock)
	ctx := context.Background()

	if _, err := daemon.Apply(ctx, scheduled("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	clock.move(3600, time.Time{})

	retimeInApply := make(chan struct{})
	releaseRetime := make(chan struct{})
	var once sync.Once
	frDaemon.onApply = func() {
		once.Do(func() {
			close(retimeInApply)
			<-releaseRetime
		})
	}

	bootInApply := make(chan struct{})
	frBoot := &fakeRunner{onApply: func() { close(bootInApply) }}
	boot := New(st, frBoot, nil, slog.New(slog.DiscardHandler))

	var (
		retimeLoaded Reload
		retimeErr    error
	)
	retimeDone := make(chan struct{})
	go func() {
		defer close(retimeDone)
		retimeLoaded, retimeErr = daemon.Retime(ctx)
	}()

	select {
	case <-retimeInApply:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Retime to reach nft Apply")
	}

	var (
		loadRes LoadResult
		loadErr error
	)
	bootDone := make(chan struct{})
	go func() {
		defer close(bootDone)
		loadRes, loadErr = boot.Load(ctx)
	}()

	select {
	case <-bootInApply:
		close(releaseRetime)
		t.Fatal("Engine.Load reached nft Apply while Retime held the store lock")
	case <-time.After(50 * time.Millisecond):
	}

	close(releaseRetime)

	select {
	case <-retimeDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Retime to finish")
	}
	select {
	case <-bootDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Engine.Load to finish")
	}

	if retimeErr != nil || retimeLoaded != ReloadedSchedules {
		t.Errorf("Retime = %v, %v; want ReloadedSchedules, nil", retimeLoaded, retimeErr)
	}
	if loadErr != nil || loadRes.Source != LoadedSaved {
		t.Errorf("Load = %+v, %v; want LoadedSaved, nil", loadRes, loadErr)
	}
}

type blockingNet struct {
	fakeNet
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (b *blockingNet) Apply(ctx context.Context, files network.Files) error {
	b.once.Do(func() {
		close(b.entered)
		<-b.release
	})
	return b.fakeNet.Apply(ctx, files)
}

type hostnameProxy struct {
	mu      sync.Mutex
	prefix  string
	files   network.Files
	applies int
}

func (p *hostnameProxy) Name() string { return "proxy" }

func (p *hostnameProxy) Render(c *model.Config) (network.Files, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return network.Files{"caddy.json": p.prefix + c.System.Hostname + "\n"}, nil
}

func (p *hostnameProxy) Snapshot() (network.Files, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := network.Files{}
	for k, v := range p.files {
		out[k] = v
	}
	return out, nil
}

func (p *hostnameProxy) Apply(_ context.Context, files network.Files) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.applies++
	p.files = network.Files{}
	for k, v := range files {
		p.files[k] = v
	}
	return nil
}

func (p *hostnameProxy) setPrefix(s string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prefix = s
}

func (p *hostnameProxy) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.applies
}

func TestEffectiveBlocksDuringInFlightApply(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	fr := &fakeRunner{}
	bn := &blockingNet{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	e := New(st, fr, nil, slog.New(slog.DiscardHandler))
	ctx := context.Background()

	if _, err := e.Apply(ctx, cfg("old"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	e.net = bn

	applyDone := make(chan struct{})
	var applyErr error
	go func() {
		defer close(applyDone)
		_, applyErr = e.Apply(ctx, cfg("next"), ApplyOptions{ConfirmTimeout: time.Hour})
	}()

	select {
	case <-bn.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Apply to enter net.Apply")
	}

	effCh := make(chan *model.Config, 1)
	go func() {
		effCh <- e.Effective()
	}()

	select {
	case got := <-effCh:
		close(bn.release)
		<-applyDone
		t.Fatalf("Effective returned %q while Apply held e.mu inside net.Apply", got.System.Hostname)
	case <-time.After(50 * time.Millisecond):
	}

	close(bn.release)
	select {
	case <-applyDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Apply to finish")
	}
	if applyErr != nil {
		t.Fatalf("Apply = %v", applyErr)
	}
	defer e.pending.timer.Stop()

	select {
	case got := <-effCh:
		if got == nil || got.System.Hostname != "next" {
			t.Errorf("Effective = %v, want next", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Effective")
	}
}

func TestLoopsOnCommittedStore(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	calls := &hostCalls{}
	kernel := &kernelFake{hostCalls: calls, now: kernelOwn}
	clock := &offsetClock{offset: 7200}
	proxy := &hostnameProxy{prefix: "v1:"}
	fr := &fakeRunner{}
	e := New(st, fr, nil, slog.New(slog.DiscardHandler)).
		WithSysctl(kernel).WithTimezone(clock).WithServices(services.NewBundleOf(proxy))
	ctx := context.Background()

	committed := scheduled("committed")
	committed.System.ConntrackMax = 131072
	res, err := e.Apply(ctx, committed, ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if got := e.Effective(); got == nil || got.System.Hostname != "committed" {
		t.Fatalf("Effective = %v, want committed", got)
	}
	if got := e.Confirmed(); got == nil || got.System.Hostname != "committed" {
		t.Fatalf("Confirmed = %v, want committed", got)
	}
	if changed, err := e.Follow(ctx, proxy); err != nil || changed {
		t.Errorf("Follow = %v, %v; want false, nil", changed, err)
	}
	if err := e.LoadSets(ctx, fragmentOf); err != nil || fr.last() != fragmentOf(committed) {
		t.Errorf("LoadSets = %v, last = %q", err, fr.last())
	}
	clock.move(3600, time.Time{})
	if loaded, err := e.Retime(ctx); err != nil || loaded != ReloadedSchedules {
		t.Errorf("Retime = %v, %v; want ReloadedSchedules, nil", loaded, err)
	}
	calls.take()
	if _, err := e.HealSysctl(); err != nil {
		t.Fatal(err)
	}
	if got := calls.take(); len(got) != 1 || got[0] != "heal 131072" {
		t.Errorf("HealSysctl calls = %q, want [heal 131072]", got)
	}
	if d, err := e.Drift(); err != nil || d != nil {
		t.Errorf("Drift = %+v, %v; want nil, nil", d, err)
	}
	if got, err := e.Load(ctx); err != nil || got.Source != LoadedSaved || fr.last() != res.Ruleset {
		t.Errorf("Load = %+v, %v", got, err)
	}
}

func TestLoopsAndBootAfterInitForceWithCopy(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	calls := &hostCalls{}
	kernel := &kernelFake{hostCalls: calls, now: kernelOwn}
	clock := &offsetClock{offset: 7200}
	proxy := &hostnameProxy{prefix: "v1:"}
	fr := &fakeRunner{}
	feeds := staticFeeds{"blocklist": {"203.0.113.55"}}
	e := New(st, fr, nil, slog.New(slog.DiscardHandler)).
		WithSysctl(kernel).WithTimezone(clock).WithServices(services.NewBundleOf(proxy)).WithFeeds(feeds)
	ctx := context.Background()

	committed := scheduled("committed")
	committed.System.ConntrackMax = 131072
	committed.Aliases = []model.Alias{{Name: "blocklist", Type: model.AliasHosts, Entries: []string{"https://lists.example.com/block.txt"}}}
	committed.Rules = append(committed.Rules, model.Rule{
		ID: "drop-feed", Enabled: true, Zone: "wan", Action: model.ActionDrop, Protocol: model.ProtocolAny,
		Source: model.Endpoint{Alias: "blocklist"},
	})
	if _, err := e.Apply(ctx, committed, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}

	// Simulate ostiole init --force writing an unapplied store.
	fromInit := scheduled("from-init")
	fromInit.System.ConntrackMax = 262144
	fromInit.System.Management.WebPort = 8443
	initRS, err := nft.Render(fromInit)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Save(fromInit, initRS, store.Author{Unapplied: true}); err != nil {
		t.Fatal(err)
	}

	if got := e.Effective(); got == nil || got.System.Hostname != "committed" {
		t.Fatalf("Effective = %v, want committed", got)
	}
	if got := e.Confirmed(); got == nil || got.System.Hostname != "committed" {
		t.Fatalf("Confirmed = %v, want committed", got)
	}
	if g := e.Glance(); !g.Unapplied || g.Saved == nil || g.Saved.System.Hostname != "committed" || g.Config == nil || g.Config.System.Hostname != "committed" {
		t.Errorf("idle Glance = %+v, want Unapplied=true with committed", g)
	}
	if status, err := e.Status(ctx); err != nil || status.Unapplied == nil || !status.Unapplied.HasConfirmed {
		t.Errorf("Status.Unapplied = %+v, %v; want HasConfirmed=true", status.Unapplied, err)
	}

	// Follow uses confirmed copy (already in sync -> no apply).
	appliesBefore := proxy.count()
	if changed, err := e.Follow(ctx, proxy); err != nil || changed || proxy.count() != appliesBefore {
		t.Errorf("Follow = %v, %v, applies=%d; want no-op", changed, err, proxy.count())
	}

	// LoadSets builds from confirmed copy.
	if err := e.LoadSets(ctx, fragmentOf); err != nil || fr.last() != fragmentOf(committed) {
		t.Errorf("LoadSets = %v, last = %q; want committed", err, fr.last())
	}

	// HealSysctl heals confirmed copy ceiling, not init's.
	calls.take()
	if _, err := e.HealSysctl(); err != nil {
		t.Fatal(err)
	}
	if got := calls.take(); len(got) != 1 || got[0] != "heal 131072" {
		t.Errorf("HealSysctl calls = %q, want [heal 131072]", got)
	}

	// Retime reloads confirmed copy schedules, never init's ruleset.
	clock.move(3600, time.Time{})
	if loaded, err := e.Retime(ctx); err != nil || loaded == ReloadedNothing {
		t.Fatalf("Retime = %v, %v; want reload", loaded, err)
	}
	if strings.Contains(fr.last(), "8443") {
		t.Errorf("Retime loaded init ruleset:\n%s", fr.last())
	}

	// Drift checks rendered.json backends against confirmed copy even though ruleset.nft is init's.
	proxy.setPrefix("v2:")
	e.drifted = nil
	d, err := e.Drift()
	if err != nil || d == nil || len(d.Parts) != 1 || d.Parts[0] != "Reverse proxy" {
		t.Fatalf("Drift after release change = %+v, %v; want Reverse proxy drift against copy", d, err)
	}
	for _, ch := range d.Changes {
		if strings.Contains(ch.After, "from-init") {
			t.Errorf("Drift compared against unapplied store: %+v", ch)
		}
	}

	// Boot Engine.Load loads confirmed copy rendered with cached feeds and writes confirmed sysctls.
	calls.take()
	loadRes, err := e.Load(ctx)
	if err != nil || loadRes.Source != LoadedConfirmed {
		t.Fatalf("Load = %+v, %v; want LoadedConfirmed", loadRes, err)
	}
	if !strings.Contains(fr.last(), "203.0.113.55") || strings.Contains(fr.last(), "8443") {
		t.Errorf("boot Load did not load confirmed copy with feeds:\n%s", fr.last())
	}
	if got := kernel.last(); got.ConntrackMax != 131072 {
		t.Errorf("boot Load sysctl ConntrackMax = %d, want 131072", got.ConntrackMax)
	}
}

func TestLoopsAndBootAfterHandEditWithCopy(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	calls := &hostCalls{}
	kernel := &kernelFake{hostCalls: calls, now: kernelOwn}
	proxy := &hostnameProxy{prefix: "v1:"}
	fr := &fakeRunner{}
	e := New(st, fr, nil, slog.New(slog.DiscardHandler)).
		WithSysctl(kernel).WithServices(services.NewBundleOf(proxy))
	ctx := context.Background()

	committed := cfg("committed")
	committed.System.ConntrackMax = 131072
	savedRes, err := e.Apply(ctx, committed, ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}

	// Hand edit config.json; ruleset.nft still holds committed's hash note.
	edited := cfg("hand-edited")
	edited.System.ConntrackMax = 262144
	edited.System.Management.WebPort = 8443
	raw, err := json.MarshalIndent(edited, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.Dir, store.ConfigFile), append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	// Boot Engine.Load hits LoadRulesetFor(committed) directly and returns LoadedConfirmed.
	loadRes, err := e.Load(ctx)
	if err != nil || loadRes.Source != LoadedConfirmed {
		t.Fatalf("Load = %+v, %v; want LoadedConfirmed", loadRes, err)
	}
	if fr.last() != savedRes.Ruleset {
		t.Errorf("boot Load did not load saved committed ruleset")
	}
	if got := kernel.last(); got.ConntrackMax != 131072 {
		t.Errorf("boot Load sysctl ConntrackMax = %d, want 131072", got.ConntrackMax)
	}

	// Drift compares both firewall (via LoadRulesetFor) and backends against copy.
	e.drifted = nil
	if d, err := e.Drift(); err != nil || d != nil {
		t.Errorf("Drift right after hand edit = %+v, %v; want nil", d, err)
	}

	// A second hand edit after reboot keeps following confirmed copy.
	edited2 := cfg("hand-edited-2")
	raw2, err := json.MarshalIndent(edited2, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.Dir, store.ConfigFile), append(raw2, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := e.Effective(); got == nil || got.System.Hostname != "committed" {
		t.Errorf("Effective after second hand edit = %v, want committed", got)
	}
}

func TestLoopsAndBootWithoutCopyFollowSavedStore(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, st *store.Store, e *Engine) *model.Config
	}{
		{
			name: "fresh first init",
			setup: func(t *testing.T, st *store.Store, _ *Engine) *model.Config {
				c := cfg("fresh-init")
				c.System.ConntrackMax = 98304
				rs, err := nft.Render(c)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := st.Save(c, rs, store.Author{Unapplied: true}); err != nil {
					t.Fatal(err)
				}
				return c
			},
		},
		{
			name: "established router with removed confirmed copy",
			setup: func(t *testing.T, st *store.Store, e *Engine) *model.Config {
				if _, err := e.Apply(context.Background(), cfg("old"), ApplyOptions{}); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Join(st.Dir, store.ConfirmedFile)); err != nil {
					t.Fatal(err)
				}
				c := cfg("hand-edited")
				c.System.ConntrackMax = 98304
				raw, err := json.MarshalIndent(c, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(st.Dir, store.ConfigFile), append(raw, '\n'), 0o600); err != nil {
					t.Fatal(err)
				}
				return c
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			st := store.New(t.TempDir())
			calls := &hostCalls{}
			kernel := &kernelFake{hostCalls: calls, now: kernelOwn}
			proxy := &hostnameProxy{prefix: "v1:"}
			fr := &fakeRunner{}
			e := New(st, fr, nil, slog.New(slog.DiscardHandler)).
				WithSysctl(kernel).WithServices(services.NewBundleOf(proxy))
			ctx := context.Background()

			wantCfg := tc.setup(t, st, e)
			if got := e.Effective(); got == nil || got.System.Hostname != wantCfg.System.Hostname {
				t.Fatalf("Effective = %v, want %q", got, wantCfg.System.Hostname)
			}
			if got := e.Confirmed(); got == nil || got.System.Hostname != wantCfg.System.Hostname {
				t.Fatalf("Confirmed = %v, want %q", got, wantCfg.System.Hostname)
			}
			if status, err := e.Status(ctx); err != nil || status.Unapplied == nil || status.Unapplied.HasConfirmed {
				t.Errorf("Status.Unapplied = %+v, %v; want HasConfirmed=false", status.Unapplied, err)
			}
			if _, err := e.Follow(ctx, proxy); err != nil {
				t.Fatalf("Follow = %v", err)
			}
			calls.take()
			if _, err := e.HealSysctl(); err != nil {
				t.Fatal(err)
			}
			if got := calls.take(); len(got) != 1 || got[0] != "heal 98304" {
				t.Errorf("HealSysctl = %q, want [heal 98304]", got)
			}
			loadRes, err := e.Load(ctx)
			if err != nil || loadRes.Source == LoadedFallback || loadRes.Source == LoadedConfirmed {
				t.Errorf("Load = %+v, %v; want saved or rendered store", loadRes, err)
			}
			if err := e.LoadSets(ctx, fragmentOf); err != nil || fr.last() != fragmentOf(wantCfg) {
				t.Errorf("LoadSets = %v, last = %q", err, fr.last())
			}
		})
	}
}

func TestConfirmedFallsBackToStoreWhenCopyUnreadable(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	e := New(st, &fakeRunner{}, nil, log)
	ctx := context.Background()

	if _, err := e.Apply(ctx, cfg("committed"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	fromInit := cfg("from-init")
	initRS, err := nft.Render(fromInit)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Save(fromInit, initRS, store.Author{Unapplied: true}); err != nil {
		t.Fatal(err)
	}
	// Corrupt confirmed.json with invalid JSON whose hash matches committed so LoadConfirmed returns a parse error.
	badRaw := []byte("{not-json")
	if err := os.WriteFile(filepath.Join(st.Dir, store.ConfirmedFile), badRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(badRaw)
	if err := st.RepointCommitted(hex.EncodeToString(sum[:])); err != nil {
		t.Fatal(err)
	}

	if got := e.Confirmed(); got == nil || got.System.Hostname != "from-init" {
		t.Fatalf("Confirmed = %v, want fallback to from-init (never nil)", got)
	}
	if got := e.Effective(); got == nil || got.System.Hostname != "from-init" {
		t.Fatalf("Effective = %v, want fallback to from-init (never nil)", got)
	}
	// Repeated calls with the same copy error warn once.
	_ = e.Confirmed()
	_ = e.Effective()
	if count := strings.Count(buf.String(), "could not read the confirmed configuration copy"); count != 1 {
		t.Errorf("copy warn count = %d, want 1:\n%s", count, buf.String())
	}
	// A different error warns once more.
	badRaw2 := []byte("[1,")
	if err := os.WriteFile(filepath.Join(st.Dir, store.ConfirmedFile), badRaw2, 0o600); err != nil {
		t.Fatal(err)
	}
	sum2 := sha256.Sum256(badRaw2)
	if err := st.RepointCommitted(hex.EncodeToString(sum2[:])); err != nil {
		t.Fatal(err)
	}
	_ = e.Confirmed()
	_ = e.Effective()
	if count := strings.Count(buf.String(), "could not read the confirmed configuration copy"); count != 2 {
		t.Errorf("copy warn count after distinct error = %d, want 2:\n%s", count, buf.String())
	}
}

func TestConfirmedWarnsOncePerStoreReadError(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	e := New(st, &fakeRunner{}, nil, log)

	if err := st.Init(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.Dir, store.ConfigFile), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := e.Confirmed(); got != nil {
		t.Fatalf("Confirmed = %v, want nil", got)
	}
	if got := e.Effective(); got != nil {
		t.Fatalf("Effective = %v, want nil", got)
	}
	if count := strings.Count(buf.String(), "could not read the confirmed configuration"); count != 1 {
		t.Errorf("store warn count = %d, want 1:\n%s", count, buf.String())
	}
	if err := os.WriteFile(filepath.Join(st.Dir, store.ConfigFile), []byte("[1,"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = e.Confirmed()
	_ = e.Effective()
	if count := strings.Count(buf.String(), "could not read the confirmed configuration"); count != 2 {
		t.Errorf("store warn count after distinct error = %d, want 2:\n%s", count, buf.String())
	}
}

func TestRetimeSkipsUnappliedStoreWithoutCopyBeforeReboot(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	fr := &fakeRunner{}
	clock := &offsetClock{offset: 7200}
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	e := New(st, fr, nil, log).WithTimezone(clock)
	ctx := context.Background()

	oldCfg := scheduled("old")
	if _, err := e.Apply(ctx, oldCfg, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	// Remove confirmed.json (established router without a copy) and write an unapplied store with a different ruleset.
	if err := os.Remove(filepath.Join(st.Dir, store.ConfirmedFile)); err != nil {
		t.Fatal(err)
	}
	edited := scheduled("edited")
	edited.System.Management.WebPort = 8443
	raw, err := json.MarshalIndent(edited, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.Dir, store.ConfigFile), append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	atBefore, ok := e.readLoad()
	if !ok || atBefore.Ruleset == "" {
		t.Fatalf("readLoad before skip = %+v, %v", atBefore, ok)
	}
	clock.move(3600, time.Time{})
	loadsBefore := fr.count()
	if loaded, err := e.Retime(ctx); err != nil || loaded != ReloadedNothing {
		t.Fatalf("Retime before reboot = %v, %v; want ReloadedNothing, nil", loaded, err)
	}
	if fr.count() != loadsBefore {
		t.Errorf("Retime loaded unapplied store with no copy (loads %d -> %d)", loadsBefore, fr.count())
	}
	if count := strings.Count(buf.String(), "run ostiole apply"); count != 1 {
		t.Errorf("warning count = %d, want 1:\n%s", count, buf.String())
	}
	if atAfter, ok := e.readLoad(); !ok || atAfter.Offset != 3600 || atAfter.Ruleset != atBefore.Ruleset {
		t.Errorf("readLoad after skip = %+v, %v; want Offset=3600 and Ruleset=%q", atAfter, ok, atBefore.Ruleset)
	}
	// A second Retime at the same offset does not repeat the warning.
	if loaded, err := e.Retime(ctx); err != nil || loaded != ReloadedNothing {
		t.Fatalf("second Retime = %v, %v; want ReloadedNothing, nil", loaded, err)
	}
	if count := strings.Count(buf.String(), "run ostiole apply"); count != 1 {
		t.Errorf("warning repeated (count = %d):\n%s", count, buf.String())
	}

	// After a reboot (Engine.Load puts the store's ruleset in and notes its digest), Retime reloads it.
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	clock.move(0, time.Time{})
	if loaded, err := e.Retime(ctx); err != nil || loaded != ReloadedSchedules {
		t.Errorf("Retime after reboot = %v, %v; want ReloadedSchedules, nil", loaded, err)
	}
}

func TestRetimeUnappliedNoCopyWithoutSchedulesDoesNotWarn(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	fr := &fakeRunner{}
	clock := &offsetClock{offset: 3600}
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	e := New(st, fr, nil, log).WithTimezone(clock)
	ctx := context.Background()

	fresh := cfg("fresh-no-hours")
	rs, err := nft.Render(fresh)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Save(fresh, rs, store.Author{Unapplied: true}); err != nil {
		t.Fatal(err)
	}

	if loaded, err := e.Retime(ctx); err != nil || loaded != ReloadedNothing {
		t.Fatalf("Retime = %v, %v; want ReloadedNothing, nil", loaded, err)
	}
	if buf.Len() != 0 {
		t.Errorf("expected no warnings without scheduled rules, got:\n%s", buf.String())
	}
	if at, ok := e.readLoad(); !ok || at.Offset != 3600 {
		t.Errorf("readLoad = %+v, %v; want Offset=3600", at, ok)
	}
}

func TestRetimeUnappliedNoCopyMatchesAfterFeedRefresh(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	fr := &fakeRunner{}
	clock := &offsetClock{offset: 7200}
	feeds := &fakeFeeds{entries: map[string][]string{"drop": {"192.0.2.0/24"}}}
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	e := New(st, fr, nil, log).WithTimezone(clock).WithFeeds(feeds)
	ctx := context.Background()

	// Unapplied hand-edited store with no copy, a scheduled rule, and a fetched alias.
	c := scheduled("hand-feeds")
	c.Aliases = append(c.Aliases, model.Alias{
		Name: "drop", Type: model.AliasHosts, Entries: []string{"https://lists.example.com/drop.txt"},
	})
	if err := st.Init(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.Dir, store.ConfigFile), append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	// Mark ruleset.nft stale so Load renders with feeds and inForce must match via Static.
	if err := os.WriteFile(filepath.Join(st.Dir, store.RulesetFile), []byte("# config.json sha256 stale\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	feeds.set(map[string][]string{"drop": {"198.51.100.0/24"}})
	clock.move(3600, time.Time{})

	if loaded, err := e.Retime(ctx); err != nil || loaded != ReloadedSchedules {
		t.Fatalf("Retime after feed refresh = %v, %v; want ReloadedSchedules, nil", loaded, err)
	}
	if buf.Len() != 0 {
		t.Errorf("expected no warnings after feed refresh, got:\n%s", buf.String())
	}
}

func TestLoadKeepsRefusalReasonWhenCopyRerenders(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	fr := &fakeRunner{}
	feeds := &fakeFeeds{entries: map[string][]string{"drop": {"192.0.2.0/24"}}}
	e := New(st, fr, nil, slog.New(slog.DiscardHandler)).WithFeeds(feeds)
	ctx := context.Background()

	committed := cfg("committed")
	committed.Aliases = append(committed.Aliases, model.Alias{
		Name: "drop", Type: model.AliasHosts, Entries: []string{"https://lists.example.com/drop.txt"},
	})
	if _, err := e.Apply(ctx, committed, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	// Hand-edit config.json so ruleset.nft still belongs to the confirmed copy.
	edited := cfg("hand-edited")
	raw, err := json.MarshalIndent(edited, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.Dir, store.ConfigFile), append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	feeds.set(map[string][]string{"drop": {"198.51.100.0/24"}})
	fr.refuse = "192.0.2.0/24"

	res, err := e.Load(ctx)
	if err != nil {
		t.Fatalf("Load = %v", err)
	}
	if res.Source != LoadedConfirmed {
		t.Errorf("Source = %v, want LoadedConfirmed", res.Source)
	}
	if res.Reason == nil || !strings.Contains(res.Reason.Error(), "kernel refuses 192.0.2.0/24") {
		t.Errorf("Reason = %v, want kernel refusal of saved copy ruleset", res.Reason)
	}

	// Contrast with init --force (ErrStaleRuleset): re-rendering the copy leaves Reason nil.
	fr.refuse = ""
	fromInit := cfg("from-init")
	initRS, err := nft.Render(fromInit)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Save(fromInit, initRS, store.Author{Unapplied: true}); err != nil {
		t.Fatal(err)
	}
	res, err = e.Load(ctx)
	if err != nil {
		t.Fatalf("Load after init --force = %v", err)
	}
	if res.Source != LoadedConfirmed || res.Reason != nil {
		t.Errorf("Load after init --force = %+v, want Source=LoadedConfirmed Reason=nil", res)
	}
}

func TestCheckUnappliedRulesetWarnsAfterADR0083Reboot(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	fr := &fakeRunner{}
	clock := &offsetClock{offset: 7200}
	e := New(st, fr, nil, slog.New(slog.DiscardHandler)).WithTimezone(clock)
	ctx := context.Background()

	if _, err := e.Apply(ctx, cfg("committed"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	fromInit := cfg("from-init")
	fromInit.System.Management.WebPort = 8443
	initRS, err := nft.Render(fromInit)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Save(fromInit, initRS, store.Author{Unapplied: true}); err != nil {
		t.Fatal(err)
	}

	// Still running confirmed ruleset -> false.
	if e.CheckUnappliedRuleset() {
		t.Error("CheckUnappliedRuleset = true while running confirmed ruleset")
	}

	// Simulate ADR-0083 boot loading init's ruleset and noting its digest in OffsetFile.
	e.noteLoad(loadedAt{Offset: 7200, Ruleset: rulesetDigest(initRS)})
	if !e.CheckUnappliedRuleset() {
		t.Error("CheckUnappliedRuleset = false while OffsetFile holds unapplied store digest")
	}
}

func TestLoopsDuringPendingApply(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	calls := &hostCalls{}
	kernel := &kernelFake{hostCalls: calls, now: kernelOwn}
	clock := &offsetClock{offset: 7200}
	proxy := &hostnameProxy{prefix: "v1:"}
	fr := &fakeRunner{}
	e := New(st, fr, nil, slog.New(slog.DiscardHandler)).
		WithSysctl(kernel).WithTimezone(clock).WithServices(services.NewBundleOf(proxy))
	ctx := context.Background()

	committed := scheduled("committed")
	committed.System.ConntrackMax = 131072
	if _, err := e.Apply(ctx, committed, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	fromInit := scheduled("from-init")
	initRS, err := nft.Render(fromInit)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Save(fromInit, initRS, store.Author{Unapplied: true}); err != nil {
		t.Fatal(err)
	}

	pendingCfg := scheduled("pending")
	pendingCfg.System.ConntrackMax = 524288
	if _, err := e.Apply(ctx, pendingCfg, ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	defer e.pending.timer.Stop()

	if got := e.Effective(); got == nil || got.System.Hostname != "pending" {
		t.Errorf("Effective = %v, want pending", got)
	}
	if got := e.Confirmed(); got == nil || got.System.Hostname != "committed" {
		t.Errorf("Confirmed = %v, want committed", got)
	}
	if g := e.Glance(); g.Saved == nil || g.Saved.System.Hostname != "committed" || g.Config == nil || g.Config.System.Hostname != "pending" {
		t.Errorf("Glance = %+v, want Saved=committed Config=pending", g)
	}
	if err := e.LoadSets(ctx, fragmentOf); err != nil || fr.last() != fragmentOf(pendingCfg) {
		t.Errorf("LoadSets = %v, last = %q; want pending", err, fr.last())
	}
	calls.take()
	if _, err := e.HealSysctl(); err != nil {
		t.Fatal(err)
	}
	if got := calls.take(); len(got) != 1 || got[0] != "heal 524288" {
		t.Errorf("HealSysctl = %q, want [heal 524288]", got)
	}
	clock.move(3600, time.Time{})
	if loaded, err := e.Retime(ctx); err != nil || loaded != ReloadedSchedules {
		t.Errorf("Retime = %v, %v; want ReloadedSchedules, nil", loaded, err)
	}
	if changed, err := e.Follow(ctx, proxy); err != nil || changed {
		t.Errorf("Follow during pending = %v, %v; want false, nil", changed, err)
	}
	if d, err := e.Drift(); err != nil || d != nil {
		t.Errorf("Drift during pending = %+v, %v; want nil, nil", d, err)
	}
}

func TestLoopsOnBootstrapAndFallback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("bootstrap empty store", func(t *testing.T) {
		t.Parallel()
		st := store.New(t.TempDir())
		calls := &hostCalls{}
		kernel := &kernelFake{hostCalls: calls, now: kernelOwn}
		clock := &offsetClock{offset: 7200}
		proxy := &hostnameProxy{prefix: "v1:"}
		e := New(st, &fakeRunner{}, nil, slog.New(slog.DiscardHandler)).
			WithSysctl(kernel).WithTimezone(clock).WithServices(services.NewBundleOf(proxy))

		if got := e.Effective(); got != nil {
			t.Errorf("Effective = %v, want nil", got)
		}
		if err := e.LoadSets(ctx, fragmentOf); !errors.Is(err, nft.ErrNoTable) {
			t.Errorf("LoadSets = %v, want nft.ErrNoTable", err)
		}
		clock.move(3600, time.Time{})
		if loaded, err := e.Retime(ctx); err != nil || loaded != ReloadedNothing {
			t.Errorf("Retime = %v, %v; want ReloadedNothing, nil", loaded, err)
		}
		if changed, err := e.Follow(ctx, proxy); err != nil || changed {
			t.Errorf("Follow = %v, %v; want false, nil", changed, err)
		}
		if _, err := e.HealSysctl(); err != nil {
			t.Fatal(err)
		}
		if got := kernel.last(); got.Configured {
			t.Errorf("HealSysctl on empty store set Configured=true: %+v", got)
		}
	})

	t.Run("fallback over unapplied store with copy", func(t *testing.T) {
		t.Parallel()
		st := store.New(t.TempDir())
		clock := &offsetClock{offset: 7200}
		fr := &fakeRunner{}
		e := New(st, fr, nil, slog.New(slog.DiscardHandler)).WithTimezone(clock)
		if _, err := e.Apply(ctx, scheduled("committed"), ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		fromInit := scheduled("from-init")
		initRS, err := nft.Render(fromInit)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Save(fromInit, initRS, store.Author{Unapplied: true}); err != nil {
			t.Fatal(err)
		}
		e.noteFallback(errors.New("nft refused"))

		if got := e.Effective(); got == nil || got.System.Hostname != "committed" {
			t.Errorf("Effective on fallback = %v, want committed", got)
		}
		if err := e.LoadSets(ctx, fragmentOf); !errors.Is(err, nft.ErrNoTable) {
			t.Errorf("LoadSets on fallback = %v, want nft.ErrNoTable", err)
		}
		clock.move(3600, time.Time{})
		if loaded, err := e.Retime(ctx); err != nil || loaded != ReloadedNothing {
			t.Errorf("Retime on fallback = %v, %v; want ReloadedNothing, nil", loaded, err)
		}
	})
}
