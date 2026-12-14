package tspkg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ostiole/internal/audit"
	"ostiole/internal/engine"
	"ostiole/internal/model"
	"ostiole/internal/nft"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/services"
	"ostiole/internal/store"
	"ostiole/internal/sysupdate"
	"ostiole/internal/tailscale"
)

// fakeEngine is idle or not as it is told, and holds the store's lock while
// its function runs, as the engine does.
type fakeEngine struct {
	mu   sync.Mutex
	st   *store.Store
	idle engine.Idle
	// busy is an apply being made, which a glance answers at once and
	// WhileIdle would wait for.
	busy bool
	cfg  *model.Config
	// afterGlance runs once a glance has read, as a commit that lands
	// between a glance and the next read of the store would.
	afterGlance func()
	runs        int
	// calls counts every WhileIdle, whether or not it ran its function.
	calls int
}

func (f *fakeEngine) set(idle engine.Idle) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.idle = idle
}

func (f *fakeEngine) WhileIdle(fn func() error) (engine.Idle, error) {
	f.mu.Lock()
	idle := f.idle
	f.calls++
	f.mu.Unlock()
	if idle != engine.IdleRan {
		return idle, nil
	}
	f.mu.Lock()
	f.runs++
	f.mu.Unlock()
	unlock, err := f.st.Lock()
	if err != nil {
		return idle, err
	}
	defer unlock()
	return idle, fn()
}

func (f *fakeEngine) Glance() engine.Glance {
	saved, _ := f.st.Load()
	f.mu.Lock()
	g := engine.Glance{Idle: f.idle, Config: f.cfg, Saved: saved}
	if f.busy {
		g = engine.Glance{Busy: true, Saved: saved}
	}
	after := f.afterGlance
	f.mu.Unlock()
	if after != nil {
		after()
	}
	return g
}

func (f *fakeEngine) whileIdleCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

type fakeBackend struct {
	mu        sync.Mutex
	dir       string
	applied   bool
	installed bool
	active    bool
	jobActive bool
	starts    int
	startErr  error
	ordered   []string
	// owed is a push an apply skipped; Push pays it, unless pushErr says it
	// cannot, and counts every call in pushes.
	owed    bool
	pushErr error
	pushes  int
	// onStart runs inside Start, holding nothing of the backend's.
	onStart func()
}

func (b *fakeBackend) with(fn func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	fn()
}

func (b *fakeBackend) Applied() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.applied
}

func (b *fakeBackend) Installed(context.Context) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.installed
}

func (b *fakeBackend) Active(context.Context) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.active
}

func (b *fakeBackend) JobActive(context.Context) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.jobActive
}

func (b *fakeBackend) Start(context.Context) error {
	if b.onStart != nil {
		b.onStart()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.starts++
	return b.startErr
}

func (b *fakeBackend) Push(context.Context) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pushes++
	if !b.owed {
		return false, nil
	}
	if b.pushErr != nil {
		return true, b.pushErr
	}
	b.owed = false
	return true, nil
}

func (b *fakeBackend) Owed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.owed
}

func (b *fakeBackend) OrderInstall(by string) error {
	b.mu.Lock()
	b.ordered = append(b.ordered, by)
	b.mu.Unlock()
	return (&services.Tailscale{Dir: b.dir}).OrderInstall(by)
}

type fakeJob struct {
	done chan struct{}
	out  string
	err  error
	// unreadable is how many Waits answer that systemd said nothing about
	// the unit, before one that waits.
	unreadable int
	waits      int
	mu         sync.Mutex
}

func newJob() *fakeJob { return &fakeJob{done: make(chan struct{})} }

// Wait gives the result of a job that is over even when ctx has ended too, as
// the real one does once it has collected the unit.
func (j *fakeJob) Wait(ctx context.Context) (string, error) {
	j.mu.Lock()
	j.waits++
	unread := j.unreadable > 0
	if unread {
		j.unreadable--
	}
	j.mu.Unlock()
	if unread {
		return "", fmt.Errorf("%w: %s", sysupdate.ErrUnitUnreadable, "ostiole-tailscale-remove.service")
	}
	select {
	case <-j.done:
		return j.out, j.err
	case <-ctx.Done():
		select {
		case <-j.done:
			return j.out, j.err
		default:
		}
		return "", ctx.Err()
	}
}

func (j *fakeJob) end(out string, err error) {
	j.out, j.err = out, err
	close(j.done)
}

type startCall struct {
	unit    string
	argv    []string
	timeout time.Duration
}

type fakeJobs struct {
	mu sync.Mutex
	// busy is an update, or whatever else holds the package manager.
	busy     bool
	started  []startCall
	startErr map[string]error
	jobs     map[string]*fakeJob
	attach   map[string]*fakeJob
	// asked counts the AttachJob calls per unit.
	asked map[string]int
}

func (f *fakeJobs) StartJob(_ context.Context, unit string, argv []string, timeout time.Duration) (Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = append(f.started, startCall{unit, argv, timeout})
	if err := f.startErr[unit]; err != nil {
		return nil, err
	}
	j := newJob()
	f.jobs[unit] = j
	return j, nil
}

func (f *fakeJobs) AttachJob(_ context.Context, unit string) (Job, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.asked == nil {
		f.asked = map[string]int{}
	}
	f.asked[unit]++
	j, ok := f.attach[unit]
	if !ok {
		return nil, false
	}
	// The manager holds a unit it has handed over, and clears it once it is
	// collected, so it is not handed over twice.
	delete(f.attach, unit)
	return j, true
}

func (f *fakeJobs) Busy(context.Context) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.busy
}

func (f *fakeJobs) calls() []startCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.started)
}

func (f *fakeJobs) units() []string {
	var out []string
	for _, c := range f.calls() {
		out = append(out, c.unit)
	}
	return out
}

func (f *fakeJobs) job(unit string) *fakeJob {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.jobs[unit]
}

type fakeHost struct {
	mu     sync.Mutex
	avail  bool
	origin string
	stale  bool
}

func (h *fakeHost) Available() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.avail
}

func (h *fakeHost) Origin() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.origin
}

func (h *fakeHost) RepoStale() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.stale
}

type rig struct {
	t    *testing.T
	ctx  context.Context
	r    *Runner
	st   *store.Store
	eng  *fakeEngine
	be   *fakeBackend
	jobs *fakeJobs
	host *fakeHost
	log  *audit.Log
	dir  string

	mu  sync.Mutex
	now time.Time
}

func tailscaleConfig(on bool) *model.Config {
	cfg := model.Starter(model.StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "192.0.2.1/24", WAN: "eth0"})
	cfg.Interfaces = append(cfg.Interfaces, model.Interface{
		Name: model.TailscaleDevice, Zone: "lan", Enabled: on, Tailscale: &model.Tailscale{Port: 41641},
		IPv4: model.IPv4{Mode: model.AddrNone}, IPv6: model.IPv6{Mode: model.AddrNone},
	})
	return cfg
}

// newRig is a runner over a real store and real orders on disk, with a saved
// configuration that has Tailscale off, and a fake engine, host, backend and
// package manager.
func newRig(t *testing.T) *rig {
	t.Helper()
	st := store.New(t.TempDir())
	cfg := tailscaleConfig(false)
	if _, err := st.Save(cfg, "# ruleset\n", store.Author{}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	g := &rig{
		t: t, ctx: ctx, st: st,
		eng:  &fakeEngine{st: st, cfg: cfg},
		jobs: &fakeJobs{startErr: map[string]error{}, jobs: map[string]*fakeJob{}, attach: map[string]*fakeJob{}},
		host: &fakeHost{avail: true, origin: "tailscale"},
		log:  audit.Open(st.Dir),
		dir:  services.TailscaleDir(st.Dir),
		now:  time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC),
	}
	g.be = &fakeBackend{dir: g.dir}
	g.r = &Runner{
		Engine: g.eng, Store: st, Backend: g.be, Jobs: g.jobs, Host: g.host, Audit: g.log,
		Log: slog.New(slog.DiscardHandler),
		Now: func() time.Time {
			g.mu.Lock()
			defer g.mu.Unlock()
			return g.now
		},
		Argv: func(action string) ([]string, error) {
			return []string{"/usr/local/bin/ostiole", "--config-dir", st.Dir, "tailscale-package", action}, nil
		},
	}
	t.Cleanup(func() {
		cancel()
		g.r.wg.Wait()
	})
	return g
}

func (g *rig) advance(d time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.now = g.now.Add(d)
}

func (g *rig) pass() { g.t.Helper(); g.r.init(); g.r.pass(g.ctx) }

func (g *rig) orders() services.TailscaleOrders {
	g.t.Helper()
	o, err := services.LoadTailscaleOrders(g.dir)
	if err != nil {
		g.t.Fatal(err)
	}
	return o
}

// write replaces the orders as a commit does, under the store's lock.
func (g *rig) write(o services.TailscaleOrders) {
	g.t.Helper()
	unlock, err := g.st.Lock()
	if err != nil {
		g.t.Fatal(err)
	}
	defer unlock()
	if err := o.Save(g.dir); err != nil {
		g.t.Fatal(err)
	}
}

func (g *rig) order(by string) *services.TailscaleOrder {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.now = g.now.Add(time.Millisecond)
	return &services.TailscaleOrder{Sum: "sum-" + by, At: g.now, By: by}
}

func (g *rig) packageFile(body string) {
	g.t.Helper()
	if err := os.MkdirAll(g.dir, 0o700); err != nil {
		g.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(g.dir, "package.json"), []byte(body), 0o600); err != nil {
		g.t.Fatal(err)
	}
}

// tracked waits for the runner to hold the job of a unit. A pass that returns
// has done so; only a Run on its own goroutine needs the wait.
func (g *rig) tracked(unit string) {
	g.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		g.r.mu.Lock()
		_, going := g.r.running[unit]
		g.r.mu.Unlock()
		if going {
			return
		}
		time.Sleep(time.Millisecond)
	}
	g.t.Fatalf("%s was not taken up", unit)
}

// ended waits for the runner to have finished the job: its order settled and
// its unit let go.
func (g *rig) ended(unit string) {
	g.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		g.r.mu.Lock()
		_, going := g.r.running[unit]
		g.r.mu.Unlock()
		if !going {
			return
		}
		time.Sleep(time.Millisecond)
	}
	g.t.Fatalf("%s did not finish", unit)
}

func (g *rig) events() []audit.Event {
	g.t.Helper()
	ev, err := g.log.Events()
	if err != nil {
		g.t.Fatal(err)
	}
	return ev
}

// turnOn saves Tailscale as on and as what the router runs.
func (g *rig) turnOn() {
	g.t.Helper()
	cfg := tailscaleConfig(true)
	if _, err := g.st.Save(cfg, "# ruleset\n", store.Author{}); err != nil {
		g.t.Fatal(err)
	}
	g.eng.mu.Lock()
	defer g.eng.mu.Unlock()
	g.eng.cfg = cfg
}

// With no order nothing starts, whatever the saved configuration and the
// router say: the runner never makes an order up.
func TestNoOrderMeansNoJobWhateverTheRouterSays(t *testing.T) {
	t.Parallel()
	for name, set := range map[string]func(g *rig){
		"saved off, env present, package present": func(g *rig) {
			g.be.with(func() { g.be.applied, g.be.installed = true, true })
		},
		"saved on, nothing installed": func(g *rig) {
			cfg := tailscaleConfig(true)
			if _, err := g.st.Save(cfg, "# ruleset\n", store.Author{}); err != nil {
				t.Fatal(err)
			}
			g.eng.cfg = cfg
		},
		"saved on, env present, package missing": func(g *rig) {
			g.be.with(func() { g.be.applied = true })
		},
		"no configuration": func(g *rig) {
			if err := os.Remove(filepath.Join(g.st.Dir, store.ConfigFile)); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := newRig(t)
			set(g)
			g.pass()
			g.pass()
			if got := g.jobs.calls(); len(got) != 0 {
				t.Errorf("jobs started: %v", got)
			}
			if g.be.starts != 0 {
				t.Errorf("tailscaled started %d times", g.be.starts)
			}
			if _, err := os.Stat(filepath.Join(g.dir, "orders.json")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("an order appeared: %v", err)
			}
		})
	}
}

func TestNoConfigurationMeansNoJobEvenForAnOldOrder(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	if err := os.Remove(filepath.Join(g.st.Dir, store.ConfigFile)); err != nil {
		t.Fatal(err)
	}
	g.write(services.TailscaleOrders{Remove: g.order("alice"), Install: g.order("bob")})
	g.be.with(func() { g.be.applied, g.be.installed = true, true })
	g.host.stale = true
	g.pass()
	if got := g.jobs.calls(); len(got) != 0 {
		t.Errorf("jobs started: %v", got)
	}
	if g.be.starts != 0 {
		t.Error("tailscaled was started")
	}
	if o := g.orders(); o.Remove == nil || o.Install == nil {
		t.Errorf("orders = %+v, want both kept", o)
	}
}

func TestARemovalRunsBeforeAWaitingInstallAndEachIsAudited(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.write(services.TailscaleOrders{Remove: g.order("alice"), Install: g.order("bob")})
	g.packageFile(`{"source":"tailscale","version":"1.106.5","lastRemoval":{"at":"2026-12-12T10:00:00Z","logout":"ok"}}`)

	g.pass()
	calls := g.jobs.calls()
	if len(calls) != 1 || calls[0].unit != RemoveUnit || calls[0].timeout != 5*time.Minute {
		t.Fatalf("started %+v, want only the removal, with five minutes", calls)
	}
	want := []string{"/usr/local/bin/ostiole", "--config-dir", g.st.Dir, "tailscale-package", "remove"}
	if !slices.Equal(calls[0].argv, want) {
		t.Errorf("argv = %v, want %v", calls[0].argv, want)
	}
	o := g.orders()
	if o.Remove == nil || o.Remove.Started == nil {
		t.Fatalf("the removal order carries no stamp: %+v", o.Remove)
	}
	g.pass()
	if len(g.jobs.calls()) != 1 {
		t.Error("a second job started while one runs")
	}

	g.be.with(func() { g.be.jobActive = true })
	g.pass()
	g.be.with(func() { g.be.jobActive = false })

	g.jobs.job(RemoveUnit).end("", nil)
	g.ended(RemoveUnit)
	if o := g.orders(); o.Remove != nil || o.Install == nil {
		t.Fatalf("orders after the removal = %+v, want the install only", o)
	}
	g.pass()
	if got := g.jobs.units(); !slices.Equal(got, []string{RemoveUnit, InstallUnit}) {
		t.Fatalf("units started = %v", got)
	}
	if c := g.jobs.calls()[1]; c.timeout != 15*time.Minute || c.argv[len(c.argv)-1] != "install" {
		t.Errorf("install call = %+v", c)
	}
	g.jobs.job(InstallUnit).end("", nil)
	g.ended(InstallUnit)
	if o := g.orders(); !o.Empty() {
		t.Errorf("orders left: %+v", o)
	}
	var got []string
	for _, ev := range g.events() {
		got = append(got, ev.Action+"|"+ev.Target+"|"+ev.Detail+"|"+ev.By.Name)
	}
	want = []string{audit.TailscaleRemove + "|alice|ok|", audit.TailscaleInstall + "|bob|ok|"}
	if !slices.Equal(got, want) {
		t.Errorf("audit = %q, want %q", got, want)
	}
}

// A removal that waits while the last apply left Tailscale on is a turn-off's
// that a turn-on did not get to cancel. Running it would log the node out and
// delete its state under a router that runs Tailscale: it is dropped, and an
// install order beside it is carried out.
func TestAWaitingRemovalIsDroppedWhileTailscaleIsApplied(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.be.with(func() { g.be.applied, g.be.installed = true, true })
	g.write(services.TailscaleOrders{Remove: g.order("alice")})
	g.pass()
	if got := g.jobs.calls(); len(got) != 0 {
		t.Errorf("jobs started: %v", got)
	}
	if o := g.orders(); !o.Empty() {
		t.Errorf("orders = %+v, want none", o)
	}
	dropped := func(g *rig, by string) {
		t.Helper()
		got := g.events()
		if len(got) == 0 {
			t.Fatal("the dropped removal was not audited")
		}
		last := got[len(got)-1]
		if last.Action != audit.TailscaleRemove || last.Target != by || !strings.HasPrefix(last.Detail, "error: ") {
			t.Errorf("audit = %+v, want the removal ordered by %s as not started", last, by)
		}
		if !strings.Contains(last.Sentence(), "Could not remove Tailscale's package") {
			t.Errorf("audit says %q", last.Sentence())
		}
	}
	if got := g.events(); len(got) != 1 {
		t.Errorf("audit = %+v, want the one event of the dropped removal", got)
	}
	dropped(g, "alice")

	g.be.with(func() { g.be.applied, g.be.installed = true, false })
	g.write(services.TailscaleOrders{Remove: g.order("alice"), Install: g.order("bob")})
	g.pass()
	if got := g.jobs.units(); !slices.Equal(got, []string{InstallUnit}) {
		t.Errorf("units started = %v, want the install only", got)
	}
	if o := g.orders(); o.Remove != nil || o.Install == nil {
		t.Errorf("orders = %+v, want the install only", o)
	}
	if got := g.events(); len(got) != 2 {
		t.Errorf("audit = %+v, want one event for each removal dropped", got)
	}

	// With env gone the same order runs.
	g2 := newRig(t)
	g2.be.with(func() { g2.be.installed = true })
	g2.write(services.TailscaleOrders{Remove: g2.order("alice")})
	g2.pass()
	if got := g2.jobs.units(); !slices.Equal(got, []string{RemoveUnit}) {
		t.Errorf("units started = %v, want the removal", got)
	}
}

// A commit that writes a new order while the job for the old one runs must
// not have that order dropped when the job ends.
func TestAnOrderReplacedDuringItsJobIsNotDropped(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.write(services.TailscaleOrders{Remove: g.order("alice")})
	g.pass()
	g.write(services.TailscaleOrders{Remove: g.order("carol")})
	g.jobs.job(RemoveUnit).end("", nil)
	g.ended(RemoveUnit)
	if o := g.orders(); o.Remove == nil || o.Remove.By != "carol" || o.Remove.Started != nil {
		t.Fatalf("orders = %+v, want carol's, unstamped", o.Remove)
	}
	g.pass()
	if got := g.jobs.units(); !slices.Equal(got, []string{RemoveUnit, RemoveUnit}) {
		t.Errorf("units started = %v, want the removal twice", got)
	}
}

// An apply waiting for its confirm must not keep a finished order on disk,
// or the job would run, and be audited, a second time.
func TestAJobThatEndsWhileAnApplyIsPendingIsFinalizedAtOnce(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.write(services.TailscaleOrders{Install: g.order("alice")})
	g.pass()
	g.eng.set(engine.IdlePending)
	g.be.with(func() { g.be.installed, g.be.applied = true, true })
	g.jobs.job(InstallUnit).end("", nil)
	g.ended(InstallUnit)
	if o := g.orders(); !o.Empty() {
		t.Fatalf("the order stayed on disk: %+v", o)
	}
	if n := len(g.events()); n != 1 {
		t.Errorf("%d audit events, want 1", n)
	}
	g.pass()
	if g.be.starts != 0 {
		t.Fatal("tailscaled was started under a pending apply")
	}
	g.eng.set(engine.IdleRan)
	g.pass()
	g.pass()
	if g.be.starts != 1 {
		t.Errorf("tailscaled started %d times, want once", g.be.starts)
	}
	if got := g.jobs.units(); len(got) != 1 {
		t.Errorf("units started = %v, want the one install", got)
	}
	if n := len(g.events()); n != 1 {
		t.Errorf("%d audit events, want 1", n)
	}
}

func TestABusyPackageManagerIsNotAFailureAndWritesNothing(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.write(services.TailscaleOrders{Install: g.order("alice")})
	g.jobs.startErr[InstallUnit] = sysupdate.ErrManagerBusy
	g.pass()
	if o := g.orders(); o.Install == nil || o.Install.Started != nil {
		t.Fatalf("order = %+v, want it unstamped", o.Install)
	}
	if st := g.r.Status(g.ctx); st.State != StateWaitingUpdates || st.Error != "" {
		t.Errorf("status = %+v, want waiting-updates with no error", st)
	}
	g.advance(29 * time.Second)
	g.pass()
	if n := len(g.jobs.calls()); n != 1 {
		t.Fatalf("%d tries after 29 s, want 1", n)
	}
	g.advance(2 * time.Second)
	g.jobs.startErr[InstallUnit] = sysupdate.ErrBusy
	g.pass()
	if n := len(g.jobs.calls()); n != 2 {
		t.Fatalf("%d tries after 31 s, want 2", n)
	}
	delete(g.jobs.startErr, InstallUnit)
	g.advance(31 * time.Second)
	g.pass()
	if o := g.orders(); o.Install == nil || o.Install.Started == nil {
		t.Errorf("order = %+v, want it stamped now that the job started", o.Install)
	}
	if st := g.r.Status(g.ctx); st.State != StateInstalling {
		t.Errorf("state = %s", st.State)
	}
	r := g.r
	r.mu.Lock()
	defer r.mu.Unlock()
	if h := r.holds["install"]; h != nil && h.fails != 0 {
		t.Errorf("a busy package manager was counted as %d failures", h.fails)
	}
}

func TestAFailedStartCountsAndBacksOff(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.write(services.TailscaleOrders{Remove: g.order("alice")})
	g.jobs.startErr[RemoveUnit] = errors.New("systemd-run refused")
	g.pass()
	if o := g.orders(); o.Remove == nil || o.Remove.Started != nil {
		t.Fatalf("order = %+v", o.Remove)
	}
	st := g.r.Status(g.ctx)
	if st.State != StateRemoveFailed || st.Error != "systemd-run refused" || st.NextTry == nil {
		t.Errorf("status = %+v", st)
	}
}

func TestBackoffStepsAndANewOrderOrARetryStartsOver(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.write(services.TailscaleOrders{Remove: g.order("alice")})
	steps := []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute, 6 * time.Hour, 6 * time.Hour}
	for i, step := range steps {
		g.pass()
		if got := len(g.jobs.calls()); got != i+1 {
			t.Fatalf("step %d: %d jobs started", i, got)
		}
		g.jobs.job(RemoveUnit).end("removing the package\nthe package manager refused\n", errors.New("exit status 1"))
		g.ended(RemoveUnit)
		if o := g.orders(); o.Remove == nil || o.Remove.Started != nil {
			t.Fatalf("step %d: the order was %+v after a failure, want it kept and unstamped", i, o.Remove)
		}
		st := g.r.Status(g.ctx)
		if st.State != StateRemoveFailed || st.Error != "the package manager refused" || st.NextTry == nil || !st.NextTry.Equal(g.now.Add(step)) {
			t.Fatalf("step %d: status = %+v, want a retry in %v", i, st, step)
		}
		g.advance(step - time.Second)
		g.pass()
		if got := len(g.jobs.calls()); got != i+1 {
			t.Fatalf("step %d: retried a second early", i)
		}
		g.advance(time.Second)
	}

	g.pass()
	g.jobs.job(RemoveUnit).end("", errors.New("exit status 1"))
	g.ended(RemoveUnit)
	before := len(g.jobs.calls())
	g.pass()
	if len(g.jobs.calls()) != before {
		t.Fatal("started during a backoff")
	}
	g.write(services.TailscaleOrders{Remove: g.order("bob")})
	g.pass()
	if len(g.jobs.calls()) != before+1 {
		t.Error("a new order waited for the old one's backoff")
	}
	g.jobs.job(RemoveUnit).end("", errors.New("exit status 1"))
	g.ended(RemoveUnit)
	g.pass()
	if len(g.jobs.calls()) != before+1 {
		t.Fatal("started during a backoff")
	}
	if _, err := g.r.Retry("carol"); err != nil {
		t.Fatal(err)
	}
	g.pass()
	if len(g.jobs.calls()) != before+2 {
		t.Error("Retry did not clear the backoff")
	}
}

func TestAUnitAttachedAtStartIsFinishedAsOurs(t *testing.T) {
	t.Parallel()
	t.Run("with the order's stamp", func(t *testing.T) {
		t.Parallel()
		g := newRig(t)
		o := g.order("alice")
		started := o.At.Add(time.Second)
		o.Started = &started
		g.write(services.TailscaleOrders{Remove: o})
		job := newJob()
		g.jobs.attach[RemoveUnit] = job
		g.r.init()
		g.r.attach(g.ctx)
		if st := g.r.Status(g.ctx); st.State != StateRemoving {
			t.Errorf("state = %s", st.State)
		}
		job.end("", nil)
		g.ended(RemoveUnit)
		if o := g.orders(); !o.Empty() {
			t.Errorf("orders = %+v, want the finished one dropped", o)
		}
		if ev := g.events(); len(ev) != 1 || ev[0].Action != audit.TailscaleRemove || ev[0].Target != "alice" {
			t.Errorf("events = %+v", ev)
		}
	})
	t.Run("with an order written after it started", func(t *testing.T) {
		t.Parallel()
		g := newRig(t)
		g.write(services.TailscaleOrders{Install: g.order("bob")})
		job := newJob()
		g.jobs.attach[InstallUnit] = job
		g.r.init()
		g.r.attach(g.ctx)
		job.end("", nil)
		g.ended(InstallUnit)
		if o := g.orders(); o.Install == nil {
			t.Fatal("an order that is not the job's was dropped")
		}
		g.pass()
		if got := g.jobs.units(); !slices.Equal(got, []string{InstallUnit}) {
			t.Errorf("units started = %v, want the order to run", got)
		}
	})
}

// A job taken over with no order to go by that fails counts its failure for the
// order there is by then, or the order's own first try would come at once.
func TestAnAttachedJobWithoutAnOrderHoldsTheOrderThatCameLater(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	job := newJob()
	g.jobs.attach[RemoveUnit] = job
	g.r.init()
	g.r.attach(g.ctx)
	g.tracked(RemoveUnit)
	g.write(services.TailscaleOrders{Remove: g.order("alice")})
	job.end("the package manager refused", errors.New("exit status 1"))
	g.ended(RemoveUnit)

	st := g.r.Status(g.ctx)
	if st.State != StateRemoveFailed || st.NextTry == nil {
		t.Fatalf("status = %+v, want the failure held for the order", st)
	}
	g.pass()
	if got := g.jobs.calls(); len(got) != 0 {
		t.Errorf("jobs started inside the backoff: %v", got)
	}
	g.advance(time.Minute)
	g.pass()
	if got := g.jobs.units(); !slices.Equal(got, []string{RemoveUnit}) {
		t.Errorf("units started after the backoff = %v, want the removal", got)
	}
}

// A wait that ended because systemd did not answer says nothing about the
// job, which may be running: it is not settled, nothing else starts beside it,
// and the next pass waits for it again.
func TestAJobWhoseUnitCannotBeReadIsNotSettledAndIsWaitedForAgain(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	o := g.order("alice")
	started := o.At.Add(time.Second)
	o.Started = &started
	g.write(services.TailscaleOrders{Remove: o, Install: g.order("bob")})
	job := newJob()
	job.unreadable = 1
	g.jobs.attach[RemoveUnit] = job
	g.r.init()
	g.r.attach(g.ctx)
	waiting := func(watching bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			g.r.mu.Lock()
			run := g.r.running[RemoveUnit]
			now := run != nil && run.watching
			g.r.mu.Unlock()
			if now == watching {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatalf("watching never became %v", watching)
	}
	waiting(false)
	if o := g.orders(); o.Remove == nil || o.Remove.Started == nil {
		t.Errorf("the order was settled: %+v", o.Remove)
	}
	if n := len(g.events()); n != 0 {
		t.Errorf("%d audit events for a job that may be running", n)
	}
	if st := g.r.Status(g.ctx); st.State != StateRemoving {
		t.Errorf("state = %s, want removing", st.State)
	}

	g.pass()
	waiting(true)
	if got := g.jobs.calls(); len(got) != 0 {
		t.Errorf("jobs started beside the one that may be running: %v", got)
	}
	job.end("", nil)
	g.ended(RemoveUnit)
	if o := g.orders(); o.Remove != nil || o.Install == nil {
		t.Errorf("orders after the job ended = %+v %+v, want the removal gone", o.Remove, o.Install)
	}
	if ev := g.events(); len(ev) != 1 || ev[0].Action != audit.TailscaleRemove {
		t.Errorf("events = %+v", ev)
	}
	job.mu.Lock()
	waits := job.waits
	job.mu.Unlock()
	if waits != 2 {
		t.Errorf("Wait was called %d times, want 2", waits)
	}
}

func TestTheThreeUnitsAttachedAreFinishedEachAsItsOwnAction(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	rm, in := g.order("alice"), g.order("bob")
	s1, s2 := rm.At.Add(time.Second), in.At.Add(time.Second)
	rm.Started, in.Started = &s1, &s2
	g.write(services.TailscaleOrders{Remove: rm, Install: in})
	g.packageFile(`{"lastRemoval":{"logout":"failed: no route"}}`)
	jobs := map[string]*fakeJob{RemoveUnit: newJob(), InstallUnit: newJob(), RepoUnit: newJob()}
	for unit, j := range jobs {
		g.jobs.attach[unit] = j
	}
	g.r.init()
	g.r.attach(g.ctx)
	jobs[RepoUnit].end("", nil)
	jobs[RemoveUnit].end("", nil)
	jobs[InstallUnit].end("could not read the repository", errors.New("exit status 1"))
	for unit := range jobs {
		g.ended(unit)
	}
	if o := g.orders(); o.Remove != nil || o.Install == nil || o.Install.Started != nil {
		t.Errorf("orders = %+v %+v, want the removal gone and the install unstamped", o.Remove, o.Install)
	}
	got := map[string]string{}
	for _, ev := range g.events() {
		got[ev.Action] = ev.Target + "|" + ev.Detail
	}
	want := map[string]string{
		audit.TailscaleRemove:  "alice|failed: no route",
		audit.TailscaleInstall: "bob|error: could not read the repository",
	}
	if len(got) != 2 || got[audit.TailscaleRemove] != want[audit.TailscaleRemove] || got[audit.TailscaleInstall] != want[audit.TailscaleInstall] {
		t.Errorf("audit = %v, want %v", got, want)
	}
}

// A push an apply skipped is made by a pass that finds no job at work and
// nothing to start, and by no other: not beside a job, not while an apply is
// pending, and not instead of a job an order calls for. A failure waits, a
// little longer each time.
func TestAPushOwedIsMadeByAPassWithNoJobAtWork(t *testing.T) {
	t.Parallel()
	owe := func(g *rig) {
		g.be.with(func() { g.be.applied, g.be.installed, g.be.active, g.be.owed = true, true, true, true })
	}
	pushes := func(g *rig) int {
		g.be.mu.Lock()
		defer g.be.mu.Unlock()
		return g.be.pushes
	}
	t.Run("a quiet pass pays it once", func(t *testing.T) {
		t.Parallel()
		g := newRig(t)
		owe(g)
		g.pass()
		g.pass()
		if g.be.owed {
			t.Error("the push is still owed")
		}
		if n := pushes(g); n != 2 {
			t.Errorf("Push was asked %d times, want once a pass", n)
		}
	})
	t.Run("not beside a job of ours", func(t *testing.T) {
		t.Parallel()
		g := newRig(t)
		owe(g)
		g.be.with(func() { g.be.jobActive = true })
		g.pass()
		if n := pushes(g); n != 0 {
			t.Errorf("Push was asked %d times beside a job", n)
		}
	})
	t.Run("not while an apply is pending", func(t *testing.T) {
		t.Parallel()
		g := newRig(t)
		owe(g)
		g.eng.set(engine.IdlePending)
		g.pass()
		if n := pushes(g); n != 0 {
			t.Errorf("Push was asked %d times during an apply", n)
		}
	})
	t.Run("not instead of a job an order calls for", func(t *testing.T) {
		t.Parallel()
		g := newRig(t)
		owe(g)
		g.be.with(func() { g.be.applied = false })
		g.write(services.TailscaleOrders{Remove: g.order("alice")})
		g.pass()
		if got := g.jobs.units(); !slices.Equal(got, []string{RemoveUnit}) {
			t.Fatalf("units started = %v", got)
		}
		if n := pushes(g); n != 0 {
			t.Errorf("Push was asked %d times in the pass that started a job", n)
		}
	})
	t.Run("a failure waits and then tries again", func(t *testing.T) {
		t.Parallel()
		g := newRig(t)
		owe(g)
		g.be.with(func() { g.be.pushErr = errors.New("tailscale set: no daemon") })
		g.pass()
		g.pass()
		if n := pushes(g); n != 1 {
			t.Fatalf("Push was asked %d times, want the failure to wait", n)
		}
		g.advance(startBackoff(1))
		g.pass()
		if n := pushes(g); n != 2 {
			t.Errorf("Push was asked %d times after the wait, want 2", n)
		}
		g.be.with(func() { g.be.pushErr = nil })
		g.advance(startBackoff(2))
		g.pass()
		if g.be.owed {
			t.Error("the push was not made once it could be")
		}
	})
	t.Run("its wait holds back the start of a stopped daemon", func(t *testing.T) {
		t.Parallel()
		g := newRig(t)
		owe(g)
		g.be.with(func() { g.be.active, g.be.pushErr = false, errors.New("tailscale set: no daemon") })
		g.r.init()
		g.r.wantStart()
		g.pass()
		g.pass()
		g.be.mu.Lock()
		starts := g.be.starts
		g.be.mu.Unlock()
		if n := pushes(g); n != 1 || starts != 0 {
			t.Errorf("Push asked %d times and Start %d times inside the wait, want the one push", n, starts)
		}
	})
	t.Run("its wait holds back nothing once the push is not owed", func(t *testing.T) {
		t.Parallel()
		g := newRig(t)
		owe(g)
		g.be.with(func() { g.be.active, g.be.pushErr = false, errors.New("tailscale set: no daemon") })
		g.r.init()
		g.r.wantStart()
		g.pass()
		// An apply pushed, or a turn-off took the word away.
		g.be.with(func() { g.be.owed = false })
		g.pass()
		g.be.mu.Lock()
		starts := g.be.starts
		g.be.mu.Unlock()
		if n := pushes(g); n != 1 || starts != 1 {
			t.Errorf("Push asked %d times and Start %d times, want the start once nothing is owed", n, starts)
		}
	})
	for _, how := range []string{"a finished job", "a wanted start", "a Retry"} {
		t.Run("its wait ends with "+how, func(t *testing.T) {
			t.Parallel()
			g := newRig(t)
			owe(g)
			g.be.with(func() { g.be.pushErr = errors.New("tailscale set: no daemon") })
			g.pass()
			switch how {
			case "a finished job":
				job := newJob()
				g.jobs.attach[InstallUnit] = job
				g.pass()
				g.tracked(InstallUnit)
				job.end("", nil)
				g.ended(InstallUnit)
			case "a wanted start":
				g.r.wantStart()
			case "a Retry":
				if _, err := g.r.Retry("carol"); err != nil {
					t.Fatal(err)
				}
			}
			g.pass()
			if n := pushes(g); n != 2 {
				t.Errorf("Push was asked %d times, want it tried again at once", n)
			}
		})
	}
	t.Run("it stands in for the start of a stopped daemon", func(t *testing.T) {
		t.Parallel()
		g := newRig(t)
		owe(g)
		g.be.with(func() { g.be.active = false })
		g.r.init()
		g.r.wantStart()
		g.pass()
		g.be.mu.Lock()
		starts := g.be.starts
		g.be.mu.Unlock()
		if starts != 0 {
			t.Errorf("Start ran %d times in the pass that pushed", starts)
		}
	})
}

// With the real backend under the runner: a push a skipped apply left, with
// its restart, is made by the pass and the file is gone.
func TestAPassPushesWhatASkippedApplyLeftWithItsRestart(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	cmd, set := &unitCmd{}, &setCalls{}
	ts := &services.Tailscale{
		Dir: g.dir, Cmd: cmd, LookPath: func(string) string { return "/usr/sbin/tailscaled" },
		Client: &tailscale.Client{Bin: "tailscale", Run: set},
	}
	g.r.Backend = ts
	files, err := ts.Render(tailscaleConfig(true))
	if err != nil {
		t.Fatal(err)
	}
	cmd.setUnread(true)
	if err := ts.Apply(g.ctx, files); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(g.dir, "push-owed")); err != nil || !ts.Owed() {
		t.Fatalf("the skipped apply left no word: %v", err)
	}
	if slices.Contains(cmd.log(), "restart") {
		t.Fatalf("the skipped apply restarted the daemon: %v", cmd.log())
	}
	cmd.setUnread(false)
	g.pass()
	if !slices.Contains(cmd.log(), "restart") {
		t.Errorf("the pass did not restart the daemon: %v", cmd.log())
	}
	if _, err := os.Stat(filepath.Join(g.dir, "push-owed")); !errors.Is(err, os.ErrNotExist) || ts.Owed() {
		t.Errorf("the word is still there: %v", err)
	}
	if set.n != 1 {
		t.Errorf("preferences pushed %d times, want 1", set.n)
	}
}

// unitCmd is systemctl for the real backend: the unit is there and running,
// and the job units read as finished, or not at all.
type unitCmd struct {
	mu     sync.Mutex
	unread bool
	calls  []string
}

func (c *unitCmd) setUnread(v bool) {
	c.mu.Lock()
	c.unread = v
	c.mu.Unlock()
}

func (c *unitCmd) log() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.calls)
}

func (c *unitCmd) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch args[0] {
	case "show":
		if c.unread {
			return []byte("Failed to connect to bus\n"), errors.New("exit status 1")
		}
		return []byte("ActiveState=active\nSubState=exited\nJob=\n"), nil
	case "is-active":
		return []byte("active\n"), nil
	case "restart", "enable":
		c.calls = append(c.calls, args[0])
	}
	return nil, nil
}

// setCalls counts the `tailscale set` runs.
type setCalls struct{ n int }

func (s *setCalls) Run(context.Context, string, ...string) ([]byte, error) {
	s.n++
	return nil, nil
}

func (s *setCalls) Stream(context.Context, string, ...string) (io.ReadCloser, func() error, error) {
	return nil, nil, errors.New("not used")
}

// errMaybeQueued is the refusal of a start whose systemd-run failed and whose
// unit could not be read after it.
var errMaybeQueued = fmt.Errorf("%w: %w: %w", sysupdate.ErrManagerBusy, sysupdate.ErrMaybeQueued, sysupdate.ErrUnitUnreadable)

// A job unit that was nobody's at the daemon's start is taken on a later pass,
// before anything is started beside it: its result is collected and audited
// once, and the order is not carried out again over it.
func TestAUnitNobodyHeldIsAttachedOnALaterPass(t *testing.T) {
	t.Parallel()
	t.Run("one whose read failed at the start", func(t *testing.T) {
		t.Parallel()
		g := newRig(t)
		o := g.order("alice")
		started := o.At.Add(time.Second)
		o.Started = &started
		g.write(services.TailscaleOrders{Install: o})
		g.r.init()
		g.r.attach(g.ctx)
		if g.r.tracking() {
			t.Fatal("a unit that could not be read was attached")
		}
		job := newJob()
		g.jobs.attach[InstallUnit] = job
		g.pass()
		g.tracked(InstallUnit)
		if got := g.jobs.calls(); len(got) != 0 {
			t.Errorf("jobs started beside the unit that was found: %v", got)
		}
		g.pass()
		g.jobs.mu.Lock()
		asked := g.jobs.asked[InstallUnit]
		g.jobs.mu.Unlock()
		if asked != 2 {
			t.Errorf("a unit this daemon holds was asked for %d times, want the 2 before it was held", asked)
		}
		job.end("", nil)
		g.ended(InstallUnit)
		if o := g.orders(); !o.Empty() {
			t.Errorf("orders = %+v, want the finished one dropped", o)
		}
		if ev := g.events(); len(ev) != 1 || ev[0].Action != audit.TailscaleInstall || ev[0].Target != "alice" {
			t.Errorf("events = %+v", ev)
		}
	})
	t.Run("one a start queued though the read after it failed", func(t *testing.T) {
		t.Parallel()
		g := newRig(t)
		g.write(services.TailscaleOrders{Remove: g.order("alice")})
		g.jobs.startErr[RemoveUnit] = errMaybeQueued
		g.pass()
		if got := g.jobs.units(); !slices.Equal(got, []string{RemoveUnit}) {
			t.Fatalf("units started = %v, want the one that was refused", got)
		}
		job := newJob()
		g.jobs.attach[RemoveUnit] = job
		g.advance(busyRetry)
		g.pass()
		g.tracked(RemoveUnit)
		if got := g.jobs.units(); !slices.Equal(got, []string{RemoveUnit}) {
			t.Errorf("units started = %v, want no second start beside the queued one", got)
		}
		job.end("", nil)
		g.ended(RemoveUnit)
		if ev := g.events(); len(ev) != 1 || ev[0].Action != audit.TailscaleRemove || ev[0].Target != "alice" {
			t.Errorf("events = %+v, want the queued job's result", ev)
		}
		if o := g.orders(); !o.Empty() {
			t.Errorf("orders = %+v, want the removal it carried out dropped", o)
		}
		g.pass()
		if got := g.jobs.units(); !slices.Equal(got, []string{RemoveUnit}) {
			t.Errorf("units started = %v, want no second removal", got)
		}
	})
	t.Run("one a start queued, found after a Retry", func(t *testing.T) {
		t.Parallel()
		g := newRig(t)
		g.write(services.TailscaleOrders{Remove: g.order("alice")})
		g.jobs.startErr[RemoveUnit] = errMaybeQueued
		g.pass()
		if _, err := g.r.Retry("carol"); err != nil {
			t.Fatal(err)
		}
		job := newJob()
		g.jobs.attach[RemoveUnit] = job
		g.pass()
		g.tracked(RemoveUnit)
		job.end("", nil)
		g.ended(RemoveUnit)
		if o := g.orders(); !o.Empty() {
			t.Errorf("orders = %+v, want the removal it carried out dropped", o)
		}
		g.pass()
		if got := g.jobs.units(); !slices.Equal(got, []string{RemoveUnit}) {
			t.Errorf("units started = %v, want no second removal", got)
		}
	})
	t.Run("an older one does not settle an order whose start queued nothing", func(t *testing.T) {
		t.Parallel()
		g := newRig(t)
		g.write(services.TailscaleOrders{Remove: g.order("alice")})
		// The unit could not be read before systemd-run, or was still there
		// after its clear: no systemd-run ran for this order.
		g.jobs.startErr[RemoveUnit] = fmt.Errorf("%w: %w", sysupdate.ErrManagerBusy, sysupdate.ErrUnitUnreadable)
		g.pass()
		older := newJob()
		g.jobs.attach[RemoveUnit] = older
		g.advance(busyRetry)
		delete(g.jobs.startErr, RemoveUnit)
		g.pass()
		g.tracked(RemoveUnit)
		older.end("", nil)
		g.ended(RemoveUnit)
		if o := g.orders(); o.Remove == nil || o.Remove.By != "alice" || o.Remove.Started != nil {
			t.Fatalf("orders = %+v, want the removal kept for a run of its own", o)
		}
		g.pass()
		if got := g.jobs.units(); !slices.Equal(got, []string{RemoveUnit, RemoveUnit}) {
			t.Errorf("units started = %v, want the removal started once the older unit was collected", got)
		}
	})
	t.Run("one whose order a commit wrote over does not settle the newer order", func(t *testing.T) {
		t.Parallel()
		for _, taken := range []bool{false, true} {
			g := newRig(t)
			g.write(services.TailscaleOrders{Remove: g.order("alice")})
			g.jobs.startErr[RemoveUnit] = errMaybeQueued
			g.pass()
			job := newJob()
			g.jobs.attach[RemoveUnit] = job
			g.advance(busyRetry)
			if !taken {
				g.write(services.TailscaleOrders{Remove: g.order("bob")})
			}
			g.pass()
			g.tracked(RemoveUnit)
			if taken {
				g.write(services.TailscaleOrders{Remove: g.order("bob")})
			}
			job.end("", nil)
			g.ended(RemoveUnit)
			if o := g.orders(); o.Remove == nil || o.Remove.By != "bob" || o.Remove.Started != nil {
				t.Errorf("written after the unit was taken over %v: orders = %+v, want the newer removal kept as it was", taken, o)
			}
		}
	})
}

// The mark of a start systemd may have queued names the unit found next, or the
// one a start that works makes, and is used up then, or by a start that fails
// outright: a unit older than the order, found after that, does not settle it.
func TestTheMarkOfAStartThatMayHaveQueuedIsUsedOnce(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"taken over", "started", "failed"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			g := newRig(t)
			g.write(services.TailscaleOrders{Remove: g.order("alice")})
			g.jobs.startErr[RemoveUnit] = errMaybeQueued
			g.pass()
			g.advance(busyRetry)
			var first *fakeJob
			switch how {
			case "taken over":
				first = newJob()
				g.jobs.attach[RemoveUnit] = first
			case "started":
				delete(g.jobs.startErr, RemoveUnit)
			case "failed":
				// systemd-run failed, and no unit was there after it.
				g.jobs.startErr[RemoveUnit] = errors.New("could not start the transient unit: systemd-run: exit status 1")
			}
			g.pass()
			if how != "failed" {
				g.tracked(RemoveUnit)
				if first == nil {
					first = g.jobs.job(RemoveUnit)
				}
				first.end("the package manager refused\n", errors.New("exit status 1"))
				g.ended(RemoveUnit)
			}

			// The try after the backoff is refused before systemd-run, and an
			// older unit turns up.
			g.advance(time.Minute)
			g.jobs.startErr[RemoveUnit] = fmt.Errorf("%w: %w", sysupdate.ErrManagerBusy, sysupdate.ErrUnitUnreadable)
			g.pass()
			older := newJob()
			g.jobs.attach[RemoveUnit] = older
			g.advance(busyRetry)
			g.pass()
			g.tracked(RemoveUnit)
			older.end("", nil)
			g.ended(RemoveUnit)
			if o := g.orders(); o.Remove == nil || o.Remove.By != "alice" || o.Remove.Started != nil {
				t.Errorf("orders = %+v, want the removal kept for a run of its own", o)
			}
		})
	}
}

// stuckUnit is systemd for the real package manager: the install unit has
// ended and stays loaded, since a stop fails, until stops work.
type stuckUnit struct {
	mu    sync.Mutex
	there bool
	stops bool
}

func (s *stuckUnit) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case name == "journalctl":
		return []byte("installed tailscale\n"), nil
	case name != "systemctl":
	case args[0] == "show" && args[1] == InstallUnit && s.there:
		return []byte("LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\nInvocationID=abc123\nJob=\n"), nil
	case args[0] == "show":
		return []byte("LoadState=not-found\nActiveState=inactive\nSubState=dead\nJob=\n"), nil
	case args[0] == "stop" && !s.stops:
		return nil, errors.New("exit status 1")
	case args[0] == "stop" && args[1] == InstallUnit:
		s.there = false
	}
	return nil, nil
}

// blinkUnit is systemd for the real package manager: the install unit has
// ended and waits to be collected, and the first question about it fails.
type blinkUnit struct {
	mu    sync.Mutex
	reads int
	there bool
	calls []string
}

func (b *blinkUnit) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, name+" "+strings.Join(args, " "))
	switch {
	case name == "journalctl":
		return []byte("installed tailscale\n"), nil
	case name != "systemctl":
	case args[0] == "show" && args[1] == InstallUnit:
		if b.reads++; b.reads == 1 {
			return nil, errors.New("exit status 1")
		}
		if b.there {
			return []byte("LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\nInvocationID=abc123\nJob=\n"), nil
		}
		return []byte("LoadState=not-found\nActiveState=inactive\nSubState=dead\nJob=\n"), nil
	case args[0] == "show":
		return []byte("LoadState=not-found\nActiveState=inactive\nSubState=dead\nJob=\n"), nil
	case args[0] == "stop" && args[1] == InstallUnit:
		b.there = false
	}
	return nil, nil
}

// A job unit that ended while no daemon collected it, which attach could not
// read and a start then can, is left for the next attach: its run is collected
// and audited once, and nothing is started over it.
func TestAnEndedUnitAStartFindsIsLeftForTheNextAttach(t *testing.T) {
	// Not parallel: the package manager looks for systemd on PATH.
	bin := t.TempDir()
	for _, name := range []string{"systemd-run", "systemctl"} {
		if err := os.WriteFile(filepath.Join(bin, name), nil, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	g := newRig(t)
	unit := &blinkUnit{there: true}
	g.r.Jobs = FromManager(sysupdate.New(sysupdate.Options{
		PackageManager: "dnf", StateDir: t.TempDir(), Run: unit, Root: true, Direct: true,
		Log: slog.New(slog.DiscardHandler),
	}))
	o := g.order("alice")
	started := o.At.Add(time.Second)
	o.Started = &started
	g.write(services.TailscaleOrders{Install: o})

	g.pass()
	if g.r.tracking() {
		t.Fatal("a unit that could not be read was attached")
	}
	g.advance(busyRetry)
	g.pass()
	g.ended(InstallUnit)
	unit.mu.Lock()
	calls := slices.Clone(unit.calls)
	unit.mu.Unlock()
	if slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "systemd-run") }) {
		t.Errorf("a job was started over the ended unit:\n%s", strings.Join(calls, "\n"))
	}
	if ev := g.events(); len(ev) != 1 || ev[0].Action != audit.TailscaleInstall || ev[0].Target != "alice" || ev[0].Detail != "ok" {
		t.Errorf("events = %+v, want the ended run's result", ev)
	}
	if o := g.orders(); !o.Empty() {
		t.Errorf("orders = %+v, want the finished one dropped", o)
	}
}

// waited waits for the runner's wait on a unit to return, with the job
// finished or left for the next pass.
func (g *rig) waited(unit string) {
	g.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		g.r.mu.Lock()
		run := g.r.running[unit]
		idle := run == nil || !run.watching
		g.r.mu.Unlock()
		if idle {
			return
		}
		time.Sleep(time.Millisecond)
	}
	g.t.Fatalf("the wait on %s did not return", unit)
}

// A unit whose result was read but whose stop failed still reads exited. It is
// finished and audited once, when a clear works, and not again on each pass.
func TestAUnitThatStillReadsExitedAfterItWasCollectedIsFinishedOnce(t *testing.T) {
	// Not parallel: the package manager looks for systemd on PATH.
	bin := t.TempDir()
	for _, name := range []string{"systemd-run", "systemctl"} {
		if err := os.WriteFile(filepath.Join(bin, name), nil, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	g := newRig(t)
	unit := &stuckUnit{there: true}
	g.r.Jobs = FromManager(sysupdate.New(sysupdate.Options{
		PackageManager: "dnf", StateDir: t.TempDir(), Run: unit, Root: true, Direct: true,
		Log: slog.New(slog.DiscardHandler),
	}))
	o := g.order("alice")
	started := o.At.Add(time.Second)
	o.Started = &started
	g.write(services.TailscaleOrders{Install: o})

	for range 3 {
		g.pass()
		g.waited(InstallUnit)
	}
	if ev := g.events(); len(ev) != 0 {
		t.Errorf("events while the unit could not be cleared = %+v", ev)
	}

	unit.mu.Lock()
	unit.stops = true
	unit.mu.Unlock()
	g.pass()
	g.ended(InstallUnit)
	g.pass()
	g.waited(InstallUnit)
	if ev := g.events(); len(ev) != 1 || ev[0].Action != audit.TailscaleInstall || ev[0].Target != "alice" {
		t.Errorf("events = %+v, want the one result", ev)
	}
	if o := g.orders(); !o.Empty() {
		t.Errorf("orders = %+v, want the finished one dropped", o)
	}
}

func TestAnInstallOrderForAnInstalledDaemonOnlyStartsIt(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.write(services.TailscaleOrders{Install: g.order("alice")})
	g.be.with(func() { g.be.installed, g.be.applied = true, true })
	g.pass()
	if got := g.jobs.calls(); len(got) != 0 {
		t.Errorf("jobs started: %v", got)
	}
	if o := g.orders(); !o.Empty() {
		t.Errorf("orders = %+v, want the install dropped", o)
	}
	if g.be.starts != 1 {
		t.Errorf("tailscaled started %d times, want 1", g.be.starts)
	}
	g.pass()
	if g.be.starts != 1 {
		t.Error("Start was tried again with nothing due")
	}
}

func TestTheOneStartWaitsForAnIdleEngineAndNoJob(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.be.with(func() { g.be.installed, g.be.applied = true, true })
	g.r.init()
	g.r.startDue = true
	g.eng.set(engine.IdlePending)
	g.pass()
	g.eng.set(engine.IdleUnfinished)
	g.pass()
	g.eng.set(engine.IdleRan)
	g.be.with(func() { g.be.jobActive = true })
	g.pass()
	if g.be.starts != 0 {
		t.Fatalf("Start ran %d times before the engine was idle and the jobs done", g.be.starts)
	}
	g.be.with(func() { g.be.jobActive = false; g.be.active = true })
	g.pass()
	if g.be.starts != 0 || g.r.startDue {
		t.Fatalf("Start ran %d times for a daemon that is running, due = %v", g.be.starts, g.r.startDue)
	}
	g.r.startDue = true
	g.be.with(func() { g.be.active = false })
	g.pass()
	g.pass()
	if g.be.starts != 1 {
		t.Errorf("Start ran %d times, want once", g.be.starts)
	}
}

// A start that failed is tried again, later each time, while Tailscale is on,
// here and not running, and not otherwise.
func TestAFailedStartIsTriedAgainWhileTailscaleIsOnAndNotRunning(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.be.with(func() { g.be.installed, g.be.applied, g.be.startErr = true, true, errors.New("socket not ready") })
	g.r.init()
	g.r.wantStart()
	starts := func(want int, when string) {
		t.Helper()
		if g.be.starts != want {
			t.Fatalf("%s: Start ran %d times, want %d", when, g.be.starts, want)
		}
	}
	g.pass()
	starts(1, "first pass")
	g.pass()
	starts(1, "inside the first backoff")
	g.advance(10 * time.Second)
	g.pass()
	starts(2, "after ten seconds")
	g.advance(20 * time.Second)
	g.pass()
	starts(2, "inside the second backoff")
	g.advance(10 * time.Second)
	g.be.with(func() { g.be.startErr = nil })
	g.pass()
	starts(3, "after thirty seconds, with Start working")
	g.advance(time.Hour)
	g.pass()
	starts(3, "once it worked")

	g.be.with(func() { g.be.startErr = errors.New("socket not ready") })
	g.r.wantStart()
	g.pass()
	starts(4, "a new want")
	g.be.with(func() { g.be.active = true })
	g.advance(time.Hour)
	g.pass()
	g.be.with(func() { g.be.active = false })
	g.pass()
	starts(4, "after tailscaled came up by itself")

	g.r.wantStart()
	g.pass()
	starts(5, "a third want")
	g.be.with(func() { g.be.applied = false })
	g.advance(time.Hour)
	g.pass()
	g.be.with(func() { g.be.applied = true })
	g.pass()
	starts(5, "after Tailscale was turned off")

	g.r.wantStart()
	g.pass()
	starts(6, "a fourth want")
	g.pass()
	starts(6, "inside its backoff")
	if _, err := g.r.Retry("carol"); err != nil {
		t.Fatal(err)
	}
	g.pass()
	starts(7, "after a Retry")
}

func TestTheRepositoryJobComesFromTheHostAndLeavesTheState(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.be.with(func() { g.be.installed = true })
	g.host.stale = true
	g.pass()
	calls := g.jobs.calls()
	if len(calls) != 1 || calls[0].unit != RepoUnit || calls[0].argv[len(calls[0].argv)-1] != "repo" || calls[0].timeout != 5*time.Minute {
		t.Fatalf("started %+v, want the repo job", calls)
	}
	if st := g.r.Status(g.ctx); st.State != StateUnused {
		t.Errorf("state during the repo job = %s, want it left as it was", st.State)
	}
	g.jobs.job(RepoUnit).end("could not read the repository\nthe key does not verify\n", errors.New("exit status 1"))
	g.ended(RepoUnit)
	st := g.r.Status(g.ctx)
	if st.State != StateUnused || st.Error != "the key does not verify" || st.NextTry == nil {
		t.Errorf("status after the failure = %+v", st)
	}
	g.pass()
	if len(g.jobs.calls()) != 1 {
		t.Error("the repo job ran again inside its backoff")
	}
	g.advance(time.Minute)
	g.host.stale = false
	if st := g.r.Status(g.ctx); st.Error != "" || st.NextTry != nil {
		t.Errorf("status with nothing to rotate = %+v, want no repository error", st)
	}
	g.pass()
	g.host.stale = true
	if st := g.r.Status(g.ctx); st.Error != "" || st.NextTry != nil {
		t.Errorf("status when the repository is back = %+v, want the failure forgotten", st)
	}
	g.host.stale = false
	if len(g.jobs.calls()) != 1 {
		t.Error("the repo job ran with a current key")
	}
	if n := len(g.events()); n != 0 {
		t.Errorf("%d audit events for the repo job, want none", n)
	}
	if o := g.orders(); !o.Empty() {
		t.Errorf("orders = %+v", o)
	}
}

// A removal that succeeded took the repository with it, and a rotation that
// failed before is not shown against whatever repository comes later.
func TestARemovalForgetsAFailedRepositoryJob(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.be.with(func() { g.be.installed = true })
	g.host.stale = true
	g.pass()
	g.jobs.job(RepoUnit).end("the key does not verify", errors.New("exit status 1"))
	g.ended(RepoUnit)
	if st := g.r.Status(g.ctx); st.Error == "" {
		t.Fatalf("status = %+v, want the repository error", st)
	}

	g.write(services.TailscaleOrders{Remove: g.order("alice")})
	g.advance(time.Minute)
	g.pass()
	g.jobs.job(RemoveUnit).end("", nil)
	g.ended(RemoveUnit)
	g.r.mu.Lock()
	h := g.r.holds[kindRepo.name]
	g.r.mu.Unlock()
	if h != nil {
		t.Errorf("the repository's hold stayed: %+v", h)
	}
}

func TestRetryOrdersAnInstallOnlyForAMissingPackageWhenIdle(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.turnOn()
	missing := func() { g.be.with(func() { g.be.applied, g.be.installed = true, false }) }

	missing()
	if st := g.r.Status(g.ctx); st.State != StateMissing {
		t.Fatalf("state = %s, want missing", st.State)
	}
	g.eng.set(engine.IdlePending)
	if ordered, err := g.r.Retry("alice"); !errors.Is(err, ErrNotIdle) || ordered {
		t.Errorf("Retry under a pending apply = %v, %v", ordered, err)
	}
	g.eng.set(engine.IdleUnfinished)
	if ordered, err := g.r.Retry("alice"); !errors.Is(err, ErrNotIdle) || ordered {
		t.Errorf("Retry under an unfinished apply = %v, %v", ordered, err)
	}
	g.eng.set(engine.IdleRan)

	g.be.with(func() { g.be.applied = false })
	if ordered, err := g.r.Retry("alice"); err != nil || ordered {
		t.Fatalf("Retry with Tailscale not applied = %v, %v", ordered, err)
	}
	g.be.with(func() { g.be.applied, g.be.installed = true, true })
	if ordered, err := g.r.Retry("alice"); err != nil || ordered {
		t.Fatalf("Retry with the package here = %v, %v", ordered, err)
	}
	missing()
	g.write(services.TailscaleOrders{Remove: g.order("bob")})
	if ordered, err := g.r.Retry("alice"); err != nil || ordered {
		t.Fatalf("Retry with a removal waiting = %v, %v", ordered, err)
	}
	g.write(services.TailscaleOrders{Install: g.order("bob")})
	if ordered, err := g.r.Retry("alice"); err != nil || ordered {
		t.Fatalf("Retry with an install already ordered = %v, %v", ordered, err)
	}
	if len(g.be.ordered) != 0 {
		t.Fatalf("an install was ordered %v when env was gone, the daemon was here or a removal waited", g.be.ordered)
	}

	g.write(services.TailscaleOrders{})
	if ordered, err := g.r.Retry("alice"); err != nil || !ordered {
		t.Fatalf("Retry of a missing package = %v, %v, want the install ordered", ordered, err)
	}
	if o := g.orders(); o.Install == nil || o.Install.By != "alice" || o.Remove != nil {
		t.Errorf("orders = %+v, want alice's install", o)
	}
	select {
	case <-g.r.wake:
	default:
		t.Error("Retry did not wake the loop")
	}
	g.pass()
	if got := g.jobs.units(); !slices.Equal(got, []string{InstallUnit}) {
		t.Errorf("units started = %v", got)
	}
}

func TestStatus(t *testing.T) {
	t.Parallel()
	type tc struct {
		name  string
		setup func(g *rig)
		want  string
	}
	for _, c := range []tc{
		{"nothing on the router", func(*rig) {}, StateAbsent},
		{"present but off", func(g *rig) { g.be.installed = true }, StateUnused},
		{"on and installed", func(g *rig) { g.turnOn(); g.be.installed = true }, StateInstalled},
		{"env but no package", func(g *rig) { g.turnOn(); g.be.applied = true }, StateMissing},
		{"on, never applied, no package", func(g *rig) { g.turnOn() }, StateAbsent},
		{"unavailable", func(g *rig) { g.host.avail = false }, StateUnavailable},
		{"pending turn-on without the package", func(g *rig) { g.eng.cfg = tailscaleConfig(true) }, StateWaitingConfirmOn},
		{"pending turn-on with the package", func(g *rig) {
			g.eng.cfg = tailscaleConfig(true)
			g.be.installed = true
		}, StateInstalled},
		{"pending turn-off", func(g *rig) {
			if _, err := g.st.Save(tailscaleConfig(true), "# ruleset\n", store.Author{}); err != nil {
				t.Fatal(err)
			}
			g.be.installed, g.be.applied = true, true
		}, StateWaitingConfirmOff},
		{"an order under a pending apply", func(g *rig) {
			g.write(services.TailscaleOrders{Remove: g.order("a")})
			g.eng.idle = engine.IdlePending
		}, StateWaitingApply},
		{"an order under an unfinished apply", func(g *rig) {
			g.write(services.TailscaleOrders{Install: g.order("a")})
			g.eng.idle = engine.IdleUnfinished
		}, StateBlocked},
		{"a removal due", func(g *rig) { g.write(services.TailscaleOrders{Remove: g.order("a")}) }, StateRemoving},
		{"an install due", func(g *rig) { g.write(services.TailscaleOrders{Install: g.order("a")}) }, StateInstalling},
		{"an order but no configuration", func(g *rig) {
			g.write(services.TailscaleOrders{Remove: g.order("a")})
			if err := os.Remove(filepath.Join(g.st.Dir, store.ConfigFile)); err != nil {
				t.Fatal(err)
			}
		}, StateAbsent},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			g := newRig(t)
			c.setup(g)
			if got := g.r.Status(g.ctx).State; got != c.want {
				t.Errorf("state = %s, want %s", got, c.want)
			}
		})
	}
}

func TestStatusSaysWhereThePackageCameFrom(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.be.installed, g.be.applied = true, true
	if st := g.r.Status(g.ctx); st.Source != "existing" || st.Origin != "tailscale" || !st.Applied {
		t.Errorf("a package from before: %+v", st)
	}
	g.packageFile(`{"source":"tailscale","version":"1.106.5","lastRemoval":{"logout":"skipped"}}`)
	if st := g.r.Status(g.ctx); st.Source != "tailscale" || st.Version != "1.106.5" || st.Logout != "skipped" {
		t.Errorf("a package of Ostiole's: %+v", st)
	}
	g.host.origin = "distribution"
	if st := g.r.Status(g.ctx); st.Source != "distribution" || st.Origin != "distribution" {
		t.Errorf("on Arch: %+v", st)
	}
	g.be.installed = false
	if st := g.r.Status(g.ctx); st.Source != "" || st.Version != "" {
		t.Errorf("nothing installed: %+v", st)
	}
}

func TestANilRunnerIsUnavailable(t *testing.T) {
	t.Parallel()
	var r *Runner
	if st := r.Status(context.Background()); st.State != StateUnavailable {
		t.Errorf("state = %s", st.State)
	}
	r.Wake()
}

func TestTheDefaultCommandIsFixed(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.r.Argv = nil
	for _, action := range []string{"install", "remove", "repo"} {
		argv, err := g.r.argv(action)
		if err != nil {
			t.Fatal(err)
		}
		n := len(argv)
		if n != 5 || argv[1] != "--config-dir" || argv[2] != g.st.Dir || argv[3] != "tailscale-package" || argv[4] != action {
			t.Errorf("argv = %q", argv)
		}
		if strings.Contains(strings.Join(argv, " "), "$") {
			t.Errorf("argv holds a $: %q", argv)
		}
	}
}

// Run takes up the orders on its own: at start, on a wake, and on its timer.
func TestRunLooksAtTheOrdersAtStartOnAWakeAndOnItsTimer(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.r.Interval = 20 * time.Millisecond
	g.write(services.TailscaleOrders{Remove: g.order("alice")})
	done := make(chan struct{})
	ctx, cancel := context.WithCancel(g.ctx)
	go func() { defer close(done); g.r.Run(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for len(g.jobs.calls()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := g.jobs.units(); !slices.Equal(got, []string{RemoveUnit}) {
		t.Fatalf("units started = %v", got)
	}
	g.tracked(RemoveUnit)
	g.jobs.job(RemoveUnit).end("", nil)
	g.ended(RemoveUnit)
	g.write(services.TailscaleOrders{Install: g.order("bob")})
	for len(g.jobs.calls()) < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := g.jobs.units(); !slices.Equal(got, []string{RemoveUnit, InstallUnit}) {
		t.Fatalf("units started = %v", got)
	}
	cancel()
	<-done
}

func TestOrdersFileIsWhatTheServicesWrite(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	if err := os.MkdirAll(g.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ts := &services.Tailscale{Dir: g.dir}
	if err := ts.OrderInstall("alice"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(g.dir, "orders.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(raw, &got); err != nil || got["install"] == nil {
		t.Fatalf("orders.json = %s", raw)
	}
	g.pass()
	if got := g.jobs.units(); !slices.Equal(got, []string{InstallUnit}) {
		t.Errorf("units started = %v", got)
	}
}

// statusWithin runs Status and fails if it takes longer than a second, as one
// that waited for an apply would.
func (g *rig) statusWithin() Status {
	g.t.Helper()
	done := make(chan Status, 1)
	go func() { done <- g.r.Status(g.ctx) }()
	select {
	case st := <-done:
		return st
	case <-time.After(time.Second):
		g.t.Fatal("Status waited")
		return Status{}
	}
}

// While an apply is being made, nothing of the engine can be asked, and the
// page that polls Status must not wait for it. An order waits for that apply
// like for one awaiting its confirm; without an order the saved configuration
// says what the router is.
func TestStatusDuringAnApplyAnswersAtOnce(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		setup func(g *rig)
		want  string
	}{
		{"a removal waits", func(g *rig) { g.write(services.TailscaleOrders{Remove: g.order("a")}) }, StateWaitingApply},
		{"an install waits", func(g *rig) { g.write(services.TailscaleOrders{Install: g.order("a")}) }, StateWaitingApply},
		{"no order, saved on and installed", func(g *rig) { g.turnOn(); g.be.installed = true }, StateInstalled},
		{"no order, saved off and installed", func(g *rig) { g.be.installed = true }, StateUnused},
		{"no order, saved on, package missing", func(g *rig) { g.turnOn(); g.be.applied = true }, StateMissing},
		{"no order, nothing here", func(*rig) {}, StateAbsent},
		{"a job runs", func(g *rig) {
			g.write(services.TailscaleOrders{Remove: g.order("a")})
			g.eng.set(engine.IdleRan)
			g.pass()
			g.eng.busy = true
		}, StateRemoving},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			g := newRig(t)
			c.setup(g)
			g.eng.busy = true
			before := g.eng.whileIdleCalls()
			if st := g.statusWithin(); st.State != c.want {
				t.Errorf("state = %s, want %s", st.State, c.want)
			}
			if g.eng.whileIdleCalls() != before {
				t.Error("Status asked the engine to run something")
			}
		})
	}
}

// The configuration an apply under way is making cannot be seen: a pending
// look that said turn-on must not leak into a busy one.
func TestStatusDuringAnApplyTakesTheSavedConfiguration(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.eng.cfg = tailscaleConfig(true)
	g.eng.busy = true
	if st := g.statusWithin(); st.State != StateAbsent {
		t.Errorf("state = %s, want absent", st.State)
	}
}

// A commit that lands after the look at the engine does not turn the state
// into one that never was: the saved configuration is the look's own.
func TestStatusReadsOneSnapshotOfTheConfiguration(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.be.with(func() { g.be.installed = true })
	g.eng.afterGlance = func() {
		if _, err := g.st.Save(tailscaleConfig(true), "# ruleset\n", store.Author{}); err != nil {
			t.Error(err)
		}
	}
	if st := g.statusWithin(); st.State != StateUnused {
		t.Errorf("state = %s, want unused", st.State)
	}
}

// blockingNft loads rulesets only when told to, so that an apply can be held
// halfway.
type blockingNft struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingNft) Check(context.Context, string) error { return nil }

func (b *blockingNft) Apply(context.Context, string) error {
	b.once.Do(func() { close(b.entered) })
	<-b.release
	return nil
}

func (*blockingNft) ListTableJSON(context.Context) ([]byte, error)      { return nil, nft.ErrNoTable }
func (*blockingNft) ListTableTerseJSON(context.Context) ([]byte, error) { return nil, nft.ErrNoTable }
func (*blockingNft) ListChainJSON(context.Context, string) ([]byte, error) {
	return nil, nft.ErrNoTable
}
func (*blockingNft) HasTable(context.Context) (bool, error) { return false, nil }

// With the real engine held inside an apply, Status does not wait for it,
// and says again what it said before once the apply is over.
func TestStatusDoesNotWaitForARealApply(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	runner := &blockingNft{entered: make(chan struct{}), release: make(chan struct{})}
	eng := engine.New(g.st, runner, nil, slog.New(slog.DiscardHandler))
	g.r.Engine = eng
	g.write(services.TailscaleOrders{Install: g.order("alice")})

	if st := g.statusWithin(); st.State != StateInstalling {
		t.Fatalf("state before the apply = %s, want installing", st.State)
	}
	applied := make(chan error, 1)
	go func() {
		_, err := eng.Apply(g.ctx, tailscaleConfig(true), engine.ApplyOptions{ConfirmTimeout: time.Hour})
		applied <- err
	}()
	select {
	case <-runner.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the apply never loaded its ruleset")
	}
	if st := g.statusWithin(); st.State != StateWaitingApply {
		t.Errorf("state during the apply = %s, want waiting-apply", st.State)
	}
	g.write(services.TailscaleOrders{})
	if st := g.statusWithin(); st.State != StateAbsent {
		t.Errorf("state during the apply with no order = %s, want absent", st.State)
	}
	close(runner.release)
	if err := <-applied; err != nil {
		t.Fatal(err)
	}
	if st := g.statusWithin(); st.State != StateWaitingConfirmOn {
		t.Errorf("state once the apply awaits its confirm = %s, want waiting-confirm-on", st.State)
	}
	if err := eng.Revert(g.ctx, audit.Actor{Name: "alice", Kind: audit.Account}); err != nil {
		t.Fatal(err)
	}
}

// The runner's own pass holds the real engine's lock while it starts
// tailscaled, which can take half a minute. That is not an apply: Status
// answers within a second and does not say one is under way.
func TestStatusDuringTheRunnersOwnPassIsNotWaitingForAnApply(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.r.Engine = engine.New(g.st, &blockingNft{}, nil, slog.New(slog.DiscardHandler))
	entered, release := make(chan struct{}), make(chan struct{})
	g.be.onStart = func() {
		close(entered)
		<-release
	}
	g.be.with(func() { g.be.applied, g.be.installed = true, true })
	g.write(services.TailscaleOrders{Install: g.order("alice")})
	done := make(chan struct{})
	go func() { defer close(done); g.pass() }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the pass never started tailscaled")
	}
	if st := g.statusWithin(); st.State != StateUnused {
		t.Errorf("state during the pass = %s, want unused", st.State)
	}
	close(release)
	<-done
}

// runFor runs the runner until it has looked at the daemon, which it does at
// its start if it does at all, and a few passes more.
func (g *rig) runFor(d time.Duration) {
	g.t.Helper()
	g.r.Interval = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(g.ctx)
	done := make(chan struct{})
	go func() { defer close(done); g.r.Run(ctx) }()
	time.Sleep(d)
	cancel()
	<-done
}

// The first look at the daemon waits for what holds the package manager, which
// restarts tailscaled itself when it is done: an update that outlived the
// daemon, through its AfterInstall, and a job of ours.
func TestTheStartingRestartWaitsForWhatHoldsThePackageManager(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		setup func(g *rig)
		want  int
	}{
		{"nothing holds it", func(*rig) {}, 1},
		{"an update runs", func(g *rig) { g.jobs.busy = true }, 0},
		{"a job was attached", func(g *rig) {
			job := newJob()
			g.jobs.attach[RemoveUnit] = job
		}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			g := newRig(t)
			d := &fakeDaemon{replaced: true}
			g.r.Daemon = d
			g.be.with(func() { g.be.applied, g.be.active = true, true })
			c.setup(g)
			g.runFor(100 * time.Millisecond)
			if got := d.count(); got != c.want {
				t.Errorf("restarted %d times, want %d", got, c.want)
			}
		})
	}
}

// The real package manager is the one that can say whether it is held.
var _ interface {
	Busy(ctx context.Context) bool
} = manager{}

// A daemon that stops leaves a job that is still going to the next daemon,
// which attaches to its unit. A job that was over, and that Wait had cleared
// from systemd before the stop was seen, is settled all the same: nobody
// could find it ended later.
func TestAJobThatEndedAsTheDaemonStoppedIsSettled(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name    string
		end     func(j *fakeJob)
		settled bool
	}{
		{"still going", func(*fakeJob) {}, false},
		{"over, done", func(j *fakeJob) { j.end("", nil) }, true},
		{"over, failed", func(j *fakeJob) { j.end("the package manager refused", errors.New("exit status 1")) }, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			g := newRig(t)
			ctx, cancel := context.WithCancel(g.ctx)
			g.write(services.TailscaleOrders{Remove: g.order("alice")})
			g.r.init()
			g.r.pass(ctx)
			job := g.jobs.job(RemoveUnit)
			c.end(job)
			cancel()
			g.r.wg.Wait()
			o := g.orders()
			if c.settled {
				if n := len(g.events()); n != 1 {
					t.Errorf("%d audit events, want the job's", n)
				}
				g.r.mu.Lock()
				_, going := g.r.running[RemoveUnit]
				g.r.mu.Unlock()
				if going {
					t.Error("the job is still held")
				}
				if (o.Remove == nil) != (job.err == nil) {
					t.Errorf("order = %+v after a job that ended with %v", o.Remove, job.err)
				}
				return
			}
			if n := len(g.events()); n != 0 {
				t.Errorf("%d audit events for a job that was not over", n)
			}
			if o.Remove == nil || o.Remove.Started == nil {
				t.Errorf("order = %+v, want it kept with its stamp for the next daemon", o.Remove)
			}
		})
	}
}

type blockingNFT struct {
	*nfttest.Fake
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (b *blockingNFT) Apply(ctx context.Context, rs string) error {
	b.once.Do(func() {
		close(b.entered)
		<-b.release
	})
	return b.Fake.Apply(ctx, rs)
}

func TestStatusReflectsConfirmedWhileStoreUnapplied(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	nftFake := &nfttest.Fake{}
	eng := engine.New(g.st, nftFake, nil, slog.New(slog.DiscardHandler))
	if _, err := eng.Apply(g.ctx, tailscaleConfig(true), engine.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := g.st.Save(tailscaleConfig(false), "# init\n", store.Author{Unapplied: true}); err != nil {
		t.Fatal(err)
	}
	g.be.with(func() { g.be.installed, g.be.applied = true, true })
	g.r.Engine = eng

	if st := g.r.Status(g.ctx); st.State != StateInstalled {
		t.Fatalf("idle Status.State = %q, want %q", st.State, StateInstalled)
	}

	// Busy Glance during an in-flight apply also reads the confirmed copy, not the unapplied store.
	blocker := &blockingNFT{
		Fake:    nftFake,
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	busyEng := engine.New(g.st, blocker, nil, slog.New(slog.DiscardHandler))
	g.r.Engine = busyEng
	done := make(chan struct{})
	var applyErr error
	go func() {
		defer close(done)
		_, applyErr = busyEng.Apply(g.ctx, tailscaleConfig(false), engine.ApplyOptions{ConfirmTimeout: time.Hour})
	}()
	select {
	case <-blocker.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Apply to enter nft Apply")
	}
	if st := g.r.Status(g.ctx); st.State != StateInstalled {
		close(blocker.release)
		<-done
		t.Fatalf("busy Status.State = %q, want %q", st.State, StateInstalled)
	}
	close(blocker.release)
	<-done
	if applyErr != nil {
		t.Fatalf("Apply = %v", applyErr)
	}
	if err := busyEng.Revert(g.ctx, audit.Actor{Name: "admin"}); err != nil {
		t.Fatalf("Revert = %v", err)
	}
}
