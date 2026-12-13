package feeds

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ostiole/internal/model"
	"ostiole/internal/nft"
)

// listServer answers each path with the body set for it.
type listServer struct {
	mu     sync.Mutex
	bodies map[string]string
	*httptest.Server
}

func newListServer(t *testing.T) *listServer {
	t.Helper()
	s := &listServer{bodies: map[string]string{}}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		body, ok := s.bodies[r.URL.Path]
		s.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *listServer) set(path, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bodies[path] = body
}

// probeFake answers the gates from a map: a missing key is a gate that is
// there and empty.
type probeFake struct {
	mu    sync.Mutex
	gates map[string]bool
	sets  map[string]bool
	err   error
	// errFor fails the read of one alias's gate.
	errFor map[string]error
	asked  []string
}

func (p *probeFake) GateLoaded(_ context.Context, alias string) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked = append(p.asked, alias)
	if p.err != nil {
		return false, p.err
	}
	if err := p.errFor[alias]; err != nil {
		return false, err
	}
	return p.gates[alias], nil
}

func (p *probeFake) SetExists(_ context.Context, set string) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return false, p.err
	}
	exists, ok := p.sets[set]
	return !ok || exists, nil
}

func (p *probeFake) fill(alias string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.gates == nil {
		p.gates = map[string]bool{}
	}
	p.gates[alias] = true
}

func (p *probeFake) askedFor() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.asked...)
}

func passRefresher(t *testing.T, cfg *model.Config) (*Refresher, *setsFake) {
	t.Helper()
	sets := &setsFake{cfg: cfg}
	return &Refresher{
		Cache:   NewCache(t.TempDir()),
		Fetcher: asnFetcher(),
		Source:  func() *model.Config { return cfg },
		Sets:    sets,
		Log:     slog.New(slog.DiscardHandler),
	}, sets
}

// An AS that announces nothing is an answer: the list is known, and the
// push fills its gate.
func TestAnEmptyFirstAnswerPushes(t *testing.T) {
	t.Parallel()
	srv := newListServer(t)
	srv.set("/prefixes", `{"status": "ok", "data": {"prefixes": []}}`)
	srv.set("/names", `{"status": "ok", "data": {"names": {}}}`)
	cfg := asnConfig(srv.Server, "AS64512")
	r, sets := passRefresher(t, cfg)
	r.Tick(context.Background(), false)
	if sets.count() != 1 {
		t.Fatalf("pushed %d times", sets.count())
	}
	if got := sets.loaded[0]; !strings.Contains(got, "add element inet ostiole alias_google_ready { 0x0-0xffffffff }") {
		t.Errorf("the gate was not filled:\n%s", got)
	}
}

// A source swapped for one that answers the same list still has to fill
// the gate: the apply between rendered the alias as unknown.
func TestASwappedSourceWithTheSameListPushes(t *testing.T) {
	t.Parallel()
	srv := newListServer(t)
	srv.set("/a.txt", "192.0.2.0/24\n")
	srv.set("/b.txt", "192.0.2.0/24\n")
	cfg := config(urlAlias("drop", srv.URL+"/a.txt"))
	r, sets := passRefresher(t, cfg)
	r.Fetcher = testFetcher()
	r.Tick(context.Background(), false)
	cfg.Aliases[0].Entries = []string{srv.URL + "/b.txt"}
	r.Tick(context.Background(), false)
	if sets.count() != 2 {
		t.Errorf("pushed %d times, want one per fetch", sets.count())
	}
}

// A push the firewall refuses stays owed, waits, and is made at a pass
// after the wait; nothing but a loaded push clears the error.
func TestAFailedPushIsOwedUntilOneLoads(t *testing.T) {
	t.Parallel()
	srv := newListServer(t)
	srv.set("/a.txt", "192.0.2.0/24\n")
	cfg := config(urlAlias("drop", srv.URL+"/a.txt"))
	r, sets := passRefresher(t, cfg)
	r.Fetcher = testFetcher()
	probe := &probeFake{}
	r.Probe = probe
	sets.errs = []error{&nft.Error{Op: "apply", Stderr: "Error: Could not process rule: Cannot allocate memory\nadd element inet ostiole alias_drop_v4 { 192.0.2.0/24 }\n"}}
	ctx := context.Background()
	r.Tick(ctx, false)
	st := r.Cache.Statuses(cfg)[0]
	if st.LoadError != "Error: Could not process rule: Cannot allocate memory" || !st.NotLoaded {
		t.Fatalf("after a failed push: loadError %q notLoaded %v", st.LoadError, st.NotLoaded)
	}
	r.Tick(ctx, false)
	if sets.count() != 0 {
		t.Fatalf("the push was tried again before its wait ran out")
	}
	probe.fill("drop")
	r.probe(ctx, cfg)
	if st := r.Cache.Statuses(cfg)[0]; st.LoadError == "" || st.NotLoaded {
		t.Error("a full gate cleared the error; a failed push leaves the old list and its gate")
	}
	r.retryAt = time.Now().Add(-time.Second)
	r.Tick(ctx, false)
	if sets.count() != 1 {
		t.Fatalf("the owed push was not made after the wait (%d)", sets.count())
	}
	if st := r.Cache.Statuses(cfg)[0]; st.LoadError != "" || st.NotLoaded {
		t.Errorf("a loaded push left loadError %q notLoaded %v", st.LoadError, st.NotLoaded)
	}
}

// A firewall not taking lists, or a caller gone, records nothing and keeps
// the push owed with no wait.
func TestAPushNotTakenNowRecordsNothing(t *testing.T) {
	t.Parallel()
	for name, err := range map[string]error{"not now": ErrNotNow, "cancelled": context.Canceled} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := urlAlias("drop", "http://example.invalid/a")
			cfg := config(a)
			r, sets := passRefresher(t, cfg)
			saveLists(t, r.Cache, a, map[string][]string{a.Entries[0]: {"192.0.2.0/24"}})
			sets.errs = []error{err}
			ctx := context.Background()
			r.Push(ctx)
			if st := r.Cache.Statuses(cfg)[0]; st.LoadError != "" {
				t.Errorf("recorded %q", st.LoadError)
			}
			r.settle(ctx, cfg, false, false)
			if sets.count() != 1 {
				t.Errorf("the owed push was not made at the next pass (%d)", sets.count())
			}
		})
	}
}

// A Resync during a load is still owed after it.
func TestAResyncDuringALoadIsStillOwed(t *testing.T) {
	t.Parallel()
	a := urlAlias("drop", "http://example.invalid/a")
	cfg := config(a)
	r, sets := passRefresher(t, cfg)
	saveLists(t, r.Cache, a, map[string][]string{a.Entries[0]: {"192.0.2.0/24"}})
	once := sync.Once{}
	sets.during = func() { once.Do(r.Resync) }
	ctx := context.Background()
	r.Push(ctx)
	r.settle(ctx, cfg, false, false)
	if sets.count() != 2 {
		t.Errorf("loads = %d, want a second for the Resync", sets.count())
	}
}

func TestPassesDoNotOverlap(t *testing.T) {
	t.Parallel()
	a := urlAlias("drop", "http://example.invalid/a")
	cfg := config(a)
	r, sets := passRefresher(t, cfg)
	saveLists(t, r.Cache, a, map[string][]string{a.Entries[0]: {"192.0.2.0/24"}})
	var mu sync.Mutex
	inside, most := 0, 0
	sets.during = func() {
		mu.Lock()
		inside++
		most = max(most, inside)
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		inside--
		mu.Unlock()
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { r.Push(context.Background()) })
	}
	wg.Wait()
	if most != 1 {
		t.Errorf("%d passes loaded at once", most)
	}
}

func TestTheProbeRepairsAMissingList(t *testing.T) {
	t.Parallel()
	a, b, c := urlAlias("a", "http://example.invalid/a"), urlAlias("b", "http://example.invalid/b"), urlAlias("c", "http://example.invalid/c")
	cfg := config(a, b, c)
	cfg.Interfaces[0].BlockBogons = true
	ctx := context.Background()
	fresh := func(t *testing.T) (*Refresher, *setsFake, *probeFake) {
		r, sets := passRefresher(t, cfg)
		for _, x := range []model.Alias{a, b, c} {
			saveLists(t, r.Cache, x, map[string][]string{x.Entries[0]: {"192.0.2.0/24"}})
		}
		if err := r.Cache.Save(BogonFeed(), nil, []string{"192.0.2.0/24"}, time.Now()); err != nil {
			t.Fatal(err)
		}
		_ = r.Cache.TookOutside()
		probe := &probeFake{}
		r.Probe = probe
		return r, sets, probe
	}

	t.Run("three misses, one push", func(t *testing.T) {
		t.Parallel()
		r, sets, probe := fresh(t)
		sets.during = func() {
			for _, x := range []string{"a", "b", "c"} {
				probe.fill(x)
			}
		}
		r.settle(ctx, cfg, false, false)
		if sets.count() != 1 {
			t.Errorf("pushes = %d", sets.count())
		}
		for _, st := range r.Cache.Statuses(cfg) {
			if st.NotLoaded {
				t.Errorf("%s is marked not loaded after a repair that filled it", st.Alias)
			}
		}
		for _, asked := range probe.askedFor() {
			if asked == BogonAlias {
				t.Error("the bogon list was probed")
			}
		}
	})
	t.Run("a gate still empty", func(t *testing.T) {
		t.Parallel()
		r, _, _ := fresh(t)
		r.settle(ctx, cfg, false, false)
		for _, st := range r.Cache.Statuses(cfg) {
			if st.Alias != BogonAlias && !st.NotLoaded {
				t.Errorf("%s is not marked not loaded", st.Alias)
			}
		}
	})
	t.Run("a table without the alias's sets", func(t *testing.T) {
		t.Parallel()
		r, sets, probe := fresh(t)
		probe.sets = map[string]bool{"alias_a_v4": false, "alias_b_v4": false, "alias_c_v4": false}
		r.settle(ctx, cfg, false, false)
		if sets.count() != 0 {
			t.Errorf("the fallback table drew %d pushes", sets.count())
		}
	})
	t.Run("no table", func(t *testing.T) {
		t.Parallel()
		r, sets, probe := fresh(t)
		probe.err = nft.ErrNoTable
		r.settle(ctx, cfg, false, false)
		if sets.count() != 0 || len(probe.askedFor()) != 1 {
			t.Errorf("pushes %d, asked %v", sets.count(), probe.askedFor())
		}
	})
	t.Run("a push owed and waiting", func(t *testing.T) {
		t.Parallel()
		r, sets, _ := fresh(t)
		r.want.Add(1)
		r.retryAt = time.Now().Add(time.Hour)
		r.settle(ctx, cfg, false, false)
		if sets.count() != 0 {
			t.Errorf("the probe pushed %d times while a push waits", sets.count())
		}
	})
	t.Run("an apply between", func(t *testing.T) {
		t.Parallel()
		r, sets, _ := fresh(t)
		next := *cfg
		next.Aliases = []model.Alias{a, b}
		r.Source = func() *model.Config { return &next }
		r.settle(ctx, cfg, false, false)
		if sets.count() != 0 {
			t.Errorf("a probe of an older configuration pushed %d times", sets.count())
		}
	})
	t.Run("an alias the configuration does not name", func(t *testing.T) {
		t.Parallel()
		r, _, probe := fresh(t)
		only := config(a)
		probe.fill("a")
		r.settle(ctx, only, false, false)
		for _, asked := range probe.askedFor() {
			if asked != "a" {
				t.Errorf("probed %s", asked)
			}
		}
	})
}

// A pass removes the lists of aliases the configuration dropped only when
// it may: an apply awaiting its confirm may be undone to one that names
// them.
func TestAPassPrunesOnlyWhenItMay(t *testing.T) {
	t.Parallel()
	gone := urlAlias("gone", "http://example.invalid/gone")
	cfg := config()
	r, _ := passRefresher(t, cfg)
	saveLists(t, r.Cache, gone, map[string][]string{gone.Entries[0]: {"192.0.2.0/24"}})
	may := false
	r.CanPrune = func() bool { return may }
	r.Tick(context.Background(), false)
	if _, ok := r.Cache.last("gone"); !ok {
		t.Fatal("pruned while it may not")
	}
	before := r.Source
	r.CanPrune = func() bool {
		r.Source = func() *model.Config { return config(gone) }
		return true
	}
	r.Tick(context.Background(), false)
	if _, ok := r.Cache.last("gone"); !ok {
		t.Fatal("pruned for a configuration an undo replaced")
	}
	r.Source = before
	may = true
	r.CanPrune = func() bool { return may }
	r.Tick(context.Background(), false)
	if _, ok := r.Cache.last("gone"); ok {
		t.Error("not pruned once it may")
	}
}

// failedPush leaves a with a push owed and waiting.
func failedPush(t *testing.T) (*Refresher, *setsFake, *model.Config) {
	t.Helper()
	a := urlAlias("drop", "http://example.invalid/a")
	cfg := config(a)
	r, sets := passRefresher(t, cfg)
	saveLists(t, r.Cache, a, map[string][]string{a.Entries[0]: {"192.0.2.0/24"}})
	sets.errs = []error{errors.New("nft: Error: refused")}
	ctx := context.Background()
	r.Push(ctx)
	r.settle(ctx, cfg, false, false)
	if sets.count() != 0 || !r.retryAt.After(time.Now()) {
		t.Fatalf("loads %d, retryAt %v: the push is not waiting", sets.count(), r.retryAt)
	}
	return r, sets, cfg
}

func TestAResyncEndsTheWait(t *testing.T) {
	t.Parallel()
	r, sets, cfg := failedPush(t)
	r.Resync()
	r.settle(context.Background(), cfg, false, false)
	if sets.count() != 1 {
		t.Errorf("loads = %d after a Resync", sets.count())
	}
}

func TestARefreshSomeoneAskedForEndsTheWait(t *testing.T) {
	t.Parallel()
	srv := newListServer(t)
	srv.set("/a.txt", "192.0.2.0/24\n")
	a := urlAlias("drop", srv.URL+"/a.txt")
	cfg := config(a)
	r, sets := passRefresher(t, cfg)
	r.Fetcher = testFetcher()
	ctx := context.Background()
	r.Tick(ctx, false)
	sets.errs = []error{errors.New("nft: Error: refused")}
	r.Resync()
	r.Tick(ctx, false)
	loads := sets.count()
	if _, err := r.RefreshOne(ctx, "drop"); err != nil {
		t.Fatal(err)
	}
	if sets.count() != loads+1 {
		t.Errorf("an unchanged list asked for by hand did not push the owed load")
	}
}

// A list another process saved, as `ostiole aliases refresh` does, is
// pushed at the next pass though this cache fetched nothing.
func TestAListAnotherProcessSavedIsPushed(t *testing.T) {
	t.Parallel()
	a := urlAlias("drop", "http://example.invalid/a")
	cfg := config(a)
	r, sets := passRefresher(t, cfg)
	saveLists(t, NewCache(r.Cache.Dir), a, map[string][]string{a.Entries[0]: {"192.0.2.0/24"}})
	r.settle(context.Background(), cfg, false, false)
	if sets.count() != 1 {
		t.Errorf("loads = %d", sets.count())
	}
}

// A load a configuration change overtook makes no second look: the gates
// belong to the newer one.
func TestARepairAnApplyOvertookLooksNoFurther(t *testing.T) {
	t.Parallel()
	a := urlAlias("a", "http://example.invalid/a")
	cfg := config(a)
	r, sets := passRefresher(t, cfg)
	saveLists(t, r.Cache, a, map[string][]string{a.Entries[0]: {"192.0.2.0/24"}})
	_ = r.Cache.TookOutside()
	probe := &probeFake{}
	r.Probe = probe
	next := config(a)
	next.Interfaces[0].Name = "lan2"
	sets.during = func() { r.Source = func() *model.Config { return next } }
	r.settle(context.Background(), cfg, false, false)
	if sets.count() != 1 || len(probe.askedFor()) != 1 {
		t.Errorf("loads %d, asked %v", sets.count(), probe.askedFor())
	}
	if st := r.Cache.Statuses(cfg)[0]; st.NotLoaded {
		t.Error("marked not loaded from a look at another configuration")
	}
}

// A push error belongs to the list it failed for: another list for the
// alias, or the list gone, does not carry it.
func TestAPushErrorGoesWithTheList(t *testing.T) {
	t.Parallel()
	a := urlAlias("drop", "http://example.invalid/a")
	cfg := config(a)
	r, sets := passRefresher(t, cfg)
	saveLists(t, r.Cache, a, map[string][]string{a.Entries[0]: {"192.0.2.0/24"}})
	sets.errs = []error{errors.New("nft: Error: refused")}
	r.Push(context.Background())
	if st := r.Cache.Statuses(cfg)[0]; st.LoadError == "" {
		t.Fatal("the failed push was not recorded")
	}
	moved := config(urlAlias("drop", "http://example.invalid/b"))
	if st := r.Cache.Statuses(moved)[0]; st.LoadError != "" || st.NotLoaded {
		t.Errorf("a list not fetched yet carries %q", st.LoadError)
	}
	other := NewCache(r.Cache.Dir)
	other.Forget("drop")
	_ = r.Cache.Statuses(cfg)
	saveLists(t, other, a, map[string][]string{a.Entries[0]: {"198.51.100.0/24"}})
	if st := r.Cache.Statuses(cfg)[0]; st.LoadError != "" {
		t.Errorf("a list saved after a removal carries %q", st.LoadError)
	}
}

// A refresh that waited for another pass reads the configuration that
// pass left, not the one before it.
func TestARefreshReadsTheConfigurationOnceItsTurnComes(t *testing.T) {
	t.Parallel()
	a := urlAlias("drop", "http://example.invalid/a")
	var cfg atomic.Pointer[model.Config]
	cfg.Store(config(a))
	r, _ := passRefresher(t, cfg.Load())
	r.Source = cfg.Load
	ctx := context.Background()
	if !r.take(ctx) {
		t.Fatal("no slot")
	}
	done := make(chan error, 1)
	go func() {
		_, err := r.RefreshOne(ctx, "drop")
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cfg.Store(config())
	r.release()
	if err := <-done; err == nil || !strings.Contains(err.Error(), "nothing called") {
		t.Errorf("err = %v, want the alias gone", err)
	}
}

// After a failed push, an empty gate marks its list not loaded, unless the
// table has no gate for it, as an older one has not.
func TestAFailedPushMarksOnlyGatesThatAreThere(t *testing.T) {
	t.Parallel()
	a, b := urlAlias("a", "http://example.invalid/a"), urlAlias("b", "http://example.invalid/b")
	cfg := config(a, b)
	r, sets := passRefresher(t, cfg)
	for _, x := range []model.Alias{a, b} {
		saveLists(t, r.Cache, x, map[string][]string{x.Entries[0]: {"192.0.2.0/24"}})
	}
	r.Probe = &probeFake{sets: map[string]bool{"alias_a_ready": false}}
	sets.errs = []error{errors.New("nft: Error: refused")}
	r.Push(context.Background())
	for _, st := range r.Cache.Statuses(cfg) {
		if want := st.Alias == "b"; st.NotLoaded != want {
			t.Errorf("%s: notLoaded %v, want %v", st.Alias, st.NotLoaded, want)
		}
	}
}

// A gate that cannot be read says nothing of its list, and the look goes on
// to the next.
func TestAFailedPushLooksPastAGateItCannotRead(t *testing.T) {
	t.Parallel()
	a, b := urlAlias("a", "http://example.invalid/a"), urlAlias("b", "http://example.invalid/b")
	cfg := config(a, b)
	r, sets := passRefresher(t, cfg)
	for _, x := range []model.Alias{a, b} {
		saveLists(t, r.Cache, x, map[string][]string{x.Entries[0]: {"192.0.2.0/24"}})
	}
	r.Probe = &probeFake{errFor: map[string]error{"a": errors.New("nft: Error: busy")}}
	sets.errs = []error{errors.New("nft: Error: refused")}
	r.Push(context.Background())
	for _, st := range r.Cache.Statuses(cfg) {
		if want := st.Alias == "b"; st.NotLoaded != want {
			t.Errorf("%s: notLoaded %v, want %v", st.Alias, st.NotLoaded, want)
		}
	}
}

// A pass that pushed does not probe.
func TestAPassThatPushedDoesNotProbe(t *testing.T) {
	t.Parallel()
	a := urlAlias("a", "http://example.invalid/a")
	cfg := config(a)
	r, sets := passRefresher(t, cfg)
	saveLists(t, r.Cache, a, map[string][]string{a.Entries[0]: {"192.0.2.0/24"}})
	probe := &probeFake{}
	r.Probe = probe
	r.settle(context.Background(), cfg, true, false)
	if sets.count() != 1 || len(probe.askedFor()) != 0 {
		t.Errorf("pushes %d, probed %v", sets.count(), probe.askedFor())
	}
}

func TestCutErrorKeepsTheErrorLine(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("é", 400)
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"the Error line": {&nft.Error{Op: "apply", Stderr: "Warning: something\nError: Could not process rule\nadd element { 192.0.2.1 }\n"}, "Error: Could not process rule"},
		"no stderr":      {&nft.Error{Op: "apply", Err: errors.New("signal: killed")}, "nft apply: signal: killed"},
		"control":        {&nft.Error{Op: "apply", Stderr: "Error: a\x1b[31mb\n"}, "Error: a[31mb"},
	} {
		if got := cutError(tc.err); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	got := cutError(&nft.Error{Op: "apply", Stderr: "Error: " + long})
	if len(got) > 300 || !strings.HasPrefix(got, "Error: ") || !strings.HasSuffix(got, "é") {
		t.Errorf("a long line is cut to %d bytes: %q", len(got), got[len(got)-4:])
	}
}
