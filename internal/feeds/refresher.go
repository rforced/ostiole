package feeds

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"ostiole/internal/model"
	"ostiole/internal/nft"
)

// SetLoader loads the fragment build returns for the configuration in
// force, which is how a refreshed list reaches the kernel without
// rebuilding the whole ruleset. The engine builds it under its own lock, so
// no apply lands between the look and the load.
type SetLoader interface {
	LoadSets(ctx context.Context, build func(cfg *model.Config) string) error
}

// SetProbe reads whether the kernel holds what a push put there.
type SetProbe interface {
	GateLoaded(ctx context.Context, alias string) (bool, error)
	SetExists(ctx context.Context, set string) (bool, error)
}

// ErrNotNow is a loader's answer when the firewall is not taking lists:
// no table yet, or another process applying. The push stays owed.
var ErrNotNow = errors.New("the firewall is not taking lists now")

// Refresher keeps the cache current. It runs in the daemon and, when a
// list changes, replaces the contents of the matching nftables sets in
// one transaction: the rules that use them are untouched, so a blocklist
// update never disturbs a working firewall.
type Refresher struct {
	Cache   *Cache
	Fetcher *Fetcher
	// Source reads the configuration that is in force.
	Source func() *model.Config
	// Sets loads the fragment that replaces a set's elements; nil skips
	// that step and leaves the change for the next apply.
	Sets SetLoader
	// Probe reads the gates after a pass that loaded nothing; nil reads
	// nothing.
	Probe SetProbe
	// CanPrune says whether a pass may remove the files of aliases the
	// configuration in force no longer names; nil always may. A pending
	// apply may be reverted to a configuration that names them again.
	CanPrune func() bool
	Log      *slog.Logger
	// Interval is how often the refresher looks for work, not how often a
	// list is fetched: each alias has its own period.
	Interval time.Duration
	// OnTick, when set, is called after every pass, so the crons page can
	// say when the router last looked.
	OnTick func()
	// Countries is the country table, which this refresher only wakes: it
	// runs in a loop of its own and no Tick fetches it. Nil in the CLI and
	// the cron processes.
	Countries *Countries

	wakeOnce sync.Once
	wake     chan struct{}
	slotOnce sync.Once
	slot     chan struct{}
	// A push is owed while want is ahead of done: a Resync or a failed
	// push moves want, a load moves done to the want it read before it
	// built, so a Resync during a load is still owed after it.
	want, done atomic.Uint64
	// resynced ends the wait of an owed push.
	resynced atomic.Bool
	// wait and retryAt hold off an owed push that failed. The pass slot
	// guards them.
	wait    time.Duration
	retryAt time.Time
}

// DefaultTick is how often the refresher wakes up.
const DefaultTick = 15 * time.Minute

// The wait after a push that failed, doubling to the longest.
const (
	pushWait    = 15 * time.Minute
	pushWaitMax = 4 * time.Hour
)

// Run refreshes until the context is cancelled. It starts by putting the
// cache into the loaded sets: the ruleset loaded at boot holds the entries
// of the last apply, and one refreshed since would otherwise wait for the
// list to change again. That is also what takes out an entry a fix since
// refuses, such as a default route.
func (r *Refresher) Run(ctx context.Context) {
	r.Push(ctx)
	interval := r.Interval
	if interval <= 0 {
		interval = DefaultTick
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		r.Tick(ctx, false)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-r.woken():
		}
	}
}

// Wake asks Run for a pass now rather than at the next tick. An apply
// calls it, so an alias whose sources changed follows within seconds. Two
// Wakes before the pass ask for one pass.
func (r *Refresher) Wake() {
	if r == nil {
		return
	}
	r.Countries.Wake()
	select {
	case r.woken() <- struct{}{}:
	default:
	}
}

// Resync says the kernel's sets may hold older lists than the cache, as
// after an undo loaded the last confirmed ruleset, and asks for a push.
// It only signals, so the engine may call it with its lock held.
func (r *Refresher) Resync() {
	if r == nil {
		return
	}
	r.want.Add(1)
	r.resynced.Store(true)
	r.Wake()
}

func (r *Refresher) woken() chan struct{} {
	r.wakeOnce.Do(func() { r.wake = make(chan struct{}, 1) })
	return r.wake
}

// take waits for the pass slot, so one pass runs at a time, or reports
// false when the caller leaves first.
func (r *Refresher) take(ctx context.Context) bool {
	r.slotOnce.Do(func() { r.slot = make(chan struct{}, 1) })
	select {
	case r.slot <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (r *Refresher) release() { <-r.slot }

// Inspect reads a list the configuration does not name yet.
func (r *Refresher) Inspect(ctx context.Context, url string, publicOnly bool) (Part, error) {
	return r.Fetcher.Inspect(ctx, url, publicOnly)
}

// Tick refreshes whatever is due. With force, everything is fetched
// whether it is due or not, which is what the "refresh now" button does.
func (r *Refresher) Tick(ctx context.Context, force bool) {
	defer r.Countries.Wake()
	if !r.take(ctx) {
		return
	}
	defer r.release()
	cfg := r.config()
	if cfg == nil {
		return
	}
	if r.Fetcher != nil {
		r.Cache.zipLock.Store(&r.Fetcher.maxMindState.mu)
	}
	// Again after CanPrune: an undo between the two may have put back a
	// configuration that names what cfg dropped.
	if (r.CanPrune == nil || r.CanPrune()) && sameConfig(r.config(), cfg) {
		r.Cache.Prune(cfg)
	}
	changed := false
	for _, a := range Wanted(cfg) {
		if !force && !r.due(cfg, a) {
			continue
		}
		updated, err := r.refresh(ctx, cfg, a)
		if err != nil {
			r.log().Warn("could not refresh an alias", "alias", a.Name, "err", err)
			continue
		}
		changed = changed || updated
	}
	r.settle(ctx, cfg, changed, force)
	if r.OnTick != nil {
		r.OnTick()
	}
}

// RefreshOne fetches a single alias now and reports how many entries it
// ended up with.
func (r *Refresher) RefreshOne(ctx context.Context, name string) (int, error) {
	defer r.Countries.Wake()
	// The configuration is read once the pass is this one's: an apply
	// while it waited may have changed the alias or taken it out.
	if !r.take(ctx) {
		return 0, ctx.Err()
	}
	defer r.release()
	cfg := r.config()
	if cfg == nil {
		return 0, fmt.Errorf("nothing is configured yet")
	}
	var want *model.Alias
	for _, a := range Wanted(cfg) {
		if a.Name == name {
			want = &a
			break
		}
	}
	if want == nil {
		return 0, fmt.Errorf("nothing called %q is fetched from anywhere", name)
	}
	updated, err := r.refresh(ctx, cfg, *want)
	if err != nil {
		return 0, err
	}
	r.settle(ctx, cfg, updated, true)
	entries, _ := r.Cache.view(cfg, *want)
	return len(entries), nil
}

// settle ends a pass: a push when a list changed, another process wrote
// one, or a push is owed and its wait is over; otherwise a look at the
// gates. manual is a refresh someone asked for, which ends the wait.
// Holding the pass slot.
func (r *Refresher) settle(ctx context.Context, cfg *model.Config, changed, manual bool) {
	if manual {
		r.wait, r.retryAt = 0, time.Time{}
	}
	owed := r.want.Load() > r.done.Load()
	if r.resynced.Swap(false) {
		r.retryAt = time.Time{}
	}
	outside := r.Cache.TookOutside()
	if changed || outside || (owed && !time.Now().Before(r.retryAt)) {
		_ = r.load(ctx)
		return
	}
	if !owed {
		r.probe(ctx, cfg)
	}
}

func (r *Refresher) refresh(ctx context.Context, cfg *model.Config, a model.Alias) (bool, error) {
	entries, parts, lists, err := r.Fetcher.fetch(ctx, cfg, a, r.Cache.Dir)
	if err == nil && a.Type == model.AliasGeoIP {
		if prev, ok := r.Cache.last(a.Name); ok {
			err = emptied(prev, parts, entries)
		}
	}
	if err != nil {
		r.Cache.recordError(a.Name, err, time.Now(), Sources(cfg, a), r.Fetcher.Budget.AliasEntries(cfg))
		return false, err
	}
	// Changed against what a render would have used: an empty first answer
	// and a swapped source that answers the old list both fill a gate.
	before, wasKnown := r.Cache.view(cfg, a)
	if err := r.Cache.save(a, parts, entries, lists, time.Now()); err != nil {
		return false, err
	}
	after, _ := r.Cache.view(cfg, a)
	if !wasKnown || !slices.Equal(before, after) {
		r.log().Info("alias refreshed", "alias", a.Name, "entries", len(after), "was", len(before))
		return true, nil
	}
	return false, nil
}

// due reports whether an alias has gone long enough without a fetch, or
// has changed since the one it has: a new URL, country or number is
// fetched on the next pass, not a refresh period later. One that failed
// from the same sources waits out its backoff.
func (r *Refresher) due(cfg *model.Config, a model.Alias) bool {
	if r.Cache.backingOff(cfg, a, time.Now(), r.Fetcher.Budget.AliasEntries(cfg)) {
		return false
	}
	at, ok := r.Cache.FetchedAt(a.Name)
	if !ok || !r.Cache.Current(cfg, a) {
		return true
	}
	return time.Since(at) >= RefreshPeriod(a)
}

// Push puts what the cache holds into the loaded sets. A ruleset loaded
// outside an apply carries the entries it was saved with, which the
// refreshes since may have changed. A list the cache does not know is left
// as the ruleset has it rather than emptied.
func (r *Refresher) Push(ctx context.Context) {
	if !r.take(ctx) {
		return
	}
	defer r.release()
	r.wait, r.retryAt = 0, time.Time{}
	_ = r.load(ctx)
}

// load pushes the cache into the kernel. A push that does not load stays
// owed; one the firewall refused waits before it is tried again, and is
// recorded against every list it carried. Holding the pass slot.
func (r *Refresher) load(ctx context.Context) error {
	if r.Sets == nil {
		return nil
	}
	gen := r.want.Load()
	var cfg *model.Config
	err := r.Sets.LoadSets(ctx, func(in *model.Config) string {
		cfg = in
		return SetFragment(in, r.Cache.For(in))
	})
	if err == nil {
		for {
			done := r.done.Load()
			if done >= gen || r.done.CompareAndSwap(done, gen) {
				break
			}
		}
		r.wait, r.retryAt = 0, time.Time{}
		r.Cache.pushLoaded()
		return nil
	}
	if r.want.Load() <= r.done.Load() {
		r.want.Add(1)
	}
	if errors.Is(err, ErrNotNow) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		r.log().Debug("the fetched lists wait for the firewall", "err", err)
		return err
	}
	r.wait = min(max(r.wait*2, pushWait), pushWaitMax)
	r.retryAt = time.Now().Add(r.wait)
	msg := cutError(err)
	var names []string
	if cfg != nil {
		for _, a := range Wanted(cfg) {
			if r.Cache.Known(cfg, a) {
				names = append(names, a.Name)
			}
		}
	}
	r.log().Warn("could not load the fetched lists into the firewall; they stay as they were", "err", msg, "aliases", len(names))
	r.Cache.pushFailed(names, msg)
	if cfg != nil {
		r.lookAtGates(ctx, cfg)
	}
	return err
}

// lookAtGates marks each known alias whose gate a failed push left empty.
// A table without the alias's sets, an older one without gates or the
// fallback, says nothing about it.
func (r *Refresher) lookAtGates(ctx context.Context, cfg *model.Config) {
	if r.Probe == nil {
		return
	}
	for _, a := range cfg.Aliases {
		if !a.Fetched() || !r.Cache.Known(cfg, a) {
			continue
		}
		loaded, err := r.Probe.GateLoaded(ctx, a.Name)
		if errors.Is(err, nft.ErrNoTable) || ctx.Err() != nil {
			return
		}
		if err != nil {
			r.log().Debug("could not read a list's gate", "alias", a.Name, "err", err)
			continue
		}
		if !loaded {
			gate, _ := nft.AliasGate(a, false)
			exists, err := r.Probe.SetExists(ctx, gate.Name)
			if err != nil || !exists {
				continue
			}
		}
		r.Cache.setNotLoaded(a.Name, !loaded)
	}
}

// probe reads the gate of each known alias of cfg, and when one is empty
// while the alias's sets are there, pushes once and looks again. A table
// without the alias's sets, as the fallback ruleset is, is no miss.
// Holding the pass slot.
func (r *Refresher) probe(ctx context.Context, cfg *model.Config) {
	if r.Probe == nil || r.Sets == nil {
		return
	}
	var missed []model.Alias
	for _, a := range cfg.Aliases {
		if !a.Fetched() || !r.Cache.Known(cfg, a) {
			continue
		}
		loaded, err := r.Probe.GateLoaded(ctx, a.Name)
		if errors.Is(err, nft.ErrNoTable) {
			return
		}
		if err != nil {
			r.log().Debug("could not read a list's gate", "alias", a.Name, "err", err)
			continue
		}
		if loaded {
			r.Cache.setNotLoaded(a.Name, false)
			continue
		}
		sets := nft.AliasSets(a, nil)
		if len(sets) == 0 {
			continue
		}
		exists, err := r.Probe.SetExists(ctx, sets[0].Name)
		if errors.Is(err, nft.ErrNoTable) {
			return
		}
		if err != nil || !exists {
			continue
		}
		missed = append(missed, a)
	}
	if len(missed) == 0 || !sameConfig(r.config(), cfg) {
		return
	}
	if r.load(ctx) != nil || !sameConfig(r.config(), cfg) {
		return
	}
	for _, a := range missed {
		loaded, err := r.Probe.GateLoaded(ctx, a.Name)
		if err != nil {
			continue
		}
		entries, _ := r.Cache.view(cfg, a)
		if loaded {
			r.log().Warn("a fetched list was missing from the firewall; loaded it again", "alias", a.Name, "entries", len(entries))
			r.Cache.setNotLoaded(a.Name, false)
			continue
		}
		r.log().Warn("a fetched list is still missing from the firewall", "alias", a.Name, "entries", len(entries))
		r.Cache.setNotLoaded(a.Name, true)
	}
}

// sameConfig reports whether two reads of the configuration in force are
// one configuration: an apply between them ends a probe, whose wake starts
// the next pass.
func sameConfig(a, b *model.Config) bool {
	if a == nil || b == nil {
		return a == b
	}
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(ja, jb)
}

// cutError is one line of what nft said, fit for a notice: the line naming
// the error, control characters out, at most 300 bytes. nft echoes the
// statement it refused on the next line, which for an element list is
// megabytes of addresses.
func cutError(err error) string {
	text := err.Error()
	var ne *nft.Error
	if errors.As(err, &ne) && strings.TrimSpace(ne.Stderr) != "" {
		text = ""
		for line := range strings.Lines(ne.Stderr) {
			line = strings.TrimSpace(line)
			if strings.Contains(line, "Error:") {
				text = line
				break
			}
			if text == "" {
				text = line
			}
		}
	}
	text = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, text)
	const limit = 300
	if len(text) > limit {
		cut := limit
		for cut > 0 && !utf8.RuneStart(text[cut]) {
			cut--
		}
		text = text[:cut]
	}
	return text
}

// SetFragment renders the nftables text that replaces the contents of the
// sets of every fetched alias the entries know, and fills its gate in the
// same transaction. An alias the entries do not know is not named: its
// sets keep what the ruleset loaded, and its gate stays as it was.
func SetFragment(cfg *model.Config, entries map[string][]string) string {
	var b strings.Builder
	b.WriteString(nft.Header + "\n")
	wrote := false
	replace := func(sets []nft.Set) {
		for _, set := range sets {
			fmt.Fprintf(&b, "flush set %s %s\n", nft.Table, set.Name)
			if len(set.Elements) > 0 {
				fmt.Fprintf(&b, "add element %s %s { %s }\n", nft.Table, set.Name, strings.Join(set.Elements, ", "))
			}
			wrote = true
		}
	}
	for _, a := range cfg.Aliases {
		if !IsFeed(a) {
			continue
		}
		list, known := entries[a.Name]
		if !known {
			continue
		}
		gate, gated := nft.AliasGate(a, true)
		if gated {
			// A table an older release rendered has no gate; over an
			// existing one this changes nothing.
			fmt.Fprintf(&b, "add set %s %s { type %s; flags interval; }\n", nft.Table, gate.Name, gate.Type)
			fmt.Fprintf(&b, "flush set %s %s\n", nft.Table, gate.Name)
		}
		if !a.Keyed() {
			list = append(a.Written(), list...)
		}
		replace(nft.AliasSets(a, list))
		if gated {
			fmt.Fprintf(&b, "add element %s %s { %s }\n", nft.Table, gate.Name, strings.Join(gate.Elements, ", "))
		}
	}
	// The bogon list fills sets of its own, not an alias's.
	if bogons, known := entries[BogonAlias]; known {
		replace(nft.BlockSets(cfg, bogons))
	}
	if !wrote {
		return ""
	}
	return b.String()
}

func (r *Refresher) config() *model.Config {
	if r.Source == nil {
		return nil
	}
	return r.Source()
}

func (r *Refresher) log() *slog.Logger {
	if r.Log == nil {
		return slog.Default()
	}
	return r.Log
}

// emptied refuses a country list that lost a country, or a family, since
// the last fetch from the same sources. RIPEstat answers a code it has no
// rows for just as it answers a territory with no addresses, so a gap in
// its data would read as a real answer, and open a deny rule or shut an
// allow rule until the next refresh. Yesterday's list is better.
func emptied(prev cached, parts []Part, entries []string) error {
	held := make(map[string]int, len(prev.Parts))
	have := make([]string, 0, len(prev.Parts))
	for _, p := range prev.Parts {
		held[p.Source] = p.Entries
		have = append(have, p.Source)
	}
	want := make([]string, 0, len(parts))
	for _, p := range parts {
		if p.Entries == 0 && held[p.Source] > 0 {
			return fmt.Errorf("%s came back empty; it held %d at the last fetch", p.Country, held[p.Source])
		}
		want = append(want, p.Source)
	}
	slices.Sort(have)
	slices.Sort(want)
	if !slices.Equal(have, want) {
		// A country taken out may have been the only one with IPv6.
		return nil
	}
	v4, v6 := families(prev.Entries)
	n4, n6 := families(entries)
	switch {
	case v4 && !n4:
		return errors.New("no IPv4 addresses came back; the last fetch had some")
	case v6 && !n6:
		return errors.New("no IPv6 addresses came back; the last fetch had some")
	}
	return nil
}

func families(entries []string) (v4, v6 bool) {
	for _, e := range entries {
		if strings.Contains(e, ":") {
			v6 = true
		} else {
			v4 = true
		}
		if v4 && v6 {
			break
		}
	}
	return v4, v6
}
