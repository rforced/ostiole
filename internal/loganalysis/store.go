package loganalysis

import (
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"
)

const (
	// MaxAnalyses is how many runs the in-memory store keeps.
	MaxAnalyses = 8
	// MaxPlainSize caps one kept plain analysis before AI attachment, leaving
	// ~24 KiB headroom inside 128 KiB total for the bounded AIResult.
	MaxPlainSize = 104 << 10
	// perCaller is how many runs one caller keeps before replacing their oldest.
	perCaller = 2
)

// Errors returned by Store.Begin.
var (
	// ErrNotFound means the run is gone or has aged out.
	ErrNotFound = errors.New("loganalysis: not found")
	// ErrBusy means an AI call is already running for this analysis.
	ErrBusy = errors.New("loganalysis: AI analysis in progress")
	// ErrDone means this analysis already has a succeeded AI result.
	ErrDone = errors.New("loganalysis: already analysed")
)

// Store keeps recent log analyses in memory, newest first. Because analyses
// carry client addresses, paths, and device names from the logs, they age out
// with the logs' memory window and are emptied on restart or log Clear.
type Store struct {
	mu   sync.Mutex
	runs []*Analysis
	busy map[string]bool
	gen  uint64
}

// NewStore creates an empty in-memory Store.
func NewStore() *Store { return &Store{busy: map[string]bool{}} }

// Gen returns the Clear counter. A caller reads Gen before scanning sources
// and passes it to Add so a Clear during the scan refuses the stale result.
func (s *Store) Gen() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gen
}

// Add stores a if no Clear has occurred since gen and a fits within MaxPlainSize,
// returning the stored (possibly shrunk) copy.
func (s *Store) Add(a Analysis, gen uint64, now time.Time, keep time.Duration) (Analysis, bool) {
	a = shrink(a)
	if marshalSize(a) > MaxPlainSize {
		return Analysis{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if gen != s.gen {
		return Analysis{}, false
	}
	s.prune(now, keep)
	s.runs = slices.DeleteFunc(s.runs, func(x *Analysis) bool { return x.ID == a.ID })
	s.runs = append([]*Analysis{&a}, s.runs...)
	if a.By != "" {
		n := 0
		s.runs = slices.DeleteFunc(s.runs, func(x *Analysis) bool {
			if x.By != a.By {
				return false
			}
			n++
			return n > perCaller
		})
	}
	if len(s.runs) > MaxAnalyses {
		s.runs = s.runs[:MaxAnalyses]
	}
	for id := range s.busy {
		if !s.has(id) {
			delete(s.busy, id)
		}
	}
	return a, true
}

func (s *Store) has(id string) bool {
	return slices.ContainsFunc(s.runs, func(x *Analysis) bool { return x.ID == id })
}

func (s *Store) prune(now time.Time, keep time.Duration) {
	if keep <= 0 {
		return
	}
	s.runs = slices.DeleteFunc(s.runs, func(x *Analysis) bool { return now.Sub(x.At) > keep })
}

// List returns summary rows for kept analyses, newest first.
func (s *Store) List(now time.Time, keep time.Duration) []AnalysisEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prune(now, keep)
	out := make([]AnalysisEntry, len(s.runs))
	for i, x := range s.runs {
		out[i] = x.SummaryEntry()
	}
	return out
}

// Get returns one kept analysis by ID.
func (s *Store) Get(id string, now time.Time, keep time.Duration) (Analysis, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prune(now, keep)
	for _, x := range s.runs {
		if x.ID == id {
			return *x, true
		}
	}
	return Analysis{}, false
}

// Clear drops all kept runs, releases in-flight AI claims, and bumps gen so
// any build that started before Clear is refused by Add.
func (s *Store) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.runs = nil
	clear(s.busy)
	s.gen++
}

// Begin claims exclusive right to run AI analysis for id. A failed AI result
// may be retried; a succeeded one returns (*x, ErrDone).
func (s *Store) Begin(id string, now time.Time, keep time.Duration) (Analysis, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prune(now, keep)
	for _, x := range s.runs {
		if x.ID != id {
			continue
		}
		switch {
		case s.busy[id]:
			return Analysis{}, ErrBusy
		case x.AI != nil && x.AI.State == AIStateOK:
			return *x, ErrDone
		}
		s.busy[id] = true
		return *x, nil
	}
	return Analysis{}, ErrNotFound
}

// Finish stores an immutable AIResult pointer onto id and releases the claim.
func (s *Store) Finish(id string, ai *AIResult) (Analysis, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.busy, id)
	for _, x := range s.runs {
		if x.ID == id {
			x.AI = ai
			return *x, true
		}
	}
	return Analysis{}, false
}

// Abort releases an in-flight AI claim without changing the stored run.
func (s *Store) Abort(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.busy, id)
}

func marshalSize(a Analysis) int {
	raw, err := json.Marshal(a)
	if err != nil {
		return MaxPlainSize + 1
	}
	return len(raw)
}

// shrink copies and trims samples (then lower-ranked top rows) if a plain
// analysis exceeds MaxPlainSize.
func shrink(a Analysis) Analysis {
	if marshalSize(a) <= MaxPlainSize {
		return a
	}
	for _, sampleCap := range []int{10, 5, 0} {
		a = clipSamples(a, sampleCap)
		if marshalSize(a) <= MaxPlainSize {
			return a
		}
	}
	return clipTopLists(a, 8)
}

func clipSamples(a Analysis, n int) Analysis {
	if a.Firewall != nil {
		cp := *a.Firewall
		if len(cp.Samples) > n {
			cp.Samples = slices.Clone(cp.Samples[:n])
		}
		a.Firewall = &cp
	}
	if a.WAF != nil {
		cp := *a.WAF
		if len(cp.Samples) > n {
			cp.Samples = slices.Clone(cp.Samples[:n])
		}
		a.WAF = &cp
	}
	if a.Requests != nil {
		cp := *a.Requests
		if len(cp.Samples) > n {
			cp.Samples = slices.Clone(cp.Samples[:n])
		}
		a.Requests = &cp
	}
	return a
}

func clipTopLists(a Analysis, n int) Analysis {
	if a.Firewall != nil {
		cp := *a.Firewall
		cp.TopBlockedSources = cutSlice(cp.TopBlockedSources, n)
		cp.TopTargetedPorts = cutSlice(cp.TopTargetedPorts, n)
		cp.TopRules = cutSlice(cp.TopRules, n)
		cp.InternalBlocked = cutSlice(cp.InternalBlocked, n)
		a.Firewall = &cp
	}
	if a.WAF != nil {
		cp := *a.WAF
		cp.BySite = cutSlice(cp.BySite, n)
		cp.TopClients = cutSlice(cp.TopClients, n)
		cp.TopRules = cutSlice(cp.TopRules, n)
		cp.TopPaths = cutSlice(cp.TopPaths, n)
		a.WAF = &cp
	}
	if a.Requests != nil {
		cp := *a.Requests
		cp.Sites = cutSlice(cp.Sites, n)
		cp.TopClients = cutSlice(cp.TopClients, n)
		cp.TopErrorPaths = cutSlice(cp.TopErrorPaths, n)
		cp.SlowPaths = cutSlice(cp.SlowPaths, n)
		cp.TopAgents = cutSlice(cp.TopAgents, n)
		cp.UnmatchedHosts = cutSlice(cp.UnmatchedHosts, n)
		a.Requests = &cp
	}
	if a.Correlations != nil {
		cp := *a.Correlations
		cp.SharedActors = cutSlice(cp.SharedActors, n)
		a.Correlations = &cp
	}
	return a
}

func cutSlice[T any](s []T, n int) []T {
	if len(s) <= n {
		return s
	}
	return slices.Clone(s[:n])
}
