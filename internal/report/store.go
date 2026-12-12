package report

import (
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"
)

const (
	// MaxReports is how many reports the store keeps.
	MaxReports = 8
	// MaxSize is the most JSON bytes one kept report may take.
	MaxSize = 64 << 10
	// perCaller is how many reports besides the daily one a caller keeps.
	perCaller = 2
)

// What Begin can refuse with.
var (
	// ErrNotFound is a report that is not kept, or has aged out.
	ErrNotFound = errors.New("report: not found")
	// ErrBusy is a report whose summary is being made.
	ErrBusy = errors.New("report: summary in progress")
	// ErrDone is a report that already holds a summary that worked.
	ErrDone = errors.New("report: already summarised")
)

// Store keeps the last reports in memory, newest first. A report holds
// addresses and device names from the logs, so it is dropped when it is older
// than the logs' memory and when a log it came from is cleared.
type Store struct {
	mu   sync.Mutex
	reps []*Report
	busy map[string]bool
	// gen counts the Clears, so a report built across one can be refused.
	gen uint64
}

// NewStore is an empty store.
func NewStore() *Store { return &Store{busy: map[string]bool{}} }

// Gen is the number of Clears so far. A caller that builds a report reads it
// before it reads its sources and hands it to Add.
func (s *Store) Gen() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gen
}

// Add keeps a report and returns whether it was kept. gen is what Gen
// returned before the report was built: when a Clear has come since, the
// report may hold what the Clear was meant to take, so it is refused. One
// that stays over MaxSize with its details gone is refused too. The newest
// scheduled daily report is never evicted by another kind; each caller keeps
// at most two others, so a third replaces that caller's oldest. keep is the
// logs' memory; zero keeps forever.
func (s *Store) Add(r Report, gen uint64, now time.Time, keep time.Duration) bool {
	r = shrink(r)
	if size(r) > MaxSize {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if gen != s.gen {
		return false
	}
	s.prune(now, keep)
	s.reps = slices.DeleteFunc(s.reps, func(x *Report) bool { return x.ID == r.ID })
	s.reps = append([]*Report{&r}, s.reps...)
	protected := s.newestDaily()
	if r.By != "" {
		n := 0
		s.reps = slices.DeleteFunc(s.reps, func(x *Report) bool {
			if x == protected || x.By != r.By {
				return false
			}
			n++
			return n > perCaller
		})
	}
	for len(s.reps) > MaxReports {
		i := len(s.reps) - 1
		for i >= 0 && s.reps[i] == protected {
			i--
		}
		if i < 0 {
			break
		}
		s.reps = slices.Delete(s.reps, i, i+1)
	}
	for id := range s.busy {
		if !s.has(id) {
			delete(s.busy, id)
		}
	}
	return true
}

func (s *Store) newestDaily() *Report {
	for _, x := range s.reps {
		if x.Trigger == Daily {
			return x
		}
	}
	return nil
}

func (s *Store) has(id string) bool {
	return slices.ContainsFunc(s.reps, func(x *Report) bool { return x.ID == id })
}

func (s *Store) prune(now time.Time, keep time.Duration) {
	if keep <= 0 {
		return
	}
	s.reps = slices.DeleteFunc(s.reps, func(x *Report) bool { return now.Sub(x.At) > keep })
}

// List is the kept reports, newest first.
func (s *Store) List(now time.Time, keep time.Duration) []Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prune(now, keep)
	out := make([]Report, len(s.reps))
	for i, x := range s.reps {
		out[i] = *x
	}
	return out
}

// Get is one kept report.
func (s *Store) Get(id string, now time.Time, keep time.Duration) (Report, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prune(now, keep)
	for _, x := range s.reps {
		if x.ID == id {
			return *x, true
		}
	}
	return Report{}, false
}

// Clear empties the store, ends every claim on a summary and refuses every
// report that was built before it.
func (s *Store) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reps = nil
	clear(s.busy)
	s.gen++
}

// Begin claims the right to make a report's summary and returns the report. It
// refuses a report that is not kept (ErrNotFound), one whose summary is in
// progress (ErrBusy) and one that already has a summary that worked
// (ErrDone). A failed summary can be tried again.
func (s *Store) Begin(id string, now time.Time, keep time.Duration) (Report, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prune(now, keep)
	for _, x := range s.reps {
		if x.ID != id {
			continue
		}
		switch {
		case s.busy[id]:
			return Report{}, ErrBusy
		case x.Summary != nil && x.Summary.State == SummaryOK:
			return *x, ErrDone
		}
		s.busy[id] = true
		return *x, nil
	}
	return Report{}, ErrNotFound
}

// Finish stores the summary and the attention list of r, a report Begin
// returned and Merge changed, and ends the claim. It reports whether the
// report was still kept.
func (s *Store) Finish(r Report) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.busy, r.ID)
	for _, x := range s.reps {
		if x.ID == r.ID {
			x.Summary, x.Attention = r.Summary, r.Attention
			return true
		}
	}
	return false
}

// Abort ends a claim without a summary.
func (s *Store) Abort(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.busy, id)
}

func size(r Report) int {
	b, err := json.Marshal(r)
	if err != nil {
		return MaxSize + 1
	}
	return len(b)
}

// shrink cuts the details of a report that is over the size, then drops them.
func shrink(r Report) Report {
	if size(r) <= MaxSize {
		return r
	}
	for _, limit := range []int{200, 0} {
		secs := make([]Section, len(r.Sections))
		for i, sec := range r.Sections {
			sec.Items = slices.Clone(sec.Items)
			for j := range sec.Items {
				sec.Items[j].Detail = clipBytes(sec.Items[j].Detail, limit)
			}
			secs[i] = sec
		}
		r.Sections = secs
		if size(r) <= MaxSize {
			break
		}
	}
	return r
}
