package report

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func rep(id, trigger, by string, age time.Duration) Report {
	r := Build(Input{Trigger: trigger}, at(9, 0).Add(-24*time.Hour-age), at(9, 0).Add(-age))
	r.ID, r.By = id, by
	return r
}

func ids(rs []Report) string {
	var out []string
	for _, r := range rs {
		out = append(out, r.ID)
	}
	return strings.Join(out, " ")
}

func TestStoreKeepsEightNewestFirst(t *testing.T) {
	s := NewStore()
	now := at(9, 0)
	for i := range 11 {
		s.Add(rep(string(rune('a'+i)), Daily, "", time.Duration(11-i)*time.Hour), s.Gen(), now, 0)
	}
	if got := ids(s.List(now, 0)); got != "k j i h g f e d" {
		t.Errorf("list = %s", got)
	}
	if r, ok := s.Get("g", now, 0); !ok || r.ID != "g" {
		t.Errorf("get = %v, %v", r.ID, ok)
	}
	if _, ok := s.Get("a", now, 0); ok {
		t.Error("an evicted report is still there")
	}
}

func TestStoreProtectsTheNewestDaily(t *testing.T) {
	s := NewStore()
	now := at(9, 0)
	s.Add(rep("daily", Daily, "", 10*time.Hour), s.Gen(), now, 0)
	for i, who := range []string{"u1", "u2", "u3", "u4", "u5", "u6", "u7", "u8", "u9", "u10"} {
		s.Add(rep(who+"-r", Manual, who, time.Duration(9-i)*time.Hour/2), s.Gen(), now, 0)
	}
	got := s.List(now, 0)
	if len(got) != MaxReports || got[len(got)-1].ID != "daily" {
		t.Errorf("list = %s", ids(got))
	}
	// A newer daily report makes the older one an ordinary report again.
	s.Add(rep("daily2", Daily, "", time.Hour), s.Gen(), now, 0)
	for range 8 {
		s.Add(rep(NewID(), RunNow, "admin", 0), s.Gen(), now, 0)
	}
	if _, ok := s.Get("daily", now, 0); ok {
		t.Error("the older daily report was never evicted")
	}
	if _, ok := s.Get("daily2", now, 0); !ok {
		t.Error("the newest daily report was evicted")
	}
}

func TestStoreKeepsTwoPerCaller(t *testing.T) {
	s := NewStore()
	now := at(9, 0)
	s.Add(rep("d", Daily, "", 5*time.Hour), s.Gen(), now, 0)
	s.Add(rep("a1", Manual, "alice", 4*time.Hour), s.Gen(), now, 0)
	s.Add(rep("b1", Manual, "bob", 3*time.Hour), s.Gen(), now, 0)
	s.Add(rep("a2", RunNow, "alice", 2*time.Hour), s.Gen(), now, 0)
	s.Add(rep("a3", Manual, "alice", time.Hour), s.Gen(), now, 0)
	if got := ids(s.List(now, 0)); got != "a3 a2 b1 d" {
		t.Errorf("list = %s", got)
	}
}

func TestStoreDropsAgedReportsAndClears(t *testing.T) {
	s := NewStore()
	now := at(9, 0)
	s.Add(rep("old", Daily, "", 3*24*time.Hour), s.Gen(), now, 0)
	s.Add(rep("new", Daily, "", time.Hour), s.Gen(), now, 0)
	if got := ids(s.List(now, 2*24*time.Hour)); got != "new" {
		t.Errorf("list = %s", got)
	}
	if _, ok := s.Get("old", now, 2*24*time.Hour); ok {
		t.Error("an aged report was returned")
	}
	s.Add(rep("x", Daily, "", 0), s.Gen(), now, 0)
	s.Clear()
	if len(s.List(now, 0)) != 0 {
		t.Error("Clear left reports")
	}
}

func TestStoreHandsOutCopies(t *testing.T) {
	s := NewStore()
	now := at(9, 0)
	s.Add(rep("a", Daily, "", 0), s.Gen(), now, 0)
	got, _ := s.Get("a", now, 0)
	got.Summary = Failed("x", "", now)
	got.Attention = []string{"changed"}
	again, _ := s.Get("a", now, 0)
	if again.Summary != nil || len(again.Attention) != 0 {
		t.Error("a change to a copy reached the store")
	}
}

func TestStoreOnlyOneClaimWins(t *testing.T) {
	s := NewStore()
	now := at(9, 0)
	s.Add(rep("r", Manual, "u", 0), s.Gen(), now, 0)
	var won, busy atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.Begin("r", now, 0)
			switch {
			case err == nil:
				won.Add(1)
			case errors.Is(err, ErrBusy):
				busy.Add(1)
			}
		}()
	}
	wg.Wait()
	if won.Load() != 1 || busy.Load() != 31 {
		t.Errorf("won %d, busy %d", won.Load(), busy.Load())
	}
}

func TestStoreShrinksDetailsOverTheSize(t *testing.T) {
	in := Input{}
	for i := range 90 {
		in.Warnings = append(in.Warnings, Warning{Kind: "other", Level: "info", Title: "t", Detail: strings.Repeat("é", 600)})
		_ = i
	}
	in.Certs.List = nil
	r := Build(in, ago(24*time.Hour), at(9, 0))
	big := 0
	for _, s := range r.Sections {
		for _, it := range s.Items {
			big += len(it.Detail)
		}
	}
	if big < 5_000 {
		t.Fatalf("the fixture's details are only %d bytes", big)
	}
	for range 4 {
		r.Sections = append(r.Sections, r.Sections...)
	}
	if size(r) <= MaxSize {
		t.Fatalf("size = %d", size(r))
	}
	s := NewStore()
	if !s.Add(r, s.Gen(), at(9, 0), 0) {
		t.Fatal("a report that shrinks was refused")
	}
	got, _ := s.Get(r.ID, at(9, 0), 0)
	if size(got) > MaxSize {
		t.Errorf("kept %d bytes", size(got))
	}
	r.Title = strings.Repeat("x", MaxSize)
	if s.Add(r, s.Gen(), at(9, 0), 0) {
		t.Error("a report over the size with no detail left was kept")
	}
}

func TestStoreSummaryClaim(t *testing.T) {
	s := NewStore()
	now := at(9, 0)
	if _, err := s.Begin("nope", now, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("err = %v", err)
	}
	r := buildFull()
	r.ID = "r1"
	s.Add(r, s.Gen(), now, 0)
	got, err := s.Begin("r1", now, 0)
	if err != nil || got.ID != "r1" {
		t.Fatal(err)
	}
	if _, err := s.Begin("r1", now, 0); !errors.Is(err, ErrBusy) {
		t.Errorf("a second claim: %v", err)
	}
	s.Abort("r1")
	got, err = s.Begin("r1", now, 0)
	if err != nil {
		t.Fatal(err)
	}
	got.Summary = Failed("timeout", "m", now)
	if !s.Finish(got) {
		t.Error("Finish lost the report")
	}
	// A failed summary can be tried again.
	got, err = s.Begin("r1", now, 0)
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	got.Summary, got.Attention = &Summary{State: SummaryOK, Headline: "A headline", At: now}, []string{"uplinks.1"}
	s.Finish(got)
	stored, _ := s.Get("r1", now, 0)
	if stored.Summary == nil || stored.Summary.State != SummaryOK || strings.Join(stored.Attention, " ") != "uplinks.1" {
		t.Fatalf("stored = %+v %v", stored.Summary, stored.Attention)
	}
	if again, err := s.Begin("r1", now, 0); !errors.Is(err, ErrDone) || again.Summary == nil {
		t.Errorf("a summarised report: %v", err)
	}
	// A report evicted or cleared while a summary was in flight.
	s.Add(rep("r2", Manual, "u", 0), s.Gen(), now, 0)
	g2, _ := s.Begin("r2", now, 0)
	s.Clear()
	if s.Finish(g2) {
		t.Error("Finish stored a summary for a cleared report")
	}
	if _, err := s.Begin("r2", now, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("err = %v", err)
	}
}

func TestStoreRefusesAReportBuiltBeforeAClear(t *testing.T) {
	s := NewStore()
	now := at(9, 0)
	gen := s.Gen()
	built := rep("built", Daily, "", 0)
	s.Clear()
	if s.Gen() == gen {
		t.Fatal("Clear did not move the generation")
	}
	if s.Add(built, gen, now, 0) {
		t.Error("a report built before a Clear was kept")
	}
	if len(s.List(now, 0)) != 0 {
		t.Error("the store holds what the Clear took")
	}
	// Built after the Clear, it is kept.
	if !s.Add(rep("later", Daily, "", 0), s.Gen(), now, 0) {
		t.Error("a report built after the Clear was refused")
	}
	// A Clear that lands after the Add takes it, as before.
	s.Clear()
	if len(s.List(now, 0)) != 0 {
		t.Error("Clear left a report")
	}
	// Each Clear moves it on, and a read changes nothing.
	g := s.Gen()
	s.Gen()
	s.Clear()
	s.Clear()
	if s.Gen() != g+2 {
		t.Errorf("generation = %d, want %d", s.Gen(), g+2)
	}
	// An oversize refusal and a stale generation both say no, and neither stores anything.
	r := rep("big", Daily, "", 0)
	r.Title = strings.Repeat("x", MaxSize)
	if s.Add(r, s.Gen(), now, 0) || len(s.List(now, 0)) != 0 {
		t.Error("an oversize report was kept")
	}
}

func TestStoreClearsAndAddsConcurrently(t *testing.T) {
	s := NewStore()
	now := at(9, 0)
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				gen := s.Gen()
				if i%4 == 0 {
					s.Clear()
				}
				s.Add(rep(NewID(), Manual, "u"+string(rune('a'+i)), 0), gen, now, 0)
				s.List(now, 0)
			}
		}()
	}
	wg.Wait()
	if n := len(s.List(now, 0)); n > MaxReports {
		t.Errorf("%d reports", n)
	}
}
