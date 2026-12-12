package cron

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"ostiole/internal/model"
)

func TestTheReportHookIsRequired(t *testing.T) {
	t.Parallel()
	_, err := (&Actions{}).Run(context.Background(), model.Cron{Kind: model.CronStatusReport})
	if err == nil || !strings.Contains(err.Error(), "builds reports") {
		t.Errorf("error = %v, want the router saying nothing on it builds reports", err)
	}
}

func TestTheReportActionReturnsTheHooksLine(t *testing.T) {
	t.Parallel()
	hookErr := errors.New("the queue is full")
	for _, tc := range []struct {
		line string
		err  error
	}{
		{"queued, AI summary", nil},
		{"queued, plain (timeout)", nil},
		{"", hookErr},
	} {
		a := &Actions{Report: func(context.Context) (string, error) { return tc.line, tc.err }}
		got, err := a.Run(context.Background(), model.Cron{Kind: model.CronStatusReport})
		if got != tc.line || !errors.Is(err, tc.err) {
			t.Errorf("Run = %q, %v; want %q, %v", got, err, tc.line, tc.err)
		}
	}
}

type reportProbe struct {
	mu        sync.Mutex
	scheduled []bool
	skip      bool
}

func (p *reportProbe) hook(ctx context.Context) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	by := BySchedule(ctx)
	p.scheduled = append(p.scheduled, by)
	if by && p.skip {
		return "", ErrSkipped
	}
	return "", errors.New("mail refused")
}

func (p *reportProbe) calls() []bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]bool(nil), p.scheduled...)
}

// The hook tells a scheduled run from a Run now, and a scheduled run that
// returns ErrSkipped leaves what the last run said standing.
func TestAReportSkippedBySchedulingKeepsTheLastResult(t *testing.T) {
	t.Parallel()
	cfg := config()
	cfg.Notifications = model.Notifications{
		Enabled: true,
		Email:   model.NotifyEmail{Enabled: true},
		Report:  model.NotifyReport{Enabled: true},
	}
	probe := &reportProbe{}
	r := NewRunner(func() *model.Config { return cfg }, &Actions{Report: probe.hook},
		slog.New(slog.DiscardHandler), "")

	if err := r.RunNow(context.Background(), model.CronIDStatusReport, nil); err == nil {
		t.Fatal("a refused run reported success")
	}
	before := statusOf(r, model.CronIDStatusReport)
	if before.LastError != "mail refused" || before.LastRun == nil {
		t.Fatalf("status after Run now = %+v", before)
	}

	probe.mu.Lock()
	probe.skip = true
	probe.mu.Unlock()
	r.Tick(context.Background(), at(t, "2026-09-16 07:00"))
	waitFor(t, func() bool { return len(probe.calls()) == 2 && !statusOf(r, model.CronIDStatusReport).Running })

	if got := probe.calls(); got[0] || !got[1] {
		t.Errorf("BySchedule per call = %v, want Run now false then the tick true", got)
	}
	after := statusOf(r, model.CronIDStatusReport)
	if after.LastError != before.LastError || after.LastRun == nil || !after.LastRun.Equal(*before.LastRun) {
		t.Errorf("after a skipped run the status is %+v, want %+v left standing", after, before)
	}
}

// A report with no target on is not scheduled, whatever its own switch says.
func TestTheReportCronWaitsForATarget(t *testing.T) {
	t.Parallel()
	cfg := config()
	cfg.Notifications = model.Notifications{Enabled: true, Report: model.NotifyReport{Enabled: true}}
	probe := &reportProbe{}
	r := NewRunner(func() *model.Config { return cfg }, &Actions{Report: probe.hook},
		slog.New(slog.DiscardHandler), "")
	r.Tick(context.Background(), at(t, "2026-09-16 07:00"))
	if got := probe.calls(); len(got) != 0 {
		t.Errorf("a report with nowhere to go ran %d times", len(got))
	}
	st := statusOf(r, model.CronIDStatusReport)
	if st.Enabled || st.Schedule != "0 7 * * *" {
		t.Errorf("status = %+v, want it listed, disabled, at 07:00", st)
	}
}
