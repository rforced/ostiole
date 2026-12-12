package install

import (
	"context"
	"errors"
	"testing"
)

// The state is the last line of what systemctl printed, and what the
// handover asks of it: networkd has the network and none of the managers it
// replaced is running, starting or reloading.
func TestHandoverHoldsReadsStatesPastWarnings(t *testing.T) {
	t.Parallel()
	managers := []string{"NetworkManager"}
	const nm = "NetworkManager.service"
	for _, c := range []struct {
		name   string
		states unitStates
		want   bool
	}{
		{"held", unitStates{NetworkdUnit: "active"}, true},
		{"networkd reloading", unitStates{NetworkdUnit: "reloading"}, true},
		{"networkd starting", unitStates{NetworkdUnit: "activating"}, false},
		{"networkd stopped", unitStates{}, false},
		{"the manager running", unitStates{NetworkdUnit: "active", nm: "active"}, false},
		{"the manager starting", unitStates{NetworkdUnit: "active", nm: "activating"}, false},
		{"the manager reloading", unitStates{NetworkdUnit: "active", nm: "reloading"}, false},
		{"the manager failed", unitStates{NetworkdUnit: "active", nm: "failed"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if got := HandoverHolds(t.Context(), c.states, managers); got != c.want {
				t.Errorf("HandoverHolds = %v, want %v", got, c.want)
			}
			// The same answers with a warning in front of each.
			if got := HandoverHolds(t.Context(), warned(c.states), managers); got != c.want {
				t.Errorf("HandoverHolds behind a warning = %v, want %v", got, c.want)
			}
		})
	}
}

// timerRunner answers is-active with a fixed text and records the rest.
type timerRunner struct {
	out   string
	err   error
	calls [][]string
}

func (r *timerRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, append([]string{name}, args...))
	if args[0] == "is-active" {
		return []byte(r.out), r.err
	}
	return nil, nil
}

// Disarming the timer reads its state the same way, so a warning ahead of
// "active" does not make a confirm say there was nothing to confirm.
func TestCancelNetworkRevertReadsTheStateAfterAWarning(t *testing.T) {
	t.Parallel()
	armed := &timerRunner{out: "Warning: the unit file changed on disk\nactive\n"}
	if !CancelNetworkRevert(t.Context(), armed) {
		t.Error("an armed timer behind a warning was not seen")
	}
	if last := armed.calls[len(armed.calls)-1]; last[1] != "stop" {
		t.Errorf("last call = %v, want the stop", last)
	}
	idle := &timerRunner{out: "Warning: the unit file changed on disk\ninactive\n", err: errors.New("exit status 3")}
	if CancelNetworkRevert(t.Context(), idle) {
		t.Error("an idle timer behind a warning was taken for armed")
	}
}
