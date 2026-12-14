package install

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The state is the last line of what systemctl printed, and what the
// handover asks of it: networkd has the network and none of the managers it
// replaced is in any state but inactive or failed, as systemctl read it.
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
		{"the manager stopping", unitStates{NetworkdUnit: "active", nm: "deactivating"}, false},
		{"the manager refreshing", unitStates{NetworkdUnit: "active", nm: "refreshing"}, false},
		{"the manager in maintenance", unitStates{NetworkdUnit: "active", nm: "maintenance"}, false},
		{"the manager in a state not heard of", unitStates{NetworkdUnit: "active", nm: "paused"}, false},
		{"the manager unknown to systemctl", unitStates{NetworkdUnit: "active", nm: "unknown"}, false},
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

// silentManager is a systemctl that says nothing about one unit: it timed
// out, or was killed.
type silentManager struct {
	unitStates
	silent string
}

func (s silentManager) Run(ctx context.Context, args ...string) (string, error) {
	if args[len(args)-1] == s.silent {
		return "", errors.New("signal: killed")
	}
	return s.unitStates.Run(ctx, args...)
}

// A manager that systemctl did not answer for is not known to be stopped, so
// its packages stay.
func TestHandoverHoldsTakesNoAnswerAboutAManagerAsRunning(t *testing.T) {
	t.Parallel()
	const nm = "NetworkManager.service"
	states := unitStates{NetworkdUnit: "active"}
	if !HandoverHolds(t.Context(), silentManager{states, "other.service"}, []string{"NetworkManager"}) {
		t.Error("a manager that answered inactive was taken for running")
	}
	if HandoverHolds(t.Context(), silentManager{states, nm}, []string{"NetworkManager"}) {
		t.Error("a manager that gave no answer was taken for stopped")
	}
}

// The managers a handover that does not hold went back to are the ones not
// known to be stopped.
func TestRunningManagersAreTheOnesNotKnownToBeStopped(t *testing.T) {
	t.Parallel()
	states := unitStates{
		"NetworkManager.service": "active",
		"dhcpcd.service":         "failed",
		"connman.service":        "refreshing",
	}
	got := RunningManagers(t.Context(), states, []string{"NetworkManager", "dhcpcd", "connman", "networking"})
	if want := []string{"NetworkManager", "connman"}; !slices.Equal(got, want) {
		t.Errorf("RunningManagers = %v, want %v", got, want)
	}
	if got := RunningManagers(t.Context(), silentManager{unitStates{}, "networking.service"}, []string{"networking"}); !slices.Equal(got, []string{"networking"}) {
		t.Errorf("a manager with no answer = %v, want it counted as running", got)
	}
	if got := RunningManagers(t.Context(), states, nil); len(got) != 0 {
		t.Errorf("no managers = %v", got)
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
	armedLate := &timerRunner{out: "activating\n", err: errors.New("exit status 3")}
	if !CancelNetworkRevert(t.Context(), armedLate) {
		t.Error("a timer that is still activating was not counted as armed, as RevertInFlight counts it")
	}
	if last := armedLate.calls[len(armedLate.calls)-1]; last[1] != "stop" {
		t.Errorf("last call = %v, want the stop", last)
	}
}

// warnedSystemctl prints a warning before the states, in a call for many
// units and in a call for one.
type warnedSystemctl map[string]string

func (w warnedSystemctl) Run(_ context.Context, args ...string) (string, error) {
	if args[0] != "is-active" {
		return "", nil
	}
	lines := []string{"Warning: The unit file, source configuration file or drop-ins of " + args[1] + " changed on disk."}
	for _, u := range args[1:] {
		lines = append(lines, cmp.Or(w[u], "inactive"))
	}
	return strings.Join(lines, "\n") + "\n", errors.New("exit status 3")
}

// The per-unit fallback is for the very answer that has extra lines in it,
// so it reads a state the way the rest do.
func TestReadUnitsReadsEachStateAfterAWarning(t *testing.T) {
	t.Parallel()
	u := ReadUnits(t.Context(), warnedSystemctl{"a.service": "active", "b.service": "failed"}, "a.service", "b.service")
	for unit, want := range map[string]string{"a.service": "active", "b.service": "failed", "c.service": ""} {
		if got := u.Active(unit); got != want {
			t.Errorf("%s = %q, want %q", unit, got, want)
		}
	}
}

func TestUnitStatesReadPastAWarning(t *testing.T) {
	t.Parallel()
	const warning = "Warning: the unit file changed on disk\n"
	if got := EnabledState(t.Context(), textSystemctl(warning+"masked\n"), "a.service"); got != "masked" {
		t.Errorf("EnabledState = %q, want masked", got)
	}
	if got := ActiveState(t.Context(), textSystemctl(warning+"active\n"), "a.service"); got != "active" {
		t.Errorf("ActiveState = %q, want active", got)
	}
	if got := ActiveState(t.Context(), textSystemctl(""), "a.service"); got != "" {
		t.Errorf("ActiveState with no answer = %q, want none", got)
	}
}

// textSystemctl answers every question with the same text.
type textSystemctl string

func (s textSystemctl) Run(context.Context, ...string) (string, error) { return string(s), nil }

// scriptedRunner answers is-active from a list, the last answer for good.
type scriptedRunner struct{ answers []string }

func (r *scriptedRunner) Run(_ context.Context, _ string, _ ...string) ([]byte, error) {
	a := r.answers[0]
	if len(r.answers) > 1 {
		r.answers = r.answers[1:]
	}
	return []byte(a), errors.New("exit status 3")
}

// A unit that is already running is waited for, and a warning ahead of its
// state does not read as a unit that is not there.
func TestAwaitUnitReadsTheStateAfterAWarning(t *testing.T) {
	t.Parallel()
	const warning = "Warning: The unit file changed on disk.\n"
	waited, err := awaitUnit(t.Context(), &scriptedRunner{[]string{warning + "active\n", warning + "inactive\n"}}, "finish")
	if err != nil || !waited {
		t.Errorf("a running unit: waited %v, err %v, want it to have waited", waited, err)
	}
	waited, err = awaitUnit(t.Context(), &scriptedRunner{[]string{warning + "activating\n", warning + "failed\n"}}, "finish")
	if err == nil || !waited {
		t.Errorf("a unit that failed while waited for: waited %v, err %v, want the failure", waited, err)
	}
}
