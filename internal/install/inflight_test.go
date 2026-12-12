package install

import (
	"context"
	"errors"
	"testing"
)

// unitStates answers `systemctl is-active <unit>` from a table, as a
// router's systemctl does: the state, and a non-zero exit for anything not
// active.
type unitStates map[string]string

func (s unitStates) Run(_ context.Context, args ...string) (string, error) {
	if len(args) != 2 || args[0] != "is-active" {
		return "", nil
	}
	state := s[args[1]]
	if state == "" {
		state = "inactive"
	}
	if state != "active" {
		return state, errors.New("exit status 3")
	}
	return state, nil
}

// The handover's packages stay while its revert can still run: the timer
// armed, or any of the three units that switch or revert, until it has
// stopped.
func TestRevertInFlight(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		states unitStates
		want   bool
	}{
		{"nothing running", unitStates{}, false},
		{"units that ended", unitStates{
			RevertTimerUnit + ".timer": "inactive", RevertTimerUnit + ".service": "failed",
			RevertNowUnit + ".service": "inactive", TakeoverUnit + ".service": "inactive",
		}, false},
		{"the timer armed", unitStates{RevertTimerUnit + ".timer": "active"}, true},
		{"the timer's revert running", unitStates{RevertTimerUnit + ".service": "active"}, true},
		{"the timer's revert starting", unitStates{RevertTimerUnit + ".service": "activating"}, true},
		{"the timer's revert stopping", unitStates{RevertTimerUnit + ".service": "deactivating"}, true},
		{"a manual revert running", unitStates{RevertNowUnit + ".service": "active"}, true},
		{"a manual revert starting", unitStates{RevertNowUnit + ".service": "activating"}, true},
		{"a manual revert stopping", unitStates{RevertNowUnit + ".service": "deactivating"}, true},
		{"the switch running", unitStates{TakeoverUnit + ".service": "active"}, true},
		{"the switch starting", unitStates{TakeoverUnit + ".service": "activating"}, true},
		{"the switch stopping", unitStates{TakeoverUnit + ".service": "deactivating"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if got := RevertInFlight(t.Context(), c.states); got != c.want {
				t.Errorf("RevertInFlight = %v, want %v", got, c.want)
			}
		})
	}
}

// A warning about a unit file on disk comes before the state in systemctl's
// answer.
func TestRevertInFlightReadsTheStateAfterAWarning(t *testing.T) {
	t.Parallel()
	if !RevertInFlight(t.Context(), warned{RevertTimerUnit + ".timer": "active"}) {
		t.Error("an armed timer behind a warning was not seen")
	}
	if RevertInFlight(t.Context(), warned{RevertTimerUnit + ".timer": "inactive"}) {
		t.Error("an idle timer behind a warning was taken for armed")
	}
}

// warned is unitStates with a warning line in front of every answer.
type warned unitStates

func (w warned) Run(ctx context.Context, args ...string) (string, error) {
	out, err := unitStates(w).Run(ctx, args...)
	return "Warning: The unit file, source configuration file or drop-ins of " + args[1] + " changed on disk.\n" + out, err
}
