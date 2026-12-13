package cli

import (
	"testing"

	"ostiole/internal/engine"
)

func TestTheDaemonPrunesOnlyWithNoApplyAround(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		g    engine.Glance
		want bool
	}{
		{engine.Glance{Idle: engine.IdleRan}, true},
		{engine.Glance{Busy: true}, false},
		{engine.Glance{Idle: engine.IdlePending}, false},
		{engine.Glance{Idle: engine.IdleUnfinished}, false},
	} {
		if got := canPrune(c.g); got != c.want {
			t.Errorf("%+v: %v, want %v", c.g, got, c.want)
		}
	}
}
