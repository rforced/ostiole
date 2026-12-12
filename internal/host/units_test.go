package host

import (
	"context"
	"testing"

	"ostiole/internal/install"
)

// warnedUnits prints a warning before every state, as systemctl does for a
// unit file that changed on disk.
type warnedUnits struct{ *fakeUnits }

func (w warnedUnits) Run(ctx context.Context, args ...string) (string, error) {
	out, err := w.fakeUnits.Run(ctx, args...)
	if args[0] == "is-active" || args[0] == "is-enabled" {
		out = "Warning: The unit file, source configuration file or drop-ins of " + args[len(args)-1] + " changed on disk.\n" + out
	}
	return out, err
}

// The page shows the state, not the warning in front of it.
func TestStatusReadsUnitStatesAfterAWarning(t *testing.T) {
	t.Parallel()
	units := warnedUnits{&fakeUnits{
		active:  map[string]string{install.DaemonUnit: "active"},
		enabled: map[string]string{install.DaemonUnit: "enabled", install.NetworkdUnit: "masked"},
	}}
	d := testDeps(t, units.fakeUnits)
	d.Units = units
	got := map[string]UnitState{}
	for _, u := range Status(context.Background(), d).Units {
		got[u.Name] = u
	}
	for name, want := range map[string]UnitState{
		install.DaemonUnit:   {Active: "active", Enabled: "enabled"},
		install.NetworkdUnit: {Active: "inactive", Enabled: "masked"},
	} {
		if got[name].Active != want.Active || got[name].Enabled != want.Enabled {
			t.Errorf("%s = %+v, want active %q and enabled %q", name, got[name], want.Active, want.Enabled)
		}
	}
}
