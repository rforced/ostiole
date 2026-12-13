package cli

import (
	"slices"
	"testing"
)

// The daemon's package manager and the one a cron run from the shell builds
// must wait for the same Tailscale jobs, and restart tailscaled after the same
// updates: a cron run from the shell reaches the package manager as well.
func TestTheShellsPackageManagerWaitsForTheTailscaleJobs(t *testing.T) {
	t.Parallel()
	g := &globals{configDir: t.TempDir(), packageManager: "dnf"}
	o := g.packageOptions()
	if want := []string{"ostiole-tailscale-install", "ostiole-tailscale-remove", "ostiole-tailscale-repo"}; !slices.Equal(o.Guard, want) {
		t.Errorf("guard = %v, want %v", o.Guard, want)
	}
	if !slices.Equal(o.Guard, packageGuard()) {
		t.Errorf("guard = %v, not the shared list", o.Guard)
	}
	if o.AfterInstall == nil || !o.Root || o.PackageManager != "dnf" || o.StateDir != g.updatesDir() {
		t.Errorf("options = %+v", o)
	}
	// Each call gets a list of its own, which no manager can change under another.
	o.Guard[0] = "other"
	if packageGuard()[0] == "other" {
		t.Error("the shared list was changed through a copy")
	}
}

// The restart a cron run from the shell makes must look at the daemon's apply
// record first, since it has no engine to ask.
func TestTheShellsTailscaleRestartLooksAtTheApplyRecord(t *testing.T) {
	t.Parallel()
	g := &globals{configDir: t.TempDir(), packageManager: "dnf"}
	if r := g.tailscaleRunner(); r.Look == nil || r.Engine != nil {
		t.Errorf("runner = %+v, want a look and no engine", r)
	}
}
