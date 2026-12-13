package network

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"ostiole/internal/model"
)

// Auto uses systemd-networkd when it is running and does nothing
// otherwise. It lets one daemon unit serve both a freshly installed router
// (still on NetworkManager) and one that has completed the network
// takeover, without editing the unit in between.
type Auto struct {
	Networkd *Networkd
	Log      *slog.Logger
	// HandoverInFlight reports whether a network handover or revert is in flight.
	HandoverInFlight func(context.Context) bool
}

// NewAuto returns an Auto backend with production defaults.
func NewAuto() *Auto {
	return &Auto{Networkd: NewNetworkd(), Log: slog.Default()}
}

// Active reports whether systemd-networkd is running, one that is coming up
// or reloading its units included. The error says there is no answer. A
// systemctl that was killed or timed out printed no state, and treating that
// as "stopped" would have a revert wipe the units of a networkd that is
// running. One that is stopping is on its way down, perhaps for a restart,
// and either answer would be wrong a moment later: the units go where the
// restart does not read them, or stay when a revert thought it had taken
// them off.
func (a *Auto) Active(ctx context.Context) (bool, error) {
	out, err := a.Networkd.cmd().Run(ctx, "systemctl", "is-active", "systemd-networkd.service")
	state := lastLine(string(out))
	switch state {
	case "active":
		if err == nil {
			return true, nil
		}
	case "activating", "reloading", "refreshing":
		return true, nil
	case "inactive", "failed", "maintenance":
		return false, nil
	case "deactivating":
		return false, errors.New("systemd-networkd is stopping; try again once it has settled")
	}
	switch {
	case err == nil:
		err = fmt.Errorf("it printed %q", state)
	case state != "":
		err = fmt.Errorf("%w: %s", err, state)
	}
	return false, fmt.Errorf("could not tell whether systemd-networkd is running: %w", err)
}

// lastLine is the last line of out that has anything in it. The state comes
// last; systemd may warn about a unit file that changed on disk before it.
func lastLine(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// activeNow asks with no caller to bound the question.
func (a *Auto) activeNow() (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return a.Active(ctx)
}

// Name implements Backend. A check that failed reads as "none", since a
// name has no way to say it does not know.
func (a *Auto) Name() string {
	if active, _ := a.activeNow(); active {
		return a.Networkd.Name()
	}
	return "none"
}

// Render implements Backend; rendering never needs networkd.
func (a *Auto) Render(cfg *model.Config) (Files, error) {
	return a.Networkd.Render(cfg)
}

// Snapshot implements Backend. It is nil when networkd is not running, a
// stack there was nothing of Ostiole's in to put back, and an error when it
// could not be told, so that the apply stops before it changes anything.
func (a *Auto) Snapshot() (Files, error) {
	active, err := a.activeNow()
	if err != nil || !active {
		return nil, err
	}
	return a.Networkd.Snapshot()
}

// Apply implements Backend. Without networkd the units are not written,
// so a later takeover starts from the configuration, not stale files.
func (a *Auto) Apply(ctx context.Context, files Files) error {
	active, err := a.Active(ctx)
	if err != nil {
		return err
	}
	if !active {
		if a.HandoverInFlight != nil && a.HandoverInFlight(ctx) {
			a.Log.Warn("network configuration waits: a network handover is being undone or waits to be confirmed (run `ostiole host`)",
				"units", len(files))
			return nil
		}
		a.Log.Warn("network configuration not applied: systemd-networkd is not running (run `ostiole takeover --network`)",
			"units", len(files))
		return nil
	}
	return a.Networkd.Apply(ctx, files)
}

// Renew implements Renewer. Without networkd there is no lease to renew.
func (a *Auto) Renew(ctx context.Context, link string, release bool) error {
	active, err := a.Active(ctx)
	if err != nil {
		return err
	}
	if !active {
		return ErrNotRunning
	}
	return a.Networkd.Renew(ctx, link, release)
}
