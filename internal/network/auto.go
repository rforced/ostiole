package network

import (
	"context"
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
}

// NewAuto returns an Auto backend with production defaults.
func NewAuto() *Auto {
	return &Auto{Networkd: NewNetworkd(), Log: slog.Default()}
}

// Active reports whether systemd-networkd is running. The error says the
// check itself failed, which is not an answer: a systemctl that was killed
// or timed out printed no state, and treating that as "stopped" would have a
// revert wipe the units of a networkd that is running.
func (a *Auto) Active(ctx context.Context) (bool, error) {
	out, err := a.Networkd.cmd().Run(ctx, "systemctl", "is-active", "systemd-networkd.service")
	state := strings.TrimSpace(string(out))
	switch state {
	case "active":
		if err == nil {
			return true, nil
		}
	case "inactive", "failed", "activating", "deactivating", "reloading", "maintenance", "refreshing":
		return false, nil
	}
	if err == nil {
		err = fmt.Errorf("it printed %q", state)
	}
	return false, fmt.Errorf("could not tell whether systemd-networkd is running: %w", err)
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
