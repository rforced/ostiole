package services

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"ostiole/internal/atomicfile"
	"ostiole/internal/tailscale"
)

const tailscaleReloginName = "relogin.json"

// TailscaleRelogin keeps a pending Tailscale relogin on disk beside the unit's
// generated files, satisfying tailscale.PendingStore.
type TailscaleRelogin struct {
	Dir string
}

var _ tailscale.PendingStore = TailscaleRelogin{}

func (r TailscaleRelogin) path() string { return filepath.Join(r.Dir, tailscaleReloginName) }

// Load reads relogin.json once. A file that does not parse is removed.
func (r TailscaleRelogin) Load() (tailscale.Pending, bool) {
	raw, err := os.ReadFile(r.path())
	if err != nil {
		return tailscale.Pending{}, false
	}
	var p tailscale.Pending
	if json.Unmarshal(raw, &p) != nil || p.Invocation == "" {
		_ = r.Forget()
		return tailscale.Pending{}, false
	}
	return p, true
}

// Save writes relogin.json atomically with mode 0600.
func (r TailscaleRelogin) Save(p tailscale.Pending) error {
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(r.Dir, 0o700); err != nil {
		return err
	}
	return atomicfile.Write(r.path(), append(raw, '\n'), 0o600)
}

// Forget removes relogin.json if it exists.
func (r TailscaleRelogin) Forget() error {
	if err := os.Remove(r.path()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// ReloginStore returns the pending-relogin store in this backend's directory.
func (t *Tailscale) ReloginStore() tailscale.PendingStore { return TailscaleRelogin{Dir: t.Dir} }

// ForgetRelogin removes any stored pending-relogin record for this backend.
func (t *Tailscale) ForgetRelogin() error { return TailscaleRelogin{Dir: t.Dir}.Forget() }

func (t *Tailscale) forgetRelogin() { _ = t.ForgetRelogin() }
