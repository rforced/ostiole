package sysupdate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// lockFile is the lock, in the state directory, that the daemon and a cron
// run from a shell both take before they claim the package manager. Units
// cannot keep them apart: a check runs for minutes with no unit of ours, and a
// job's unit is not there until its start has been queued.
const lockFile = "package-manager.lock"

// errLockHeld means another holder has the lock.
var errLockHeld = errors.New("the package manager lock is held")

// lockPackageManager takes the lock without waiting and returns what lets it
// go. It goes with the file descriptor, so a process that dies lets it go too.
func (m *Manager) lockPackageManager() (func(), error) {
	dir := m.State.Dir
	if dir == "" {
		return nil, errors.New("no state directory to keep the package manager lock in")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("package manager lock: %w", err)
	}
	f, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_CREATE|os.O_RDONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("package manager lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errLockHeld
		}
		return nil, fmt.Errorf("lock %s: %w", f.Name(), err)
	}
	// The flock is let go before the file is closed: a child forked in that
	// instant holds a copy of the file until it execs, and closing alone would
	// leave the lock held until then.
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// lockFor takes the lock for one claim. A lock held by this Manager's own
// update or job is refused as the in-process checks refuse it; one held by
// another process is busy, the way the claim's own kind reads it.
func (m *Manager) lockFor(busy error) (func(), error) {
	unlock, err := m.lockPackageManager()
	if !errors.Is(err, errLockHeld) {
		return unlock, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case m.running:
		return nil, ErrBusy
	case len(m.jobs) > 0:
		return nil, ErrManagerBusy
	}
	return nil, busy
}
