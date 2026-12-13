package services

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"ostiole/internal/model"
	"ostiole/internal/tailscale"
)

const (
	// tailscalePrefsLock is taken by a turn-off and by a push of the
	// preferences outside an apply, so that no push lands between the turn-off
	// putting the shields up and the daemon stopping.
	tailscalePrefsLock = "prefs.lock"
	// tailscaleLoginLock is held, shared, while a login runs `tailscale up`.
	tailscaleLoginLock = "login.lock"

	// tailscaleLockWait bounds a wait for the prefs lock. A push holds it for
	// one `tailscale set`, a turn-off for a set, a stop and the end of a login.
	tailscaleLockWait = 45 * time.Second
	// loginEndWait bounds a turn-off's wait for a login it stopped to exit.
	loginEndWait = 10 * time.Second
)

// ErrTailscaleOff is what BeginLogin answers once Tailscale is not applied.
var ErrTailscaleOff = errors.New("tailscale is not applied")

// logins are this process's logins in flight, by Tailscale directory. The
// engine's backend, the server's and the runner's are separate values over one
// directory, so the record is the package's.
var logins = struct {
	sync.Mutex
	in map[string]map[*login]struct{}
}{in: map[string]map[*login]struct{}{}}

type login struct {
	stop   func()
	exited chan struct{}
}

// BeginLogin is called before a login runs `tailscale up`, with stop, which
// ends it. It answers ErrTailscaleOff once Tailscale is not applied. From then
// on a turn-off calls stop and waits for the login to call exited, which it
// does once `up` has exited.
func (t *Tailscale) BeginLogin(ctx context.Context, stop func()) (exited func(), err error) {
	unlock, err := t.lockPrefs(ctx)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrTailscaleOff
	}
	if err != nil {
		return nil, err
	}
	defer unlock()
	if !t.Applied() {
		return nil, ErrTailscaleOff
	}
	t.sweepKeys()
	held, err := t.lockWithin(ctx, tailscaleLoginLock, syscall.LOCK_SH)
	if err != nil {
		return nil, err
	}
	l := &login{stop: stop, exited: make(chan struct{})}
	key := filepath.Clean(t.Dir)
	logins.Lock()
	if logins.in[key] == nil {
		logins.in[key] = map[*login]struct{}{}
	}
	logins.in[key][l] = struct{}{}
	logins.Unlock()
	return sync.OnceFunc(func() {
		held()
		logins.Lock()
		delete(logins.in[key], l)
		if len(logins.in[key]) == 0 {
			delete(logins.in, key)
		}
		logins.Unlock()
		close(l.exited)
	}), nil
}

// sweepKeys removes the key files of logins whose process was killed before
// `up` exited. It does so only while it holds login.lock alone, so no login
// that runs, here or in another process, loses its file. The caller holds the
// prefs lock, so none begins meanwhile.
func (t *Tailscale) sweepKeys() {
	f, err := t.openLock(tailscaleLoginLock)
	if err != nil {
		return
	}
	defer unlockFile(f)
	if alone, err := tryLock(f, syscall.LOCK_EX); err != nil || !alone {
		return
	}
	entries, err := os.ReadDir(t.Dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if left, _ := filepath.Match(tailscale.KeyFiles, e.Name()); left {
			_ = os.Remove(t.path(e.Name()))
		}
	}
}

// PushIfApplied pushes the preferences the last apply wrote through client,
// nil for the backend's own: all of them, or with full false only those
// `tailscale up` does not take. Those go every time, from the file or without
// it: up's --reset turned them back on, and one of them phones home for
// updates. It reads the file and pushes under the prefs lock, and only while
// Tailscale is applied, so it never lowers shields a turn-off put up and never
// lands an older list after an apply's push. It reports whether it ran.
// Nothing under the lock takes the engine's: a turn-off and an apply hold that
// one while they wait for this one.
func (t *Tailscale) PushIfApplied(ctx context.Context, client *tailscale.Client, full bool) (bool, error) {
	unlock, err := t.lockPrefs(ctx)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer unlock()
	if !t.Applied() {
		return false, nil
	}
	var args []string
	if full {
		raw, err := os.ReadFile(t.path(tailscalePrefsName))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
		args = prefLines(string(raw))
	}
	args = withNotForUp(args)
	if client == nil {
		client = t.client()
	}
	return true, client.Set(ctx, args)
}

// withNotForUp is args with each flag `tailscale up` does not define added
// where args lacks it, as a list written before it carried them does.
func withNotForUp(args []string) []string {
	have := map[string]bool{}
	for _, arg := range args {
		name, _, _ := strings.Cut(arg, "=")
		have[name] = true
	}
	for _, arg := range tailscale.NonUpArgs(model.Tailscale{}, "") {
		if name, _, _ := strings.Cut(arg, "="); !have[name] {
			args = append(args, arg)
		}
	}
	return args
}

// endLogins stops this process's logins in flight and waits for their `up` to
// exit. It reports whether no login is left running, which a login in another
// process, which cannot be stopped from here, also rules out. Only a caller
// that holds the prefs lock knows no login began meanwhile.
func (t *Tailscale) endLogins(ctx context.Context) bool {
	key := filepath.Clean(t.Dir)
	logins.Lock()
	var running []*login
	for l := range logins.in[key] {
		running = append(running, l)
	}
	logins.Unlock()
	for _, l := range running {
		l.stop()
	}
	wait := time.NewTimer(cmp.Or(t.loginWait, loginEndWait))
	defer wait.Stop()
	for _, l := range running {
		select {
		case <-l.exited:
		case <-wait.C:
			return false
		case <-ctx.Done():
			return false
		}
	}
	f, err := t.openLock(tailscaleLoginLock)
	if err != nil {
		return false
	}
	defer unlockFile(f)
	free, err := tryLock(f, syscall.LOCK_EX)
	return err == nil && free
}

func (t *Tailscale) lockPrefs(ctx context.Context) (release func(), err error) {
	ctx, cancel := context.WithTimeout(ctx, tailscaleLockWait)
	defer cancel()
	return t.lockWithin(ctx, tailscalePrefsLock, syscall.LOCK_EX)
}

// lockWithin takes a flock of kind how on the lock file name, polling until
// ctx ends.
func (t *Tailscale) lockWithin(ctx context.Context, name string, how int) (release func(), err error) {
	f, err := t.openLock(name)
	if err != nil {
		return nil, err
	}
	for {
		taken, err := tryLock(f, how)
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("lock %s: %w", name, err)
		}
		if taken {
			return func() { unlockFile(f) }, nil
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, fmt.Errorf("lock %s: %w", name, ctx.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// openLock opens a lock file in the directory, which only an apply makes: a
// missing directory is ErrNotExist, and so Tailscale not applied.
func (t *Tailscale) openLock(name string) (*os.File, error) {
	return os.OpenFile(t.path(name), os.O_CREATE|os.O_RDONLY, 0o600)
}

// unlockFile lets the flock go before it closes the file: a child forked in
// that instant holds a copy of the file until it execs, and closing alone would
// leave the lock held until then.
func unlockFile(f *os.File) {
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	_ = f.Close()
}

// tryLock takes the flock without waiting, and reports false when another
// open file holds it.
func tryLock(f *os.File, how int) (bool, error) {
	err := syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return false, nil
	}
	return err == nil, err
}
