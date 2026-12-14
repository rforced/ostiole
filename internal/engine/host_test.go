package engine

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"ostiole/internal/audit"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/nft"
	"ostiole/internal/notify"
	"ostiole/internal/store"
	"ostiole/internal/sysctl"
)

// hostCalls is what the engine asked of the router's own settings, and of
// the firewall, in the order it asked.
type hostCalls struct {
	mu    sync.Mutex
	calls []string
}

func (h *hostCalls) add(format string, args ...any) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, fmt.Sprintf(format, args...))
}

// take returns the calls so far and starts a new list.
func (h *hostCalls) take() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := h.calls
	h.calls = nil
	return out
}

type zoneFake struct{ *hostCalls }

func (f zoneFake) Apply(_ context.Context, zone string) error { f.add("zone %s", zone); return nil }

type journalFake struct{ *hostCalls }

func (f journalFake) Apply(_ context.Context, gb, days int) error {
	f.add("journal %dG %dd", gb, days)
	return nil
}

type loggingFake struct{ *hostCalls }

func (f loggingFake) Apply(_ context.Context, level model.LogLevel) error {
	f.add("logging %s", level)
	return nil
}

type sshFake struct{ *hostCalls }

func (f sshFake) Apply(_ context.Context, passwords bool) error {
	f.add("ssh passwords=%v", passwords)
	return nil
}

// kernelFake keeps a conntrack ceiling the way the kernel does: it changes
// only when something writes one. The idle time is written by every apply,
// and picking connections up midway stays off once an apply turned it off.
// A heal reports drift and fails with healErr.
type kernelFake struct {
	*hostCalls
	mu          sync.Mutex
	now         sysctl.Settings
	established int
	strict      bool
	unloaded    bool
	asked       []sysctl.Settings
	drift       []sysctl.Drift
	healErr     error
}

func (f *kernelFake) Heal(s sysctl.Settings) ([]sysctl.Drift, error) {
	f.add("heal %d", s.ConntrackMax)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, s)
	return f.drift, f.healErr
}

func (f *kernelFake) Apply(s sysctl.Settings) error {
	f.add("conntrack %d/%d", s.ConntrackMax, s.ConntrackBuckets)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, s)
	if s.ConntrackMax > 0 {
		if s.ConntrackBuckets == 0 {
			s.ConntrackBuckets = s.ConntrackMax / 4
		}
		f.now = sysctl.Settings{ConntrackMax: s.ConntrackMax, ConntrackBuckets: s.ConntrackBuckets}
	}
	f.established = cmp.Or(s.TCPEstablished, sysctl.DefaultTCPEstablished)
	f.unloaded = false
	switch {
	case s.Configured:
		f.strict = true
	case s.TCPLoose != "":
		f.strict = s.TCPLoose == "0"
	}
	return nil
}

func (f *kernelFake) Current() (sysctl.Settings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.unloaded {
		return sysctl.Settings{}, os.ErrNotExist
	}
	now := f.now
	now.TCPEstablished = f.established
	now.TCPLoose = "1"
	if f.strict {
		now.TCPLoose = "0"
	}
	return now, nil
}

// last is what the engine asked of the kernel most recently.
func (f *kernelFake) last() sysctl.Settings {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.asked[len(f.asked)-1]
}

// kernelOwn is the ceiling the kernel picked for itself.
var kernelOwn = sysctl.Settings{ConntrackMax: 65536, ConntrackBuckets: 65536}

func hostEngine(t *testing.T, st *store.Store, calls *hostCalls, kernel *kernelFake) (*Engine, *fakeRunner) {
	t.Helper()
	fr := &fakeRunner{onApply: func() { calls.add("nft") }}
	e := New(st, fr, nil, slog.New(slog.DiscardHandler)).
		WithSysctl(kernel).WithTimezone(zoneFake{calls}).WithJournal(journalFake{calls}).
		WithLogging(loggingFake{calls}).WithSSH(sshFake{calls})
	return e, fr
}

// unconfirmed changes every one of the router's own settings.
func unconfirmed() *model.Config {
	c := cfg("unconfirmed")
	c.System.Timezone = "Europe/Berlin"
	c.System.Management.SSHPasswords = false
	c.System.Logging = model.Logging{Level: model.LogDebug, MaxUseGB: 2, RetentionDays: 7}
	c.System.ConntrackMax = 1_000_000
	return c
}

// The settings that are not the firewall's follow a revert and an expiry
// like the firewall does. Before, sshd kept a password setting the store
// said the opposite of until the next apply.
func TestUndoPutsTheRoutersOwnSettingsBack(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"revert", "expiry"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			calls := &hostCalls{}
			kernel := &kernelFake{hostCalls: calls, now: kernelOwn}
			e, _ := hostEngine(t, store.New(t.TempDir()), calls, kernel)
			ctx := context.Background()
			saved := cfg("saved")
			saved.System.Management.SSHPasswords = true
			if _, err := e.Apply(ctx, saved, ApplyOptions{}); err != nil {
				t.Fatal(err)
			}
			calls.take()

			window := time.Hour
			if how == "expiry" {
				window = 20 * time.Millisecond
			}
			if _, err := e.Apply(ctx, unconfirmed(), ApplyOptions{ConfirmTimeout: window}); err != nil {
				t.Fatal(err)
			}
			if how == "revert" {
				if err := e.Revert(ctx, tester); err != nil {
					t.Fatal(err)
				}
			} else {
				waitFor(t, func() bool { st, _ := e.Status(ctx); return st.Pending == nil })
			}
			// The firewall first each way, so nothing slow holds it up.
			want := []string{
				"nft", "conntrack 1000000/0", "zone Europe/Berlin", "journal 2G 7d", "logging debug", "ssh passwords=false",
				"nft", "conntrack 65536/65536", "zone UTC", "journal 10G 90d", "logging warning", "ssh passwords=true",
			}
			if got := calls.take(); !reflect.DeepEqual(got, want) {
				t.Errorf("apply and %s asked for %q, want %q", how, got, want)
			}
			if now, _ := kernel.Current(); now.ConntrackMax != kernelOwn.ConntrackMax || now.ConntrackBuckets != kernelOwn.ConntrackBuckets {
				t.Errorf("conntrack after the %s = %+v, want the kernel's own %+v", how, now, kernelOwn)
			}
		})
	}
}

// Before the first confirmed apply there is no setting to go back to: the
// defaults, and sshd as the host has it, without Ostiole's drop-in.
func TestUndoingTheFirstApplyLeavesTheDefaults(t *testing.T) {
	t.Parallel()
	calls := &hostCalls{}
	e, _ := hostEngine(t, store.New(t.TempDir()), calls, &kernelFake{hostCalls: calls, now: kernelOwn})
	ctx := context.Background()
	if _, err := e.Apply(ctx, unconfirmed(), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	calls.take()
	if err := e.Revert(ctx, tester); err != nil {
		t.Fatal(err)
	}
	want := []string{"nft", "conntrack 65536/65536", "zone UTC", "journal 10G 90d",
		"logging warning", "ssh passwords=true"}
	if got := calls.take(); !reflect.DeepEqual(got, want) {
		t.Errorf("revert asked for %q, want %q", got, want)
	}
}

// A daemon that died in the window leaves only the record. The next start
// puts the router's own settings back with the rest, the ceiling from the
// figure the record kept.
func TestRecoverPutsTheRoutersOwnSettingsBack(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	calls := &hostCalls{}
	kernel := &kernelFake{hostCalls: calls, now: kernelOwn}
	first, _ := hostEngine(t, st, calls, kernel)
	ctx := context.Background()
	saved := cfg("saved")
	saved.System.Management.SSHPasswords = true
	if _, err := first.Apply(ctx, saved, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Apply(ctx, unconfirmed(), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	first.pending.timer.Stop()
	calls.take()

	next, _ := hostEngine(t, st, calls, kernel)
	if undone, err := next.Recover(ctx); err != nil || !undone {
		t.Fatalf("Recover = %v, %v", undone, err)
	}
	want := []string{"nft", "conntrack 65536/65536", "zone UTC", "journal 10G 90d",
		"logging warning", "ssh passwords=true"}
	if got := calls.take(); !reflect.DeepEqual(got, want) {
		t.Errorf("recovery asked for %q, want %q", got, want)
	}
}

// With the confirmed configuration unreadable there is nothing to say what
// the settings were, and defaults would let passwords back into sshd, so
// they are left as they are. For a committed store's in-process window, begin
// captures the saved configuration up front so a hand edit or corruption
// during the window cannot supply host settings to Revert.
func TestUndoLeavesTheSettingsWhenTheStoreIsUnreadable(t *testing.T) {
	t.Parallel()
	t.Run("recover skips host settings when ruleset matches RollbackSum but config and confirmed are unreadable", func(t *testing.T) {
		t.Parallel()
		st := store.New(t.TempDir())
		calls := &hostCalls{}
		kernel := &kernelFake{hostCalls: calls, now: kernelOwn}
		first, _ := hostEngine(t, st, calls, kernel)
		ctx := context.Background()
		saved := cfg("saved")
		saved.System.Management.SSHPasswords = false
		if _, err := first.Apply(ctx, saved, ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		if _, err := first.Apply(ctx, unconfirmed(), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
			t.Fatal(err)
		}
		first.pending.timer.Stop()
		calls.take()
		if err := os.WriteFile(filepath.Join(st.Dir, store.ConfigFile), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(st.Dir, store.ConfirmedFile), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		next, _ := hostEngine(t, st, calls, kernel)
		if undone, err := next.Recover(ctx); err != nil || !undone {
			t.Fatalf("Recover = %v, %v", undone, err)
		}
		if got := calls.take(); !reflect.DeepEqual(got, []string{"nft"}) {
			t.Errorf("recover with unreadable configs asked for %q, want the firewall only", got)
		}
	})

	t.Run("legacy record with unreadable store skips host settings", func(t *testing.T) {
		t.Parallel()
		st := store.New(t.TempDir())
		calls := &hostCalls{}
		kernel := &kernelFake{hostCalls: calls, now: kernelOwn}
		e, _ := hostEngine(t, st, calls, kernel)
		ctx := context.Background()
		if err := st.Init(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(st.Dir, store.RulesetFile), []byte(nft.Bootstrap([]uint16{8443, 22})), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(st.Dir, store.ConfigFile), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(record{ID: "legacy-bad", PID: os.Getpid(), Boot: bootID(), Since: time.Now().UTC(), Config: "other"})
		if err := st.WriteState(store.PendingFile, raw); err != nil {
			t.Fatal(err)
		}
		if undone, err := e.Recover(ctx); err != nil || !undone {
			t.Fatalf("Recover = %v, %v", undone, err)
		}
		if got := calls.take(); !reflect.DeepEqual(got, []string{"nft"}) {
			t.Errorf("legacy recover with unreadable store asked for %q, want the firewall only", got)
		}
	})

	t.Run("hand edit during committed in-process window does not supply host settings to revert", func(t *testing.T) {
		t.Parallel()
		st := store.New(t.TempDir())
		calls := &hostCalls{}
		kernel := &kernelFake{hostCalls: calls, now: kernelOwn}
		e, _ := hostEngine(t, st, calls, kernel)
		ctx := context.Background()
		saved := cfg("saved")
		saved.System.Timezone = "America/New_York"
		saved.System.Management.SSHPasswords = false
		if _, err := e.Apply(ctx, saved, ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.Apply(ctx, unconfirmed(), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
			t.Fatal(err)
		}
		calls.take()
		// Hand-edit config.json during the window to change timezone and enable ssh passwords.
		edited := cfg("edited-mid-window")
		edited.System.Timezone = "Asia/Tokyo"
		edited.System.Management.SSHPasswords = true
		raw, err := json.MarshalIndent(edited, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(st.Dir, store.ConfigFile), append(raw, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := e.Revert(ctx, tester); err != nil {
			t.Fatal(err)
		}
		want := []string{"nft", "conntrack 65536/65536", "zone America/New_York", "journal 10G 90d", "logging warning", "ssh passwords=false"}
		if got := calls.take(); !reflect.DeepEqual(got, want) {
			t.Errorf("revert asked for %q, want %q", got, want)
		}
	})
}

// A ruleset nft refuses changes nothing, the router's own settings
// included.
func TestARefusedRulesetChangesNothingElse(t *testing.T) {
	t.Parallel()
	calls := &hostCalls{}
	e, fr := hostEngine(t, store.New(t.TempDir()), calls, &kernelFake{hostCalls: calls, now: kernelOwn})
	ctx := context.Background()
	if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	calls.take()
	fr.applyErr = errors.New("nft: kernel refuses it")
	if _, err := e.Apply(ctx, unconfirmed(), ApplyOptions{}); err == nil {
		t.Fatal("a refused ruleset applied")
	}
	if got, want := calls.take(), []string{"nft"}; !reflect.DeepEqual(got, want) {
		t.Errorf("a refused apply asked for %q, want %q", got, want)
	}
}

// The record carries the ceiling and the pickup rule from before the
// apply, so a restart between the two still knows them.
func TestTheRecordKeepsTheCeilingFromBefore(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	calls := &hostCalls{}
	e, _ := hostEngine(t, st, calls, &kernelFake{hostCalls: calls, now: kernelOwn})
	if _, err := e.Apply(context.Background(), unconfirmed(), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	e.pending.timer.Stop()
	raw, err := st.ReadState(store.PendingFile)
	if err != nil {
		t.Fatal(err)
	}
	var rec record
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	want := kernelOwn
	want.TCPLoose = "1"
	if rec.Kernel == nil || *rec.Kernel != want {
		t.Errorf("record kept %+v, want %+v", rec.Kernel, want)
	}
}

// waitFor polls until ok holds, for what happens on a timer.
func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

type sshRefuses struct{}

func (sshRefuses) Apply(_ context.Context, passwords bool) error {
	if passwords {
		return nil
	}
	return errors.New("sshd still accepts passwords")
}

// A password setting sshd does not follow is a security setting that is
// not in force, so the status says so until an apply that sshd follows.
func TestStatusSaysWhenSSHDoesNotFollow(t *testing.T) {
	t.Parallel()
	e := New(store.New(t.TempDir()), &fakeRunner{}, nil, slog.New(slog.DiscardHandler)).WithSSH(sshRefuses{})
	ctx := context.Background()
	if _, err := e.Apply(ctx, unconfirmed(), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.Status(ctx); st.SSH != "sshd still accepts passwords" {
		t.Errorf("status SSH = %q", st.SSH)
	}
	allowed := cfg("passwords")
	allowed.System.Management.SSHPasswords = true
	if _, err := e.Apply(ctx, allowed, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.Status(ctx); st.SSH != "" {
		t.Errorf("status SSH after a followed apply = %q", st.SSH)
	}
}

// The hourly check heals against the ceiling in force: the confirmed one,
// or the one an unconfirmed apply put in. What it could not put back is
// in the status until a heal or an apply writes everything.
func TestHealSysctlFollowsTheCeilingInForce(t *testing.T) {
	t.Parallel()
	calls := &hostCalls{}
	kernel := &kernelFake{hostCalls: calls, now: kernelOwn}
	e, _ := hostEngine(t, store.New(t.TempDir()), calls, kernel)
	ctx := context.Background()
	saved := cfg("saved")
	saved.System.ConntrackMax = 500_000
	if _, err := e.Apply(ctx, saved, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	calls.take()

	moved := []sysctl.Drift{{Key: "net/mptcp/enabled", Found: "1", Want: "0"}}
	kernel.drift, kernel.healErr = moved, errors.Join(errors.New("net/mptcp/enabled: permission denied"), errors.New("kernel/sysrq: permission denied"))
	got, err := e.HealSysctl()
	if err == nil || !reflect.DeepEqual(got, moved) {
		t.Errorf("HealSysctl = %+v, %v", got, err)
	}
	if got, want := calls.take(), []string{"heal 500000"}; !reflect.DeepEqual(got, want) {
		t.Errorf("heal asked for %q, want %q", got, want)
	}
	if st, _ := e.Status(ctx); st.Sysctl != "net/mptcp/enabled: permission denied; kernel/sysrq: permission denied" {
		t.Errorf("status Sysctl = %q", st.Sysctl)
	}

	if _, err := e.Apply(ctx, unconfirmed(), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	e.pending.timer.Stop()
	if st, _ := e.Status(ctx); st.Sysctl != "" {
		t.Errorf("status Sysctl after an apply wrote everything = %q", st.Sysctl)
	}
	kernel.drift, kernel.healErr = nil, nil
	calls.take()
	if _, err := e.HealSysctl(); err != nil {
		t.Fatal(err)
	}
	if got, want := calls.take(), []string{"heal 1000000"}; !reflect.DeepEqual(got, want) {
		t.Errorf("heal in the window asked for %q, want %q", got, want)
	}
}

// Without a kernel that can be read back there is nothing to heal.
func TestHealSysctlWithoutAHealer(t *testing.T) {
	t.Parallel()
	e := New(store.New(t.TempDir()), &fakeRunner{}, nil, slog.New(slog.DiscardHandler))
	if moved, err := e.HealSysctl(); moved != nil || err != nil {
		t.Errorf("HealSysctl = %+v, %v", moved, err)
	}
}

// A configuration that cannot be read is not taken for none: the heal
// writes nothing, where an unconfigured one would put back the default
// idle time and leave picking connections up alone.
func TestHealSysctlLeavesTheKernelWhenTheConfigurationCannotBeRead(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, store.ConfigFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := &hostCalls{}
	e, _ := hostEngine(t, store.New(dir), calls, &kernelFake{hostCalls: calls, now: kernelOwn})
	if _, err := e.HealSysctl(); err == nil {
		t.Error("the heal read a broken configuration without an error")
	}
	if got := calls.take(); len(got) != 0 {
		t.Errorf("the heal asked the kernel for %q", got)
	}
}

// The idle time of an established connection follows the configuration
// through an apply and its undo, a day where it names none, and
// connections are tracked from their handshake from the first apply on.
func TestTheIdleTimeFollowsTheConfiguration(t *testing.T) {
	t.Parallel()
	calls := &hostCalls{}
	kernel := &kernelFake{hostCalls: calls, now: kernelOwn, established: 432000}
	e, _ := hostEngine(t, store.New(t.TempDir()), calls, kernel)
	ctx := context.Background()
	saved := cfg("saved")
	saved.System.ConntrackTCPEstablished = 18000
	if _, err := e.Apply(ctx, saved, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if now, _ := kernel.Current(); now.TCPEstablished != 18000 || !kernel.strict {
		t.Fatalf("after the apply: idle time %d, handshakes only %v", now.TCPEstablished, kernel.strict)
	}

	if _, err := e.Apply(ctx, unconfirmed(), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if now, _ := kernel.Current(); now.TCPEstablished != sysctl.DefaultTCPEstablished {
		t.Errorf("a configuration that names no idle time left %d, want a day", now.TCPEstablished)
	}
	if _, err := e.HealSysctl(); err != nil {
		t.Fatal(err)
	}
	if got, want := kernel.last(), (sysctl.Settings{ConntrackMax: 1_000_000, Configured: true}); got != want {
		t.Errorf("heal in the window asked for %+v, want %+v", got, want)
	}
	if err := e.Revert(ctx, tester); err != nil {
		t.Fatal(err)
	}
	want := sysctl.Settings{ConntrackMax: 65536, ConntrackBuckets: 65536, TCPEstablished: 18000, Configured: true}
	if got := kernel.last(); got != want {
		t.Errorf("the revert asked for %+v, want %+v", got, want)
	}
	if _, err := e.HealSysctl(); err != nil {
		t.Fatal(err)
	}
	if got, want := kernel.last(), (sysctl.Settings{TCPEstablished: 18000, Configured: true}); got != want {
		t.Errorf("heal asked for %+v, want %+v", got, want)
	}
}

// A router with no configuration yet leaves picking connections up midway
// as the kernel has it: at boot on the fallback ruleset and in the hourly
// check. Undoing its first apply picks connections up again and keeps the
// default idle time, so the next hourly check finds nothing to put back.
func TestAnUnconfiguredRouterKeepsPickingConnectionsUp(t *testing.T) {
	t.Parallel()
	calls := &hostCalls{}
	kernel := &kernelFake{hostCalls: calls, now: kernelOwn, established: 432000}
	e, _ := hostEngine(t, store.New(t.TempDir()), calls, kernel)
	ctx := context.Background()
	if _, err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if got := kernel.last(); got.Configured || kernel.strict {
		t.Errorf("the load without a configuration asked for %+v", got)
	}
	if _, err := e.HealSysctl(); err != nil {
		t.Fatal(err)
	}
	if got := kernel.last(); got.Configured {
		t.Errorf("the heal without a configuration asked for %+v", got)
	}

	first := unconfirmed()
	first.System.ConntrackTCPEstablished = 36000
	if _, err := e.Apply(ctx, first, ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if got := kernel.last(); !got.Configured || got.TCPEstablished != 36000 {
		t.Errorf("the first apply asked for %+v", got)
	}
	if !kernel.strict {
		t.Error("the first apply left picking connections up midway on")
	}
	if err := e.Revert(ctx, tester); err != nil {
		t.Fatal(err)
	}
	if kernel.strict {
		t.Error("undoing the first apply left picking connections up midway off")
	}
	if kernel.established != sysctl.DefaultTCPEstablished {
		t.Errorf("undoing the first apply left an idle time of %d, want %d", kernel.established, sysctl.DefaultTCPEstablished)
	}
	if _, err := e.HealSysctl(); err != nil {
		t.Fatal(err)
	}
	if got := kernel.last(); got.Configured || cmp.Or(got.TCPEstablished, sysctl.DefaultTCPEstablished) != kernel.established {
		t.Errorf("the hourly check after the undo asked for %+v against an idle time of %d", got, kernel.established)
	}
}

// A first apply started before nf_conntrack was loaded has no snapshot of
// the pickup rule in its pending record; undoing it still restores pickup
// without writing a conntrack ceiling.
func TestUndoingAFirstApplyStartedWithoutConntrackRestoresPickup(t *testing.T) {
	t.Parallel()
	calls := &hostCalls{}
	kernel := &kernelFake{hostCalls: calls, now: kernelOwn, unloaded: true}
	e, _ := hostEngine(t, store.New(t.TempDir()), calls, kernel)
	ctx := context.Background()
	if _, err := e.Apply(ctx, unconfirmed(), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if !kernel.strict {
		t.Fatal("the first apply left picking connections up midway on")
	}
	if err := e.Revert(ctx, tester); err != nil {
		t.Fatal(err)
	}
	if kernel.strict {
		t.Error("undoing a first apply with no conntrack snapshot left picking connections up midway off")
	}
	if got := kernel.last(); got != (sysctl.Settings{TCPLoose: "1"}) {
		t.Errorf("undo asked for %+v, want only TCPLoose 1", got)
	}
}

// A configured router enforces handshakes from the load at boot.
func TestAConfiguredBootTracksFromTheHandshake(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	calls := &hostCalls{}
	first, _ := hostEngine(t, st, calls, &kernelFake{hostCalls: calls, now: kernelOwn})
	ctx := context.Background()
	saved := cfg("saved")
	saved.System.ConntrackTCPEstablished = 18000
	if _, err := first.Apply(ctx, saved, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	kernel := &kernelFake{hostCalls: calls, now: kernelOwn, established: 432000}
	boot, _ := hostEngine(t, st, calls, kernel)
	if _, err := boot.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if got, want := kernel.last(), (sysctl.Settings{TCPEstablished: 18000, Configured: true}); got != want {
		t.Errorf("the load at boot asked for %+v, want %+v", got, want)
	}
}

type staticFeeds map[string][]string

func (f staticFeeds) For(*model.Config) map[string][]string { return f }

func TestApplyOverInitForceRevertsFirewallAndHostSettings(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	calls := &hostCalls{}
	kernel := &kernelFake{hostCalls: calls, now: kernelOwn}
	e, fr := hostEngine(t, st, calls, kernel)
	l := audit.Open(st.Dir)
	feeds := staticFeeds{"blocklist": {"203.0.113.99"}}
	e.WithFeeds(feeds).WithAudit(l)
	ctx := context.Background()

	saved := cfg("committed")
	saved.System.Timezone = "America/Chicago"
	saved.System.Management.SSHPasswords = false
	saved.System.Logging = model.Logging{Level: model.LogError, MaxUseGB: 4, RetentionDays: 14}
	saved.Aliases = []model.Alias{{Name: "blocklist", Type: model.AliasHosts, Entries: []string{"https://lists.example.com/block.txt"}}}
	saved.Rules = append(saved.Rules, model.Rule{
		ID: "drop-feed", Enabled: true, Zone: "wan", Action: model.ActionDrop, Protocol: model.ProtocolAny,
		Source: model.Endpoint{Alias: "blocklist"},
	})
	savedRes, err := e.Apply(ctx, saved, ApplyOptions{By: alice})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(savedRes.Ruleset, "203.0.113.99") {
		t.Fatal("saved ruleset did not include feed entry")
	}

	// Simulate ostiole init --force writing a new unapplied config.
	fromInit := unconfirmed()
	fromInit.System.Hostname = "from-init"
	fromInit.System.Management.SSHPasswords = true
	initRS, err := nft.Render(fromInit)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Save(fromInit, initRS, store.Author{By: bob, Unapplied: true}); err != nil {
		t.Fatal(err)
	}
	calls.take()

	res, err := e.Apply(ctx, fromInit, ApplyOptions{ConfirmTimeout: time.Hour, By: alice})
	if err != nil {
		t.Fatal(err)
	}
	if !res.StoreUnapplied || res.NoFirewallRollback {
		t.Errorf("ApplyResult flags = unapplied:%v noFw:%v; want true, false", res.StoreUnapplied, res.NoFirewallRollback)
	}
	calls.take()

	if err := e.Revert(ctx, alice); err != nil {
		t.Fatal(err)
	}
	if fr.last() != savedRes.Ruleset {
		t.Error("revert did not restore confirmed.json ruleset rendered with feeds")
	}
	wantCalls := []string{"nft", "conntrack 65536/65536", "zone America/Chicago", "journal 4G 14d", "logging error", "ssh passwords=false"}
	if got := calls.take(); !reflect.DeepEqual(got, wantCalls) {
		t.Errorf("revert asked for %q, want %q", got, wantCalls)
	}
	// Store remains untouched (still holding init's config).
	if cur, err := st.Load(); err != nil || cur.System.Hostname != "from-init" {
		t.Errorf("store after revert = %v, %v; want from-init untouched", cur, err)
	}
	evs := actions(t, l)
	if last := evs[len(evs)-1]; last.Action != audit.Revert || !strings.Contains(last.Detail, "saved configuration remains unapplied") {
		t.Errorf("last audit event = %+v, want unapplied note", last)
	}
}

func TestApplyOverHandEditRevertsFirewallAndHostSettings(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	calls := &hostCalls{}
	kernel := &kernelFake{hostCalls: calls, now: kernelOwn}
	e, fr := hostEngine(t, st, calls, kernel)
	l := audit.Open(st.Dir)
	e.WithAudit(l)
	ctx := context.Background()

	saved := cfg("committed")
	saved.System.Timezone = "America/Denver"
	saved.System.Management.SSHPasswords = false
	savedRes, err := e.Apply(ctx, saved, ApplyOptions{By: alice})
	if err != nil {
		t.Fatal(err)
	}

	// Hand edit config.json (Outside: true) with a distinct rendered ruleset.
	edited := unconfirmed()
	edited.System.Hostname = "hand-edited"
	edited.System.Management.WebPort = 8443
	edited.System.Management.SSHPasswords = true
	raw, err := json.MarshalIndent(edited, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.Dir, store.ConfigFile), append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	calls.take()

	res, err := e.Apply(ctx, edited, ApplyOptions{ConfirmTimeout: 25 * time.Millisecond, By: alice})
	if err != nil {
		t.Fatal(err)
	}
	if res.Ruleset == savedRes.Ruleset {
		t.Fatal("edited config rendered the same ruleset as saved")
	}
	if !res.StoreUnapplied || res.NoFirewallRollback {
		t.Errorf("ApplyResult flags = unapplied:%v noFw:%v; want true, false", res.StoreUnapplied, res.NoFirewallRollback)
	}
	calls.take()

	waitFor(t, func() bool { st, _ := e.Status(ctx); return st.Pending == nil })
	if fr.last() != savedRes.Ruleset {
		t.Error("expiry did not restore confirmed.json ruleset")
	}
	wantCalls := []string{"nft", "conntrack 65536/65536", "zone America/Denver", "journal 10G 90d", "logging warning", "ssh passwords=false"}
	if got := calls.take(); !reflect.DeepEqual(got, wantCalls) {
		t.Errorf("expiry asked for %q, want %q", got, wantCalls)
	}
	evs := actions(t, l)
	if last := evs[len(evs)-1]; last.Action != audit.Expire || !strings.Contains(last.Detail, "saved configuration remains unapplied") {
		t.Errorf("last audit event = %+v, want Expire with unapplied note", last)
	}
}

func TestRebootInsideWindowOverUnappliedStoreRecoversConfirmed(t *testing.T) {
	t.Parallel()
	st := store.New(t.TempDir())
	calls := &hostCalls{}
	kernel := &kernelFake{hostCalls: calls, now: kernelOwn}
	fn := &fakeNet{files: network.Files{"00-ostiole-eth1.network": "before"}}
	first, _ := hostEngine(t, st, calls, kernel)
	first.net = fn
	ctx := context.Background()

	saved := cfg("committed")
	saved.System.Timezone = "America/Los_Angeles"
	saved.System.Management.SSHPasswords = false
	savedRes, err := first.Apply(ctx, saved, ApplyOptions{By: alice})
	if err != nil {
		t.Fatal(err)
	}
	netBefore := fn.current()

	fromInit := unconfirmed()
	fromInit.System.Hostname = "from-init"
	fromInit.System.Management.WebPort = 8443
	fromInit.Interfaces[0].IPv4.Address = "192.0.2.1/24"
	initRS, err := nft.Render(fromInit)
	if err != nil {
		t.Fatal(err)
	}
	if initRS == savedRes.Ruleset {
		t.Fatal("init config rendered the same ruleset as saved")
	}
	if _, err := st.Save(fromInit, initRS, store.Author{By: bob, Unapplied: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Apply(ctx, fromInit, ApplyOptions{ConfirmTimeout: time.Hour, By: alice}); err != nil {
		t.Fatal(err)
	}
	first.pending.timer.Stop()

	// Simulate reboot: earlier boot ID on pending.json.
	rec := readRecordOf(t, st)
	rec.Boot = "earlier-boot"
	raw, _ := json.Marshal(rec)
	if err := st.WriteState(store.PendingFile, raw); err != nil {
		t.Fatal(err)
	}
	calls.take()

	l := audit.Open(st.Dir)
	next, nextFR := hostEngine(t, st, calls, kernel)
	next.net = fn
	next.WithAudit(l)
	if undone, err := next.Recover(ctx); err != nil || !undone {
		t.Fatalf("Recover = %v, %v", undone, err)
	}
	if nextFR.last() != savedRes.Ruleset {
		t.Error("Recover did not restore confirmed.json ruleset")
	}
	if !reflect.DeepEqual(fn.current(), netBefore) {
		t.Errorf("network after Recover = %v, want %v", fn.current(), netBefore)
	}
	wantCalls := []string{"nft", "conntrack 65536/65536", "zone America/Los_Angeles", "journal 10G 90d", "logging warning", "ssh passwords=false"}
	if got := calls.take(); !reflect.DeepEqual(got, wantCalls) {
		t.Errorf("Recover asked for %q, want %q", got, wantCalls)
	}
	if err := next.SeedConfirmed(); err != nil {
		t.Fatal(err)
	}
	// SeedConfirmed must leave confirmed.json on committed config while store is unapplied.
	if conf, _, err := st.LoadConfirmed(); err != nil || conf.System.Hostname != "committed" {
		t.Errorf("confirmed after SeedConfirmed = %v, %v; want committed", conf, err)
	}
	evs := actions(t, l)
	if len(evs) != 1 || evs[0].Action != audit.Recover || !strings.Contains(evs[0].Detail, "saved configuration remains unapplied") {
		t.Errorf("audit events = %+v, want Recover with unapplied note", evs)
	}
}

func TestHandEditWhileCommittedRecordSitsOnDiskDoesNotRenderEdit(t *testing.T) {
	t.Parallel()
	for _, via := range []string{"recover", "watch"} {
		t.Run(via, func(t *testing.T) {
			t.Parallel()
			st := store.New(t.TempDir())
			calls := &hostCalls{}
			kernel := &kernelFake{hostCalls: calls, now: kernelOwn}
			first, _ := hostEngine(t, st, calls, kernel)
			ctx := context.Background()

			saved := cfg("committed")
			saved.System.Timezone = "America/New_York"
			saved.System.Management.WebPort = 9443
			saved.System.Management.SSHPasswords = false
			savedRes, err := first.Apply(ctx, saved, ApplyOptions{By: alice})
			if err != nil {
				t.Fatal(err)
			}
			windowed := unconfirmed()
			windowed.System.Management.WebPort = 8443
			windowedRes, err := first.Apply(ctx, windowed, ApplyOptions{ConfirmTimeout: time.Hour, By: alice})
			if err != nil {
				t.Fatal(err)
			}
			if windowedRes.Ruleset == savedRes.Ruleset {
				t.Fatal("windowed config rendered the same ruleset as saved")
			}
			first.pending.timer.Stop()

			// Hand-edit config.json while pending.json sits on disk (ruleset.nft still matches RollbackSum).
			cfgPath := filepath.Join(st.Dir, store.ConfigFile)
			raw, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			edited := bytes.Replace(raw, []byte(`"America/New_York"`), []byte(`"Asia/Tokyo"`), 1)
			edited = bytes.Replace(edited, []byte(`"sshPasswords": false`), []byte(`"sshPasswords": true`), 1)
			edited = bytes.Replace(edited, []byte(`"webPort": 9443`), []byte(`"webPort": 7443`), 1)
			if !bytes.Contains(edited, []byte(`"webPort": 7443`)) {
				t.Fatal("hand edit did not change webPort")
			}
			if err := os.WriteFile(cfgPath, edited, 0o600); err != nil {
				t.Fatal(err)
			}
			calls.take()

			next, nextFR := hostEngine(t, st, calls, kernel)
			next.alive = func(int, uint64) bool { return false }
			if via == "recover" {
				if undone, err := next.Recover(ctx); err != nil || !undone {
					t.Fatalf("Recover = %v, %v", undone, err)
				}
			} else {
				rec := readRecordOf(t, st)
				rec.PID = os.Getpid() + 1
				b, _ := json.Marshal(rec)
				if err := st.WriteState(store.PendingFile, b); err != nil {
					t.Fatal(err)
				}
				clk := newWatchClock()
				next.watchNow = clk.get
				w := next.newWatcher(5 * time.Second)
				w.step(ctx)
				clk.advance(5 * time.Second)
				w.step(ctx)
			}
			if nextFR.last() != savedRes.Ruleset {
				t.Error("undo did not load saved ruleset matching RollbackSum")
			}
			wantCalls := []string{"nft", "conntrack 65536/65536", "zone America/New_York", "journal 10G 90d", "logging warning", "ssh passwords=false"}
			if got := calls.take(); !reflect.DeepEqual(got, wantCalls) {
				t.Errorf("%s asked for %q, want %q (must not use hand-edited config.json)", via, got, wantCalls)
			}
		})
	}
}

func TestRestoreSkipsOnRestoreOverUnappliedStoreAndFiresWhenCommitted(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("fires on committed revert", func(t *testing.T) {
		t.Parallel()
		e, _, _ := newEngine(t)
		restored := 0
		e.OnRestore(func() { restored++ })
		if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		next := cfg("next")
		next.System.Management.WebPort = 8443
		if _, err := e.Apply(ctx, next, ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
			t.Fatal(err)
		}
		if err := e.Revert(ctx, alice); err != nil {
			t.Fatal(err)
		}
		if restored != 1 {
			t.Errorf("onRestore called %d times on committed revert, want 1", restored)
		}
	})

	t.Run("skipped over unapplied store on revert and recover", func(t *testing.T) {
		t.Parallel()
		e, _, st := newEngine(t)
		restored := 0
		e.OnRestore(func() { restored++ })
		if _, err := e.Apply(ctx, cfg("saved"), ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		fromInit := cfg("from-init")
		fromInit.System.Management.WebPort = 8443
		initRS, err := nft.Render(fromInit)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Save(fromInit, initRS, store.Author{By: bob, Unapplied: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.Apply(ctx, fromInit, ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
			t.Fatal(err)
		}
		if err := e.Revert(ctx, alice); err != nil {
			t.Fatal(err)
		}
		if restored != 0 {
			t.Errorf("onRestore called %d times on unapplied revert, want 0", restored)
		}

		// Also skipped on Recover over an unapplied store.
		if _, err := e.Apply(ctx, fromInit, ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
			t.Fatal(err)
		}
		e.pending.timer.Stop()
		next := New(st, &fakeRunner{}, nil, slog.New(slog.DiscardHandler))
		next.OnRestore(func() { restored++ })
		if undone, err := next.Recover(ctx); err != nil || !undone {
			t.Fatalf("Recover = %v, %v", undone, err)
		}
		if restored != 0 {
			t.Errorf("onRestore called %d times on unapplied recover, want 0", restored)
		}
	})

	t.Run("fires on unapplied store without confirmed copy", func(t *testing.T) {
		t.Parallel()
		e, _, st := newEngine(t)
		restored := 0
		e.OnRestore(func() { restored++ })
		fromInit := cfg("from-init")
		initRS, err := nft.Render(fromInit)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Save(fromInit, initRS, store.Author{By: bob, Unapplied: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.Apply(ctx, cfg("next"), ApplyOptions{ConfirmTimeout: time.Hour}); err != nil {
			t.Fatal(err)
		}
		if err := e.Revert(ctx, alice); err != nil {
			t.Fatal(err)
		}
		if restored != 1 {
			t.Errorf("onRestore called %d times on no-copy revert, want 1", restored)
		}
	})
}

type recordNotifier struct {
	mu     sync.Mutex
	events []notify.Event
}

func (n *recordNotifier) Notify(ev notify.Event) {
	n.mu.Lock()
	n.events = append(n.events, ev)
	n.mu.Unlock()
}

func (n *recordNotifier) all() []notify.Event {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]notify.Event, len(n.events))
	copy(out, n.events)
	return out
}

func TestNoCopyPathExpiryNoticeAndStageRollbackError(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("expiry notice", func(t *testing.T) {
		t.Parallel()
		e, _, st := newEngine(t)
		n := &recordNotifier{}
		e.WithNotifier(n)
		fromInit := cfg("fresh-init")
		initRS, err := nft.Render(fromInit)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Save(fromInit, initRS, store.Author{By: alice, Unapplied: true}); err != nil {
			t.Fatal(err)
		}
		res, err := e.Apply(ctx, cfg("next"), ApplyOptions{ConfirmTimeout: 25 * time.Millisecond, By: alice})
		if err != nil || !res.NoFirewallRollback {
			t.Fatalf("Apply = %+v, %v; want NoFirewallRollback", res, err)
		}
		waitFor(t, func() bool { return len(n.all()) > 0 })
		ev := n.all()[0]
		want := "Its network, services and shaping files are back, but not the firewall or the router's own settings."
		if ev.Kind != notify.KindApplyReverted || !strings.Contains(ev.Detail, want) || strings.Contains(ev.Detail, "The configuration before it is back.") {
			t.Errorf("expiry notice = %+v, want detail with %q", ev, want)
		}
	})

	t.Run("stage rollback error", func(t *testing.T) {
		t.Parallel()
		st := store.New(t.TempDir())
		svc := &fakeNet{files: network.Files{}, services: true}
		e := New(st, &fakeRunner{}, &fakeNet{files: network.Files{}}, slog.New(slog.DiscardHandler)).WithServices(svc)
		fromInit := cfg("fresh-init")
		initRS, err := nft.Render(fromInit)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Save(fromInit, initRS, store.Author{By: alice, Unapplied: true}); err != nil {
			t.Fatal(err)
		}
		svc.applyOnceErr = errors.New("dnsmasq failed")
		_, err = e.Apply(ctx, cfg("next"), ApplyOptions{By: alice})
		if err == nil || !strings.Contains(err.Error(), "services apply failed, network, services and shaping files reverted: dnsmasq failed") || strings.Contains(err.Error(), "firewall and network") {
			t.Fatalf("err = %v, want stage rollback without firewall claim", err)
		}
	})
}
