package network

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

// replyCmd answers `systemctl is-active` with a fixed output and error and
// records what else is run.
type replyCmd struct {
	fakeCmd
	out string
	err error
}

func (r *replyCmd) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
		return []byte(r.out), r.err
	}
	return r.fakeCmd.Run(ctx, name, args...)
}

func autoWith(t *testing.T, out string, err error) (*Auto, *replyCmd) {
	t.Helper()
	cmd := &replyCmd{out: out, err: err}
	return &Auto{Networkd: &Networkd{LinkExists: allLinks, Dir: t.TempDir(), Cmd: cmd}, Log: slog.New(slog.DiscardHandler)}, cmd
}

// A systemctl that answered tells the stack's state; one that was killed or
// timed out printed nothing, and that is an error, never "stopped".
func TestAutoTellsAStoppedNetworkdFromAFailedCheck(t *testing.T) {
	t.Parallel()
	exit3 := errors.New("exit status 3")
	warning := "Warning: The unit file, source configuration file or drop-ins of systemd-networkd.service changed on disk. Run 'systemctl daemon-reload' to reload units.\n"
	for _, tc := range []struct {
		name   string
		out    string
		err    error
		active bool
		failed bool
	}{
		{"active", "active\n", nil, true, false},
		{"reloading", "reloading\n", nil, true, false},
		{"refreshing", "refreshing\n", nil, true, false},
		{"activating", "activating\n", exit3, true, false},
		{"inactive", "inactive\n", exit3, false, false},
		{"failed", "failed\n", exit3, false, false},
		{"deactivating", "deactivating\n", exit3, false, true},
		{"maintenance", "maintenance\n", exit3, false, false},
		{"warning before active", warning + "active\n", nil, true, false},
		{"warning before inactive", warning + "inactive\n", exit3, false, false},
		{"killed", "", errors.New("signal: interrupt"), false, true},
		{"timed out", "", context.DeadlineExceeded, false, true},
		{"warning before deactivating", warning + "deactivating\n", exit3, false, true},
		{"no bus", "Failed to connect to bus: No such file or directory\n", errors.New("exit status 1"), false, true},
		{"only a warning", warning, exit3, false, true},
		{"active but failing", "active\n", exit3, false, true},
		{"silent success", "", nil, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, _ := autoWith(t, tc.out, tc.err)
			active, err := a.Active(context.Background())
			if active != tc.active || (err != nil) != tc.failed {
				t.Errorf("Active = %v, %v; want %v, failed=%v", active, err, tc.active, tc.failed)
			}
			if tc.name == "no bus" && (err == nil || !strings.Contains(err.Error(), "Failed to connect to bus")) {
				t.Errorf("the error leaves out what systemctl said: %v", err)
			}
		})
	}
}

// With networkd cleanly stopped there is nothing of Ostiole's to put back:
// the snapshot is nil, which a revert leaves alone. A check that failed has
// no snapshot at all, so the apply stops before it changes anything.
func TestAutoSnapshotNilWhenStoppedAndAnErrorWhenUnknown(t *testing.T) {
	t.Parallel()
	a, _ := autoWith(t, "inactive\n", errors.New("exit status 3"))
	if files, err := a.Snapshot(); err != nil || files != nil {
		t.Errorf("stopped: Snapshot = %#v, %v; want nil, nil", files, err)
	}
	a, _ = autoWith(t, "", errors.New("signal: hangup"))
	if files, err := a.Snapshot(); err == nil || files != nil {
		t.Errorf("unknown: Snapshot = %#v, %v; want an error", files, err)
	}
	for _, state := range []string{"active\n", "reloading\n", "activating\n"} {
		a, _ = autoWith(t, state, nil)
		if files, err := a.Snapshot(); err != nil || files == nil {
			t.Errorf("%q: Snapshot = %#v, %v; want the (empty) set, not nil", state, files, err)
		}
	}
}

// A networkd that is stopping, as in a restart, has no answer yet: the
// apply stops before it changes anything, and neither an apply nor a revert
// takes the units for written, or for gone, behind the restart's back.
func TestAutoStoppingNetworkdStopsTheApply(t *testing.T) {
	t.Parallel()
	a, cmd := autoWith(t, "deactivating\n", errors.New("exit status 3"))
	if files, err := a.Snapshot(); err == nil || files != nil {
		t.Errorf("Snapshot = %#v, %v; want an error", files, err)
	}
	if err := a.Apply(context.Background(), Files{"00-ostiole-eth0.network": "x"}); err == nil {
		t.Error("Apply returned nil, which a revert takes for the units being put back")
	}
	if err := a.Renew(context.Background(), "eth0", false); err == nil || errors.Is(err, ErrNotRunning) {
		t.Errorf("Renew = %v, want an error that is not ErrNotRunning", err)
	}
	if a.Name() != "none" {
		t.Errorf("Name = %q while networkd is stopping", a.Name())
	}
	for _, c := range cmd.calls {
		if c[0] == "networkctl" {
			t.Errorf("networkctl called while networkd was stopping: %v", c)
		}
	}
	if snap, _ := a.Networkd.Snapshot(); len(snap) != 0 {
		t.Error("units written while networkd was stopping")
	}
}

// A failed check is no reason to skip the units as if networkd were
// stopped, nor to start networkctl against it.
func TestAutoApplyAndRenewFailOnAFailedCheck(t *testing.T) {
	t.Parallel()
	a, cmd := autoWith(t, "", errors.New("signal: terminated"))
	files := Files{"00-ostiole-eth0.network": "x"}
	if err := a.Apply(context.Background(), files); err == nil {
		t.Error("Apply returned nil after a check that failed")
	}
	if err := a.Renew(context.Background(), "eth0", false); err == nil || errors.Is(err, ErrNotRunning) {
		t.Errorf("Renew = %v, want the check's error, not ErrNotRunning", err)
	}
	if a.Name() != "none" {
		t.Errorf("Name = %q after a check that failed", a.Name())
	}
	for _, c := range cmd.calls {
		if c[0] == "networkctl" {
			t.Errorf("networkctl called after a failed check: %v", c)
		}
	}
	if snap, _ := a.Networkd.Snapshot(); len(snap) != 0 {
		t.Error("units written after a failed check")
	}
}

func TestAutoApplyLogsHandoverStateWhenNetworkdInactive(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		hook        func(context.Context) bool
		wantContain string
		wantAbsent  string
	}{
		{"nil hook", nil, "ostiole takeover --network", "ostiole host"},
		{"false hook", func(context.Context) bool { return false }, "ostiole takeover --network", "ostiole host"},
		{"true hook", func(context.Context) bool { return true }, "ostiole host", "ostiole takeover --network"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			a, _ := autoWith(t, "inactive\n", errors.New("exit status 3"))
			a.Log = slog.New(slog.NewTextHandler(&buf, nil))
			a.HandoverInFlight = tc.hook
			if err := a.Apply(context.Background(), Files{"00-ostiole-eth0.network": "x"}); err != nil {
				t.Fatalf("Apply = %v", err)
			}
			got := buf.String()
			if !strings.Contains(got, tc.wantContain) {
				t.Errorf("log = %q, want %q", got, tc.wantContain)
			}
			if strings.Contains(got, tc.wantAbsent) {
				t.Errorf("log = %q, must not contain %q", got, tc.wantAbsent)
			}
		})
	}
}
