package server

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"ostiole/internal/audit"
)

// loginRig is a router whose Tailscale is installed and running, with the
// interface in the saved configuration, so a login gets as far as tailscale up.
func loginRig(t *testing.T, stream string) (*pkgRig, *tsCLI) {
	t.Helper()
	cli := &tsCLI{status: tsRunningStatus, stream: stream}
	return newPkgRig(t, pkgOptions{cfg: tailscaleConfig(), cli: cli, unit: tsUnit{installed: true, active: true}}), cli
}

func logins(t *testing.T, rig *pkgRig) []audit.Event {
	t.Helper()
	events, err := rig.log.Events()
	if err != nil {
		t.Fatal(err)
	}
	var out []audit.Event
	for _, ev := range events {
		if ev.Action == audit.TailscaleLogin {
			out = append(out, ev)
		}
	}
	return out
}

// An attempt is in the log whatever came of it, since --reset has landed by
// the time it fails.
func TestTailscaleLoginIsAuditedWhateverItsOutcome(t *testing.T) {
	t.Parallel()
	t.Run("started", func(t *testing.T) {
		t.Parallel()
		rig, _ := loginRig(t, `{"AuthURL":"https://login.tailscale.com/a/abc"}`+"\n")
		rec := rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/login", map[string]string{})
		if rec.Code != http.StatusOK {
			t.Fatalf("login: %d %s", rec.Code, rec.Body)
		}
		got := logins(t, rig)
		if len(got) != 1 || got[0].Detail != "" || got[0].By.Name != "alice" {
			t.Errorf("audit = %+v, want one entry by alice with no detail", got)
		}
	})
	t.Run("refused by tailscale", func(t *testing.T) {
		t.Parallel()
		rig, _ := loginRig(t, "{\n\t\"Error\": \"invalid key: not found\"\n}\n")
		rec := rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/login", map[string]string{"authKey": "tskey-wrong"})
		if rec.Code == http.StatusOK {
			t.Fatalf("login with a refused key: %d %s", rec.Code, rec.Body)
		}
		got := logins(t, rig)
		if len(got) != 1 || got[0].Detail != "error: invalid key: not found" || got[0].By.Name != "alice" {
			t.Errorf("audit = %+v, want one entry by alice with the error", got)
		}
	})
	t.Run("the key stays out of the detail", func(t *testing.T) {
		t.Parallel()
		rig, _ := loginRig(t, `{"Error":"invalid key tskey-wrong: not found"}`+"\n")
		rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/login", map[string]string{"authKey": "tskey-wrong"})
		got := logins(t, rig)
		if len(got) != 1 || strings.Contains(got[0].Detail, "tskey-wrong") || !strings.HasPrefix(got[0].Detail, "error: invalid key ") {
			t.Errorf("audit = %+v, want the error without the key", got)
		}
	})
	t.Run("not tried", func(t *testing.T) {
		t.Parallel()
		cli := &tsCLI{status: tsRunningStatus}
		rig := newPkgRig(t, pkgOptions{cfg: tailscaleConfig(), cli: cli})
		rec := rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/login", map[string]string{})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("login with no daemon: %d %s", rec.Code, rec.Body)
		}
		if got := logins(t, rig); len(got) != 0 {
			t.Errorf("a login that never reached tailscale up was audited: %+v", got)
		}
	})
}

// An error printed early does not mean tailscale up is gone, and a push
// beside it would race what it is still doing.
func TestTailscaleLoginPushesOnlyOnceUpHasExited(t *testing.T) {
	t.Parallel()
	hold := make(chan struct{})
	release := sync.OnceFunc(func() { close(hold) })
	t.Cleanup(release)
	cli := &tsCLI{
		status: tsRunningStatus,
		stream: `{"Error":"invalid key: not found"}` + "\n",
		hold:   hold,
		upErr:  errors.New("exit status 1"),
	}
	rig := newPkgRig(t, pkgOptions{cfg: tailscaleConfig(), cli: cli, unit: tsUnit{installed: true, active: true}})
	rec := rig.send("alice", "192.0.2.1", http.MethodPost, "/api/v1/tailscale/login", map[string]string{"authKey": "tskey-wrong"})
	if rec.Code == http.StatusOK {
		t.Fatalf("login with a refused key: %d %s", rec.Code, rec.Body)
	}
	time.Sleep(100 * time.Millisecond)
	if argv, ok := cli.ran("set"); ok {
		t.Fatalf("preferences pushed while up was still running: %s", argv)
	}
	release()
	waitFor(t, func() bool {
		argv, ok := cli.ran("set")
		return ok && strings.Contains(argv, "--update-check=false")
	}, "the preferences were not pushed once up had exited")
}
