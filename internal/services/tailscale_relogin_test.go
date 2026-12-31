package services

import (
	"os"
	"path/filepath"
	"testing"

	"ostiole/internal/network"
	"ostiole/internal/tailscale"
)

func TestTailscaleReloginStore(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := TailscaleRelogin{Dir: dir}

	if _, ok := store.Load(); ok {
		t.Fatal("Load on missing file = true")
	}
	want := tailscale.Pending{Invocation: "inv-123", Key: "nodekey:abc"}
	if err := store.Save(want); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, tailscaleReloginName)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("mode = %o, want 0600", perm)
	}
	got, ok := store.Load()
	if !ok || got != want {
		t.Fatalf("Load = %+v, %v; want %+v", got, ok, want)
	}

	// An unparseable file is removed on Load.
	if err := os.WriteFile(path, []byte("{bad json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.Load(); ok {
		t.Fatal("Load on bad json = true")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("bad json file was not removed: %v", err)
	}

	// Atomic write fails cleanly without leaving a partial file when dir is not writable.
	lockedDir := filepath.Join(t.TempDir(), "ro")
	if err := os.MkdirAll(lockedDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(lockedDir, 0o700) })
	roStore := TailscaleRelogin{Dir: lockedDir}
	if err := roStore.Save(want); err == nil {
		// Root ignores directory mode; skip only the read-only failure check as root.
		if os.Geteuid() != 0 {
			t.Fatal("Save in read-only dir succeeded")
		}
	} else {
		entries, _ := os.ReadDir(lockedDir)
		if len(entries) != 0 {
			t.Errorf("failed Save left files behind: %v", entries)
		}
	}

	// Forget removes the file and is idempotent.
	if err := store.Save(want); err != nil {
		t.Fatal(err)
	}
	if err := store.Forget(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("Forget left file: %v", err)
	}
	if err := store.Forget(); err != nil {
		t.Errorf("second Forget = %v", err)
	}
}

func TestTailscaleWithdrawForgetsRelogin(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ts := &Tailscale{Dir: dir, Cmd: &fakeCmd{}, LookPath: func(string) string { return "/usr/sbin/tailscaled" }}
	// Seed env and prefs so Apply takes the withdraw path.
	if err := os.WriteFile(filepath.Join(dir, tailscaleEnvName), []byte("PORT=41641\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, tailscalePrefsName), []byte("--ssh=false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ts.ReloginStore().Save(tailscale.Pending{Invocation: "inv-1", Key: "nodekey:1"}); err != nil {
		t.Fatal(err)
	}
	if err := ts.Apply(t.Context(), network.Files{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := ts.ReloginStore().Load(); ok {
		t.Error("withdraw left relogin.json behind")
	}
}
