package sshd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fakeRun is every command this package is allowed to run under test.
// Nothing reaches the machine running the test: a real `sshd -t` here
// would be reading somebody's workstation.
type fakeRun struct {
	out   map[string]string
	fail  map[string]bool
	calls []string
}

func (f *fakeRun) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	line := strings.TrimSpace(name + " " + strings.Join(args, " "))
	f.calls = append(f.calls, line)
	if f.fail[line] {
		return []byte("bad configuration"), errors.New("failed")
	}
	return []byte(f.out[line]), nil
}

func (f *fakeRun) ran(want string) bool {
	return slices.Contains(f.calls, want)
}

// router is a filesystem with sshd set up the way a cloud image leaves
// it: the main file says no passwords, and the drop-in cloud-init wrote
// says yes and wins.
func router(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("usr/sbin/sshd", "#!/bin/sh\n")
	write("etc/ssh/sshd_config", "# comment\nInclude /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\n")
	write("etc/ssh/sshd_config.d/50-cloud-init.conf", "PasswordAuthentication yes\n")
	write("etc/cloud/cloud.cfg.d/95_ds-vultr.cfg", "ssh_pwauth: 1\n")
	return root
}

func TestApplyWritesTheDropInThatWins(t *testing.T) {
	t.Parallel()
	root := router(t)
	run := &fakeRun{out: map[string]string{"systemctl is-active ssh.service": "active"}}
	s := System{Run: run, FS: root}

	if err := s.Apply(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(root, DropIn))
	if err != nil || !strings.Contains(string(raw), "PasswordAuthentication no") {
		t.Fatalf("drop-in = %q, %v", raw, err)
	}
	if raw, err := os.ReadFile(filepath.Join(root, CloudInitDropIn)); err != nil || !strings.Contains(string(raw), "ssh_pwauth: false") {
		t.Errorf("cloud-init pin = %q, %v", raw, err)
	}
	if !run.ran(filepath.Join(root, "usr/sbin/sshd") + " -t") {
		t.Errorf("the configuration was not checked: %v", run.calls)
	}
	if !run.ran("systemctl reload ssh.service") {
		t.Errorf("sshd was not reloaded: %v", run.calls)
	}

	// An apply that agrees with the router changes nothing and reloads
	// nothing, because every apply runs this. It only asks sshd what it
	// reads.
	before := len(run.calls)
	if err := s.Apply(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if got := run.calls[before:]; len(got) != 1 || got[0] != filepath.Join(root, "usr/sbin/sshd")+" -T" {
		t.Errorf("a second apply ran %v", got)
	}

	// Allowing passwords again takes both files away.
	if err := s.Apply(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{DropIn, CloudInitDropIn} {
		if _, err := os.Stat(filepath.Join(root, p)); err == nil {
			t.Errorf("%s is still there", p)
		}
	}
}

// A configuration sshd rejects is put back rather than reloaded.
func TestApplyPutsBackWhatSSHDRefuses(t *testing.T) {
	t.Parallel()
	root := router(t)
	run := &fakeRun{fail: map[string]bool{filepath.Join(root, "usr/sbin/sshd") + " -t": true}}
	s := System{Run: run, FS: root}
	err := s.Apply(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "put back") {
		t.Fatalf("err = %v, want the rejection", err)
	}
	if _, err := os.Stat(filepath.Join(root, DropIn)); err == nil {
		t.Error("a rejected drop-in was left in place")
	}
}

// A main file without the Include gets one, at the top, or the drop-in
// would be decoration.
func TestApplyAddsTheIncludeWhenMissing(t *testing.T) {
	t.Parallel()
	root := router(t)
	main := filepath.Join(root, "etc/ssh/sshd_config")
	if err := os.WriteFile(main, []byte("PasswordAuthentication yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := System{Run: &fakeRun{}, FS: root}
	if err := s.Apply(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(main)
	if !strings.HasPrefix(string(raw), "# Added by ostiole") || !strings.Contains(string(raw), sshdInclude+"\nPasswordAuthentication yes") {
		t.Errorf("main file:\n%s", raw)
	}
}

// A drop-in that is in place but loses to a line read before it is not
// passwords off, and an upgrade that drops the Include does not get to
// hide behind a drop-in that has not changed.
func TestApplyChecksWhatSSHDEndsUpWith(t *testing.T) {
	t.Parallel()
	root := router(t)
	effective := filepath.Join(root, "usr/sbin/sshd") + " -T"
	run := &fakeRun{out: map[string]string{effective: "passwordauthentication no\n"}}
	s := System{Run: run, FS: root}
	if err := s.Apply(context.Background(), false); err != nil {
		t.Fatal(err)
	}

	run.out[effective] = "passwordauthentication yes\n"
	err := s.Apply(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "still accepts passwords") {
		t.Errorf("err = %v, want passwords still on", err)
	}
	// Allowing passwords asks nothing of sshd's answer.
	if err := s.Apply(context.Background(), true); err != nil {
		t.Errorf("allowing passwords: %v", err)
	}

	run.out[effective] = "passwordauthentication no\n"
	if err := s.Apply(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	main := filepath.Join(root, "etc/ssh/sshd_config")
	if err := os.WriteFile(main, []byte("PasswordAuthentication yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := len(run.calls)
	if err := s.Apply(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(main); !strings.HasPrefix(string(raw), "# Added by ostiole") {
		t.Errorf("the Include was not put back:\n%s", raw)
	}
	if !slices.Contains(run.calls[before:], filepath.Join(root, "usr/sbin/sshd")+" -t") {
		t.Errorf("the restored Include was not checked: %v", run.calls[before:])
	}
}

// State reads the effective configuration, and answers "passwords" for a
// router it cannot read at all: that is the value whose apply changes
// nothing.
func TestStateReadsTheEffectiveConfiguration(t *testing.T) {
	t.Parallel()
	root := router(t)
	run := &fakeRun{out: map[string]string{
		filepath.Join(root, "usr/sbin/sshd") + " -T": "port 22\npasswordauthentication yes\npermitrootlogin yes\n",
	}}
	passwords, readable := System{Run: run, FS: root}.State(t.Context())
	if !passwords || !readable {
		t.Errorf("passwords = %v, readable = %v", passwords, readable)
	}
	run.out[filepath.Join(root, "usr/sbin/sshd")+" -T"] = "port 22\npasswordauthentication no\n"
	if passwords, _ := (System{Run: run, FS: root}).State(t.Context()); passwords {
		t.Error("passwords are reported as allowed")
	}
	// When -T fails (idle socket-activated sshd), State falls back to -G.
	run.fail = map[string]bool{filepath.Join(root, "usr/sbin/sshd") + " -T": true}
	run.out[filepath.Join(root, "usr/sbin/sshd")+" -G"] = "port 2222\npasswordauthentication no\n"
	if passwords, readable := (System{Run: run, FS: root}).State(t.Context()); passwords || !readable {
		t.Errorf("with -G fallback: passwords = %v, readable = %v", passwords, readable)
	}

	passwords, readable = System{Run: run, FS: t.TempDir()}.State(t.Context())
	if !passwords || readable {
		t.Errorf("a router with no sshd: passwords = %v, readable = %v", passwords, readable)
	}
}

// A router with no sshd has nothing to apply and is not an error.
func TestApplyWithoutSSHDIsFine(t *testing.T) {
	t.Parallel()
	if err := (System{Run: &fakeRun{}, FS: t.TempDir()}).Apply(context.Background(), false); err != nil {
		t.Fatal(err)
	}
}

func TestPortsReadsTheEffectiveConfiguration(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name         string
		outT         string
		outG         string
		failT        bool
		failG        bool
		noSSHD       bool
		wantPorts    []uint16
		wantPort     uint16
		wantReadable bool
	}{
		{
			name:         "default port 22",
			outT:         "port 22\nlistenaddress [::]:22\nlistenaddress 0.0.0.0:22\n",
			wantPorts:    []uint16{22},
			wantPort:     22,
			wantReadable: true,
		},
		{
			name:         "custom single port",
			outT:         "port 2222\nlistenaddress [::]:2222\nlistenaddress 0.0.0.0:2222\n",
			wantPorts:    []uint16{2222},
			wantPort:     2222,
			wantReadable: true,
		},
		{
			name:         "multiple Port lines without ListenAddress",
			outT:         "port 2222\nport 2200\n",
			wantPorts:    []uint16{2222, 2200},
			wantPort:     2222,
			wantReadable: true,
		},
		{
			name:         "multiple Port lines including 22",
			outT:         "port 2222\nport 22\n",
			wantPorts:    []uint16{2222, 22},
			wantPort:     22,
			wantReadable: true,
		},
		{
			name:         "ListenAddress overrides Port",
			outT:         "port 22\nlistenaddress 192.0.2.10:2222\nlistenaddress [2001:db8::1]:2222\n",
			wantPorts:    []uint16{2222},
			wantPort:     2222,
			wantReadable: true,
		},
		{
			name:         "ListenAddress IPv4, IPv6 and rdomain",
			outT:         "port 22\nlistenaddress 192.0.2.10:2222\nlistenaddress [2001:db8::1]:2200 rdomain vrf0\nlistenaddress 192.0.2.11:2222\n",
			wantPorts:    []uint16{2222, 2200},
			wantPort:     2222,
			wantReadable: true,
		},
		{
			name:         "ListenAddress with 22 among others",
			outT:         "port 2222\nlistenaddress 192.0.2.10:2222\nlistenaddress [2001:db8::1]:22\n",
			wantPorts:    []uint16{2222, 22},
			wantPort:     22,
			wantReadable: true,
		},
		{
			name:         "ListenAddress without port falls back to Port",
			outT:         "port 2222\nlistenaddress 0.0.0.0\nlistenaddress ::\n",
			wantPorts:    []uint16{2222},
			wantPort:     2222,
			wantReadable: true,
		},
		{
			name:         "sshd -T fails and -G succeeds",
			failT:        true,
			outG:         "port 2222\nlistenaddress [::]:2222\n",
			wantPorts:    []uint16{2222},
			wantPort:     2222,
			wantReadable: true,
		},
		{
			name:      "invalid ports fall back to 22",
			outT:      "port 0\nport 70000\nlistenaddress 0.0.0.0:0\n",
			wantPorts: []uint16{22},
			wantPort:  22,
		},
		{
			name:      "sshd -T and -G error falls back to 22",
			failT:     true,
			failG:     true,
			wantPorts: []uint16{22},
			wantPort:  22,
		},
		{
			name:      "no sshd binary falls back to 22",
			noSSHD:    true,
			wantPorts: []uint16{22},
			wantPort:  22,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			if !tc.noSSHD {
				root = router(t)
			}
			bin := filepath.Join(root, "usr/sbin/sshd")
			run := &fakeRun{
				out:  map[string]string{bin + " -T": tc.outT, bin + " -G": tc.outG},
				fail: map[string]bool{bin + " -T": tc.failT, bin + " -G": tc.failG},
			}
			s := System{Run: run, FS: root}
			eff := s.Read(t.Context())
			if !slices.Equal(eff.Ports, tc.wantPorts) || eff.Port() != tc.wantPort || eff.Readable != tc.wantReadable {
				t.Errorf("Read() = %+v, want ports %v port %d readable %v", eff, tc.wantPorts, tc.wantPort, tc.wantReadable)
			}
		})
	}
}
