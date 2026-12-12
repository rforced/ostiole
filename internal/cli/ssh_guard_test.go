package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ostiole/internal/network"
	"ostiole/internal/store"
)

// linksWith has the SSH source check see these links instead of the router's.
func linksWith(t *testing.T, links []network.Link, err error) {
	t.Helper()
	old := discoverLinks
	discoverLinks = func() ([]network.Link, error) { return links, err }
	t.Cleanup(func() { discoverLinks = old })
}

func cloudLinks() []network.Link {
	return []network.Link{
		{Name: "lo", Addresses: []string{"127.0.0.1/8", "::1/128"}},
		{Name: "eth0", Addresses: []string{"192.0.2.10/24", "2001:db8:2::10/64"}},
		{Name: "eth1", Addresses: []string{"198.51.100.10/24"}},
	}
}

func TestInitRefusesSourcesThatLeaveOutTheSSHClient(t *testing.T) {
	for _, tc := range []struct {
		name    string
		env     string
		links   []network.Link
		linkErr error
		args    []string
		want    string // an error that holds it, or empty for a written configuration
	}{
		{"an address outside the list", "203.0.113.9 50000 192.0.2.10 22", cloudLinks(), nil,
			[]string{"--management-source", "203.0.113.7"},
			"your SSH session comes from 203.0.113.9, which the management sources of zone wan do not admit"},
		{"an IPv6 client of an IPv4 list", "2001:db8:ffff::5 50000 2001:db8:2::10 22", cloudLinks(), nil,
			[]string{"--management-source", "203.0.113.0/24"},
			"your SSH session comes from 2001:db8:ffff::5"},
		{"a mapped client of an IPv4 list outside it", "::ffff:203.0.113.9 50000 192.0.2.10 22", cloudLinks(), nil,
			[]string{"--management-source", "198.51.100.0/24"},
			"your SSH session comes from 203.0.113.9,"},
		{"an address inside a network of the list", "203.0.113.9 50000 192.0.2.10 22", cloudLinks(), nil,
			[]string{"--management-source", "203.0.113.0/24"}, ""},
		{"a mapped client inside the list", "::ffff:203.0.113.9 50000 192.0.2.10 22", cloudLinks(), nil,
			[]string{"--management-source", "203.0.113.9"}, ""},
		{"an IPv6 client the list holds", "2001:db8:ffff::5 50000 2001:db8:2::10 22", cloudLinks(), nil,
			[]string{"--management-source", "2001:db8:ffff::/48"}, ""},
		{"no list", "203.0.113.9 50000 192.0.2.10 22", cloudLinks(), nil, nil, ""},
		{"the flag that goes on", "203.0.113.9 50000 192.0.2.10 22", cloudLinks(), nil,
			[]string{"--management-source", "203.0.113.7", "--allow-lockout"}, ""},
		{"the console", "", cloudLinks(), nil,
			[]string{"--management-source", "203.0.113.7"}, ""},
		{"a variable that is no connection", "not an address", cloudLinks(), nil,
			[]string{"--management-source", "203.0.113.7"}, ""},
		{"a client on this machine", "127.0.0.1 50000 127.0.0.1 22", cloudLinks(), nil,
			[]string{"--management-source", "203.0.113.7"}, ""},
		{"a client that is an address of the router", "198.51.100.10 50000 192.0.2.10 22", cloudLinks(), nil,
			[]string{"--management-source", "203.0.113.7"}, ""},
		{"a server address no link carries", "203.0.113.9 50000 192.0.2.99 22", cloudLinks(), nil,
			[]string{"--management-source", "203.0.113.7"}, ""},
		{"a server address on a link the configuration lacks", "203.0.113.9 50000 198.51.100.10 22", cloudLinks(), nil,
			[]string{"--management-source", "203.0.113.7"}, ""},
		{"links that cannot be read", "203.0.113.9 50000 192.0.2.10 22", nil, errors.New("netlink"),
			[]string{"--management-source", "203.0.113.7"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, gws := cloudLink()
			seedWith(t, in, gws, nil)
			linksWith(t, tc.links, tc.linkErr)
			t.Setenv("SSH_CONNECTION", tc.env)
			dir := t.TempDir()
			out, err := runInit(t, dir, append([]string{"--wan", "eth0"}, tc.args...)...)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("init: %v\n%s", err, out)
				}
				if !store.New(dir).Exists() {
					t.Error("init wrote no configuration")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q\n%s", err, tc.want, out)
			}
			for _, hint := range []string{"add --management-source ", "--allow-lockout"} {
				if !strings.Contains(err.Error(), hint) {
					t.Errorf("the refusal lacks %q: %v", hint, err)
				}
			}
			if store.New(dir).Exists() {
				t.Error("a refused init wrote a configuration")
			}
		})
	}
}

// The router with a lan has no source list, so there is nothing to refuse and
// no link to read.
func TestInitWithALanDoesNotLookAtTheSSHClient(t *testing.T) {
	in, gws := cloudLink()
	seedWith(t, in, gws, nil)
	linksWith(t, nil, errors.New("must not be read"))
	t.Setenv("SSH_CONNECTION", "203.0.113.9 50000 192.0.2.10 22")
	if out, err := runInit(t, t.TempDir(), "--lan", "eth1", "--lan-address", "192.0.2.1/24", "--wan", "eth0"); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
}

// stdinIsNoTerminal makes the apply stop at its terminal check, short of the
// engine, once the SSH source check has passed it.
func stdinIsNoTerminal(t *testing.T) {
	t.Helper()
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = f
	t.Cleanup(func() { os.Stdin = old; f.Close() })
}

func runApply(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	cmd := newRootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(append([]string{"--config-dir", dir, "apply"}, args...))
	err := cmd.Execute()
	return out.String(), err
}

func TestApplyRefusesSourcesThatLeaveOutTheSSHClient(t *testing.T) {
	const terminal = "confirmation needs an interactive terminal"
	for _, tc := range []struct {
		name string
		env  string
		args []string
		want string
	}{
		{"an address outside the list", "203.0.113.9 50000 192.0.2.10 22", nil,
			"your SSH session comes from 203.0.113.9, which the management sources of zone wan do not admit"},
		{"an address inside the list", "203.0.113.7 50000 192.0.2.10 22", nil, terminal},
		{"the flag that goes on", "203.0.113.9 50000 192.0.2.10 22", []string{"--allow-lockout"}, terminal},
		{"the console", "", nil, terminal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, gws := cloudLink()
			seedWith(t, in, gws, nil)
			linksWith(t, cloudLinks(), nil)
			dir := t.TempDir()
			if out, err := runInit(t, dir, "--wan", "eth0", "--management-source", "203.0.113.7"); err != nil {
				t.Fatalf("init: %v\n%s", err, out)
			}
			stdinIsNoTerminal(t)
			t.Setenv("SSH_CONNECTION", tc.env)
			out, err := runApply(t, dir, tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q\n%s", err, tc.want, out)
			}
			if tc.want != terminal && !strings.Contains(err.Error(), "add 203.0.113.9 to the zone's management sources, or pass --allow-lockout") {
				t.Errorf("the refusal does not say how to add the address: %v", err)
			}
		})
	}
}

// A configuration read from a file is judged the same.
func TestApplyOfAFileIsJudgedToo(t *testing.T) {
	in, gws := cloudLink()
	seedWith(t, in, gws, nil)
	linksWith(t, cloudLinks(), nil)
	dir := t.TempDir()
	if out, err := runInit(t, dir, "--wan", "eth0", "--management-source", "203.0.113.7"); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(filepath.Join(dir, store.ConfigFile))
	if err != nil {
		t.Fatal(err)
	}
	file := t.TempDir() + "/next.json"
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	stdinIsNoTerminal(t)
	t.Setenv("SSH_CONNECTION", "203.0.113.9 50000 192.0.2.10 22")
	if out, err := runApply(t, dir, "--file", file); err == nil || !strings.Contains(err.Error(), "your SSH session comes from 203.0.113.9") {
		t.Fatalf("err = %v\n%s", err, out)
	}
}
