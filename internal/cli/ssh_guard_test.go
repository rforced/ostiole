package cli

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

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

// procWith has the SSH source check read these parents and SSH_CONNECTION
// values instead of the process table, and returns the pids whose environment
// it read. A pid with no parent is the end of the walk.
func procWith(t *testing.T, parent map[int]int, conn map[int]string) *[]int {
	t.Helper()
	read := new([]int)
	oldParent, oldVar := procParent, procVar
	procParent = func(pid int) int { return parent[pid] }
	procVar = func(pid int, name string) string {
		if name != "SSH_CONNECTION" {
			t.Errorf("the walk read %q, not only SSH_CONNECTION", name)
		}
		*read = append(*read, pid)
		return conn[pid]
	}
	t.Cleanup(func() { procParent, procVar = oldParent, oldVar })
	return read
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

const sshSession = "203.0.113.9 50000 192.0.2.10 22"

func TestSSHConnectionComesFromTheNearestAncestorThatHasIt(t *testing.T) {
	self := os.Getpid()
	chain := map[int]int{self: 500, 500: 400, 400: 300, 300: 1}
	cycle := map[int]int{self: 500, 500: 400, 400: 500}
	for _, tc := range []struct {
		name     string
		env      string
		parent   map[int]int
		conn     map[int]string
		want     string
		wantRead []int
	}{
		{"its own environment", sshSession, chain, map[int]string{500: "ancestor"}, sshSession, nil},
		{"a shell above sudo", "", chain, map[int]string{400: sshSession}, sshSession, []int{500, 400}},
		{"the nearest of two", "", chain, map[int]string{500: "198.51.100.1 1 192.0.2.10 22", 300: sshSession}, "198.51.100.1 1 192.0.2.10 22", []int{500}},
		{"none, and PID 1 is never read", "", chain, map[int]string{1: sshSession}, "", []int{500, 400, 300}},
		{"an ancestor that cannot be read", "", map[int]int{self: 500, 500: 400, 400: 300}, map[int]string{300: sshSession}, sshSession, []int{500, 400, 300}},
		{"a parent that cannot be read", "", map[int]int{self: 500, 500: 400}, map[int]string{300: sshSession}, "", []int{500, 400}},
		{"a parent that is itself", "", map[int]int{self: 500, 500: 500}, nil, "", slices.Repeat([]int{500}, sshAncestors)},
		{"a cycle", "", cycle, nil, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SSH_CONNECTION", tc.env)
			read := procWith(t, tc.parent, tc.conn)
			if got := sshConnection(); got != tc.want {
				t.Errorf("sshConnection() = %q, want %q", got, tc.want)
			}
			if tc.name == "a cycle" {
				if len(*read) != sshAncestors {
					t.Errorf("a cycle was walked %d steps, want the bound %d", len(*read), sshAncestors)
				}
				return
			}
			if !slices.Equal(*read, tc.wantRead) {
				t.Errorf("read the environment of %v, want %v", *read, tc.wantRead)
			}
		})
	}
}

// The readers of the process table, on a child of this test that has an
// environment of its own.
func TestProcessReadersSeeAChild(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	cmd.Env = []string{"OTHER_SSH_CONNECTION=elsewhere", "SSH_CONNECTION=" + sshSession, "EMPTY="}
	if err := cmd.Start(); err != nil {
		t.Skipf("no sleep to run: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	pid := cmd.Process.Pid
	// The kernel fills in the environment of a process a moment after its
	// parent is let go.
	got := procVar(pid, "SSH_CONNECTION")
	for range 200 {
		if got != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
		got = procVar(pid, "SSH_CONNECTION")
	}
	if got != sshSession {
		t.Errorf("SSH_CONNECTION of the child = %q", got)
	}
	for _, name := range []string{"CONNECTION", "SSH_CONNECTIO", "NOT_SET"} {
		if got := procVar(pid, name); got != "" {
			t.Errorf("%s of the child = %q, want none", name, got)
		}
	}
	if got := procParent(pid); got != os.Getpid() {
		t.Errorf("parent of the child = %d, want %d", got, os.Getpid())
	}
	if got := procParent(os.Getpid()); got != os.Getppid() {
		t.Errorf("parent of this test = %d, want %d", got, os.Getppid())
	}
	const gone = 1 << 30
	if procParent(gone) != 0 || procVar(gone, "SSH_CONNECTION") != "" {
		t.Error("a process that does not exist has a parent or an environment")
	}
}

// A command run through sudo has no SSH_CONNECTION of its own, and the check
// finds the session above it.
func TestInitAndApplyFindTheSessionAboveSudo(t *testing.T) {
	in, gws := cloudLink()
	seedWith(t, in, gws, nil)
	linksWith(t, cloudLinks(), nil)
	self := os.Getpid()
	procWith(t, map[int]int{self: 500, 500: 400, 400: 1}, map[int]string{500: sshSession})
	dir := t.TempDir()
	out, err := runInit(t, dir, "--wan", "eth0", "--management-source", "203.0.113.7")
	if err == nil || !strings.Contains(err.Error(), "your SSH session comes from 203.0.113.9") {
		t.Fatalf("init: %v\n%s", err, out)
	}
	if store.New(dir).Exists() {
		t.Error("a refused init wrote a configuration")
	}
	if out, err := runInit(t, dir, "--wan", "eth0", "--management-source", "203.0.113.9"); err != nil {
		t.Fatalf("init with the address: %v\n%s", err, out)
	}
	stdinIsNoTerminal(t)
	if out, err := runApply(t, dir); err == nil || !strings.Contains(err.Error(), "terminal") {
		t.Fatalf("apply with the address: %v\n%s", err, out)
	}
}

// With no source list the walk up the process table does not even start.
func TestNoSourceListMeansNoWalk(t *testing.T) {
	in, gws := cloudLink()
	seedWith(t, in, gws, nil)
	read := procWith(t, map[int]int{os.Getpid(): 500}, map[int]string{500: sshSession})
	if out, err := runInit(t, t.TempDir(), "--wan", "eth0"); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	if len(*read) != 0 {
		t.Errorf("read the environment of %v with no list to judge", *read)
	}
}
