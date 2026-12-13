package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ostiole/internal/arrival"
	"ostiole/internal/arrival/arrivaltest"
	"ostiole/internal/model"
	"ostiole/internal/network"
	"ostiole/internal/store"
)

// kernelWith has the SSH source check read this router instead of the real
// one.
func kernelWith(t *testing.T, k arrival.Kernel) {
	t.Helper()
	old := guardKernel
	guardKernel = k
	t.Cleanup(func() { guardKernel = old })
}

// linksWith has the SSH source check see these links, and a default route out
// of eth0, instead of the router's. A listing that fails fails the kernel's.
func linksWith(t *testing.T, links []network.Link, err error) {
	t.Helper()
	k := arrivaltest.New(links)
	k.LinksErr = err
	kernelWith(t, k)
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

// secondUplink is cloudLinks with a default route on eth1 too, which makes it
// a second line the configuration does not know.
func secondUplink() *arrivaltest.Kernel {
	k := arrivaltest.New(cloudLinks())
	k.Uplink4 = []string{"eth0", "eth1"}
	return k
}

// blindKernel can name no link and no route.
func blindKernel() *arrivaltest.Kernel {
	return &arrivaltest.Kernel{LinksErr: errors.New("netlink"), RouteErr: errors.New("no route")}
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
		kernel  *arrivaltest.Kernel // instead of the links, when set
		args    []string
		want    string // an error that holds it, or empty for a written configuration
	}{
		{"an address outside the list", "203.0.113.9 50000 192.0.2.10 22", cloudLinks(), nil, nil,
			[]string{"--management-source", "203.0.113.7"},
			"your SSH session comes from 203.0.113.9, which the management sources of zone wan do not admit"},
		{"an IPv6 client of an IPv4 list", "2001:db8:ffff::5 50000 2001:db8:2::10 22", cloudLinks(), nil, nil,
			[]string{"--management-source", "203.0.113.0/24"},
			"your SSH session comes from 2001:db8:ffff::5"},
		{"a mapped client of an IPv4 list outside it", "::ffff:203.0.113.9 50000 192.0.2.10 22", cloudLinks(), nil, nil,
			[]string{"--management-source", "198.51.100.0/24"},
			"your SSH session comes from 203.0.113.9,"},
		{"an address inside a network of the list", "203.0.113.9 50000 192.0.2.10 22", cloudLinks(), nil, nil,
			[]string{"--management-source", "203.0.113.0/24"}, ""},
		{"a mapped client inside the list", "::ffff:203.0.113.9 50000 192.0.2.10 22", cloudLinks(), nil, nil,
			[]string{"--management-source", "203.0.113.9"}, ""},
		{"an IPv6 client the list holds", "2001:db8:ffff::5 50000 2001:db8:2::10 22", cloudLinks(), nil, nil,
			[]string{"--management-source", "2001:db8:ffff::/48"}, ""},
		{"no list", "203.0.113.9 50000 192.0.2.10 22", cloudLinks(), nil, nil, nil, ""},
		{"the flag that goes on", "203.0.113.9 50000 192.0.2.10 22", cloudLinks(), nil, nil,
			[]string{"--management-source", "203.0.113.7", "--allow-lockout"}, ""},
		{"the console", "", cloudLinks(), nil, nil,
			[]string{"--management-source", "203.0.113.7"}, ""},
		{"a variable that is no connection", "not an address", cloudLinks(), nil, nil,
			[]string{"--management-source", "203.0.113.7"}, ""},
		{"a client on this machine", "127.0.0.1 50000 127.0.0.1 22", cloudLinks(), nil, nil,
			[]string{"--management-source", "203.0.113.7"}, ""},
		{"a client that is an address of the router", "198.51.100.10 50000 192.0.2.10 22", cloudLinks(), nil, nil,
			[]string{"--management-source", "203.0.113.7"}, ""},
		// The kernel's route to the client names the interface, whichever
		// address it opened.
		{"a server address no link carries", "203.0.113.9 50000 192.0.2.99 22", cloudLinks(), nil, nil,
			[]string{"--management-source", "203.0.113.7"},
			"your SSH session comes from 203.0.113.9, which the management sources of zone wan do not admit, so"},
		{"a server address on another uplink the configuration lacks", "203.0.113.9 50000 198.51.100.10 22", nil, nil, secondUplink(),
			[]string{"--management-source", "203.0.113.7"}, ""},
		{"links that cannot be read, and a route that names the interface", "203.0.113.9 50000 192.0.2.10 22", nil, errors.New("netlink"), nil,
			[]string{"--management-source", "203.0.113.7"},
			"your SSH session comes from 203.0.113.9, which the management sources of zone wan do not admit, so"},
		{"nothing that names the interface", "203.0.113.9 50000 192.0.2.10 22", nil, nil, blindKernel(),
			[]string{"--management-source", "203.0.113.7"},
			"which the management sources of zone wan do not admit, and this check could not tell which interface it came in on"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, gws := cloudLink()
			seedWith(t, in, gws, nil)
			linksWith(t, tc.links, tc.linkErr)
			if tc.kernel != nil {
				kernelWith(t, tc.kernel)
			}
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

// writeConfigFile saves a configuration as a file apply --file reads.
func writeConfigFile(t *testing.T, cfg *model.Config) string {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "next.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

// singleWith is the one-interface configuration of cloudLink, limited to the
// sources.
func singleWith(t *testing.T, sources ...string) *model.Config {
	t.Helper()
	in, gws := cloudLink()
	cfg, err := model.StarterSingle(model.SingleOptions{Interface: in, Gateways: gws, WebPort: 9443, ManagementSources: sources})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

const terminal = "confirmation needs an interactive terminal"

// An apply is refused when it takes the session's address out of a list that
// held it, and not otherwise: a file that keeps the lists as they are goes on
// from any address.
func TestApplyRefusesSourcesThatLeaveOutTheSSHClient(t *testing.T) {
	for _, tc := range []struct {
		name  string
		saved []string // the saved configuration's list
		next  []string // the file's list; none applies the saved configuration
		env   string
		args  []string
		want  string
	}{
		{"a list that drops the address", []string{"203.0.113.9"}, []string{"203.0.113.7"}, sshSession, nil,
			"your SSH session comes from 203.0.113.9, which the management sources of zone wan do not admit"},
		{"a list that holds the address", []string{"203.0.113.9"}, []string{"203.0.113.9", "203.0.113.7"}, sshSession, nil, terminal},
		{"a list the address was out of before", []string{"203.0.113.7"}, []string{"203.0.113.8"}, sshSession, nil, terminal},
		{"the saved configuration again", []string{"203.0.113.7"}, nil, sshSession, nil, terminal},
		{"the flag that goes on", []string{"203.0.113.9"}, []string{"203.0.113.7"}, sshSession, []string{"--allow-lockout"}, terminal},
		{"the console", []string{"203.0.113.9"}, []string{"203.0.113.7"}, "", nil, terminal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, gws := cloudLink()
			seedWith(t, in, gws, nil)
			linksWith(t, cloudLinks(), nil)
			dir := t.TempDir()
			if _, err := store.New(dir).Save(singleWith(t, tc.saved...), "", store.Author{}); err != nil {
				t.Fatal(err)
			}
			args := tc.args
			if tc.next != nil {
				args = append([]string{"--file", writeConfigFile(t, singleWith(t, tc.next...))}, args...)
			}
			stdinIsNoTerminal(t)
			t.Setenv("SSH_CONNECTION", tc.env)
			out, err := runApply(t, dir, args...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q\n%s", err, tc.want, out)
			}
			if tc.want != terminal && !strings.Contains(err.Error(), "add 203.0.113.9 to the zone's management sources, or pass --allow-lockout") {
				t.Errorf("the refusal does not say how to add the address: %v", err)
			}
		})
	}
}

// A draft is validated before the guard reads its lists: one it cannot read
// would be refused as leaving the session out.
func TestApplyReportsABadSourceBeforeJudgingIt(t *testing.T) {
	in, gws := cloudLink()
	seedWith(t, in, gws, nil)
	linksWith(t, cloudLinks(), nil)
	dir := t.TempDir()
	if _, err := store.New(dir).Save(singleWith(t), "", store.Author{}); err != nil {
		t.Fatal(err)
	}
	bad := singleWith(t)
	bad.Zones[0].AntiLockout.Sources = []string{"203.0.113.999"}
	stdinIsNoTerminal(t)
	t.Setenv("SSH_CONNECTION", sshSession)
	out, err := runApply(t, dir, "--file", writeConfigFile(t, bad))
	if err == nil || !strings.Contains(err.Error(), "invalid address") || strings.Contains(err.Error(), "lock you out") {
		t.Fatalf("err = %v, want the validation error\n%s", err, out)
	}
}

// routerAndSession is a router with a LAN on eth1 and a WAN on eth0, saved
// with open management, and the kernel it runs on.
func routerAndSession(t *testing.T, k arrival.Kernel, env string) string {
	t.Helper()
	in, gws := cloudLink()
	seedWith(t, in, gws, nil)
	kernelWith(t, k)
	dir := t.TempDir()
	open := model.Starter(model.StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0", ManagementFromWAN: true})
	if _, err := store.New(dir).Save(open, "", store.Author{}); err != nil {
		t.Fatal(err)
	}
	stdinIsNoTerminal(t)
	t.Setenv("SSH_CONNECTION", env)
	return dir
}

// lanWAN is the saved router with the zones' lists as given.
func lanWAN(t *testing.T, wan, lan []string) *model.Config {
	t.Helper()
	cfg := model.Starter(model.StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0", ManagementFromWAN: true})
	for i := range cfg.Zones {
		switch cfg.Zones[i].Name {
		case "wan":
			cfg.Zones[i].AntiLockout.Sources = wan
		case "lan":
			cfg.Zones[i].AntiLockout.Sources = lan
		}
	}
	return cfg
}

// The session is judged by the zone of the interface it came in on, which is
// not the one that holds the address it was sent to.
func TestApplyJudgesTheZoneOfTheInterfaceTheSessionCameIn(t *testing.T) {
	routed := arrivaltest.New
	link := func(name string, index int, addrs ...string) network.Link {
		return network.Link{Name: name, Index: index, Addresses: addrs}
	}
	for _, tc := range []struct {
		name   string
		kernel *arrivaltest.Kernel
		env    string
		next   *model.Config
		want   string // the zones the refusal names, or empty for none
	}{
		{
			name: "a prefix delegated to the LAN, opened over IPv6 from the internet, with an IPv4-only WAN list",
			kernel: routed([]network.Link{
				link("eth0", 2, "fe80::2/64", "192.0.2.10/24"),
				link("eth1", 3, "2001:db8:1::1/64", "192.168.1.1/24"),
			}),
			env:  "2001:db8:ffff::5 50000 2001:db8:1::1 22",
			next: lanWAN(t, []string{"203.0.113.0/24"}, nil), want: "zone wan",
		},
		{
			name: "a LAN client that opened the WAN address is judged by the LAN",
			kernel: routed([]network.Link{
				link("eth0", 2, "192.0.2.10/24"),
				link("eth1", 3, "192.168.1.1/24"),
			}),
			env:  "192.168.1.50 50000 192.0.2.10 22",
			next: lanWAN(t, []string{"203.0.113.0/24"}, nil),
		},
		{
			name: "the same client against a LAN list that leaves it out",
			kernel: routed([]network.Link{
				link("eth0", 2, "192.0.2.10/24"),
				link("eth1", 3, "192.168.1.1/24"),
			}),
			env:  "192.168.1.50 50000 192.0.2.10 22",
			next: lanWAN(t, nil, []string{"192.168.1.0/30"}), want: "zone lan",
		},
		{
			name: "a link-local session on a VLAN that shares its parent's address",
			kernel: routed([]network.Link{
				link("eth0", 2, "fe80::1/64", "192.0.2.10/24"),
				link("eth1", 3, "fe80::1/64", "192.168.1.1/24"),
			}),
			env:  "fe80::5%eth1 50000 fe80::1%eth1 22",
			next: lanWAN(t, nil, []string{"192.168.1.0/24"}), want: "zone lan",
		},
		{
			name: "a neighbour that uses an address the router holds on another link",
			kernel: routed([]network.Link{
				link("eth0", 2, "fe80::1/64", "192.0.2.10/24"),
				link("eth1", 3, "fe80::2/64", "192.168.1.1/24"),
			}),
			env:  "fe80::1%eth1 50000 fe80::2%eth1 22",
			next: lanWAN(t, nil, []string{"192.168.1.0/24"}), want: "zone lan",
		},
		{
			name: "the interface is a bridge's port in the next configuration",
			kernel: routed([]network.Link{
				link("eth0", 2, "192.0.2.10/24"),
				link("eth1", 3, "192.168.1.1/24"),
			}),
			env: "192.168.1.50 50000 192.168.1.1 22",
			next: func() *model.Config {
				c := lanWAN(t, nil, []string{"192.168.1.0/30"})
				var lan model.Interface
				for i := range c.Interfaces {
					if c.Interfaces[i].Name == "eth1" {
						lan = c.Interfaces[i]
						c.Interfaces[i].Zone = ""
						c.Interfaces[i].IPv4, c.Interfaces[i].IPv6 = model.IPv4{Mode: model.AddrNone}, model.IPv6{Mode: model.AddrNone}
					}
				}
				lan.Name, lan.Bridge = "br0", &model.Bridge{Members: []string{"eth1"}}
				c.Interfaces = append(c.Interfaces, lan)
				return c
			}(),
			want: "zone lan",
		},
		{
			name:   "nothing names the interface: every zone that is limited now",
			kernel: blindKernel(),
			env:    "203.0.113.9 50000 192.0.2.10 22",
			next:   lanWAN(t, []string{"203.0.113.128/28"}, []string{"192.168.1.0/30"}), want: "zones wan, lan",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := routerAndSession(t, tc.kernel, tc.env)
			out, err := runApply(t, dir, "--file", writeConfigFile(t, tc.next))
			if tc.want == "" {
				if err == nil || !strings.Contains(err.Error(), terminal) {
					t.Fatalf("err = %v, want it to pass the guard\n%s", err, out)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "which the management sources of "+tc.want) {
				t.Fatalf("err = %v, want a refusal naming zone %s\n%s", err, tc.want, out)
			}
		})
	}
}

// Without a way to tell the interface, an edit that leaves the lists as they
// were goes on, as it does in the web UI.
func TestApplyOfAnUnrelatedEditGoesOnWhenTheInterfaceIsNotKnown(t *testing.T) {
	dir := routerAndSession(t, blindKernel(), "203.0.113.9 50000 192.0.2.10 22")
	limited := lanWAN(t, []string{"203.0.113.0/28"}, []string{"192.168.1.0/30"})
	if _, err := store.New(dir).Save(limited, "", store.Author{}); err != nil {
		t.Fatal(err)
	}
	renamed := lanWAN(t, []string{"203.0.113.0/28"}, []string{"192.168.1.0/30"})
	renamed.System.Hostname = "fw2"
	out, err := runApply(t, dir, "--file", writeConfigFile(t, renamed))
	if err == nil || !strings.Contains(err.Error(), terminal) {
		t.Fatalf("err = %v, want the guard to let it go on\n%s", err, out)
	}
}

const sshSession = "203.0.113.9 50000 192.0.2.10 22"

func TestSSHClientComesFromTheNearestAncestorThatHasOne(t *testing.T) {
	self := os.Getpid()
	chain := map[int]int{self: 500, 500: 400, 400: 300, 300: 1}
	cycle := map[int]int{self: 500, 500: 400, 400: 500}
	const (
		own      = "203.0.113.9 192.0.2.10"
		other    = "198.51.100.1 192.0.2.10"
		otherEnv = "198.51.100.1 1 192.0.2.10 22"
	)
	for _, tc := range []struct {
		name     string
		env      string
		parent   map[int]int
		conn     map[int]string
		want     string // client and server, or empty for none
		wantRead []int
	}{
		{"its own environment", sshSession, chain, map[int]string{500: otherEnv}, own, nil},
		{"a shell above sudo", "", chain, map[int]string{400: sshSession}, own, []int{500, 400}},
		{"the nearest of two", "", chain, map[int]string{500: otherEnv, 300: sshSession}, other, []int{500}},
		{"none, and PID 1 is never read", "", chain, map[int]string{1: sshSession}, "", []int{500, 400, 300}},
		{"an ancestor that cannot be read", "", map[int]int{self: 500, 500: 400, 400: 300}, map[int]string{300: sshSession}, own, []int{500, 400, 300}},
		{"a parent that cannot be read", "", map[int]int{self: 500, 500: 400}, map[int]string{300: sshSession}, "", []int{500, 400}},
		{"a parent that is itself", "", map[int]int{self: 500, 500: 500}, nil, "", slices.Repeat([]int{500}, sshAncestors)},
		{"a cycle", "", cycle, nil, "", nil},
		// A value that does not read is skipped, whoever holds it.
		{"its own value is no connection", "not a session", chain, map[int]string{500: sshSession}, own, []int{500}},
		{"its own value has too few fields", "203.0.113.9 50000", chain, map[int]string{500: sshSession}, own, []int{500}},
		{"its own value has an address that is none", "203.0.113.9 50000 nowhere 22", chain, map[int]string{500: sshSession}, own, []int{500}},
		{"an ancestor's value is no connection", "", chain, map[int]string{500: "garbage", 400: "1 2 3", 300: sshSession}, own, []int{500, 400, 300}},
		{"every value is no connection", "x", chain, map[int]string{500: "garbage", 400: "1 2 3 4"}, "", []int{500, 400, 300}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SSH_CONNECTION", tc.env)
			read := procWith(t, tc.parent, tc.conn)
			got := ""
			if c, s, ok := sshClient(); ok {
				got = c.String() + " " + s.String()
			}
			if got != tc.want {
				t.Errorf("sshClient() = %q, want %q", got, tc.want)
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
	// An entry past the 64 KiB a line scanner takes comes before the one asked
	// for.
	cmd.Env = []string{"BIG=" + strings.Repeat("x", 100_000), "OTHER_SSH_CONNECTION=elsewhere", "SSH_CONNECTION=" + sshSession, "EMPTY="}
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

func TestEnvironValue(t *testing.T) {
	env := "A=1\x00OTHER_SSH_CONNECTION=elsewhere\x00SSH_CONNECTION=" + sshSession + "\x00SSH_CONNECTION=second\x00LAST=7"
	for _, tc := range []struct {
		name      string
		raw       string
		truncated bool
		want      string
	}{
		{"the first entry of that name", env, false, sshSession},
		{"an entry with no ending", "A=1\x00SSH_CONNECTION=" + sshSession, false, sshSession},
		{"an entry cut short by the bound", "A=1\x00SSH_CONNECTION=203.0.113", true, ""},
		{"an entry whole before the cut", "SSH_CONNECTION=" + sshSession + "\x00LAS", true, sshSession},
		{"a cut with no entry whole", "SSH_CONNECTION=203.0.1", true, ""},
		{"a name with no value", "SSH_CONNECTION\x00A=1\x00", false, ""},
		{"an empty value", "SSH_CONNECTION=\x00", false, ""},
		{"nothing", "", false, ""},
	} {
		if got := environValue([]byte(tc.raw), "SSH_CONNECTION", tc.truncated); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	if got := environValue([]byte(env), "LAST", false); got != "7" {
		t.Errorf("the last entry = %q", got)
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
