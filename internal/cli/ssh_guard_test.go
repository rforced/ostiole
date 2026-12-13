package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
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

// fakeProc is a process table for the SSH source check: each process's
// parent, the SSH_CONNECTION its environment holds, its name and its
// controlling terminal. A pid with no parent is the end of the walk. pty is
// whether the shell's own terminal is a pseudo-terminal.
type fakeProc struct {
	parent map[int]int
	conn   map[int]string
	comm   map[int]string
	tty    map[int]int
	pty    bool
}

// The device numbers of a pseudo-terminal, a console and a serial line.
const (
	pts0  = 136 << 8
	tty1  = 4<<8 | 1
	ttyS0 = 4<<8 | 64
)

// loginAbove is a shell started by an SSH login, a process of the test's own
// under it: the test, then sshd-session, then sshd, then PID 1.
func loginAbove() fakeProc {
	return fakeProc{
		parent: map[int]int{os.Getpid(): 900, 900: 800, 800: 1},
		comm:   map[int]string{900: "sshd-session", 800: "sshd"},
	}
}

// procWith has the SSH source check read this process table instead of the
// router's, and returns the pids whose environment it read.
func procWith(t *testing.T, p fakeProc) *[]int {
	t.Helper()
	read := new([]int)
	oldParent, oldVar, oldComm, oldTerminal := procParent, procVar, procComm, procTerminal
	procParent = func(pid int) int { return p.parent[pid] }
	procVar = func(pid int, name string) string {
		if name != "SSH_CONNECTION" {
			t.Errorf("the walk read %q, not only SSH_CONNECTION", name)
		}
		*read = append(*read, pid)
		return p.conn[pid]
	}
	procComm = func(pid int) string { return p.comm[pid] }
	procTerminal = func(pid int) int {
		if pid == os.Getpid() && p.pty {
			return pts0
		}
		return p.tty[pid]
	}
	t.Cleanup(func() { procParent, procVar, procComm, procTerminal = oldParent, oldVar, oldComm, oldTerminal })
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

// A config.json changed by hand is not what the router runs, which is then
// not known: whatever is applied, a list that leaves the session out is
// refused. The saved configuration applied again goes on.
func TestApplyAfterAHandEditRefusesAListThatLeavesOutTheSSHClient(t *testing.T) {
	refused := "your SSH session comes from 203.0.113.9, which the management sources of zone wan do not admit"
	for _, tc := range []struct {
		name   string
		edited []string // config.json's list after the edit; nil is no edit
		source string   // "file" and "revision" apply that list, as config.json had it before
		want   string
	}{
		{"the saved configuration again", nil, "", terminal},
		{"an edit that drops the address", []string{"203.0.113.7"}, "", refused},
		{"an edit that keeps the address", []string{"203.0.113.9", "203.0.113.8"}, "", terminal},
		{"a file that drops the address after an edit that did", []string{"203.0.113.7"}, "file", refused},
		{"a revision that drops the address after an edit that did", []string{"203.0.113.7"}, "revision", refused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, gws := cloudLink()
			seedWith(t, in, gws, nil)
			linksWith(t, cloudLinks(), nil)
			dir := t.TempDir()
			st := store.New(dir)
			if _, err := st.Save(singleWith(t, "203.0.113.7"), "", store.Author{}); err != nil {
				t.Fatal(err)
			}
			rev, err := st.Save(singleWith(t, "203.0.113.9"), "", store.Author{})
			if err != nil {
				t.Fatal(err)
			}
			if tc.edited != nil {
				raw, err := json.MarshalIndent(singleWith(t, tc.edited...), "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, store.ConfigFile), raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var args []string
			switch tc.source {
			case "file":
				args = []string{"--file", writeConfigFile(t, singleWith(t, "203.0.113.7"))}
			case "revision":
				args = []string{"--revision", rev.ID}
			}
			stdinIsNoTerminal(t)
			t.Setenv("SSH_CONNECTION", sshSession)
			out, err := runApply(t, dir, args...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q\n%s", err, tc.want, out)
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

func TestFindSSHSession(t *testing.T) {
	self := os.Getpid()
	// The test, a shell, sudo's parent, an sshd session, sshd, PID 1.
	chain := map[int]int{self: 500, 500: 400, 400: 300, 300: 200, 200: 1}
	sshd := map[int]string{300: "sshd-session", 200: "sshd"}
	cycle := map[int]int{self: 500, 500: 400, 400: 500}
	const (
		own      = "203.0.113.9 192.0.2.10"
		other    = "198.51.100.1 192.0.2.10"
		otherEnv = "198.51.100.1 1 192.0.2.10 22"
		tmux     = "no SSH login above it, as in tmux"
		pane     = "pseudo-terminal and sees no SSH_CONNECTION"
	)
	for _, tc := range []struct {
		name     string
		env      string
		p        fakeProc
		want     string // client and server, or empty for none
		unsure   string // a part of the reason, or empty
		wantRead []int
	}{
		{"its own environment", sshSession, fakeProc{parent: chain, conn: map[int]string{500: otherEnv}, comm: sshd}, own, "", nil},
		{"a shell above sudo", "", fakeProc{parent: chain, conn: map[int]string{400: sshSession}, comm: sshd}, own, "", []int{500, 400}},
		{"the nearest of two", "", fakeProc{parent: chain, conn: map[int]string{500: otherEnv, 300: sshSession}, comm: sshd}, other, "", []int{500}},
		{"none, and PID 1 is never read", "", fakeProc{parent: chain, conn: map[int]string{1: sshSession}, comm: sshd}, "", "", []int{500, 400, 300, 200}},
		{"an ancestor that cannot be read", "", fakeProc{parent: map[int]int{self: 500, 500: 400, 400: 300, 300: 200, 200: 1}, conn: map[int]string{400: sshSession}, comm: sshd}, own, "", []int{500, 400}},
		{"a parent that cannot be read", "", fakeProc{parent: map[int]int{self: 500, 500: 400}, conn: map[int]string{300: sshSession}}, "", "", []int{500, 400}},
		{"a parent that is itself", "", fakeProc{parent: map[int]int{self: 500, 500: 500}}, "", "", slices.Repeat([]int{500}, sshAncestors)},
		{"a cycle", "", fakeProc{parent: cycle}, "", "", nil},
		// A value that does not read is skipped, whoever holds it.
		{"its own value is no connection", "not a session", fakeProc{parent: chain, conn: map[int]string{500: sshSession}, comm: sshd}, own, "", []int{500}},
		{"its own value has too few fields", "203.0.113.9 50000", fakeProc{parent: chain, conn: map[int]string{500: sshSession}, comm: sshd}, own, "", []int{500}},
		{"its own value has an address that is none", "203.0.113.9 50000 nowhere 22", fakeProc{parent: chain, conn: map[int]string{500: sshSession}, comm: sshd}, own, "", []int{500}},
		{"an ancestor's value is no connection", "", fakeProc{parent: chain, conn: map[int]string{500: "garbage", 400: "1 2 3", 300: sshSession}, comm: sshd}, own, "", []int{500, 400, 300}},
		{"every value is no connection", "x", fakeProc{parent: chain, conn: map[int]string{500: "garbage", 400: "1 2 3 4"}, comm: sshd}, "", "", []int{500, 400, 300, 200}},
		// A value counts when an sshd session is above its holder.
		{"dropbear above the holder", sshSession, fakeProc{parent: chain, comm: map[int]string{200: "dropbear"}}, own, "", nil},
		{"sshd itself above the holder", sshSession, fakeProc{parent: chain, comm: map[int]string{300: "bash", 200: "sshd"}}, own, "", nil},
		{"a tmux pane started over SSH, attached again", "", fakeProc{
			parent: map[int]int{self: 500, 500: 400, 400: 1}, conn: map[int]string{500: sshSession}, comm: map[int]string{400: "tmux: server"},
		}, "", tmux, []int{500}},
		{"its own value in a screen", sshSession, fakeProc{parent: map[int]int{self: 500, 500: 400, 400: 1}, comm: map[int]string{400: "screen"}}, "", tmux, nil},
		{"mosh", "", fakeProc{
			parent: map[int]int{self: 500, 500: 400, 400: 1}, conn: map[int]string{400: sshSession}, comm: map[int]string{500: "bash", 400: "mosh-server"},
		}, "", tmux, []int{500, 400}},
		{"a subreaper that is not PID 1", "", fakeProc{
			parent: map[int]int{self: 500, 500: 400, 400: 350, 350: 1}, conn: map[int]string{500: sshSession}, comm: map[int]string{400: "systemd", 350: "systemd"},
		}, "", tmux, []int{500}},
		{"an sshd below the holder, not above it", "", fakeProc{
			parent: map[int]int{self: 500, 500: 400, 400: 1}, conn: map[int]string{400: sshSession}, comm: map[int]string{500: "sshd-session"},
		}, "", tmux, []int{500, 400}},
		// No value at all.
		{"a pseudo-terminal and no value", "", fakeProc{parent: map[int]int{self: 500, 500: 1}, pty: true}, "", pane, []int{500}},
		{"a pseudo-terminal and a value that does not read", "garbage", fakeProc{parent: map[int]int{self: 500, 500: 1}, pty: true}, "", pane, []int{500}},
		{"a tty or a serial line and no value", "", fakeProc{parent: map[int]int{self: 500, 500: 1}}, "", "", []int{500}},
		{"a pseudo-terminal under an SSH login", sshSession, fakeProc{parent: chain, comm: sshd, pty: true}, own, "", nil},
		// sudo runs the command on a pseudo-terminal of its own, below the
		// console it was started on.
		{"sudo at a console", "", fakeProc{
			parent: map[int]int{self: 500, 500: 400, 400: 300, 300: 1}, comm: map[int]string{500: "sudo", 400: "sudo", 300: "bash"},
			tty: map[int]int{500: pts0, 400: tty1, 300: tty1}, pty: true,
		}, "", "", []int{500, 400, 300}},
		{"sudo at a serial console", "", fakeProc{
			parent: map[int]int{self: 500, 500: 400, 400: 1}, tty: map[int]int{500: pts0, 400: ttyS0}, pty: true,
		}, "", "", []int{500, 400}},
		{"tmux started at the console", "", fakeProc{
			parent: map[int]int{self: 500, 500: 400, 400: 1}, comm: map[int]string{500: "bash", 400: "tmux: server"},
			tty: map[int]int{500: pts0}, pty: true,
		}, "", pane, []int{500, 400}},
		{"a console terminal on PID 1 is not read", "", fakeProc{
			parent: map[int]int{self: 500, 500: 1}, tty: map[int]int{1: tty1}, pty: true,
		}, "", pane, []int{500}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SSH_CONNECTION", tc.env)
			read := procWith(t, tc.p)
			s := findSSHSession()
			got := ""
			if s.found {
				got = s.client.String() + " " + s.server.String()
			}
			if got != tc.want {
				t.Errorf("session = %q, want %q", got, tc.want)
			}
			if (tc.unsure == "") != (s.unsure == "") || !strings.Contains(s.unsure, tc.unsure) {
				t.Errorf("unsure = %q, want one with %q", s.unsure, tc.unsure)
			}
			if s.found && s.unsure != "" {
				t.Errorf("a session that is found and unsure: %+v", s)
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

// The controlling terminal is read from the fifth field after the name, which
// may hold spaces and brackets itself.
func TestTerminalInStat(t *testing.T) {
	for _, tc := range []struct {
		name, stat string
		want       bool
	}{
		{"pts/0", "812 (bash) S 811 812 812 34816 812 4194560 1 0 0", true},
		{"pts/255, the last with the first major", "812 (bash) S 811 812 812 " + strconv.Itoa(136<<8|255) + " 812", true},
		{"pts/300, a minor past the first byte", "812 (bash) S 811 812 812 " + strconv.Itoa(44|136<<8|256<<12) + " 812", true},
		{"the last pts major", "812 (bash) S 811 812 812 " + strconv.Itoa(143<<8) + " 812", true},
		{"tty1", "1 (login) S 0 1 1 " + strconv.Itoa(4<<8|1) + " 1", false},
		{"ttyS0", "1 (login) S 0 1 1 " + strconv.Itoa(4<<8|64) + " 1", false},
		{"ttyUSB0", "1 (login) S 0 1 1 " + strconv.Itoa(188<<8) + " 1", false},
		{"the major before the pts ones", "1 (x) S 0 1 1 " + strconv.Itoa(135<<8) + " 1", false},
		{"the major after them", "1 (x) S 0 1 1 " + strconv.Itoa(144<<8) + " 1", false},
		{"no terminal", "1 (systemd) S 0 1 1 0 -1 4194560", false},
		{"a name with spaces and brackets", "812 (tmux: (server) x) S 1 812 812 34816 -1", true},
		{"a name with a bracket and no terminal", "812 (a) b) S 1 812 812 0 -1", false},
		{"too few fields", "812 (bash) S 811 812", false},
		{"no name", "812 bash S 811", false},
		{"a field that is no number", "812 (bash) S 811 812 812 pts 812", false},
		{"nothing", "", false},
	} {
		if got := pseudoTerminal(terminalInStat(tc.stat)); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	if got := terminalInStat("1 (login) S 0 1 1 " + strconv.Itoa(tty1) + " 1"); got != tty1 {
		t.Errorf("tty1 reads as %d, want %d", got, tty1)
	}
	if got := terminalInStat("1 (systemd) S 0 1 1 0 -1"); got != 0 {
		t.Errorf("no terminal reads as %d", got)
	}
}

func TestLimitsChange(t *testing.T) {
	single := func(wan ...string) *model.Config { return singleWith(t, wan...) }
	withLAN := func(wan, lan []string) *model.Config { return lanWAN(t, wan, lan) }
	moved := func() *model.Config {
		c := withLAN([]string{"203.0.113.7"}, nil)
		c.Interfaces[0].Zone, c.Interfaces[1].Zone = c.Interfaces[1].Zone, c.Interfaces[0].Zone
		return c
	}()
	off := single("203.0.113.7")
	off.Zones[0].AntiLockout.Enabled = false
	for _, tc := range []struct {
		name          string
		running, next *model.Config
		want          bool
	}{
		{"no list", single(), single(), false},
		{"the same list", single("203.0.113.7"), single("203.0.113.7"), false},
		{"the same list in another order", single("203.0.113.7", "203.0.113.8"), single("203.0.113.8", "203.0.113.7"), false},
		{"a list that is new", single(), single("203.0.113.7"), true},
		{"a list that changes", single("203.0.113.7"), single("203.0.113.8"), true},
		{"a list that grows", single("203.0.113.7"), single("203.0.113.7", "203.0.113.8"), true},
		{"a list that goes", single("203.0.113.7"), single(), false},
		{"a list that was off", off, single("203.0.113.7"), true},
		{"no running configuration", nil, single("203.0.113.7"), true},
		{"no running configuration and no list", nil, single(), false},
		{"a zone the router did not have", single("203.0.113.7"), withLAN([]string{"203.0.113.7"}, []string{"192.168.1.0/24"}), true},
		{"interfaces that moved into the zone", withLAN([]string{"203.0.113.7"}, nil), moved, true},
		{"the other zone's list changes", withLAN([]string{"203.0.113.7"}, []string{"192.168.1.0/24"}), withLAN([]string{"203.0.113.7"}, []string{"192.168.1.0/30"}), true},
		{"a list that is held where it was", withLAN([]string{"203.0.113.7"}, []string{"192.168.1.0/24"}), withLAN([]string{"203.0.113.7"}, []string{"192.168.1.0/24"}), false},
	} {
		if got := limitsChange(tc.running, tc.next); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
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
	if got := procComm(pid); got != "sleep" {
		t.Errorf("name of the child = %q", got)
	}
	if got := procParent(pid); got != os.Getpid() {
		t.Errorf("parent of the child = %d, want %d", got, os.Getpid())
	}
	if got := procParent(os.Getpid()); got != os.Getppid() {
		t.Errorf("parent of this test = %d, want %d", got, os.Getppid())
	}
	const gone = 1 << 30
	if procParent(gone) != 0 || procVar(gone, "SSH_CONNECTION") != "" || procComm(gone) != "" || procTerminal(gone) != 0 {
		t.Error("a process that does not exist has a parent, an environment or a terminal")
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
	procWith(t, fakeProc{
		parent: map[int]int{self: 500, 500: 400, 400: 300, 300: 1},
		conn:   map[int]string{500: sshSession},
		comm:   map[int]string{500: "sudo", 400: "bash", 300: "sshd-session"},
	})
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
	read := procWith(t, fakeProc{parent: map[int]int{os.Getpid(): 500}, conn: map[int]string{500: sshSession}, pty: true})
	if out, err := runInit(t, t.TempDir(), "--wan", "eth0"); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	if len(*read) != 0 {
		t.Errorf("read the environment of %v with no list to judge", *read)
	}
}

// A shell that may be in a session it cannot name refuses a change that
// limits management, and says why and how to go on. A change that leaves the
// lists as they are goes on.
func TestUnsureSessionRefusesAChangeThatLimits(t *testing.T) {
	self := os.Getpid()
	stale := fakeProc{ // a tmux pane that kept the variable of an earlier login
		parent: map[int]int{self: 500, 500: 400, 400: 1},
		conn:   map[int]string{500: sshSession},
		comm:   map[int]string{500: "bash", 400: "tmux: server"},
	}
	blank := fakeProc{parent: map[int]int{self: 500, 500: 1}, pty: true} // run0, or tmux started at the console
	const why = "this shell cannot tell where your SSH session comes from ("
	for _, tc := range []struct {
		name string
		proc fakeProc
		part string // of the reason
	}{
		{"a variable with no SSH login above it", stale, "has no SSH login above it, as in tmux, screen or mosh"},
		{"a pseudo-terminal and no variable", blank, "it is on a pseudo-terminal and sees no SSH_CONNECTION, as in tmux, run0 or machinectl shell"},
	} {
		t.Run("init, "+tc.name, func(t *testing.T) {
			in, gws := cloudLink()
			seedWith(t, in, gws, nil)
			linksWith(t, cloudLinks(), nil)
			procWith(t, tc.proc)
			dir := t.TempDir()
			out, err := runInit(t, dir, "--wan", "eth0", "--management-source", "203.0.113.9")
			if err == nil || !strings.Contains(err.Error(), why) || !strings.Contains(err.Error(), tc.part) || !strings.Contains(err.Error(), "pass --allow-lockout to go on") {
				t.Fatalf("err = %v\n%s", err, out)
			}
			if store.New(dir).Exists() {
				t.Error("a refused init wrote a configuration")
			}
			if out, err := runInit(t, dir, "--wan", "eth0", "--management-source", "203.0.113.9", "--allow-lockout"); err != nil || !store.New(dir).Exists() {
				t.Fatalf("init with the flag: %v\n%s", err, out)
			}
			if out, err := runInit(t, t.TempDir(), "--wan", "eth0"); err != nil {
				t.Errorf("init with no list: %v\n%s", err, out)
			}
		})
		t.Run("apply, "+tc.name, func(t *testing.T) {
			in, gws := cloudLink()
			seedWith(t, in, gws, nil)
			linksWith(t, cloudLinks(), nil)
			dir := t.TempDir()
			if _, err := store.New(dir).Save(singleWith(t, "203.0.113.9"), "", store.Author{}); err != nil {
				t.Fatal(err)
			}
			procWith(t, tc.proc)
			stdinIsNoTerminal(t)
			// The saved configuration again changes no list.
			if out, err := runApply(t, dir); err == nil || !strings.Contains(err.Error(), terminal) {
				t.Fatalf("apply of the saved configuration: %v, want it to go on\n%s", err, out)
			}
			file := writeConfigFile(t, singleWith(t, "203.0.113.9", "203.0.113.8"))
			if out, err := runApply(t, dir, "--file", file); err == nil || !strings.Contains(err.Error(), why) || !strings.Contains(err.Error(), tc.part) {
				t.Fatalf("apply of a changed list: %v, want a refusal\n%s", err, out)
			}
			if out, err := runApply(t, dir, "--file", file, "--allow-lockout"); err == nil || !strings.Contains(err.Error(), terminal) {
				t.Fatalf("apply with the flag: %v, want it to go on\n%s", err, out)
			}
		})
	}
}
