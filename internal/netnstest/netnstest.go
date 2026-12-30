// Package netnstest runs a test inside a fresh unprivileged user and
// network namespace, where it has the network capabilities without being
// root and can change links and routes without touching the host.
package netnstest

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ostiole/internal/netlink"
	"ostiole/internal/testenv"
)

// env marks the copy of the test binary that runs inside the namespace.
const env = "OSTIOLE_NETNS"

// Enter re-runs the calling test inside a new namespace and returns false,
// because the copy inside has done the test. In that copy it returns true.
// Because each run is isolated in its own process and namespace, Enter calls
// t.Parallel on the outer test so callers do not need to. It skips when
// unshare or a command the test needs is missing, and where the sandbox
// forbids namespaces, as Ubuntu's AppArmor does by default;
// testenv.Unavailable fails the test instead where every test must run.
func Enter(t *testing.T, needs ...string) bool {
	t.Helper()
	if os.Getenv(env) != "" {
		return true
	}
	t.Parallel()
	for _, bin := range append([]string{"unshare"}, needs...) {
		if _, err := exec.LookPath(bin); err != nil {
			testenv.Unavailable(t, "%s not installed", bin)
		}
	}
	cmd := exec.CommandContext(t.Context(), "unshare", "-Urn", os.Args[0], "-test.run", "^"+t.Name()+"$", "-test.v") //nolint:gosec // this test binary, run again
	// A race-built binary sleeps a second before it exits. The copy skips
	// it, since every namespaced test paid it once more; the outer binary
	// still sleeps.
	cmd.Env = append(os.Environ(), env+"=1", "GORACE="+strings.TrimSpace(os.Getenv("GORACE")+" atexit_sleep_ms=0"))
	out, err := cmd.CombinedOutput()
	if err == nil {
		return false
	}
	// Only unshare's own complaint means namespaces are refused; a test
	// inside one may print the same words about something else.
	for line := range strings.SplitSeq(string(out), "\n") {
		if strings.HasPrefix(line, "unshare:") && (strings.Contains(line, "uid_map") || strings.Contains(line, "Operation not permitted")) {
			testenv.Unavailable(t, "unprivileged namespaces are not allowed here: %s", strings.TrimSpace(line))
		}
	}
	t.Fatalf("inside namespace: %v\n%s", err, out)
	return false
}

// Ruleset loads an nft ruleset into the namespace. A test that calls it
// asks Enter for nft.
func Ruleset(t *testing.T, ruleset string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(ruleset)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft: %v\n%s", err, out)
	}
}

// Dummy brings up a dummy link carrying addrs. What it is sent is dropped
// by the driver, after the kernel's hooks have seen it.
func Dummy(t *testing.T, name string, addrs ...string) netlink.Link {
	t.Helper()
	if err := netlink.AddLink(name, "dummy"); err != nil {
		t.Fatalf("add %s: %v", name, err)
	}
	link := Link(t, name)
	if err := netlink.SetLinkUp(link.Index); err != nil {
		t.Fatalf("bring %s up: %v", name, err)
	}
	for _, addr := range addrs {
		p, err := netip.ParsePrefix(addr)
		if err != nil {
			t.Fatal(err)
		}
		AddAddr(t, link.Index, p)
	}
	return Link(t, name)
}

// AddAddr puts p on an up link and, for IPv6, waits until the kernel's
// asynchronous DAD work has installed its local route. Even on loopback and
// dummy links, RTM_NEWADDR queues addrconf_dad_work and returns before the
// address leaves tentative state or enters table local.
func AddAddr(t *testing.T, link int, p netip.Prefix) {
	t.Helper()
	if err := netlink.AddAddr(link, p); err != nil {
		t.Fatalf("address %s on link %d: %v", p, link, err)
	}
	if addr := p.Addr().Unmap(); addr.Is6() {
		waitLocal(t, link, addr)
	}
}

// waitLocal waits until the kernel routes addr locally on link.
func waitLocal(t *testing.T, link int, addr netip.Addr) {
	t.Helper()
	ip := net.IP(addr.AsSlice())
	deadline := time.Now().Add(3 * time.Second)
	for {
		routes, err := netlink.RouteGet(netlink.RouteQuery{Dst: ip, Iif: link})
		if err == nil && len(routes) > 0 && routes[0].Type == unix.RTN_LOCAL {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("address %s on link %d never became local (routes=%+v, err=%v)", addr, link, routes, err)
		}
		time.Sleep(time.Millisecond)
	}
}

// Link looks a link up by name.
func Link(t *testing.T, name string) netlink.Link {
	t.Helper()
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return link
}

// VLAN makes a VLAN of 802.1Q (0x8100) or 802.1ad (0x88a8) on parent.
func VLAN(t *testing.T, name, parent string, id, proto uint16) netlink.Link {
	t.Helper()
	made(t, "vlan", name, netlink.AddVLAN(name, Link(t, parent).Index, id, proto))
	return up(t, name)
}

// Veth makes a veth pair.
func Veth(t *testing.T, name, peer string) netlink.Link {
	t.Helper()
	made(t, "veth", name, netlink.AddVeth(name, peer))
	return Link(t, name)
}

// Bridge makes a bridge with the ports named.
func Bridge(t *testing.T, name string, ports ...string) netlink.Link {
	t.Helper()
	made(t, "bridge", name, netlink.AddLink(name, "bridge"))
	for _, p := range ports {
		Enslave(t, p, name)
	}
	return up(t, name)
}

// Bond makes a bond in a BOND_MODE_* with the ports named.
func Bond(t *testing.T, name string, mode uint8, miimon uint32, ports ...string) netlink.Link {
	t.Helper()
	made(t, "bond", name, netlink.AddBond(name, mode, miimon))
	for _, p := range ports {
		Enslave(t, p, name)
	}
	return up(t, name)
}

// Enslave makes port a port of master and brings it up. A bond takes only
// a port that is down, so the port is taken down first.
func Enslave(t *testing.T, port, master string) {
	t.Helper()
	p := Link(t, port)
	if err := netlink.SetLinkDown(p.Index); err != nil {
		t.Fatalf("take %s down: %v", port, err)
	}
	if err := netlink.SetMaster(p.Index, Link(t, master).Index); err != nil {
		t.Fatalf("enslave %s to %s: %v", port, master, err)
	}
	up(t, port)
}

func up(t *testing.T, name string) netlink.Link {
	t.Helper()
	if err := netlink.SetLinkUp(Link(t, name).Index); err != nil {
		t.Fatalf("bring %s up: %v", name, err)
	}
	return Link(t, name)
}

// made reports a link that could not be made, skipping where the kernel
// lacks the kind's module.
func made(t *testing.T, kind, name string, err error) {
	t.Helper()
	if errors.Is(err, unix.EOPNOTSUPP) {
		testenv.Unavailable(t, "no %s module here: %v", kind, err)
	}
	if err != nil {
		t.Fatalf("add %s: %v", name, err)
	}
}

// NewNS makes a network namespace beside the one the test runs in, the
// far side of a cable, and returns a file that holds it open. Do runs code
// in it.
func NewNS(t *testing.T) *os.File {
	t.Helper()
	var ns *os.File
	var err error
	within(t, func() error { return unix.Unshare(unix.CLONE_NEWNET) }, func() {
		ns, err = os.Open("/proc/thread-self/ns/net")
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ns.Close() })
	return ns
}

// Do runs fn in the namespace ns holds. A socket fn opens belongs to that
// namespace for good, so what fn sets up stays there.
func Do(t *testing.T, ns *os.File, fn func()) {
	t.Helper()
	within(t, func() error { return unix.Setns(int(ns.Fd()), unix.CLONE_NEWNET) }, fn)
}

// within runs fn on this goroutine's thread after enter moves the thread
// to another namespace, and moves it back after.
func within(t *testing.T, enter func() error, fn func()) {
	t.Helper()
	runtime.LockOSThread()
	here, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	defer func() { _ = here.Close() }()
	if err := enter(); err != nil {
		runtime.UnlockOSThread()
		t.Fatalf("enter a namespace: %v", err)
	}
	defer func() {
		// A thread that cannot get back stays locked, and ends with its
		// goroutine rather than run anything else in the wrong namespace.
		if err := unix.Setns(int(here.Fd()), unix.CLONE_NEWNET); err != nil {
			panic(fmt.Sprintf("back to the test's namespace: %v", err))
		}
		runtime.UnlockOSThread()
	}()
	fn()
}
