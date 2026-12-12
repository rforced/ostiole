package network

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ostiole/internal/netlink"
	"ostiole/internal/netnstest"
	"ostiole/internal/testenv"
)

// settled waits until no IPv6 address on the link is tentative: the kernel
// finishes duplicate address detection in work it queues after the add, so
// an address read straight away can still carry the mark.
func settled(t *testing.T, index int) map[string]uint32 {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		addrs, err := netlink.Addrs(unix.AF_INET6)
		if err != nil {
			t.Fatal(err)
		}
		flags, tentative := map[string]uint32{}, false
		for _, a := range addrs {
			if a.LinkIndex != index {
				continue
			}
			flags[a.IPNet.String()] = a.Flags
			tentative = tentative || a.Flags&unix.IFA_F_TENTATIVE != 0
		}
		if !tentative {
			return flags
		}
		if time.Now().After(deadline) {
			t.Fatalf("addresses still tentative: %v", flags)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A deprecated address is somebody's leftover, not the one the host is
// reached at, and a seed that counted it would find two.
func TestDiscoverListsTheTransientAddresses(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	link := netnstest.Dummy(t, "tok0", "2001:db8:0:1:200:5eff:fe00:5301/64")
	old := netip.MustParsePrefix("2001:db8:0:1:aaaa:bbbb:cccc:dddd/64")
	if err := netlink.AddDynamicAddr(link.Index, old, time.Hour, 0); err != nil {
		testenv.Unavailable(t, "cannot add a deprecated address here: %v", err)
	}
	flags := settled(t, link.Index)
	// What the list has to rest on is the kernel's deprecated mark, not an
	// address that has not finished duplicate address detection.
	if flags[old.String()]&unix.IFA_F_DEPRECATED == 0 {
		t.Fatalf("%s is not deprecated: flags %#x", old, flags[old.String()])
	}
	for addr, f := range flags {
		if addr != old.String() && f&transientFlags != 0 {
			t.Fatalf("%s carries %#x beside the leftover", addr, f)
		}
	}

	links, err := Discover()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range links {
		if l.Name != "tok0" {
			continue
		}
		if want := []string{old.String()}; !slices.Equal(l.TransientAddresses, want) {
			t.Errorf("TransientAddresses = %v, want %v", l.TransientAddresses, want)
		}
		return
	}
	t.Fatal("tok0 is not in what Discover reports")
}
