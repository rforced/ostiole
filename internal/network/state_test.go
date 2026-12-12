package network

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"ostiole/internal/netlink"
	"ostiole/internal/netnstest"
	"ostiole/internal/testenv"
)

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
