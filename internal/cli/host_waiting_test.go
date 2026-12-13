package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"ostiole/internal/host"
)

// While the revert timer is armed networkd has the addresses and the old
// manager is masked, so the report says a handover is waiting and not that
// nobody owns them.
func TestPrintHostSaysAHandoverIsWaiting(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	printHost(cmd, host.Report{Network: host.NetworkState{
		Networkd: "active", Backend: "networkd", Pending: true, Managers: []string{"NetworkManager"},
	}})
	for _, want := range []string{
		"owned by the network service, waiting to be confirmed",
		"replaced, restored unless confirmed: NetworkManager",
		"a handover is waiting: ostiole takeover --network --confirm",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "does not drive") || strings.Contains(out.String(), "still running") {
		t.Errorf("a waiting handover reads as nobody's or the manager's:\n%s", out.String())
	}
}

// With networkd stopped under an armed revert nothing is waiting either: the
// report says the service is stopped and the revert puts the old manager
// back, and points at no confirm.
func TestPrintHostSaysTheNetworkServiceIsStoppedUnderAnArmedRevert(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	printHost(cmd, host.Report{Network: host.NetworkState{
		Networkd: "inactive", Backend: "networkd", Pending: true,
	}})
	for _, want := range []string{
		"the network service is stopped, with a revert timer armed",
		"the network service is stopped while a revert timer is armed: the revert puts the previous manager back when it fires",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, out.String())
		}
	}
	for _, bad := range []string{"--confirm", "waiting", "does not drive"} {
		if strings.Contains(out.String(), bad) {
			t.Errorf("a stopped network service reads as %q:\n%s", bad, out.String())
		}
	}
}

// Once the revert runs nothing is waiting: the previous manager is on its
// way back, and the report says so instead of pointing at a confirm that
// would answer "the revert had already started".
func TestPrintHostSaysARevertIsRunning(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	printHost(cmd, host.Report{Network: host.NetworkState{
		Networkd: "active", Backend: "networkd", Reverting: true, Managers: []string{"NetworkManager"},
	}})
	for _, want := range []string{
		"being returned to NetworkManager",
		"coming back: NetworkManager",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, out.String())
		}
	}
	for _, bad := range []string{"waiting", "--confirm", "does not drive", "still running"} {
		if strings.Contains(out.String(), bad) {
			t.Errorf("a running revert reads as %q:\n%s", bad, out.String())
		}
	}
}

// While the switch runs the addresses are changing hands, and nothing can be
// confirmed yet: the report says so, and not that nothing owns them. A switch
// run with --confirm-window 0 arms no timer, so it promises no confirm.
func TestPrintHostSaysTheSwitchIsRunning(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	printHost(cmd, host.Report{Network: host.NetworkState{
		Networkd: "active", Backend: "networkd", Switching: true, Managers: []string{"NetworkManager"},
	}})
	for _, want := range []string{
		"being handed to the network service",
		"being replaced: NetworkManager",
		"the switch is still running: once it ends, ostiole host says whether a handover is waiting",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, out.String())
		}
	}
	for _, bad := range []string{"a handover is waiting:", "--confirm", "does not drive", "still running: NetworkManager"} {
		if strings.Contains(out.String(), bad) {
			t.Errorf("a running switch reads as %q:\n%s", bad, out.String())
		}
	}
}

// The page says the same of an owner it cannot name.
func TestAddressOwnerWordsLikeThePage(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		net  host.NetworkState
		want string
	}{
		{"nobody named", host.NetworkState{Networkd: "inactive"}, "owned by something Ostiole does not drive"},
		{"a manager named", host.NetworkState{Networkd: "inactive", Managers: []string{"NetworkManager", "dhcpcd"}}, "owned by NetworkManager, dhcpcd"},
		{"Ostiole's", host.NetworkState{Networkd: "active", Owned: true}, "owned by Ostiole"},
		{"stopped under an armed revert", host.NetworkState{Networkd: "inactive", Pending: true}, "the network service is stopped, with a revert timer armed"},
		{"waiting", host.NetworkState{Networkd: "active", Pending: true}, "owned by the network service, waiting to be confirmed"},
	} {
		if got := addressOwner(c.net); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
