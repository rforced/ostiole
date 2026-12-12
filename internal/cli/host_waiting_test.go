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
		"systemd-networkd, waiting to be confirmed",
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
