package cli

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"ostiole/internal/audit"
	"ostiole/internal/engine"
	"ostiole/internal/host"
	"ostiole/internal/install"
	"ostiole/internal/network"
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

func TestPrintHostForeignUnitsMentionsRemoveUnit(t *testing.T) {
	t.Parallel()
	render := func(net host.NetworkState) string {
		var out bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		printHost(cmd, host.Report{Network: net})
		return out.String()
	}

	etcUnit := network.ForeignUnit{Name: "05-eth0.network", Path: "/etc/systemd/network/05-eth0.network", Kind: "network", Scope: "etc", Severity: "shadowed"}
	runUnit := network.ForeignUnit{Name: "10-br0.netdev", Path: "/run/systemd/network/10-br0.netdev", Kind: "netdev", Scope: "run", Severity: "active"}
	otherEtcUnit := network.ForeignUnit{Name: "05-other.network", Path: "/etc/other/05-other.network", Kind: "network", Scope: "etc", Severity: "active"}

	got := render(host.NetworkState{Networkd: "active", Backend: "networkd", Owned: true, ForeignUnits: []network.ForeignUnit{etcUnit}})
	if !strings.Contains(got, "foreign units: /etc/systemd/network/05-eth0.network (shadowed); remove one with ostiole host remove-unit <file>") {
		t.Errorf("owned + /etc unit missing remove-unit hint:\n%s", got)
	}

	for _, tc := range []struct {
		name string
		net  host.NetworkState
	}{
		{"not owned", host.NetworkState{Networkd: "active", Backend: "networkd", Owned: false, ForeignUnits: []network.ForeignUnit{etcUnit}}},
		{"only /run unit", host.NetworkState{Networkd: "active", Backend: "networkd", Owned: true, ForeignUnits: []network.ForeignUnit{runUnit}}},
		{"outside /etc/systemd/network", host.NetworkState{Networkd: "active", Backend: "networkd", Owned: true, ForeignUnits: []network.ForeignUnit{otherEtcUnit}}},
	} {
		out := render(tc.net)
		if strings.Contains(out, "remove-unit") {
			t.Errorf("%s printed remove-unit hint unexpectedly:\n%s", tc.name, out)
		}
	}
}

type noopIdler struct{}

func (noopIdler) WhileIdle(fn func() error) (engine.Idle, error) { return engine.IdleRan, fn() }

type cliUnits struct{}

func (cliUnits) Run(_ context.Context, args ...string) (string, error) {
	if len(args) < 2 {
		return "", nil
	}
	if args[0] == "is-active" && len(args) > 2 {
		lines := make([]string, 0, len(args)-1)
		for _, u := range args[1:] {
			if u == install.NetworkdUnit {
				lines = append(lines, "active")
			} else {
				lines = append(lines, "inactive")
			}
		}
		return strings.Join(lines, "\n"), nil
	}
	unit := args[len(args)-1]
	switch args[0] {
	case "is-active":
		if unit == install.NetworkdUnit {
			return "active", nil
		}
		return "inactive", errors.New("inactive")
	case "is-enabled":
		if unit == install.NetworkdUnit {
			return "enabled", nil
		}
		return "not-found", errors.New("not found")
	case "cat":
		if unit == install.NetworkdUnit {
			return "[Unit]", nil
		}
		return "", errors.New("not found")
	}
	return "", nil
}

func TestHostRemoveUnitCLI(t *testing.T) {
	t.Parallel()
	cfgDir := t.TempDir()
	fsRoot := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		p := filepath.Join(fsRoot, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/systemd/network/"+network.NetworkdCatchAll, "[Match]\nName=*\n\n[Link]\nUnmanaged=yes\n")
	write("etc/systemd/network/05-a.network", "[Match]\nName=eth8\n")
	write("etc/systemd/network/05-b.network", "[Match]\nName=eth9\n")
	write("sys/class/net/lo/ifindex", "1\n")
	write("run/systemd/netif/links/1", "ADMIN_STATE=unmanaged\n")
	if err := install.SaveTakeoverRecord(cfgDir, install.TakeoverRecord{Managers: []string{"NetworkManager"}}); err != nil {
		t.Fatal(err)
	}

	g := &globals{configDir: cfgDir, netBackend: "networkd"}
	d := host.Deps{
		Root:        true,
		Units:       cliUnits{},
		Backend:     "networkd",
		Dir:         cfgDir,
		FSRoot:      fsRoot,
		Proc:        t.TempDir(),
		Locate:      func(string) string { return "" },
		DeviceState: func(string) (bool, bool, error) { return false, false, nil },
		Log:         slog.New(slog.DiscardHandler),
	}

	// Refuses paths outside /etc/systemd/network.
	for _, bad := range []string{"/run/systemd/network/10-br0.netdev", "../05-a.network", "/etc/systemd/network/sub/05-a.network"} {
		cmd := &cobra.Command{}
		cmd.SetContext(t.Context())
		if err := runHostRemoveUnit(cmd, g, d, noopIdler{}, []string{bad}, true, nil); err == nil {
			t.Errorf("expected refusal for %q", bad)
		}
	}

	// Prompt declined leaves files untouched.
	cmdDecline := &cobra.Command{}
	cmdDecline.SetContext(t.Context())
	var out, errOut bytes.Buffer
	cmdDecline.SetOut(&out)
	cmdDecline.SetErr(&errOut)
	asked := false
	decline := func(_ *cobra.Command, _ string) error {
		asked = true
		return errors.New("aborted")
	}
	if err := runHostRemoveUnit(cmdDecline, g, d, noopIdler{}, []string{"05-a.network"}, false, decline); err == nil || !asked {
		t.Fatalf("declined prompt = %v, asked=%v", err, asked)
	}
	if _, err := os.Lstat(filepath.Join(fsRoot, "etc/systemd/network/05-a.network")); err != nil {
		t.Errorf("file removed after declining prompt: %v", err)
	}

	// The prompt shows the file that would move, not a namesake elsewhere.
	write("etc/systemd/network/05-c.network", "[Match]\nName=eth7\n")
	write("sys/class/net/eth7/ifindex", "7\n")
	write("run/systemd/netif/links/7", "ADMIN_STATE=configured\nNETWORK_FILE=/etc/other/05-c.network\n")
	out.Reset()
	if err := runHostRemoveUnit(cmdDecline, g, d, noopIdler{}, []string{"05-c.network"}, false, decline); err == nil ||
		!strings.Contains(out.String(), "/etc/systemd/network/05-c.network") || strings.Contains(out.String(), "/etc/other") {
		t.Errorf("prompt for a name in two directories = %v, %q", err, out.String())
	}

	// Multiple arguments: full /etc/systemd/network path, an unlisted file (refused),
	// and a bare name (removed after continuing past the refusal).
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	out.Reset()
	errOut.Reset()
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	err := runHostRemoveUnit(cmd, g, d, noopIdler{}, []string{
		"/etc/systemd/network/05-a.network",
		"99-missing.network",
		"05-b.network",
	}, true, func(_ *cobra.Command, _ string) error {
		t.Fatal("confirm must not be called with --yes")
		return nil
	})
	if err == nil {
		t.Fatal("expected non-zero error when one of the arguments was refused")
	}
	if !strings.Contains(out.String(), "/etc/systemd/network/05-a.network (shadowed)") ||
		!strings.Contains(out.String(), "99-missing.network (not listed)") ||
		!strings.Contains(out.String(), "Moved 05-a.network to ") ||
		!strings.Contains(out.String(), "Moved 05-b.network to ") {
		t.Errorf("unexpected stdout:\n%s", out.String())
	}
	if !strings.Contains(errOut.String(), "99-missing.network:") {
		t.Errorf("unexpected stderr:\n%s", errOut.String())
	}
	evs, err := g.audit().Events()
	if err != nil {
		t.Fatal(err)
	}
	var targets []string
	for _, ev := range evs {
		if ev.Action == audit.NetworkdRemove {
			targets = append(targets, ev.Target)
		}
	}
	if strings.Join(targets, ",") != "05-a.network,05-b.network" {
		t.Errorf("audit targets = %v, want [05-a.network 05-b.network]", targets)
	}
}
