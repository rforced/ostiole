package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ostiole/internal/model"
	"ostiole/internal/store"
)

func TestCheckWarnsOnForeignNetworkdUnitsWithoutFailing(t *testing.T) {
	root := t.TempDir()
	etcDir := filepath.Join(root, "etc/systemd/network")
	if err := os.MkdirAll(etcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etcDir, "05-eth1.network"), []byte("[Match]\nName=eth1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	origRoot := checkFSRoot
	checkFSRoot = root
	t.Cleanup(func() { checkFSRoot = origRoot })

	cfgDir := t.TempDir()
	cfg := model.Starter(model.StarterOptions{
		Hostname: "fw", LAN: "eth0", LANAddress: "192.0.2.1/24", WAN: "eth1",
		Services: false,
	})
	g := &globals{configDir: cfgDir, nftBin: "nft", netBackend: "networkd"}
	if _, err := g.store().Save(cfg, "", store.Author{}); err != nil {
		t.Fatal(err)
	}
	// Run check with --network-backend none: no foreign warning.
	gNone := &globals{configDir: cfgDir, nftBin: "true", netBackend: "none"}
	cmd := newCheckCmd(gNone)
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("check (backend none): %v", err)
	}
	if errOut.Len() != 0 {
		t.Errorf("check (backend none) stderr = %q, want empty", errOut.String())
	}

	// Run check with --network-backend networkd (and stub nft): exits 0 with stderr warning.
	gNet := &globals{configDir: cfgDir, nftBin: "true", netBackend: "networkd"}
	cmd2 := newCheckCmd(gNet)
	out.Reset()
	errOut.Reset()
	cmd2.SetOut(&out)
	cmd2.SetErr(&errOut)
	if err := cmd2.Execute(); err != nil {
		t.Fatalf("check (backend networkd): %v", err)
	}
	if !strings.Contains(errOut.String(), "warning: foreign networkd unit /etc/systemd/network/05-eth1.network (shadowed)") {
		t.Errorf("check stderr = %q, want shadowed foreign unit warning", errOut.String())
	}
}
