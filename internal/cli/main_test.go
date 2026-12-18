package cli

import (
	"os"
	"testing"

	"ostiole/internal/auth"
	"ostiole/internal/model"
	"ostiole/internal/sshd"
)

// Under the race detector the router's password hashing costs every
// command that makes or checks an account.
func TestMain(m *testing.M) {
	auth.HashMemory = 64
	// Point hostSSHD at an empty root so no CLI test invokes the host's sshd.
	dir, err := os.MkdirTemp("", "ostiole-cli-sshd-*")
	if err != nil {
		panic(err)
	}
	hostSSHD = sshd.System{FS: dir}
	// No init reads the host's links: the WAN starts on DHCP and the LAN as
	// a plain link unless a test seeds them.
	wanSeed = func(string) (*model.WANSeed, error) { return nil, nil }
	lanSeed = func(string) (*model.LANSeed, error) { return nil, nil }
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
