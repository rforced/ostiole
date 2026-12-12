package tspkg

import (
	"errors"
	"os"
	"strings"
	"sync"

	"ostiole/internal/install"
)

// Host is what the runner asks of the router it runs on.
type Host interface {
	// Available says whether this daemon can run a package job at all: it
	// is root, on a router with systemd.
	Available() bool
	// Origin is where an install here would come from, known before anything
	// is installed: "tailscale" (Ostiole's repository) or "distribution".
	Origin() string
	// RepoStale says Ostiole's repository is on the router and the key it
	// trusts is not the one this release carries.
	RepoStale() bool
}

// SystemHost is the real router. The paths are fields so a test can point
// them elsewhere.
type SystemHost struct {
	// Root is whether the daemon is root.
	Root bool
	// SystemdDir exists on a router that runs systemd.
	SystemdDir string
	// OSRelease says which distribution this is.
	OSRelease string
	// Repositories pair each of Ostiole's repository files with the key
	// it trusts.
	Repositories []RepositoryFile
	// Key is the signing key this release carries; empty when it cannot be
	// read, which asks for no job.
	Key func() string
}

// RepositoryFile is a repository Ostiole wrote and the key file beside it.
type RepositoryFile struct {
	Repo, Key string
}

// NewSystemHost returns the host for the production paths.
func NewSystemHost(root bool) *SystemHost {
	return &SystemHost{
		Root:       root,
		SystemdDir: "/run/systemd/system",
		OSRelease:  "/etc/os-release",
		Repositories: []RepositoryFile{
			{"/etc/yum.repos.d/ostiole-tailscale.repo", "/etc/pki/rpm-gpg/RPM-GPG-KEY-ostiole-tailscale"},
			{"/etc/apt/sources.list.d/ostiole-tailscale.sources", "/usr/share/keyrings/ostiole-tailscale.asc"},
		},
		Key: ReleaseKey,
	}
}

// Available implements Host.
func (h *SystemHost) Available() bool {
	if !h.Root {
		return false
	}
	info, err := os.Stat(h.SystemdDir)
	return err == nil && info.IsDir()
}

// Origin implements Host. Arch has no Tailscale repository, so it keeps its
// own package.
func (h *SystemHost) Origin() string {
	raw, err := os.ReadFile(h.OSRelease)
	if err != nil {
		return "tailscale"
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || (k != "ID" && k != "ID_LIKE") {
			continue
		}
		for _, id := range strings.Fields(strings.Trim(v, `"'`)) {
			if id == "arch" {
				return "distribution"
			}
		}
	}
	return "tailscale"
}

// RepoStale implements Host. A repository file with no key file counts: the
// script deletes the key when a rotation fails halfway, so that this stays
// true and the job runs again.
func (h *SystemHost) RepoStale() bool {
	want := ""
	if h.Key != nil {
		want = strings.TrimSpace(h.Key())
	}
	if want == "" {
		return false
	}
	for _, f := range h.Repositories {
		if _, err := os.Stat(f.Repo); err != nil {
			continue
		}
		have, err := os.ReadFile(f.Key)
		if err != nil || strings.TrimSpace(string(have)) != want {
			return true
		}
	}
	return false
}

const (
	keyBegin = "# BEGIN Tailscale signing key"
	keyEnd   = "# END Tailscale signing key"
	keyOpen  = "TAILSCALE_KEY='"
)

var errNoKey = errors.New("the install script carries no Tailscale signing key")

// keyIn reads the armored key out of the install script, from between the
// markers scripts/update-tailscale-key.sh keeps. It is the text the script
// writes to the key file.
func keyIn(script string) (string, error) {
	_, rest, ok := strings.Cut(script, keyBegin)
	if !ok {
		return "", errNoKey
	}
	block, _, ok := strings.Cut(rest, keyEnd)
	if !ok {
		return "", errNoKey
	}
	_, rest, ok = strings.Cut(block, keyOpen)
	if !ok {
		return "", errNoKey
	}
	key, _, ok := strings.Cut(rest, "'")
	if !ok || !strings.HasPrefix(key, "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
		return "", errNoKey
	}
	return strings.TrimSpace(key), nil
}

var releaseKey = sync.OnceValue(func() string {
	key, _ := keyIn(install.Script)
	return key
})

// ReleaseKey is the signing key this release carries, or "" when the install
// script does not hold one.
func ReleaseKey() string { return releaseKey() }
