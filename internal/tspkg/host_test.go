package tspkg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ostiole/internal/install"
)

func TestTheReleaseCarriesTheKeyTheScriptWrites(t *testing.T) {
	t.Parallel()
	key := ReleaseKey()
	if !strings.HasPrefix(key, "-----BEGIN PGP PUBLIC KEY BLOCK-----") || !strings.HasSuffix(key, "-----END PGP PUBLIC KEY BLOCK-----") {
		t.Fatalf("key = %q...", key[:min(len(key), 60)])
	}
	if strings.Contains(key, "'") || strings.HasSuffix(key, "\n") {
		t.Error("the key holds a quote or ends in a newline")
	}
	// The script writes it with printf '%s\n', so the file is the key and a newline.
	if !strings.Contains(install.Script, key+"'\n# END Tailscale signing key") {
		t.Error("the key read is not the block the script closes")
	}
}

func TestAKeyIsReadOnlyFromBetweenTheMarkers(t *testing.T) {
	t.Parallel()
	const key = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----"
	for name, c := range map[string]struct {
		script string
		want   string
	}{
		"between the markers":   {"# BEGIN Tailscale signing key\nTAILSCALE_KEY_FPR=1\nTAILSCALE_KEY='" + key + "'\n# END Tailscale signing key\n", key},
		"another key before it": {"AUR_KEY='-----BEGIN PGP PUBLIC KEY BLOCK-----\nBBBB'\n# BEGIN Tailscale signing key\nTAILSCALE_KEY='" + key + "'\n# END Tailscale signing key\n", key},
		"no markers":            {"TAILSCALE_KEY='" + key + "'\n", ""},
		"no end marker":         {"# BEGIN Tailscale signing key\nTAILSCALE_KEY='" + key + "'\n", ""},
		"not a key":             {"# BEGIN Tailscale signing key\nTAILSCALE_KEY='hello'\n# END Tailscale signing key\n", ""},
		"no quote":              {"# BEGIN Tailscale signing key\nTAILSCALE_KEY=" + key + "\n# END Tailscale signing key\n", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := keyIn(c.script)
			if got != c.want || (c.want == "") != (err != nil) {
				t.Errorf("keyIn = %q, %v; want %q", got, err, c.want)
			}
		})
	}
}

func TestARepositoryWhoseKeyIsNotThisReleasesIsStale(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	repo, key := filepath.Join(dir, "x.repo"), filepath.Join(dir, "x.key")
	h := &SystemHost{Repositories: []RepositoryFile{{repo, key}}, Key: func() string { return "KEY" }}
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if h.RepoStale() {
		t.Error("no repository, and it is stale")
	}
	write(key, "KEY\n")
	if h.RepoStale() {
		t.Error("a key with no repository is stale")
	}
	write(repo, "[ostiole-tailscale]\n")
	if h.RepoStale() {
		t.Error("the release's key, written with its newline, is stale")
	}
	write(key, "OTHER\n")
	if !h.RepoStale() {
		t.Error("another key is not stale")
	}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if !h.RepoStale() {
		t.Error("a repository with no key, which is what a failed rotation leaves, is not stale")
	}
	h.Key = func() string { return "" }
	if h.RepoStale() {
		t.Error("a release that cannot read its key asks for a job")
	}
}

func TestOriginIsTheDistributionOnlyOnArch(t *testing.T) {
	t.Parallel()
	for release, want := range map[string]string{
		"ID=arch\n": "distribution",
		"NAME=\"CachyOS\"\nID=cachyos\nID_LIKE=\"arch\"\n": "distribution",
		"ID=fedora\n": "tailscale",
		"ID=rocky\nID_LIKE=\"rhel centos fedora\"\n": "tailscale",
		"ID=debian\n":                 "tailscale",
		"ID=ubuntu\nID_LIKE=debian\n": "tailscale",
		"":                            "tailscale",
	} {
		path := filepath.Join(t.TempDir(), "os-release")
		if err := os.WriteFile(path, []byte(release), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := (&SystemHost{OSRelease: path}).Origin(); got != want {
			t.Errorf("%q: origin = %s, want %s", release, got, want)
		}
	}
	if got := (&SystemHost{OSRelease: filepath.Join(t.TempDir(), "missing")}).Origin(); got != "tailscale" {
		t.Errorf("no os-release: origin = %s", got)
	}
}

func TestAHostIsAvailableOnlyAsRootWithSystemd(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, c := range []struct {
		root bool
		dir  string
		want bool
	}{{true, dir, true}, {false, dir, false}, {true, filepath.Join(dir, "missing"), false}} {
		if got := (&SystemHost{Root: c.root, SystemdDir: c.dir}).Available(); got != c.want {
			t.Errorf("root %v, systemd dir %q: %v, want %v", c.root, c.dir, got, c.want)
		}
	}
}
