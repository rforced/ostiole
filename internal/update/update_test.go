package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type fakeRun struct {
	calls  [][]string
	failOn string // the one command that fails, for the paths that handle it
}

func (f *fakeRun) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	if name != "" && name == f.failOn {
		return []byte("Failed to start transient service unit"), errors.New("exit status 1")
	}
	return nil, nil
}

// fakeGitHub serves one release with a signed tarball.
func fakeGitHub(t *testing.T, version string, prerelease bool, tamper string) (*httptest.Server, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tarball := fakeTarball("ostiole", version)
	proxyTar := fakeTarball("ostiole-proxy", version)
	name, proxyName := AssetName(version), ProxyAssetName(version)
	sum, proxySum := sha256.Sum256(tarball), sha256.Sum256(proxyTar)
	sums := fmt.Sprintf("%s  %s\n%s  %s\n",
		hex.EncodeToString(sum[:]), name, hex.EncodeToString(proxySum[:]), proxyName)
	if tamper == "sum" {
		sums = strings.Repeat("0", 64) + "  " + name + "\n"
	}
	sig := Sign(priv, []byte(sums))
	if tamper == "sig" {
		sig = Sign(priv, []byte("something else"))
	}

	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/repos/rforced/ostiole/releases", func(w http.ResponseWriter, _ *http.Request) {
		base := srv.URL + "/dl/"
		rel := []map[string]any{{
			"tag_name": "v" + version, "draft": false, "prerelease": prerelease, "published_at": "2026-09-15T00:00:00Z",
			"body": "notes", "html_url": "https://example/release",
			"assets": []map[string]any{
				{"name": name, "browser_download_url": base + name, "size": len(tarball)},
				{"name": proxyName, "browser_download_url": base + proxyName, "size": len(proxyTar)},
				{"name": "checksums.txt", "browser_download_url": base + "checksums.txt", "size": len(sums)},
				{"name": "checksums.txt.sig", "browser_download_url": base + "checksums.txt.sig", "size": len(sig)},
			},
		}, {
			"tag_name": "v0.0.1", "draft": false, "prerelease": false, "published_at": "2026-01-01T00:00:00Z", "assets": []any{},
		}, {
			"tag_name": "not-a-version", "draft": false, "prerelease": false, "assets": []any{},
		}}
		_ = json.NewEncoder(w).Encode(rel)
	})
	mux.HandleFunc("/dl/", func(w http.ResponseWriter, r *http.Request) {
		switch filepath.Base(r.URL.Path) {
		case name:
			_, _ = w.Write(tarball)
		case proxyName:
			_, _ = w.Write(proxyTar)
		case "checksums.txt":
			_, _ = w.Write([]byte(sums))
		case "checksums.txt.sig":
			_, _ = w.Write([]byte(sig))
		default:
			http.NotFound(w, r)
		}
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, pub
}

// fakeGitHubWithoutProxy serves a release that carries the binary only,
// which is what an older release looks like to a router with the sidecar.
func fakeGitHubWithoutProxy(t *testing.T, version string) (*httptest.Server, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tarball := fakeTarball("ostiole", version)
	name := AssetName(version)
	sum := sha256.Sum256(tarball)
	sums := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), name)
	sig := Sign(priv, []byte(sums))

	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/repos/rforced/ostiole/releases", func(w http.ResponseWriter, _ *http.Request) {
		base := srv.URL + "/dl/"
		_ = json.NewEncoder(w).Encode([]map[string]any{{
			"tag_name": "v" + version, "draft": false, "published_at": "2026-09-15T00:00:00Z",
			"assets": []map[string]any{
				{"name": name, "browser_download_url": base + name, "size": len(tarball)},
				{"name": "checksums.txt", "browser_download_url": base + "checksums.txt", "size": len(sums)},
				{"name": "checksums.txt.sig", "browser_download_url": base + "checksums.txt.sig", "size": len(sig)},
			},
		}})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, pub
}

// fakeTarball is one release archive holding one executable member.
func fakeTarball(member, version string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte("#!/bin/sh\necho " + member + " " + version + "\n")
	_ = tw.WriteHeader(&tar.Header{Name: member, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(body)
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func TestNewer(t *testing.T) {
	t.Parallel()
	cases := []struct {
		cur, cand string
		want      bool
	}{
		{"0.1.0", "0.1.1", true}, {"v0.1.0", "0.1.1", true}, {"0.1.1", "0.1.1", false}, {"0.2.0", "0.1.9", false},
		{"dev", "0.1.0", true}, {"abc1234-dirty", "0.1.0", true}, {"0.1.0", "junk", false}, {"0.1.0", "0.2.0-beta.1", true},
		{"v0.1.0-27-gbb161de", "0.1.0", false}, {"v0.1.0-27-gbb161de-dirty", "0.1.0", false}, {"v0.1.0-dirty", "0.1.0", false},
		{"v0.1.0-27-gbb161de-dirty", "0.1.1", true}, {"v0.1.0-dirty", "0.1.1", true}, {"v0.1.0-dirty", "0.0.9", false},
		{"v0.2.0-beta.1-3-gabc1234", "0.2.0-beta.1", false}, {"v0.2.0-beta.1-3-gabc1234", "0.2.0-beta.2", true},
		{"0.1.1-next", "0.1.0", false}, {"0.1.1-next", "0.1.1", true},
	}
	for _, c := range cases {
		if got := Newer(c.cur, c.cand); got != c.want {
			t.Errorf("Newer(%q, %q) = %v", c.cur, c.cand, got)
		}
	}
}

func TestCheckDownloadInstall(t *testing.T) {
	t.Parallel()
	srv, pub := fakeGitHub(t, "0.2.0", false, "")
	c := &Client{Repo: "rforced/ostiole", BaseURL: srv.URL, PublicKeys: []ed25519.PublicKey{pub}}

	chk, err := c.Check(context.Background(), "0.1.0", Stable)
	if err != nil {
		t.Fatal(err)
	}
	if !chk.Available || chk.Latest != "0.2.0" || chk.Asset == nil {
		t.Fatalf("check = %+v", chk)
	}
	if chk, _ := c.Check(context.Background(), "0.2.0", Stable); chk.Available {
		t.Error("same version reported as available")
	}
	if chk, _ := c.Check(context.Background(), "v0.2.0-3-gabc1234-dirty", Stable); chk.Available {
		t.Error("the release a dev build was made from reported as available")
	}

	dir := t.TempDir()
	var stages []string
	got, err := c.Download(context.Background(), chk.Release, dir, false, func(stage string, _, _ int64) { stages = append(stages, stage) })
	if err != nil {
		t.Fatal(err)
	}
	if got.Proxy != "" {
		t.Errorf("a router without the proxy downloaded %q", got.Proxy)
	}
	raw, _ := os.ReadFile(got.Binary)
	if !strings.Contains(string(raw), "ostiole 0.2.0") {
		t.Errorf("extracted binary = %q", raw)
	}
	if info, _ := os.Stat(got.Binary); info.Mode().Perm()&0o111 == 0 {
		t.Error("extracted binary not executable")
	}
	if strings.Join(stages, ",") == "" || stages[0] != "verifying" {
		t.Errorf("stages = %v", stages)
	}

	// Install: previous kept, new in place, restart scheduled with a probe and rollback.
	bin := filepath.Join(dir, "ostiole")
	if err := os.WriteFile(bin, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	run := &fakeRun{}
	inst := &Installer{Binary: bin, Unit: "ostiole.service", HealthURL: "https://127.0.0.1:443/api/v1/health", Run: run}
	if err := inst.Install(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(bin); !strings.Contains(string(raw), "0.2.0") {
		t.Error("new binary not in place")
	}
	if raw, _ := os.ReadFile(bin + ".previous"); string(raw) != "old" {
		t.Error("previous binary not kept")
	}
	last := strings.Join(run.calls[len(run.calls)-1], " ")
	if !strings.Contains(last, "systemd-run") || !strings.Contains(last, " install --units-only ") || !strings.Contains(last, "systemctl restart 'ostiole.service'") || !strings.Contains(last, "update --probe") || !strings.Contains(last, ".previous") {
		t.Errorf("restart command = %q", last)
	}
}

// What an update that did not finish left beside the binary, a tarball
// or a binary it extracted, goes when the daemon starts and when the next
// update does. One still being written stays, and so does everything else
// in the directory.
func TestSweepDownloadsRemovesWhatAnInterruptedUpdateLeft(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(name string, age time.Duration) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(-age)
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
		return path
	}
	left := []string{write(".ostiole-update-1234567.tar.gz", 2*time.Hour), write(".ostiole.new", 2*time.Hour)}
	others := []string{
		write(".ostiole-update-7654321.tar.gz", time.Minute),
		write(".ostiole-proxy.new", time.Minute),
		write("ostiole", 2*time.Hour),
		write("example-tool.tar.gz", 2*time.Hour),
	}
	if got := SweepDownloads(dir); !slices.Equal(got, left) {
		t.Errorf("removed %v, want %v", got, left)
	}
	for _, path := range others {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("%s went: %v", filepath.Base(path), err)
		}
	}

	again := write(".ostiole-update-2345678.tar.gz", 2*time.Hour)
	srv, pub := fakeGitHub(t, "0.2.0", false, "")
	c := &Client{Repo: "rforced/ostiole", BaseURL: srv.URL, PublicKeys: []ed25519.PublicKey{pub}}
	chk, err := c.Check(context.Background(), "0.1.0", Stable)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Download(context.Background(), chk.Release, dir, false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(again); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the next update left the old tarball: %v", err)
	}
}

// A router that runs the sidecar gets both halves of the release, and
// both go back when the restart cannot be scheduled.
func TestUpdateSwapsTheProxyWithTheBinary(t *testing.T) {
	t.Parallel()
	srv, pub := fakeGitHub(t, "0.2.0", false, "")
	c := &Client{Repo: "rforced/ostiole", BaseURL: srv.URL, PublicKeys: []ed25519.PublicKey{pub}}
	chk, err := c.Check(context.Background(), "0.1.0", Stable)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	bin, proxy := filepath.Join(dir, "ostiole"), filepath.Join(dir, "ostiole-proxy")
	for _, p := range []string{bin, proxy} {
		if err := os.WriteFile(p, []byte("old"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	inst := &Installer{
		Binary: bin, Unit: "ostiole.service", HealthURL: "x", Run: &fakeRun{},
		Proxy: proxy, ProxyUnit: "ostiole-proxy.service",
	}
	if !inst.WantsProxy() {
		t.Fatal("a router with the sidecar in place does not want it")
	}
	got, err := c.Download(context.Background(), chk.Release, dir, inst.WantsProxy(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Proxy == "" {
		t.Fatal("the sidecar was not downloaded")
	}
	if err := inst.Install(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(proxy); !strings.Contains(string(raw), "ostiole-proxy 0.2.0") {
		t.Errorf("proxy = %q", raw)
	}
	if raw, _ := os.ReadFile(proxy + ".previous"); string(raw) != "old" {
		t.Errorf("the previous proxy was not kept: %q", raw)
	}
	run := inst.Run.(*fakeRun)
	last := strings.Join(run.calls[len(run.calls)-1], " ")
	for _, want := range []string{"systemctl try-restart 'ostiole-proxy.service'", "'" + proxy + ".previous'"} {
		if !strings.Contains(last, want) {
			t.Errorf("%q missing from the restart script: %q", want, last)
		}
	}

	// A release without the sidecar is refused rather than half-applied.
	bare, barePub := fakeGitHubWithoutProxy(t, "0.3.0")
	c2 := &Client{Repo: "rforced/ostiole", BaseURL: bare.URL, PublicKeys: []ed25519.PublicKey{barePub}}
	rel, err := c2.Latest(context.Background(), Stable)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Download(context.Background(), rel, t.TempDir(), true, nil); err == nil ||
		!strings.Contains(err.Error(), ProxyAssetName("0.3.0")) {
		t.Errorf("err = %v", err)
	}
}

// A swap that nothing will restart into is a binary the next reboot starts
// without a probe. When systemd-run refuses, the old one goes back.
func TestInstallPutsTheOldBinaryBackWhenNothingWillRestart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	bin := filepath.Join(dir, "ostiole")
	if err := os.WriteFile(bin, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	next := filepath.Join(dir, "ostiole.new")
	if err := os.WriteFile(next, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	proxy := filepath.Join(dir, "ostiole-proxy")
	if err := os.WriteFile(proxy, []byte("old proxy"), 0o755); err != nil {
		t.Fatal(err)
	}
	nextProxy := filepath.Join(dir, "ostiole-proxy.new")
	if err := os.WriteFile(nextProxy, []byte("new proxy"), 0o755); err != nil {
		t.Fatal(err)
	}
	inst := &Installer{
		Binary: bin, Unit: "ostiole.service", HealthURL: "x", Run: &fakeRun{failOn: "systemd-run"},
		Proxy: proxy, ProxyUnit: "ostiole-proxy.service",
	}
	err := inst.Install(context.Background(), Downloaded{Binary: next, Proxy: nextProxy})
	if err == nil || !strings.Contains(err.Error(), "schedule restart") {
		t.Fatalf("err = %v", err)
	}
	if raw, _ := os.ReadFile(bin); string(raw) != "old" {
		t.Errorf("binary = %q, want the old one back", raw)
	}
	if _, err := os.Stat(bin + ".previous"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("previous copy left behind: %v", err)
	}
	if raw, _ := os.ReadFile(proxy); string(raw) != "old proxy" {
		t.Errorf("proxy = %q, want the old one back", raw)
	}
}

// One install at a time, whichever process asked, and none while an
// earlier one is still restarting into its binary: either would take the
// other's previous copy for its own.
func TestInstallWaitsForNoOtherInstall(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	bin := filepath.Join(dir, "ostiole")
	for path, content := range map[string]string{bin: "old", bin + ".new": "new"} {
		if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	unlock, err := lockInstall(dir)
	if err != nil {
		t.Fatal(err)
	}
	inst := &Installer{Binary: bin, Unit: "ostiole.service", HealthURL: "x", Run: &fakeRun{}}
	if err := inst.Install(t.Context(), Downloaded{Binary: bin + ".new"}); !errors.Is(err, ErrBusy) {
		t.Errorf("with the lock held elsewhere: %v, want ErrBusy", err)
	}
	unlock()

	inst.Run = restarting{}
	if err := inst.Install(t.Context(), Downloaded{Binary: bin + ".new"}); !errors.Is(err, ErrBusy) {
		t.Errorf("while an update restarts: %v, want ErrBusy", err)
	}
	if raw, _ := os.ReadFile(bin); string(raw) != "old" {
		t.Errorf("binary = %q, want it untouched", raw)
	}
	if _, err := os.Stat(bin + ".previous"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a previous copy was made: %v", err)
	}
}

func TestLockInstallReleasesWithInheritedFD(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	unlock, err := lockInstall(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	abs, err := filepath.Abs(dir)
	if err != nil {
		t.Fatalf("abs %s: %v", dir, err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		t.Fatalf("resolve %s: %v", abs, err)
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("read /proc/self/fd: %v", err)
	}
	dupFD := -1
	for _, e := range entries {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if err != nil || target != resolved {
			continue
		}
		fd, err := strconv.Atoi(e.Name())
		if err != nil || fd < 0 {
			continue
		}
		dupFD, err = unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("F_DUPFD_CLOEXEC(%d): %v", fd, err)
		}
		break
	}
	if dupFD < 0 {
		t.Fatalf("could not find open descriptor for %s", resolved)
	}
	defer func() { _ = unix.Close(dupFD) }()

	unlock()
	again, err := lockInstall(dir)
	if err != nil {
		t.Fatalf("re-locking install dir while duplicated fd is open failed: %v", err)
	}
	defer again()
}

// restarting answers as systemd does while an update's restart unit runs.
type restarting struct{}

func (restarting) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	if name == "systemctl" && len(args) > 0 && args[0] == "show" {
		return []byte("active\n"), nil
	}
	return nil, nil
}

// A release asset larger than any release is refused before a byte of it
// is written beside the binary.
func TestDownloadRefusesAnAssetLargerThanARelease(t *testing.T) {
	t.Parallel()
	c := &Client{}
	_, err := c.fetchBinary(t.Context(), &Asset{Name: "ostiole_0.2.0_linux_amd64.tar.gz", Size: maxTarball + 1},
		[]byte(strings.Repeat("0", 64)+"  ostiole_0.2.0_linux_amd64.tar.gz\n"), t.TempDir(), "ostiole", func(string, int64, int64) {})
	if err == nil || !strings.Contains(err.Error(), "more than a release holds") {
		t.Errorf("err = %v", err)
	}
}

// The restart script is run for real, with systemctl, sleep and both
// binaries faked on a PATH of their own, so what it leaves on disk is
// checked rather than read off its text. The proxy's previous copy stays
// until the new proxy runs, and comes back when it does not.
func TestRestartScriptKeepsTheOldProxyUntilTheNewOneRuns(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                            string
		daemonUp, proxyUp, proxyBroken  bool
		wantDaemon, wantProxy, restarts string
		// awkward puts everything under a path with a space and a quote.
		awkward bool
	}{
		{name: "healthy", daemonUp: true, proxyUp: true,
			wantDaemon: "new", wantProxy: "new", restarts: "try-restart"},
		{name: "proxy fails", daemonUp: true, proxyUp: true, proxyBroken: true,
			wantDaemon: "new", wantProxy: "old", restarts: "try-restart,restart"},
		{name: "proxy idle", daemonUp: true,
			wantDaemon: "new", wantProxy: "new"},
		{name: "idle proxy will not run", daemonUp: true, proxyBroken: true,
			wantDaemon: "new", wantProxy: "old"},
		{name: "daemon fails", proxyUp: true,
			wantDaemon: "old", wantProxy: "old"},
		{name: "daemon fails on an awkward path", proxyUp: true, awkward: true,
			wantDaemon: "old", wantProxy: "old"},
		{name: "healthy on an awkward path", daemonUp: true, proxyUp: true, awkward: true,
			wantDaemon: "new", wantProxy: "new", restarts: "try-restart"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if tc.awkward {
				dir = filepath.Join(dir, "it's a dir")
			}
			bin, proxy := filepath.Join(dir, "ostiole"), filepath.Join(dir, "ostiole-proxy")
			probe := 1
			if tc.daemonUp {
				probe = 0
			}
			broken := ""
			if tc.proxyBroken {
				broken = " broken"
			}
			for path, content := range map[string]string{
				bin:                                 "#!/bin/sh\n# old\necho \"old $*\" >>\"$DIR/calls\"\n",
				bin + ".new":                        fmt.Sprintf("#!/bin/sh\n# new\necho \"new $*\" >>\"$DIR/calls\"\n[ \"$1\" != update ] || exit %d\n", probe),
				proxy:                               "#!/bin/sh\n# old\nexit 0\n",
				proxy + ".new":                      "#!/bin/sh\n# new" + broken + "\n[ -z \"" + broken + "\" ]\n",
				filepath.Join(dir, "path", "sleep"): "#!/bin/sh\n",
				// A proxy starts when its binary is not broken; the calls
				// that restart it are recorded.
				filepath.Join(dir, "path", "systemctl"): `#!/bin/sh
case "$*" in *" ostiole.service") echo "systemctl $*" >>"$DIR/calls" ;; esac
case "$1 $2" in
"is-active --quiet") [ -f "$DIR/up" ] ;;
"try-restart ostiole-proxy.service" | "restart ostiole-proxy.service")
	echo "$1" >>"$DIR/restarts"
	if grep -q broken "$DIR/ostiole-proxy"; then rm -f "$DIR/up"; exit 1; fi
	touch "$DIR/up" ;;
esac
`,
			} {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			// The rest are the real commands, and nothing else is on the
			// path: a script that reached the real systemctl would restart
			// this machine's units.
			for _, name := range []string{"mv", "rm", "grep", "touch"} {
				target, err := exec.LookPath(name)
				if err != nil {
					t.Skip(err)
				}
				if err := os.Symlink(target, filepath.Join(dir, "path", name)); err != nil {
					t.Fatal(err)
				}
			}
			if tc.proxyUp {
				if err := os.WriteFile(filepath.Join(dir, "up"), nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			// A note from an earlier attempt goes with this one.
			note := filepath.Join(dir, "updates", RolledBackFile)
			if err := os.MkdirAll(filepath.Dir(note), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(note, []byte("0.1.5\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			run := &fakeRun{}
			inst := &Installer{Binary: bin, Unit: "ostiole.service", HealthURL: "x", Run: run,
				Proxy: proxy, ProxyUnit: "ostiole-proxy.service", RolledBack: note}
			if err := inst.Install(t.Context(), Downloaded{Binary: bin + ".new", Proxy: proxy + ".new", Version: "0.2.0"}); err != nil {
				t.Fatal(err)
			}
			call := run.calls[len(run.calls)-1]
			sh := exec.CommandContext(t.Context(), "/bin/sh", "-c", call[len(call)-1])
			sh.Env = []string{"PATH=" + filepath.Join(dir, "path"), "DIR=" + dir}
			if out, err := sh.CombinedOutput(); err != nil {
				t.Fatalf("script: %v\n%s", err, out)
			}

			for path, want := range map[string]string{bin: tc.wantDaemon, proxy: tc.wantProxy} {
				if raw, _ := os.ReadFile(path); !strings.Contains(string(raw), "# "+want) {
					t.Errorf("%s = %q, want the %s one", filepath.Base(path), raw, want)
				}
			}
			for _, left := range []string{bin + ".previous", proxy + ".previous"} {
				if _, err := os.Stat(left); err == nil {
					t.Errorf("%s left behind", filepath.Base(left))
				}
			}
			// The units go first, the new binary's, and the old binary puts
			// its own back before it restarts.
			calls := []string{"new install --units-only --log-level warn", "systemctl restart ostiole.service", "new update --probe x"}
			if !tc.daemonUp {
				calls = append(calls,
					"systemctl stop ostiole.service",
					"new policy --clear",
					"old install --units-only --log-level warn",
					"systemctl restart ostiole.service",
				)
			}
			raw, _ := os.ReadFile(filepath.Join(dir, "calls"))
			if got := strings.Split(strings.TrimSpace(string(raw)), "\n"); !slices.Equal(got, calls) {
				t.Errorf("calls = %q\nwant %q", got, calls)
			}
			raw, _ = os.ReadFile(filepath.Join(dir, "restarts"))
			if got := strings.Join(strings.Fields(string(raw)), ","); got != tc.restarts {
				t.Errorf("proxy restarts = %q, want %q", got, tc.restarts)
			}
			// Only putting the daemon back leaves a note, naming the
			// release it gave up on.
			raw, err := os.ReadFile(note)
			switch {
			case tc.wantDaemon == "old" && string(raw) != "0.2.0\n":
				t.Errorf("rollback note = %q, %v", raw, err)
			case tc.wantDaemon == "new" && err == nil:
				t.Errorf("a healthy daemon left a rollback note: %q", raw)
			}
		})
	}
}

// The daemon that comes back up after a rollback says what happened, on
// the updates page and the dashboard, until a newer version runs.
func TestManagerReportsARollback(t *testing.T) {
	t.Parallel()
	note := filepath.Join(t.TempDir(), RolledBackFile)
	m := &Manager{Current: "0.1.0", Installer: &Installer{RolledBack: note}}
	if st := m.Status(); st.State != Idle {
		t.Errorf("status with no note = %+v", st)
	}
	if err := os.WriteFile(note, []byte("0.2.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rb, ok := m.RolledBack()
	if !ok || rb.Version != "0.2.0" || rb.At.IsZero() {
		t.Errorf("RolledBack = %+v, %v", rb, ok)
	}
	if st := m.Status(); st.State != Failed || !strings.Contains(st.Message, "0.1.0 was put back") {
		t.Errorf("status after a rollback = %+v", st)
	}
	// Once the release it gave up on runs, the note is history.
	m.Current = "0.2.0"
	if _, ok := m.RolledBack(); ok {
		t.Error("a rollback reported by the version it gave up on")
	}
}

func TestDownloadRejectsTampering(t *testing.T) {
	t.Parallel()
	for _, tamper := range []string{"sig", "sum"} {
		srv, pub := fakeGitHub(t, "0.2.0", false, tamper)
		c := &Client{Repo: "rforced/ostiole", BaseURL: srv.URL, PublicKeys: []ed25519.PublicKey{pub}}
		chk, err := c.Check(context.Background(), "0.1.0", Stable)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Download(context.Background(), chk.Release, t.TempDir(), false, nil); err == nil {
			t.Errorf("tampered %s accepted", tamper)
		}
	}
	// Wrong key.
	srv, _ := fakeGitHub(t, "0.2.0", false, "")
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	c := &Client{Repo: "rforced/ostiole", BaseURL: srv.URL, PublicKeys: []ed25519.PublicKey{other}}
	chk, _ := c.Check(context.Background(), "0.1.0", Stable)
	if _, err := c.Download(context.Background(), chk.Release, t.TempDir(), false, nil); err == nil {
		t.Error("signature from another key accepted")
	}
}

func TestChannels(t *testing.T) {
	t.Parallel()
	srv, pub := fakeGitHub(t, "0.3.0-beta.1", true, "")
	c := &Client{Repo: "rforced/ostiole", BaseURL: srv.URL, PublicKeys: []ed25519.PublicKey{pub}}
	stable, _ := c.Check(context.Background(), "0.1.0", Stable)
	if stable.Available || stable.Latest != "0.0.1" {
		t.Errorf("stable saw the prerelease: %+v", stable)
	}
	beta, _ := c.Check(context.Background(), "0.1.0", Beta)
	if !beta.Available || beta.Latest != "0.3.0-beta.1" {
		t.Errorf("beta missed the prerelease: %+v", beta)
	}
}

func TestManagerRunsToRestart(t *testing.T) {
	t.Parallel()
	srv, pub := fakeGitHub(t, "0.2.0", false, "")
	dir := t.TempDir()
	bin := filepath.Join(dir, "ostiole")
	_ = os.WriteFile(bin, []byte("old"), 0o755)
	m := &Manager{
		Client:    &Client{Repo: "rforced/ostiole", BaseURL: srv.URL, PublicKeys: []ed25519.PublicKey{pub}},
		Installer: &Installer{Binary: bin, Unit: "ostiole.service", HealthURL: "x", Run: &fakeRun{}},
		Current:   "0.1.0",
	}
	if m.Status().State != Idle {
		t.Fatal("not idle")
	}
	if err := m.Start(Stable); err != nil {
		t.Fatal(err)
	}
	deadline := 50
	for m.Status().State != Restarting && m.Status().State != Failed && deadline > 0 {
		deadline--
		<-timeAfter()
	}
	if st := m.Status(); st.State != Restarting || st.Version != "0.2.0" {
		t.Fatalf("status = %+v", st)
	}
	if err := m.Start(Stable); err == nil {
		t.Error("second start while restarting should be refused")
	}
}

func TestRotationAcceptsEitherKey(t *testing.T) {
	t.Parallel()
	srv, pub := fakeGitHub(t, "0.2.0", false, "")
	other, _, _ := ed25519.GenerateKey(rand.Reader)

	// During a rotation both keys are trusted and the release is signed by
	// one of them; order must not matter.
	for _, keys := range [][]ed25519.PublicKey{{pub, other}, {other, pub}} {
		c := &Client{Repo: "rforced/ostiole", BaseURL: srv.URL, PublicKeys: keys}
		rel, err := c.Latest(context.Background(), Stable)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Download(context.Background(), rel, t.TempDir(), false, nil); err != nil {
			t.Errorf("download with keys %d: %v", len(keys), err)
		}
	}

	// A build that trusts neither key refuses the release.
	c := &Client{Repo: "rforced/ostiole", BaseURL: srv.URL, PublicKeys: []ed25519.PublicKey{other}}
	rel, err := c.Latest(context.Background(), Stable)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Download(context.Background(), rel, t.TempDir(), false, nil); err == nil {
		t.Error("download accepted a signature from an untrusted key")
	}

	// A build with no key at all says so rather than trusting anything.
	empty := &Client{Repo: "rforced/ostiole", BaseURL: srv.URL}
	if _, err := empty.Download(context.Background(), rel, t.TempDir(), false, nil); err == nil ||
		!strings.Contains(err.Error(), "signing key") {
		t.Errorf("err = %v", err)
	}
}

func TestTrustedKeysDecodesTheEmbeddedKey(t *testing.T) {
	t.Parallel()
	keys := TrustedKeys()
	if len(keys) != len(TrustedKeysHex) {
		t.Fatalf("decoded %d of %d embedded keys", len(keys), len(TrustedKeysHex))
	}
	for i, k := range keys {
		if len(k) != ed25519.PublicKeySize {
			t.Errorf("key %d has %d bytes", i, len(k))
		}
	}
}

// The installer and the manual check in the docs carry the key as PEM text
// a rotation has to update by hand.
func TestPublishedKeysMatchTheEmbeddedKeys(t *testing.T) {
	t.Parallel()
	spki := regexp.MustCompile(`MCowBQYDK2VwAyEA[A-Za-z0-9+/]{43}=`)
	published := func(path string) []string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, m := range spki.FindAllString(string(raw), -1) {
			der, err := base64.StdEncoding.DecodeString(m)
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			pub, err := x509.ParsePKIXPublicKey(der)
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			k, ok := pub.(ed25519.PublicKey)
			if !ok {
				t.Fatalf("%s: %T is not an ed25519 key", path, pub)
			}
			out = append(out, hex.EncodeToString(k))
		}
		if len(out) == 0 {
			t.Fatalf("%s: no release key found", path)
		}
		return out
	}

	install := published(filepath.Join("..", "install", "install.sh"))
	slices.Sort(install)
	trusted := slices.Sorted(slices.Values(TrustedKeysHex))
	if !slices.Equal(install, trusted) {
		t.Errorf("install.sh trusts %v, the binary %v", install, trusted)
	}
	for _, doc := range []string{"SECURITY.md", ".goreleaser.yaml"} {
		for _, k := range published(filepath.Join("..", "..", doc)) {
			if !slices.Contains(TrustedKeysHex, k) {
				t.Errorf("%s shows %s, which the binary does not trust", doc, k)
			}
		}
	}
}

// releaseServer serves a list of releases with whatever notes a test
// wants, which is where the security marker lives.
func releaseServer(t *testing.T, rels []map[string]any) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/rforced/ostiole/releases", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(rels)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func release(tag, notes string) map[string]any {
	return map[string]any{
		"tag_name": tag, "draft": false, "prerelease": false, "published_at": "2026-09-15T00:00:00Z",
		"body": notes, "html_url": "https://example/" + tag,
		"assets": []map[string]any{
			{"name": AssetName(strings.TrimPrefix(tag, "v")), "browser_download_url": "https://example/x", "size": 1},
		},
	}
}

func TestIsSecurityRelease(t *testing.T) {
	t.Parallel()
	for _, notes := range []string{
		"Security-Release: yes",
		"## Fixed\n\nsecurity-release: true\n",
		"Security Release: yes\n",
		"> Security-Release: yes",
		"blah\n\n  Security-Release:   yes  \n\nmore",
	} {
		if !IsSecurityRelease(notes) {
			t.Errorf("marker not found in %q", notes)
		}
	}
	for _, notes := range []string{
		"", "Fixed a security bug in the rule renderer",
		"Security-Release: no", "see the security policy",
		"This is not a Security-Release: maybe",
	} {
		if IsSecurityRelease(notes) {
			t.Errorf("marker found in %q, which does not carry one", notes)
		}
	}
}

func TestCheckFindsSecurityReleasesSinceTheRunningVersion(t *testing.T) {
	t.Parallel()
	srv := releaseServer(t, []map[string]any{
		release("v0.4.0", "## Added\n\nA new page.\n"),
		release("v0.3.0", "Security-Release: yes\n\nFixes an authentication bypass.\n"),
		release("v0.2.0", "## Fixed\n\nSomething small.\n"),
		release("v0.1.0", "Security-Release: yes\n"),
	})
	c := &Client{Repo: DefaultRepo, BaseURL: srv.URL}

	// Three releases behind, one of which was a security fix: the router
	// installs the newest, and the marker is why it does so unasked.
	chk, err := c.Check(t.Context(), "0.2.0", Stable)
	if err != nil {
		t.Fatal(err)
	}
	if chk.Latest != "0.4.0" || !chk.Available {
		t.Fatalf("check = %+v", chk)
	}
	if !chk.Security {
		t.Error("a security release published since 0.2.0 was not noticed")
	}
	if len(chk.SecurityReleases) != 1 || chk.SecurityReleases[0] != "v0.3.0" {
		t.Errorf("securityReleases = %v", chk.SecurityReleases)
	}

	// Already past it: the older marker is not this router's problem.
	chk, err = c.Check(t.Context(), "0.3.0", Stable)
	if err != nil {
		t.Fatal(err)
	}
	if chk.Security || len(chk.SecurityReleases) != 0 {
		t.Errorf("check = %+v, want no security release waiting", chk)
	}

	// Up to date: nothing is available, so nothing is a security update.
	chk, err = c.Check(t.Context(), "0.4.0", Stable)
	if err != nil {
		t.Fatal(err)
	}
	if chk.Available || chk.Security {
		t.Errorf("check = %+v", chk)
	}
}

// A check GitHub fails with a fault of its own asks again; a refusal, such
// as a spent rate limit, stands.
func TestACheckAsksAgainWhenGitHubErrs(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		code int
		want int32
	}{
		"an error once": {code: http.StatusBadGateway, want: 2},
		"refused":       {code: http.StatusForbidden, want: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if hits.Add(1) == 1 {
					w.WriteHeader(tc.code)
					return
				}
				_ = json.NewEncoder(w).Encode([]map[string]any{release("v0.4.0", "")})
			}))
			t.Cleanup(srv.Close)
			c := &Client{Repo: DefaultRepo, BaseURL: srv.URL, RetryWait: time.Millisecond}
			chk, err := c.Check(t.Context(), "0.2.0", Stable)
			if n := hits.Load(); n != tc.want || (err == nil) != (tc.want == 2) || (err == nil && chk.Latest != "0.4.0") {
				t.Errorf("asked %d times, check = %+v, err = %v; want %d times", n, chk, err, tc.want)
			}
		})
	}
}

func TestRunScheduledObeysTheMode(t *testing.T) {
	t.Parallel()
	srv := releaseServer(t, []map[string]any{
		release("v0.4.0", "## Added\n\nA new page.\n"),
		release("v0.3.0", "Security-Release: yes\n"),
	})
	m := &Manager{Client: &Client{Repo: DefaultRepo, BaseURL: srv.URL}, Current: "0.2.0"}

	out, err := m.RunScheduled(t.Context(), ModeManual, Stable)
	if err != nil || !strings.Contains(out, "by hand") {
		t.Errorf("manual = %q, %v", out, err)
	}
	if m.Status().State != Idle {
		t.Error("manual mode started an update")
	}

	// Nothing since this version carries the marker, so security mode
	// waits even though a release is out.
	quiet := releaseServer(t, []map[string]any{release("v0.4.0", "## Added\n\nA new page.\n")})
	m = &Manager{Client: &Client{Repo: DefaultRepo, BaseURL: quiet.URL}, Current: "0.3.0"}
	out, err = m.RunScheduled(t.Context(), ModeSecurity, Stable)
	if err != nil || !strings.Contains(out, "not marked a security release") {
		t.Errorf("security = %q, %v", out, err)
	}
	if m.Status().State != Idle {
		t.Error("security mode installed a release that carried no marker")
	}
}

// Rolling back an update stops the new daemon and clears policy routing
// before putting the previous binary back, so rules the previous release
// does not know about are never stranded. The success branch does not.
func TestRestartScriptClearsPolicyOnRollback(t *testing.T) {
	t.Parallel()
	inst := &Installer{
		Binary:    "/usr/local/bin/ostiole",
		Unit:      "ostiole.service",
		HealthURL: "https://127.0.0.1:443/api/v1/health",
	}
	script := inst.restartScript("/usr/local/bin/ostiole.previous", "", "0.5.0")
	before, after, ok := strings.Cut(script, "\nelse ")
	if !ok {
		t.Fatalf("restart script has no else branch:\n%s", script)
	}
	if strings.Contains(before, "policy --clear") {
		t.Errorf("success branch must not clear policy routing:\n%s", before)
	}
	stop := strings.Index(after, "systemctl stop 'ostiole.service'")
	wipe := strings.Index(after, "'/usr/local/bin/ostiole' policy --clear")
	restore := strings.Index(after, "mv -f '/usr/local/bin/ostiole.previous' '/usr/local/bin/ostiole'")
	if stop < 0 || wipe < 0 || restore < 0 || stop >= wipe || wipe >= restore {
		t.Errorf("rollback branch must stop, clear policy, then restore binary:\n%s", after)
	}
}
