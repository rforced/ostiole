// Package update checks GitHub Releases for newer versions, downloads and
// verifies them (ed25519-signed checksums), and swaps the binary in with a
// health-checked restart.
package update

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/mod/semver"

	"ostiole/internal/atomicfile"
	"ostiole/internal/retry"
)

// DefaultRepo is the GitHub repository releases come from.
const DefaultRepo = "rforced/ostiole"

// PublicKeyHex is the ed25519 key that signs checksums.txt of every
// release today.
const PublicKeyHex = "e1adeb7f46c275035328edca383c6a32b753d7e4f59eaf6df8a34dd9ff432745"

// TrustedKeysHex are all the keys whose signature this binary accepts.
//
// Rotation, which has to work for routers that update from an old release:
//  1. Add the new key here, keep signing with the old one, and release.
//     Every router that updates now trusts both.
//  2. Once that release is the oldest one still in the field, switch the
//     signing secret to the new key and release again.
//  3. A release later, drop the old key from this list.
//
// Skipping step 1 strands every router that has not updated yet, because it
// cannot verify the release that would teach it the new key.
var TrustedKeysHex = []string{PublicKeyHex}

// Channel selects which releases count.
type Channel string

// Channels.
const (
	Stable Channel = "stable" // releases only
	Beta   Channel = "beta"   // releases and prereleases
)

// Release is a published version.
type Release struct {
	Version     string    `json:"version"` // without the leading v
	Tag         string    `json:"tag"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"publishedAt"`
	Notes       string    `json:"notes"`
	URL         string    `json:"url"`
	Assets      []Asset   `json:"assets"`
	// Security is set when the notes carry the marker. It is what makes
	// a router on the security update mode install this one.
	Security bool `json:"security,omitempty"`
}

// versionRe is what a version must look like to go into the restart
// script as it is.
var versionRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+-]*$`)

// RolledBackFile is the usual name of Installer.RolledBack, in the
// updates state directory.
const RolledBackFile = "rolled-back"

// SecurityMarker is the line a release carries to say it fixes
// something. It goes in the release notes, which is the only place both
// a scripted release and a hand-edited one can put it:
//
//	Security-Release: yes
//
// The release workflow lifts the annotated tag's message into the notes,
// so tagging with that line in the message is enough.
var SecurityMarker = regexp.MustCompile(`(?im)^[\s>*_-]*Security[ -]Release:\s*(yes|true)\b`)

// IsSecurityRelease reports whether release notes carry the marker.
func IsSecurityRelease(notes string) bool { return SecurityMarker.MatchString(notes) }

// Asset is a downloadable release file.
type Asset struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	Size int64  `json:"size"`
}

// Client talks to the GitHub Releases API.
type Client struct {
	Repo    string
	BaseURL string // default https://api.github.com
	HTTP    *http.Client
	// RetryWait is the first pause between attempts; zero is
	// retry.DefaultWait.
	RetryWait time.Duration
	// PublicKeys are accepted signers of checksums.txt; any one of them
	// verifying is enough, which is what makes rotation possible.
	PublicKeys []ed25519.PublicKey
}

// NewClient returns a client for DefaultRepo with the embedded keys.
func NewClient() *Client {
	return &Client{Repo: DefaultRepo, HTTP: &http.Client{Timeout: 60 * time.Second}, PublicKeys: TrustedKeys()}
}

// TrustedKeys decodes the embedded public keys, skipping anything
// malformed rather than failing the whole binary.
func TrustedKeys() []ed25519.PublicKey {
	var keys []ed25519.PublicKey
	for _, h := range TrustedKeysHex {
		raw, err := hex.DecodeString(h)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			continue
		}
		keys = append(keys, ed25519.PublicKey(raw))
	}
	return keys
}

func (c *Client) base() string {
	if c.BaseURL == "" {
		return "https://api.github.com"
	}
	return strings.TrimRight(c.BaseURL, "/")
}

func (c *Client) http() *http.Client {
	if c.HTTP == nil {
		return http.DefaultClient
	}
	return c.HTTP
}

// get asks GitHub for url, again while it errs or does not answer in time.
// The body is the caller's to read and close.
func (c *Client) get(ctx context.Context, url string, accept string) (*http.Response, error) {
	var resp *http.Response
	err := retry.Do(ctx, c.RetryWait, retry.Transient, func() (err error) {
		resp, err = c.getOnce(ctx, url, accept) //nolint:bodyclose // the caller closes it
		return err
	})
	return resp, err
}

func (c *Client) getOnce(ctx context.Context, url string, accept string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ostiole-updater")
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %w", url, retry.StatusError(resp.StatusCode))
	}
	return resp, nil
}

// Releases lists published releases, newest first.
func (c *Client) Releases(ctx context.Context) ([]Release, error) {
	resp, err := c.get(ctx, c.base()+"/repos/"+c.Repo+"/releases?per_page=30", "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	var raw []struct {
		TagName     string    `json:"tag_name"`
		Draft       bool      `json:"draft"`
		Prerelease  bool      `json:"prerelease"`
		PublishedAt time.Time `json:"published_at"`
		Body        string    `json:"body"`
		HTMLURL     string    `json:"html_url"`
		Assets      []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
			Size int64  `json:"size"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&raw); err != nil {
		return nil, fmt.Errorf("parse releases: %w", err)
	}
	var out []Release
	for _, r := range raw {
		if r.Draft || !semver.IsValid(r.TagName) {
			continue
		}
		rel := Release{
			Version: strings.TrimPrefix(r.TagName, "v"), Tag: r.TagName, Prerelease: r.Prerelease,
			PublishedAt: r.PublishedAt, Notes: r.Body, URL: r.HTMLURL, Security: IsSecurityRelease(r.Body),
		}
		for _, a := range r.Assets {
			rel.Assets = append(rel.Assets, Asset{Name: a.Name, URL: a.URL, Size: a.Size})
		}
		out = append(out, rel)
	}
	return out, nil
}

// Latest returns the newest release on the channel, or nil.
func (c *Client) Latest(ctx context.Context, ch Channel) (*Release, error) {
	rels, err := c.Releases(ctx)
	if err != nil {
		return nil, err
	}
	return latestOf(rels, ch), nil
}

func latestOf(rels []Release, ch Channel) *Release {
	var best *Release
	for i := range rels {
		r := &rels[i]
		if r.Prerelease && ch != Beta {
			continue
		}
		if best == nil || semver.Compare(r.Tag, best.Tag) > 0 {
			best = r
		}
	}
	return best
}

// describeRe is what git describe adds to the tag a build is made from:
// the commits past it and the commit, then -dirty.
var describeRe = regexp.MustCompile(`(-[0-9]+-g[0-9a-f]+)?(-dirty)?$`)

// Newer reports whether candidate is a newer version than current. A
// current version that is not semver (a dev build) counts as older than
// any release. A build made from a tag (v1.6.1-27-gbb161de, v1.6.1-dirty)
// counts as that tag. semver would read the suffix as a prerelease and
// offer the release the build already has.
func Newer(current, candidate string) bool {
	cur := "v" + strings.TrimPrefix(describeRe.ReplaceAllString(current, ""), "v")
	cand := "v" + strings.TrimPrefix(candidate, "v")
	if !semver.IsValid(cand) {
		return false
	}
	if !semver.IsValid(cur) {
		return true
	}
	return semver.Compare(cand, cur) > 0
}

// Check is the result of comparing the running version with the channel.
type Check struct {
	Current   string   `json:"current"`
	Channel   Channel  `json:"channel"`
	Latest    string   `json:"latest,omitempty"`
	Available bool     `json:"available"`
	Release   *Release `json:"release,omitempty"`
	Asset     *Asset   `json:"asset,omitempty"`
	// Security is true when anything published since the running version
	// carries the security marker. A router three releases behind still
	// installs the newest one; the marker only decides whether it does so
	// without being asked.
	Security bool `json:"security"`
	// SecurityReleases names those releases, newest first, so the page
	// can say which one mattered.
	SecurityReleases []string `json:"securityReleases,omitempty"`
}

// AssetName is the tarball for this platform.
func AssetName(version string) string {
	return assetName("ostiole", version)
}

// ProxyAssetName is the sidecar's tarball for this platform. It ships on
// its own, so a router without the proxy never downloads it.
func ProxyAssetName(version string) string {
	return assetName("ostiole-proxy", version)
}

func assetName(binary, version string) string {
	return fmt.Sprintf("%s_%s_%s_%s.tar.gz", binary, strings.TrimPrefix(version, "v"), runtime.GOOS, runtime.GOARCH)
}

// Check compares current with the latest release on the channel.
func (c *Client) Check(ctx context.Context, current string, ch Channel) (*Check, error) {
	rels, err := c.Releases(ctx)
	if err != nil {
		return nil, err
	}
	out := &Check{Current: current, Channel: ch}
	rel := latestOf(rels, ch)
	if rel == nil {
		return out, nil
	}
	out.Latest = rel.Version
	out.Release = rel
	if a := rel.asset(AssetName(rel.Version)); a != nil {
		out.Asset = a
	}
	out.Available = Newer(current, rel.Version) && out.Asset != nil
	for i := range rels {
		r := &rels[i]
		if (r.Prerelease && ch != Beta) || !r.Security || !Newer(current, r.Version) {
			continue
		}
		out.SecurityReleases = append(out.SecurityReleases, r.Tag)
	}
	out.Security = out.Available && len(out.SecurityReleases) > 0
	return out, nil
}

func (r *Release) asset(name string) *Asset {
	for i := range r.Assets {
		if r.Assets[i].Name == name {
			return &r.Assets[i]
		}
	}
	return nil
}

// Progress reports download progress.
type Progress func(stage string, done, total int64)

// Downloaded is what an update has waiting beside the running binaries.
type Downloaded struct {
	Binary string
	// Proxy is the sidecar, empty when it was not asked for.
	Proxy string
	// Version is the release's, which a rollback notes.
	Version string
}

// Download fetches the platform tarballs for rel into dir, verifying the
// signed checksums, and returns the paths of the extracted binaries. With
// withProxy the sidecar is required: a router running it must not end up
// with two halves of different releases.
func (c *Client) Download(ctx context.Context, rel *Release, dir string, withProxy bool, progress Progress) (Downloaded, error) {
	out := Downloaded{Version: rel.Version}
	if progress == nil {
		progress = func(string, int64, int64) {}
	}
	tarball := rel.asset(AssetName(rel.Version))
	sums := rel.asset("checksums.txt")
	sig := rel.asset("checksums.txt.sig")
	if tarball == nil || sums == nil || sig == nil {
		return out, errors.New("release is missing the tarball, checksums.txt, or checksums.txt.sig for this platform")
	}
	proxy := rel.asset(ProxyAssetName(rel.Version))
	if withProxy && proxy == nil {
		return out, fmt.Errorf("release is missing %s, which this router runs", ProxyAssetName(rel.Version))
	}
	SweepDownloads(dir)

	progress("verifying", 0, 0)
	sumsRaw, err := c.fetchSmall(ctx, sums.URL, 1<<20)
	if err != nil {
		return out, err
	}
	sigRaw, err := c.fetchSmall(ctx, sig.URL, 4096)
	if err != nil {
		return out, err
	}
	if err := VerifyAny(c.PublicKeys, sumsRaw, sigRaw); err != nil {
		return out, err
	}

	out.Binary, err = c.fetchBinary(ctx, tarball, sumsRaw, dir, "ostiole", progress)
	if err != nil {
		return Downloaded{}, err
	}
	if withProxy {
		out.Proxy, err = c.fetchBinary(ctx, proxy, sumsRaw, dir, "ostiole-proxy", progress)
		if err != nil {
			_ = os.Remove(out.Binary)
			return Downloaded{}, err
		}
	}
	return out, nil
}

// fetchBinary downloads one tarball, checks it against the verified
// checksums, and extracts the single member named after it.
func (c *Client) fetchBinary(ctx context.Context, a *Asset, sumsRaw []byte, dir, member string, progress Progress) (string, error) {
	want, err := expectedSum(sumsRaw, a.Name)
	if err != nil {
		return "", err
	}
	if a.Size > maxTarball {
		return "", fmt.Errorf("%s is %d bytes, more than a release holds", a.Name, a.Size)
	}
	progress("downloading", 0, a.Size)
	tmp, err := os.CreateTemp(dir, downloadPattern)
	if err != nil {
		if errors.Is(err, os.ErrPermission) || strings.Contains(err.Error(), "read-only") {
			return "", fmt.Errorf("cannot write to %s from the service (unit lacks write access; run `ostiole install` once to refresh the unit, or update with `ostiole update` on the command line): %w", dir, err)
		}
		return "", err
	}
	resp, err := c.get(ctx, a.URL, "application/octet-stream")
	if err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	h := sha256.New()
	var done int64
	buf := make([]byte, 256<<10)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, err := tmp.Write(buf[:n]); err != nil {
				_ = tmp.Close()
				return "", err
			}
			_, _ = h.Write(buf[:n])
			done += int64(n)
			progress("downloading", done, a.Size)
			if done > maxTarball {
				_ = tmp.Close()
				return "", fmt.Errorf("%s is more than %d bytes, more than a release holds", a.Name, maxTarball)
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			_ = tmp.Close()
			return "", rerr
		}
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return "", fmt.Errorf("checksum mismatch for %s: got %s, want %s", a.Name, got, want)
	}
	progress("extracting", 0, 0)
	out := filepath.Join(dir, extractedName(member))
	if err := extractBinary(tmpName, out, member); err != nil {
		return "", err
	}
	return out, nil
}

// maxTarball bounds a release asset as it is written beside the binary,
// before its checksum can say anything: a release's are tens of
// megabytes.
const maxTarball = 256 << 20

// downloadPattern names a release tarball while it is downloaded beside
// the binary. It is removed once extracted, unless the process is killed
// first.
const downloadPattern = ".ostiole-update-*.tar.gz"

// extractedName is where a binary from a release waits beside the running
// one until Install moves it over.
func extractedName(member string) string { return "." + member + ".new" }

// SweepDownloads removes from dir, the binary's, what updates that did not
// finish left there: tarballs, and binaries extracted but never moved over
// the running ones. It returns what it removed. One written to in the last
// hour may be another update's, still running, and stays.
func SweepDownloads(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var removed []string
	for _, e := range entries {
		name := e.Name()
		ours, _ := filepath.Match(downloadPattern, name)
		ours = ours || name == extractedName("ostiole") || name == extractedName("ostiole-proxy")
		if !ours || !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil || time.Since(info.ModTime()) < time.Hour {
			continue
		}
		path := filepath.Join(dir, e.Name())
		if os.Remove(path) == nil {
			removed = append(removed, path)
		}
	}
	return removed
}

func (c *Client) fetchSmall(ctx context.Context, url string, limit int64) ([]byte, error) {
	resp, err := c.get(ctx, url, "application/octet-stream")
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}

// VerifyAny accepts the signature when any trusted key verifies it, so a
// release signed by either side of a rotation is installable.
func VerifyAny(keys []ed25519.PublicKey, data, sig []byte) error {
	if len(keys) == 0 {
		return errors.New("no release signing key is embedded in this build")
	}
	var lastErr error
	for _, k := range keys {
		err := VerifySignature(k, data, sig)
		if err == nil {
			return nil
		}
		lastErr = err
	}
	return lastErr
}

// VerifySignature checks a base64 ed25519 signature over data.
func VerifySignature(pub ed25519.PublicKey, data, sig []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("no release signing key embedded")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil {
		return fmt.Errorf("malformed signature: %w", err)
	}
	if !ed25519.Verify(pub, data, raw) {
		return errors.New("checksums.txt signature does not verify; refusing the update")
	}
	return nil
}

// Sign produces the base64 signature Verify expects.
func Sign(priv ed25519.PrivateKey, data []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data))
}

func expectedSum(sums []byte, name string) (string, error) {
	for line := range strings.SplitSeq(string(sums), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == name {
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf("%s not listed in checksums.txt", name)
}

func extractBinary(tarball, out, member string) error {
	f, err := os.Open(tarball)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("tarball contains no %s binary", member)
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg || filepath.Base(hdr.Name) != member {
			continue
		}
		dst, err := os.OpenFile(out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755) //nolint:gosec // it is an executable
		if err != nil {
			return err
		}
		if _, err := io.Copy(dst, io.LimitReader(tr, 512<<20)); err != nil {
			_ = dst.Close()
			return err
		}
		// Install renames this over the running binary; a crash after
		// that must find the whole file, not an empty one.
		if err := dst.Sync(); err != nil {
			_ = dst.Close()
			return err
		}
		return dst.Close()
	}
}

// Runner runs commands (systemd-run); swapped for a fake in tests.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// Installer swaps the service binary and restarts the service with a
// health check that rolls back on failure.
type Installer struct {
	Binary    string // service binary, e.g. /usr/local/bin/ostiole
	Unit      string // ostiole.service
	HealthURL string // probed after restart, e.g. https://127.0.0.1:443/api/v1/health
	Run       Runner
	// Proxy is the sidecar's path, empty on a router without one. It is
	// swapped with the binary and put back with it: the two are one
	// release.
	Proxy     string
	ProxyUnit string
	// RolledBack is where the restart script notes the version it put the
	// old binary back over, for the daemon to report once it is up again.
	// Empty keeps no note.
	RolledBack string
}

// WantsProxy reports whether this router runs the sidecar, which is what
// makes its tarball part of an update.
func (i *Installer) WantsProxy() bool {
	if i.Proxy == "" {
		return false
	}
	_, err := os.Stat(i.Proxy)
	return err == nil
}

// restartUnit runs the restart into a new binary and its health check.
const restartUnit = "ostiole-update-restart.service"

// Install moves the new binaries over the running ones, keeping each old
// one as <path>.previous, and schedules a restart plus health check. One
// install runs at a time, whichever process asked, and none while an
// earlier one is still restarting: each would take the other's previous
// copy for its own, and a failed probe would have nothing to put back.
func (i *Installer) Install(ctx context.Context, d Downloaded) error {
	unlock, err := lockInstall(filepath.Dir(i.Binary))
	if err != nil {
		return err
	}
	defer unlock()
	if out, err := i.Run.Run(ctx, "systemctl", "show", "--property=ActiveState", "--value", restartUnit); err == nil {
		switch strings.TrimSpace(string(out)) {
		case "active", "activating", "reloading":
			return ErrBusy
		}
	}
	if i.RolledBack != "" {
		// The note is about the last attempt; this one makes its own.
		_ = os.Remove(i.RolledBack)
		_ = os.MkdirAll(filepath.Dir(i.RolledBack), 0o700)
	}
	previous := i.Binary + ".previous"
	_ = os.Remove(previous)
	if err := os.Rename(i.Binary, previous); err != nil {
		return fmt.Errorf("keep previous binary: %w", err)
	}
	if err := os.Rename(d.Binary, i.Binary); err != nil {
		_ = os.Rename(previous, i.Binary)
		return fmt.Errorf("install new binary: %w", err)
	}
	if err := os.Chmod(i.Binary, 0o755); err != nil { //nolint:gosec // executable
		return err
	}
	proxyPrevious := ""
	if d.Proxy != "" && i.Proxy != "" {
		proxyPrevious = i.Proxy + ".previous"
		_ = os.Remove(proxyPrevious)
		if err := os.Rename(i.Proxy, proxyPrevious); err != nil {
			_ = os.Rename(previous, i.Binary)
			return fmt.Errorf("keep previous proxy: %w", err)
		}
		if err := os.Rename(d.Proxy, i.Proxy); err != nil {
			_ = os.Rename(proxyPrevious, i.Proxy)
			_ = os.Rename(previous, i.Binary)
			return fmt.Errorf("install new proxy: %w", err)
		}
		if err := os.Chmod(i.Proxy, 0o755); err != nil { //nolint:gosec // executable
			return err
		}
		atomicfile.SyncDir(filepath.Dir(i.Proxy))
	}
	atomicfile.SyncDir(filepath.Dir(i.Binary))
	// The restart runs detached so the daemon can answer the request that
	// triggered it.
	script := i.restartScript(previous, proxyPrevious, d.Version)
	_, _ = i.Run.Run(ctx, "systemctl", "reset-failed", restartUnit)
	if out, err := i.Run.Run(ctx, "systemd-run", "--unit="+restartUnit, "--collect", "--quiet", "sh", "-c", script); err != nil {
		// Nothing is going to restart into the new binary, and nothing
		// would probe it if the next reboot did. Put the old ones back.
		_ = os.Rename(previous, i.Binary)
		if proxyPrevious != "" {
			_ = os.Rename(proxyPrevious, i.Proxy)
		}
		return fmt.Errorf("schedule restart: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// lockInstall locks dir, the binary's, against another install. The lock
// is on the directory itself, so nothing is left beside the binary, and
// it goes with the process.
func lockInstall(dir string) (func(), error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, fmt.Errorf("lock %s: %w", f.Name(), err)
	}
	// Unlock explicitly before Close so an inherited copy in a concurrently
	// forked child pre-exec cannot keep the flock held.
	return sync.OnceFunc(func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}), nil
}

// shq quotes s as one word for sh, whatever the path or URL holds.
func shq(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// restartScript restarts into the new binaries and puts the old ones back
// if they fail. `install --units-only` goes first, so the units the new
// version writes (hardening, paths) are in place before the restart; it
// writes units and nothing else, and puts back the old ones with the old
// binary. The proxy is restarted and checked only once the daemon
// answers, and its previous copy goes only when the new one runs: one that
// is not running is only asked for its version, since an update must not
// start a proxy that has nothing to serve. Putting the daemon back notes
// the version given up on in RolledBack.
func (i *Installer) restartScript(previous, proxyPrevious, version string) string {
	restore, proxy := "", ""
	if i.RolledBack != "" {
		if !versionRe.MatchString(version) {
			version = "" // an empty note still says an update was put back
		}
		restore = fmt.Sprintf("echo %s >%s; ", shq(version), shq(i.RolledBack))
	}
	if proxyPrevious != "" {
		restore += fmt.Sprintf("mv -f %s %s; ", shq(proxyPrevious), shq(i.Proxy))
		proxy = fmt.Sprintf(`
if systemctl is-active --quiet %[1]s; then
if systemctl try-restart %[1]s && sleep 3 && systemctl is-active --quiet %[1]s; then rm -f %[2]s;
else mv -f %[2]s %[3]s; systemctl reset-failed %[1]s; systemctl restart %[1]s; fi
elif %[3]s version >/dev/null 2>&1; then rm -f %[2]s; else mv -f %[2]s %[3]s; fi`,
			shq(i.ProxyUnit), shq(proxyPrevious), shq(i.Proxy))
	}
	return fmt.Sprintf(`sleep 1; %[2]s install --units-only --log-level warn; systemctl restart %[1]s; sleep 4;
if %[2]s update --probe %[3]s; then rm -f %[4]s;%[5]s
else %[6]ssystemctl stop %[1]s; %[2]s policy --clear; mv -f %[4]s %[2]s && { %[2]s install --units-only --log-level warn; systemctl restart %[1]s; }; fi`,
		shq(i.Unit), shq(i.Binary), shq(i.HealthURL), shq(previous), proxy, restore)
}
