package tailscale

import (
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"ostiole/internal/model"
)

// A preference the model does not mention is still written, because
// `tailscale set` leaves what it is not given alone.
func TestPrefArgsWritesEveryFlag(t *testing.T) {
	t.Parallel()
	args := PrefArgs(model.Tailscale{
		Hostname:          "gateway",
		AdvertiseRoutes:   []string{"192.168.1.0/24", "10.0.0.0/8"},
		AdvertiseExitNode: true,
	}, "")
	want := []string{
		"--netfilter-mode=off",
		"--accept-dns=false",
		"--hostname=gateway",
		"--advertise-routes=192.168.1.0/24,10.0.0.0/8",
		"--advertise-exit-node=true",
		"--accept-routes=false",
		"--exit-node=",
		"--exit-node-allow-lan-access=false",
		"--ssh=false",
	}
	got := strings.Join(args, " ")
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("missing %s in %s", w, got)
		}
	}

	// An empty model still clears everything, so a revert is a replay.
	bare := strings.Join(PrefArgs(model.Tailscale{}, ""), " ")
	for _, w := range []string{"--hostname=", "--advertise-routes=", "--advertise-exit-node=false", "--exit-node=", "--exit-node-allow-lan-access=false"} {
		if !strings.Contains(bare, w) {
			t.Errorf("missing %s in %s", w, bare)
		}
	}

	// When an exit-node gateway is configured, apply leaves --exit-node and
	// --exit-node-allow-lan-access alone for the gateway monitor to set together.
	withExit := strings.Join(PrefArgs(model.Tailscale{Hostname: "gateway"}, "ams-1"), " ")
	for _, forbidden := range []string{"--exit-node=", "--exit-node-allow-lan-access="} {
		if strings.Contains(withExit, forbidden) {
			t.Errorf("with an exit node configured, prefs must omit %s: %s", forbidden, withExit)
		}
	}
	upWithExit := strings.Join(UpArgs(model.Tailscale{Hostname: "gateway"}, "ams-1"), " ")
	for _, forbidden := range []string{"--exit-node=", "--exit-node-allow-lan-access="} {
		if strings.Contains(upWithExit, forbidden) {
			t.Errorf("with an exit node configured, up must omit %s: %s", forbidden, upWithExit)
		}
	}
}

// `tailscale up` refuses a flag it does not define, so the three that are
// `set` only must not reach it. They are pushed again after the login,
// because up --reset puts them back to their defaults.
func TestUpArgsLeaveOutTheFlagsUpDoesNotTake(t *testing.T) {
	t.Parallel()
	setOnly := []string{"--auto-update=", "--update-check=", "--webclient="}
	up := strings.Join(UpArgs(model.Tailscale{}, ""), " ")
	for _, flag := range setOnly {
		if strings.Contains(up, flag) {
			t.Errorf("up was given %s, which it does not define: %s", flag, up)
		}
	}
	all := strings.Join(PrefArgs(model.Tailscale{}, ""), " ")
	for _, flag := range setOnly {
		if !strings.Contains(all, flag) {
			t.Errorf("set was not given %s: %s", flag, all)
		}
	}
	// Everything else is in both, so a login and an apply agree.
	for _, arg := range UpArgs(model.Tailscale{}, "") {
		if !strings.Contains(all, arg) {
			t.Errorf("%s is on up but not on set", arg)
		}
	}
}

// What a failed login pushes is exactly what up does not take, so it never
// reaches a flag the configuration may have changed since.
func TestNonUpArgsAreTheFlagsUpDoesNotTake(t *testing.T) {
	t.Parallel()
	tc := model.Tailscale{Hostname: "gateway", AdvertiseRoutes: []string{"192.0.2.0/24"}, AdvertiseExitNode: true}
	got := NonUpArgs(tc, "")
	want := []string{"--auto-update=false", "--update-check=false", "--webclient=false"}
	if !slices.Equal(got, want) {
		t.Errorf("NonUpArgs = %v, want %v", got, want)
	}
	// Together with what up takes, they are every preference, once.
	both := append(UpArgs(tc, ""), got...)
	all := PrefArgs(tc, "")
	slices.Sort(both)
	slices.Sort(all)
	if !slices.Equal(both, all) {
		t.Errorf("up and the rest = %v, want %v", both, all)
	}
}

func TestDaemonEnvDefaultsThePortAndKeepsLogsHere(t *testing.T) {
	t.Parallel()
	if got, want := DaemonEnv(model.Tailscale{}), "PORT=41641\nFLAGS=--no-logs-no-support\n"; got != want {
		t.Errorf("DaemonEnv = %q, want %q", got, want)
	}
	got := DaemonEnv(model.Tailscale{Port: 3478, LogUploads: true})
	if want := "PORT=3478\nFLAGS=\n"; got != want {
		t.Errorf("DaemonEnv with uploads = %q, want %q", got, want)
	}
}

func TestParseStatusReadsWhatThePageShows(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("testdata/status.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := ParseStatus(raw)
	if err != nil {
		t.Fatal(err)
	}
	if s.BackendState != StateRunning {
		t.Errorf("BackendState = %q", s.BackendState)
	}
	if len(s.TailscaleIPs) != 2 || s.TailscaleIPs[0] != "100.101.102.103" {
		t.Errorf("TailscaleIPs = %v", s.TailscaleIPs)
	}
	if s.Self == nil || s.Self.DNSName != "ostiole-fw.tail1234.ts.net." {
		t.Fatalf("Self = %+v", s.Self)
	}
	if s.Self.KeyExpiry == nil || s.Self.KeyExpiry.Year() != 2027 {
		t.Errorf("KeyExpiry = %v", s.Self.KeyExpiry)
	}
	if len(s.Self.PrimaryRoutes) != 1 || s.Self.PrimaryRoutes[0] != "192.168.1.0/24" {
		t.Errorf("PrimaryRoutes = %v", s.Self.PrimaryRoutes)
	}
	if s.CurrentTailnet == nil || s.CurrentTailnet.Name != "example.com" {
		t.Fatalf("CurrentTailnet = %+v", s.CurrentTailnet)
	}
	if len(s.Peer) != 2 {
		t.Fatalf("peers = %d", len(s.Peer))
	}
	for _, p := range s.Peer {
		switch p.HostName {
		case "laptop":
			if !p.Online || p.CurAddr == "" {
				t.Errorf("laptop = %+v, want a direct connection", p)
			}
		case "phone":
			if p.Online || p.LastSeen == nil {
				t.Errorf("phone = %+v, want offline with a last seen", p)
			}
		default:
			t.Errorf("unexpected peer %q", p.HostName)
		}
	}
}

// fakeRunner answers with canned output and records what it was asked, and
// what the key file up was pointed at held when up started.
type fakeRunner struct {
	out     []byte
	err     error
	stream  string
	waitErr error
	calls   [][]string
	key     string
	keyMode os.FileMode
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	return f.out, f.err
}

func (f *fakeRunner) Stream(_ context.Context, name string, args ...string) (io.ReadCloser, func() error, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	for _, arg := range args {
		if path, ok := strings.CutPrefix(arg, "--auth-key=file:"); ok {
			if fi, err := os.Stat(path); err == nil {
				f.keyMode = fi.Mode().Perm()
			}
			raw, _ := os.ReadFile(path)
			f.key = string(raw)
		}
	}
	if f.err != nil {
		return nil, nil, f.err
	}
	return io.NopCloser(strings.NewReader(f.stream)), func() error { return f.waitErr }, nil
}

func TestLoginReturnsTheAuthURLWithoutWaiting(t *testing.T) {
	t.Parallel()
	run := &fakeRunner{stream: `{"BackendState":"NeedsLogin"}
{"AuthURL":"https://login.tailscale.com/a/abc123"}
{"BackendState":"Running"}
`}
	c := &Client{Bin: "tailscale", Run: run}
	url, done, err := c.Login(t.Context(), []string{"--hostname=gw"}, "https://control.example", "tskey-secret", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if url != "https://login.tailscale.com/a/abc123" {
		t.Errorf("auth URL = %q", url)
	}
	if err := <-done; err != nil {
		t.Errorf("up finished with %v", err)
	}
	argv := strings.Join(run.calls[0], " ")
	for _, want := range []string{"up --reset --json", "--hostname=gw",
		"--login-server=https://control.example", "--auth-key=file:"} {
		if !strings.Contains(argv, want) {
			t.Errorf("missing %s in %s", want, argv)
		}
	}
}

// Any local user can read a process's arguments, so the key goes to up in a
// file only root can read, and the file goes once up has exited, however the
// login went.
func TestLoginHandsTheKeyOverInAFile(t *testing.T) {
	t.Parallel()
	for name, run := range map[string]*fakeRunner{
		"signed in":       {stream: `{"BackendState":"Running"}` + "\n"},
		"refused":         {stream: `{"Error":"invalid key: not found"}` + "\n", waitErr: errors.New("exit status 1")},
		"up cannot start": {err: errors.New("no such file")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			c := &Client{Run: run}
			_, done, _ := c.Login(t.Context(), nil, "", "tskey-auth-k123-secret", dir)
			if done != nil {
				if err := <-done; (err == nil) != (run.waitErr == nil) {
					t.Errorf("done = %v", err)
				}
			}
			if argv := strings.Join(run.calls[0], " "); strings.Contains(argv, "tskey-auth-k123-secret") {
				t.Errorf("up = %q, carries the key", argv)
			}
			if run.err == nil && (run.key != "tskey-auth-k123-secret" || run.keyMode != 0o600) {
				t.Errorf("the key file held %q with mode %v, want the key and 0600", run.key, run.keyMode)
			}
			if left, _ := os.ReadDir(dir); len(left) != 0 {
				t.Errorf("left behind: %v", left)
			}
		})
	}
}

// up reads a value that starts with "file:" as a path to read the key from,
// so only a value made of a key's characters is handed on.
func TestLoginRefusesAKeyThatIsNotAKey(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"file:/etc/shadow", "arn:aws:ssm:us-east-1:0:parameter/k", "tskey abc", "../k"} {
		run := &fakeRunner{}
		dir := t.TempDir()
		_, done, err := (&Client{Run: run}).Login(t.Context(), nil, "", key, dir)
		if !errors.Is(err, ErrAuthKey) || done != nil {
			t.Errorf("%q: Login = %v, %v, want ErrAuthKey and nothing run", key, err, done)
		}
		if len(run.calls) != 0 {
			t.Errorf("%q: up ran: %v", key, run.calls)
		}
		if left, _ := os.ReadDir(dir); len(left) != 0 {
			t.Errorf("%q: left behind: %v", key, left)
		}
	}
}

// tailscale 1.102 indents each object it prints, with tabs for the link and
// spaces for the end.
func TestLoginReadsIndentedObjects(t *testing.T) {
	t.Parallel()
	run := &fakeRunner{stream: "# a line that is not JSON\n" +
		"{\n\t\"AuthURL\": \"https://login.tailscale.com/a/abc123\",\n\t\"QR\": \"data:image/png;base64,iVBORw0KGgo=\",\n\t\"BackendState\": \"NeedsLogin\"\n}\n" +
		"{\n  \"BackendState\": \"Running\"\n}\n"}
	c := &Client{Run: run}
	url, done, err := c.Login(t.Context(), nil, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if url != "https://login.tailscale.com/a/abc123" {
		t.Errorf("auth URL = %q", url)
	}
	if err := <-done; err != nil {
		t.Errorf("up finished with %v", err)
	}
}

// A line that opens an object and never closes it must not swallow the
// objects after it, or a login waiting on a link would never hear of it.
func TestLoginSkipsAnObjectThatNeverClosed(t *testing.T) {
	t.Parallel()
	for name, stream := range map[string]string{
		"stray brace line": "{ not json\n" +
			"{\"AuthURL\":\"https://login.tailscale.com/a/abc123\"}\n",
		"unclosed indented object": "{\n\t\"AuthURL\": \"https://login.tailscale.com/a/lost\",\n" +
			"{\n\t\"AuthURL\": \"https://login.tailscale.com/a/abc123\"\n}\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := &Client{Run: &fakeRunner{stream: stream}}
			url, done, err := c.Login(t.Context(), nil, "", "", "")
			if err != nil {
				t.Fatal(err)
			}
			if url != "https://login.tailscale.com/a/abc123" {
				t.Errorf("auth URL = %q", url)
			}
			if err := <-done; err != nil {
				t.Errorf("up finished with %v", err)
			}
		})
	}
}

// Two compact objects printed on one line are both read.
func TestLoginReadsCompactObjectsOnOneLine(t *testing.T) {
	t.Parallel()
	c := &Client{Run: &fakeRunner{stream: `{"BackendState":"NeedsLogin"}{"AuthURL":"https://login.tailscale.com/a/abc123"}` + "\n"}}
	url, done, err := c.Login(t.Context(), nil, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if url != "https://login.tailscale.com/a/abc123" {
		t.Errorf("auth URL = %q", url)
	}
	if err := <-done; err != nil {
		t.Errorf("up finished with %v", err)
	}
}

// Non-JSON text before or between objects, inline or on its own line, is skipped.
func TestLoginSkipsNonJSONTextBetweenObjects(t *testing.T) {
	t.Parallel()
	stream := "{\"BackendState\":\"NeedsLogin\"} warning: note\n" +
		"some other line\n" +
		"warning: x {\"AuthURL\":\"https://login.tailscale.com/a/abc123\"}\n"
	c := &Client{Run: &fakeRunner{stream: stream}}
	url, done, err := c.Login(t.Context(), nil, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if url != "https://login.tailscale.com/a/abc123" {
		t.Errorf("auth URL = %q", url)
	}
	if err := <-done; err != nil {
		t.Errorf("up finished with %v", err)
	}
}

// An object past the limit stops reading objects and drains stdout so up exits.
func TestLoginStopsReadingObjectsPastTheLimit(t *testing.T) {
	t.Parallel()
	exit := errors.New("exit status 1")
	stream := `{"QR":"` + strings.Repeat("a", upObjectLimit+1) + `"}` + "\n" +
		`{"AuthURL":"https://login.tailscale.com/a/abc123"}` + "\n"
	c := &Client{Run: &fakeRunner{stream: stream, waitErr: exit}}
	url, done, err := c.Login(t.Context(), nil, "", "", "")
	if url != "" {
		t.Errorf("auth URL = %q, want empty", url)
	}
	if !errors.Is(err, exit) {
		t.Errorf("Login error = %v, want %v", err, exit)
	}
	if done == nil {
		t.Fatal("no done channel")
	}
	if got := <-done; !errors.Is(got, exit) {
		t.Errorf("done = %v, want %v", got, exit)
	}
}

// A field of the wrong type skips only that object and leaves the next one intact.
func TestLoginSkipsAnObjectWithAWrongFieldType(t *testing.T) {
	t.Parallel()
	stream := `{"Error":5,"AuthURL":"u"}{"AuthURL":"https://login.tailscale.com/a/abc123"}`
	c := &Client{Run: &fakeRunner{stream: stream}}
	url, done, err := c.Login(t.Context(), nil, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if url != "https://login.tailscale.com/a/abc123" {
		t.Errorf("auth URL = %q", url)
	}
	if err := <-done; err != nil {
		t.Errorf("up finished with %v", err)
	}
}

// An outer object that hits EOF without closing still lets an inner object be read.
func TestLoginReadsAnObjectInsideAnUnclosedOuterObject(t *testing.T) {
	t.Parallel()
	stream := `{"QR": {"AuthURL":"https://login.tailscale.com/a/abc123"}`
	c := &Client{Run: &fakeRunner{stream: stream}}
	url, done, err := c.Login(t.Context(), nil, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if url != "https://login.tailscale.com/a/abc123" {
		t.Errorf("auth URL = %q", url)
	}
	if err := <-done; err != nil {
		t.Errorf("up finished with %v", err)
	}
}

// Repeated failed decodes spend the same byte budget so truncated nested input stops.
func TestLoginBoundsRepeatedFailedObjects(t *testing.T) {
	t.Parallel()
	for name, n := range map[string]int{
		"under limit": 200000,
		"past limit":  300000,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			exit := errors.New("exit status 1")
			stream := strings.Repeat(`{"":`, n)
			c := &Client{Run: &fakeRunner{stream: stream, waitErr: exit}}
			start := time.Now()
			url, done, err := c.Login(t.Context(), nil, "", "", "")
			if url != "" {
				t.Errorf("auth URL = %q, want empty", url)
			}
			if !errors.Is(err, exit) {
				t.Errorf("Login error = %v, want %v", err, exit)
			}
			if done == nil {
				t.Fatal("no done channel")
			}
			if got := <-done; !errors.Is(got, exit) {
				t.Errorf("done = %v, want %v", got, exit)
			}
			// Unbounded, the re-reads took minutes.
			if took := time.Since(start); took > 10*time.Second {
				t.Errorf("took %v", took)
			}
		})
	}
}

// An error printed early still leaves the command running or ending, and the
// caller waits for that before it touches the node.
func TestLoginReportsTheDaemonsError(t *testing.T) {
	t.Parallel()
	exit := errors.New("exit status 1")
	c := &Client{Run: &fakeRunner{stream: `{"Error":"invalid key: not found"}` + "\n", waitErr: exit}}
	_, done, err := c.Login(t.Context(), nil, "", "tskey-wrong", t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "invalid key") {
		t.Errorf("error = %v, want the daemon's own text", err)
	}
	if done == nil {
		t.Fatal("no done channel with an early error")
	}
	if got := <-done; !errors.Is(got, exit) {
		t.Errorf("done = %v, want the exit status", got)
	}
}

// A login's errors go to the audit log, the journal and the caller, so the key
// is struck out of each, and so is anything else shaped like a key.
func TestLoginStrikesKeysOutOfItsErrors(t *testing.T) {
	t.Parallel()
	const key = "k3y-not-shaped-like-one"
	clean := func(t *testing.T, what string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: no error", what)
		}
		if msg := err.Error(); strings.Contains(msg, key) || strings.Contains(msg, "tskey-") {
			t.Errorf("%s = %q, carries a key", what, msg)
		}
	}
	t.Run("printed early and at the exit", func(t *testing.T) {
		t.Parallel()
		c := &Client{Run: &fakeRunner{
			stream:  `{"Error":"invalid key ` + key + ` (not tskey-auth-kOther-123)"}` + "\n",
			waitErr: errors.New("exit status 1: backend error: --auth-key=" + key + " tskey-client-abc_DEF"),
		}}
		_, done, err := c.Login(t.Context(), nil, "", key, t.TempDir())
		clean(t, "the early error", err)
		clean(t, "done", <-done)
	})
	t.Run("a command that cannot start", func(t *testing.T) {
		t.Parallel()
		c := &Client{Run: &fakeRunner{err: errors.New("cannot run up --auth-key=" + key)}}
		_, _, err := c.Login(t.Context(), nil, "", key, t.TempDir())
		clean(t, "the error", err)
	})
}

// With no command there is nothing to wait for.
func TestLoginThatCannotStartHasNoDone(t *testing.T) {
	t.Parallel()
	c := &Client{Run: &fakeRunner{err: errors.New("no such file")}}
	_, done, err := c.Login(t.Context(), nil, "", "", "")
	if err == nil || done != nil {
		t.Errorf("Login = %v, %v, want an error and no channel", err, done)
	}
}

// A login that ends without printing anything usable is the exit status.
func TestLoginFallsBackToTheExitStatus(t *testing.T) {
	t.Parallel()
	c := &Client{Run: &fakeRunner{stream: "not json at all\n"}}
	url, done, err := c.Login(t.Context(), nil, "", "", "")
	if err != nil || url != "" {
		t.Fatalf("Login = %q, %v", url, err)
	}
	if err := <-done; err != nil {
		t.Errorf("done = %v", err)
	}
}

func TestSetAndLogoutCarryTheCommandsOutput(t *testing.T) {
	t.Parallel()
	run := &fakeRunner{out: []byte("nope"), err: errors.New("exit status 1")}
	c := &Client{Run: run}
	if err := c.Set(t.Context(), []string{"--ssh=false"}); err == nil || !strings.Contains(err.Error(), "nope") {
		t.Errorf("Set error = %v", err)
	}
	if err := c.Logout(t.Context()); err == nil || !strings.Contains(err.Error(), "nope") {
		t.Errorf("Logout error = %v", err)
	}
	if got := strings.Join(run.calls[0], " "); got != "tailscale set --ssh=false" {
		t.Errorf("argv = %q", got)
	}
}

func TestStatusExitNodeHelpers(t *testing.T) {
	t.Parallel()
	const raw = `{
		"BackendState": "Running",
		"ExitNodeStatus": {"ID": "n1", "Online": true, "TailscaleIPs": ["100.64.0.9/32", "fd7a:115c:a1e0::9/128"]},
		"Peer": {
			"n1": {
				"HostName": "ams-vps",
				"DNSName": "ams-1.tail1234.ts.net.",
				"TailscaleIPs": ["100.64.0.9", "fd7a:115c:a1e0::9"],
				"Online": true,
				"ExitNodeOption": true,
				"ExitNode": true
			},
			"n2": {
				"HostName": "laptop",
				"DNSName": "laptop.tail1234.ts.net.",
				"TailscaleIPs": ["100.64.0.10"],
				"Online": true,
				"ExitNodeOption": false,
				"ExitNode": false
			}
		}
	}`
	st, err := ParseStatus([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if name, ok := st.ActiveExitNode(); !ok || name != "ams-1" {
		t.Errorf("ActiveExitNode() = %q, %v; want ams-1, true", name, ok)
	}
	for _, match := range []string{"ams-1", "AMS-1", "ams-vps", "ams-1.tail1234.ts.net", "ams-1.tail1234.ts.net.", "100.64.0.9", "fd7a:115c:a1e0::9"} {
		if !st.MatchesExitNode(match) {
			t.Errorf("MatchesExitNode(%q) = false, want true", match)
		}
		if ip, ok := st.ExitNodeIPv4(match); !ok || ip != "100.64.0.9" {
			t.Errorf("ExitNodeIPv4(%q) = %q, %v; want 100.64.0.9, true", match, ip, ok)
		}
	}
	// A peer not offering an exit node is never resolved as one.
	if ip, ok := st.ExitNodeIPv4("laptop"); ok {
		t.Errorf("ExitNodeIPv4(non-exit peer) = %q, true; want false", ip)
	}
	if st.MatchesExitNode("tok-1") {
		t.Error("MatchesExitNode(tok-1) = true, want false")
	}
	// When tailscaled is not Running, ExitNodeIPv4 returns false.
	st.BackendState = StateStopped
	if ip, ok := st.ExitNodeIPv4("ams-1"); ok {
		t.Errorf("ExitNodeIPv4 while Stopped = %q, true; want false", ip)
	}
}

func TestSelfStatusPassesPeersFalseAndReadsPublicKey(t *testing.T) {
	t.Parallel()
	run := &fakeRunner{out: []byte(`{"BackendState":"Running","Self":{"PublicKey":"nodekey:abc123","Online":false}}`)}
	c := &Client{Bin: "tailscale", Run: run}
	st, err := c.SelfStatus(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(run.calls[0], " "); got != "tailscale status --json --peers=false" {
		t.Errorf("argv = %q", got)
	}
	if st.Self == nil || st.Self.PublicKey != "nodekey:abc123" || st.Self.Online {
		t.Errorf("Self = %+v", st.Self)
	}
}

// On a tailnet that approves devices, `tailscale up --json` prints
// NeedsMachineAuth and then waits for approval. Login must return immediately
// without blocking for 3 minutes, while done still fires when up exits.
func TestLoginReturnsOnNeedsMachineAuth(t *testing.T) {
	t.Parallel()
	hold := make(chan struct{})
	r, w := io.Pipe()
	run := &blockingStreamRunner{r: r, hold: hold}
	c := &Client{Run: run}
	go func() {
		_, _ = io.WriteString(w, `{"BackendState":"NeedsMachineAuth"}`+"\n")
	}()
	url, done, err := c.Login(t.Context(), nil, "", "", "")
	if err != nil || url != "" {
		t.Fatalf("Login = %q, %v; want empty url and nil err", url, err)
	}
	if done == nil {
		t.Fatal("done is nil")
	}
	select {
	case err := <-done:
		t.Fatalf("done fired before up exited: %v", err)
	default:
	}
	_ = w.Close()
	close(hold)
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("done = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("done did not fire after up exited")
	}
}

type blockingStreamRunner struct {
	r    io.ReadCloser
	hold chan struct{}
}

func (b *blockingStreamRunner) Run(context.Context, string, ...string) ([]byte, error) {
	return nil, nil
}

func (b *blockingStreamRunner) Stream(context.Context, string, ...string) (io.ReadCloser, func() error, error) {
	return b.r, func() error {
		<-b.hold
		return nil
	}, nil
}

func TestReloginAppendsForceReauthAndAcceptRisk(t *testing.T) {
	t.Parallel()
	run := &fakeRunner{stream: `{"AuthURL":"https://login.tailscale.com/a/reauth"}` + "\n"}
	c := &Client{Bin: "tailscale", Run: run}
	url, done, err := c.Relogin(t.Context(), []string{"--hostname=gw"}, "https://control.example", "tskey-secret", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if url != "https://login.tailscale.com/a/reauth" {
		t.Errorf("auth URL = %q", url)
	}
	if err := <-done; err != nil {
		t.Errorf("done = %v", err)
	}
	argv := strings.Join(run.calls[0], " ")
	for _, want := range []string{
		"up --reset --json",
		"--accept-risk=lose-ssh",
		"--hostname=gw",
		"--force-reauth",
		"--login-server=https://control.example",
		"--auth-key=file:",
	} {
		if !strings.Contains(argv, want) {
			t.Errorf("missing %s in %s", want, argv)
		}
	}
	if strings.Contains(argv, "tskey-secret") {
		t.Errorf("argv leaks auth key: %s", argv)
	}
}
