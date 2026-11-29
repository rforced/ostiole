package cron

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path"
	"strings"
	"sync"
	"testing"
	"time"

	"ostiole/internal/auth"
	"ostiole/internal/backup"
	"ostiole/internal/model"
	"ostiole/internal/s3/s3test"
	"ostiole/internal/store"
)

// One test here encrypts a copy for a bucket; age's own work factor would
// cost it seconds under the race detector.
func TestMain(m *testing.M) {
	backup.WorkFactor = 10
	os.Exit(m.Run())
}

// memory is a record kept nowhere. The tests that wait on a background
// run use it, so a slow disk cannot make them late.
type memory struct {
	mu    sync.Mutex
	files map[string][]byte
}

func (m *memory) ReadState(name string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	raw, ok := m.files[name]
	if !ok {
		return nil, store.ErrNotFound
	}
	return raw, nil
}

func (m *memory) WriteState(name string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.files == nil {
		m.files = map[string][]byte{}
	}
	m.files[name] = data
	return nil
}

func (m *memory) RemoveState(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.files, name)
	return nil
}

// copier is a router that copies its configuration to a bucket: the
// remote backup on, a record of the last upload, a clock, and a bucket
// that only notes what reaches it.
type copier struct {
	cfg     *model.Config
	users   []auth.User
	actions *Actions

	mu  sync.Mutex
	now time.Time
	// tries counts the runs that reached the bucket, refused ones too.
	tries int
	// sending is how many are at the bucket now, and most the most that
	// ever were at once.
	sending, most int
	keys          []string
	// sent is the last archive that went up.
	sent *backup.Archive
	// recorded says, for each try, whether the router still had a record
	// of an earlier copy while it was sending.
	recorded []bool
	// refuse fails the upload itself; after fails the run once the copy
	// is in the bucket, as a refused prune does.
	refuse, after error
	// crash makes the upload panic, as a reply the client cannot read does.
	crash bool
	// hold, when set, keeps an upload from finishing until it is closed.
	hold chan struct{}
	// tidied lists the copies a prune and rule were run again for; gone
	// makes the tidy find its copy missing, and meanwhile runs while it
	// goes, as a delete from the page can.
	tidied    []string
	gone      bool
	meanwhile func()
	// slow is how long an upload takes on the clock.
	slow time.Duration
}

func newCopier(t *testing.T) *copier {
	t.Helper()
	c := &copier{
		cfg:   config(),
		users: []auth.User{{Username: "admin", Hash: "x"}},
		now:   at(t, "2026-09-16 03:00"),
	}
	c.cfg.Backup.Remote = model.RemoteBackup{
		Enabled: true, Endpoint: "https://s3.example.com", Bucket: "router-backups",
		KeyID: "k", Secret: "s", Passphrase: "correct horse",
	}
	c.actions = &Actions{
		Config:  func() *model.Config { return c.cfg },
		Users:   func() []auth.User { return c.users },
		Version: "1.0.0",
		State:   store.New(t.TempDir()),
		Now:     c.clock,
		Remote:  c.upload,
	}
	return c
}

func (c *copier) clock() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *copier) set(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = now
}

// nextNight moves the clock on a day.
func (c *copier) nextNight() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.AddDate(0, 0, 1)
}

func (c *copier) upload(_ context.Context, r model.RemoteBackup, _ string, a *backup.Archive) (backup.Report, error) {
	held := false
	if c.actions.State != nil {
		_, held = backup.ReadLast(c.actions.State)
	}
	c.mu.Lock()
	c.now = c.now.Add(c.slow)
	c.tries++
	c.sending++
	c.most = max(c.most, c.sending)
	c.recorded = append(c.recorded, held)
	hold, crash, refuse := c.hold, c.crash, c.refuse
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.sending--
		c.mu.Unlock()
	}()
	if hold != nil {
		<-hold
	}
	if crash {
		panic("the bucket answered with something the client cannot read")
	}
	if refuse != nil {
		return backup.Report{}, refuse
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	key := r.PrefixOr() + a.Filename()
	c.keys = append(c.keys, key)
	c.sent = a
	return backup.Report{Key: key, Bytes: 1}, c.after
}

// tidy runs the prune and the rule again, failing as after says.
func (c *copier) tidy(_ context.Context, _ model.RemoteBackup, _, kept string) (backup.Report, error) {
	c.mu.Lock()
	c.tidied = append(c.tidied, kept)
	gone, meanwhile, after := c.gone, c.meanwhile, c.after
	c.mu.Unlock()
	if meanwhile != nil {
		meanwhile()
	}
	if gone {
		return backup.Report{}, backup.ErrCopyGone
	}
	return backup.Report{Deleted: 1, Rule: "wrote"}, after
}

func (c *copier) uploads() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.keys...)
}

func (c *copier) attempts() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tries
}

func (c *copier) mostAtOnce() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.most
}

func (c *copier) fail(refuse error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.refuse = refuse
}

func (c *copier) cron(t *testing.T) model.Cron {
	t.Helper()
	cron, ok := c.cfg.Cron(model.CronIDRemoteBackup)
	if !ok {
		t.Fatal("the remote backup has no cron")
	}
	return *cron
}

// scheduled is one run as the runner's tick makes it.
func (c *copier) scheduled(t *testing.T) (string, error) {
	t.Helper()
	return c.actions.Run(onSchedule(t.Context()), c.cron(t))
}

// asked is one run as anything but the schedule makes it.
func (c *copier) asked(t *testing.T) (string, error) {
	t.Helper()
	return c.actions.Run(t.Context(), c.cron(t))
}

// resting says which copy the router believes the bucket holds.
func (c *copier) resting() string {
	last, _ := backup.ReadLast(c.actions.State)
	return last.Key
}

// The bucket already holds what the router runs, so the nights after an
// upload have nothing to send, and the page is told which copy that is.
func TestRemoteBackupSendsNothingWhileNothingChanged(t *testing.T) {
	t.Parallel()
	c := newCopier(t)
	if _, err := c.scheduled(t); err != nil {
		t.Fatal(err)
	}
	first := c.uploads()
	if len(first) != 1 {
		t.Fatalf("the first run uploaded %v, want one copy", first)
	}
	for night := 1; night <= 3; night++ {
		c.nextNight()
		out, err := c.scheduled(t)
		if err != nil {
			t.Fatalf("night %d: %v", night, err)
		}
		if got := c.attempts(); got != 1 {
			t.Fatalf("night %d reached the bucket: %d runs did in all", night, got)
		}
		if !strings.Contains(out, path.Base(first[0])) {
			t.Errorf("night %d reported %q, which does not name the copy %s", night, out, first[0])
		}
	}
}

// The same runs against a bucket that sees every request: a night with
// nothing to copy sends none, and the copy the router rests on is the one
// the bucket holds.
func TestAQuietNightSendsTheBucketNothing(t *testing.T) {
	t.Parallel()
	c := newCopier(t)
	c.cfg.Backup.Remote.Keep = 1
	bucket := s3test.New(t, "k", "s")
	c.actions.Remote = func(ctx context.Context, r model.RemoteBackup, hostname string, a *backup.Archive) (backup.Report, error) {
		remote := &backup.Remote{
			S3: bucket.Client(), Prefix: r.PrefixOr(), Hostname: backup.SafeHostname(hostname),
			Keep: r.Keep, Days: r.Days, Log: slog.New(slog.DiscardHandler),
		}
		return remote.Run(ctx, a)
	}

	if _, err := c.scheduled(t); err != nil {
		t.Fatal(err)
	}
	held := bucket.Keys()
	if len(held) != 1 || c.resting() != held[0] {
		t.Fatalf("the bucket holds %v and the router rests on %q", held, c.resting())
	}
	requests := len(bucket.Seen())

	c.nextNight()
	if _, err := c.scheduled(t); err != nil {
		t.Fatal(err)
	}
	if got := len(bucket.Seen()); got != requests {
		t.Errorf("a night with nothing to copy sent %d requests", got-requests)
	}

	c.nextNight()
	c.cfg.System.Hostname = "edge"
	if _, err := c.scheduled(t); err != nil {
		t.Fatal(err)
	}
	if got := len(bucket.Seen()); got == requests {
		t.Fatal("a changed router sent the bucket nothing")
	}
	if !strings.Contains(c.resting(), "edge-") {
		t.Errorf("the router rests on %q, want the copy taken after the change", c.resting())
	}
	if _, ok := bucket.Object(c.resting()); !ok {
		t.Errorf("the router rests on %q, which the bucket does not hold: %v", c.resting(), bucket.Keys())
	}
}

func TestRemoteBackupUploadsAfterAChange(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(c *copier){
		"a setting":            func(c *copier) { c.cfg.System.Hostname = "edge" },
		"the bucket's own":     func(c *copier) { c.cfg.Backup.Remote.Keep = 5 },
		"a new password":       func(c *copier) { c.users[0].Hash = "y" },
		"a role":               func(c *copier) { c.users[0].Role = auth.RoleViewer },
		"another account":      func(c *copier) { c.users = append(c.users, auth.User{Username: "ops", Hash: "z"}) },
		"an authenticator app": func(c *copier) { c.users[0].TOTP = &auth.TOTP{Secret: "JBSWY3DPEHPK3PXP"} },
		"a passkey": func(c *copier) {
			c.users[0].Passkeys = []auth.Passkey{{ID: "cred", PublicKey: "key", RPID: "gateway.example.com"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newCopier(t)
			if _, err := c.scheduled(t); err != nil {
				t.Fatal(err)
			}
			c.nextNight()
			change(c)
			if _, err := c.scheduled(t); err != nil {
				t.Fatal(err)
			}
			if got := c.uploads(); len(got) != 2 {
				t.Fatalf("uploaded %v, want a second copy after the change", got)
			}
			// And that copy is now the one the nights after it rest on.
			c.nextNight()
			if _, err := c.scheduled(t); err != nil {
				t.Fatal(err)
			}
			if got := c.uploads(); len(got) != 2 {
				t.Errorf("uploaded %v, want nothing more once the change was copied", got)
			}
		})
	}
}

// What moves without anybody changing the router is no reason for a copy:
// signing in moves a passkey's counter and an authenticator's last step,
// and an update moves the version a copy is stamped with.
func TestWhatMovesByItselfIsNotAChangeToCopy(t *testing.T) {
	t.Parallel()
	mfa := func(c *copier) {
		c.users[0].TOTP = &auth.TOTP{Secret: "JBSWY3DPEHPK3PXP", LastStep: 58_000_000}
		c.users[0].Passkeys = []auth.Passkey{{ID: "cred", PublicKey: "key", RPID: "gateway.example.com", SignCount: 4}}
	}
	for name, move := range map[string]func(c *copier){
		"a sign-in": func(c *copier) {
			c.users[0].TOTP.LastStep++
			c.users[0].Passkeys[0].SignCount++
			c.users[0].Passkeys[0].LastUsed = c.clock()
		},
		"a new Ostiole": func(c *copier) { c.actions.Version = "1.0.1" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newCopier(t)
			mfa(c)
			if _, err := c.scheduled(t); err != nil {
				t.Fatal(err)
			}
			c.nextNight()
			move(c)
			if _, err := c.scheduled(t); err != nil {
				t.Fatal(err)
			}
			if got := c.attempts(); got != 1 {
				t.Errorf("%d runs reached the bucket, want the second to find nothing to copy", got)
			}
		})
	}
}

// Looking past a sign-in is for telling whether to copy. The copy itself
// carries the accounts as they stand, counters included.
func TestTheCopyCarriesTheAccountsWhole(t *testing.T) {
	t.Parallel()
	c := newCopier(t)
	used := at(t, "2026-09-15 21:00")
	c.users[0].TOTP = &auth.TOTP{Secret: "JBSWY3DPEHPK3PXP", LastStep: 58_000_000}
	c.users[0].Passkeys = []auth.Passkey{{ID: "cred", PublicKey: "key", SignCount: 4, LastUsed: used}}
	if _, err := c.scheduled(t); err != nil {
		t.Fatal(err)
	}
	if c.sent == nil || len(c.sent.Users) != 1 {
		t.Fatalf("the copy carries %+v, want the one account", c.sent)
	}
	got := c.sent.Users[0]
	if got.TOTP == nil || got.TOTP.LastStep != 58_000_000 {
		t.Errorf("the copy's authenticator is %+v, want its last step kept", got.TOTP)
	}
	if len(got.Passkeys) != 1 || got.Passkeys[0].SignCount != 4 || !got.Passkeys[0].LastUsed.Equal(used) {
		t.Errorf("the copy's passkeys are %+v, want the counter and the last use kept", got.Passkeys)
	}
}

// A run that did not finish leaves nothing to rest on. The next one runs
// in full even when the router is back to what an older copy holds, so a
// quiet night never hides the failure.
func TestAFailedRemoteBackupIsRunAgain(t *testing.T) {
	t.Parallel()
	t.Run("the upload was refused", func(t *testing.T) {
		t.Parallel()
		c := newCopier(t)
		if _, err := c.scheduled(t); err != nil {
			t.Fatal(err)
		}
		c.nextNight()
		c.cfg.System.Hostname = "edge"
		c.refuse = errors.New("the key may not write to the bucket")
		if _, err := c.scheduled(t); err == nil {
			t.Fatal("a refused upload reported success")
		}
		c.nextNight()
		c.cfg.System.Hostname = "gateway"
		c.refuse = nil
		if _, err := c.scheduled(t); err != nil {
			t.Fatal(err)
		}
		if got := c.uploads(); len(got) != 2 {
			t.Errorf("uploaded %v, want the run after a failure to upload", got)
		}
	})
	t.Run("the copy went up and the prune was refused", func(t *testing.T) {
		t.Parallel()
		c := newCopier(t)
		c.after = errors.New("the key may not list the bucket")
		if _, err := c.scheduled(t); err == nil {
			t.Fatal("a refused prune reported success")
		}
		c.nextNight()
		c.after = nil
		if _, err := c.scheduled(t); err != nil {
			t.Fatal(err)
		}
		if got := c.uploads(); len(got) != 2 {
			t.Errorf("uploaded %v, want the whole run again after half of one", got)
		}
	})
	t.Run("a copy somebody asked for was refused", func(t *testing.T) {
		t.Parallel()
		c := newCopier(t)
		if _, err := c.scheduled(t); err != nil {
			t.Fatal(err)
		}
		c.refuse = errors.New("the key was revoked")
		if _, err := c.asked(t); err == nil {
			t.Fatal("a refused upload reported success")
		}
		c.nextNight()
		if _, err := c.scheduled(t); err == nil {
			t.Error("the night after a refused copy found nothing to do, and so reported no failure")
		}
		if got := c.attempts(); got != 3 {
			t.Errorf("%d runs reached the bucket, want all three", got)
		}
	})
	// The record goes before anything is sent, not once the failure is
	// known: a run that never returns leaves nothing behind either.
	t.Run("the record is gone while the copy is sent", func(t *testing.T) {
		t.Parallel()
		c := newCopier(t)
		if _, err := c.scheduled(t); err != nil {
			t.Fatal(err)
		}
		c.nextNight()
		c.cfg.System.Hostname = "edge"
		if _, err := c.scheduled(t); err != nil {
			t.Fatal(err)
		}
		if len(c.recorded) != 2 || c.recorded[1] {
			t.Errorf("while sending, the router held a record: %v, want none on the second run", c.recorded)
		}
	})
}

// The same through the runner, which is what the dashboard's warning
// reads: it stays for as long as the copies keep failing, and a client
// that panics on a reply counts as a failure like any other.
func TestTheRunnerKeepsReportingACopyThatKeepsFailing(t *testing.T) {
	t.Parallel()
	c := newCopier(t)
	c.actions.State = &memory{}
	r := NewRunner(c.actions.Config, c.actions, slog.New(slog.DiscardHandler), "")
	id := model.CronIDRemoteBackup
	tick := func(when string) Status {
		t.Helper()
		before := statusOf(r, id).LastRun
		c.set(at(t, when))
		r.Tick(context.Background(), at(t, when))
		waitFor(t, func() bool {
			st := statusOf(r, id)
			return st.LastRun != nil && (before == nil || st.LastRun.After(*before)) && !st.Running
		})
		return statusOf(r, id)
	}

	if st := tick("2026-09-16 03:00"); st.LastError != "" {
		t.Fatalf("the first copy failed: %s", st.LastError)
	}

	c.mu.Lock()
	c.crash = true
	c.mu.Unlock()
	c.set(at(t, "2026-09-16 09:00"))
	if err := r.RunNow(context.Background(), id, nil); err == nil {
		t.Fatal("a copy that panicked reported success")
	}
	if c.resting() != "" {
		t.Errorf("after a copy that panicked the router still rests on %q", c.resting())
	}

	c.mu.Lock()
	c.crash, c.refuse = false, errors.New("the key was revoked")
	c.mu.Unlock()
	for _, night := range []string{"2026-09-17 03:00", "2026-09-18 03:00"} {
		if st := tick(night); st.LastError == "" {
			t.Errorf("%s: the copy still fails and the runner reports %q", night, st.LastOutput)
		}
	}
	if got := c.attempts(); got != 4 {
		t.Errorf("%d runs reached the bucket, want every one of the four", got)
	}
}

// A configuration in its confirm window may yet be rolled back, so the
// copy is of the one last confirmed, and goes where that one says.
func TestTheCopyIsOfTheConfirmedConfiguration(t *testing.T) {
	t.Parallel()
	c := newCopier(t)
	confirmed := c.cfg
	confirmed.System.Hostname = "edge"
	pending := config()
	pending.System.Hostname = "pending"
	pending.Backup.Remote = confirmed.Backup.Remote
	pending.Backup.Remote.Prefix = "pending/"
	c.actions.Config = func() *model.Config { return pending }
	c.actions.Saved = func() *model.Config { return confirmed }
	if _, err := c.asked(t); err != nil {
		t.Fatal(err)
	}
	if c.sent == nil || c.sent.Config.System.Hostname != "edge" {
		t.Fatalf("the copy holds %+v, want the confirmed configuration", c.sent)
	}
	if got := c.uploads(); len(got) != 1 || strings.HasPrefix(got[0], "pending/") {
		t.Errorf("uploaded %v, want it under the confirmed prefix", got)
	}
}

// The schedule runs from the configuration in force, so an apply that
// switches the copies on starts it during its confirm window. The copy
// waits for the confirmation rather than failing on the one confirmed.
func TestCopiesSwitchedOnInAConfirmWindowWaitForIt(t *testing.T) {
	t.Parallel()
	for _, confirmed := range []*model.Config{config(), nil} {
		c := newCopier(t)
		pending := c.cfg
		c.actions.Saved = func() *model.Config { return confirmed }
		if _, err := c.scheduled(t); !errors.Is(err, errSkipped) {
			t.Errorf("confirmed %v: the scheduled run = %v, want it skipped", confirmed != nil, err)
		}
		if _, err := c.asked(t); err == nil || !strings.Contains(err.Error(), "not confirmed") {
			t.Errorf("confirmed %v: Back up now = %v, want it refused until the apply is confirmed", confirmed != nil, err)
		}
		if n := c.attempts(); n != 0 {
			t.Errorf("confirmed %v: %d runs reached the bucket, want none", confirmed != nil, n)
		}
		pending.Backup.Remote.Enabled = false
		if _, err := c.scheduled(t); err == nil || errors.Is(err, errSkipped) {
			t.Errorf("confirmed %v: with the copies off in both the scheduled run = %v, want it refused", confirmed != nil, err)
		}
	}
}

// A schedule that checks every minute would knock on a bucket that refuses
// the key every minute. After a failure the schedule waits a minute, then
// twice as long each time, up to half an hour. A change, or somebody
// asking, is tried at once, and a copy that goes up starts the wait over.
func TestAFailedCopyWaitsBeforeTheScheduleTriesAgain(t *testing.T) {
	t.Parallel()
	c := newCopier(t)
	c.cfg.Backup.Remote.Schedule = "* * * * *"
	c.fail(errors.New("the key was revoked"))
	start := at(t, "2026-09-16 03:00")
	minute := func(m int) {
		c.set(start.Add(time.Duration(m) * time.Minute))
	}
	var tried []int
	for m := 0; m <= 91; m++ {
		minute(m)
		before := c.attempts()
		_, err := c.scheduled(t)
		switch {
		case c.attempts() > before:
			tried = append(tried, m)
		case !errors.Is(err, errSkipped):
			t.Fatalf("minute %d: a run that reached no bucket returned %v, want it skipped", m, err)
		}
	}
	if want := []int{0, 1, 3, 7, 15, 31, 61, 91}; fmt.Sprint(tried) != fmt.Sprint(want) {
		t.Errorf("the schedule tried the bucket at minutes %v, want %v", tried, want)
	}

	// A change is tried at once, and its own failures wait from a minute.
	tries := func(m int) bool {
		t.Helper()
		minute(m)
		before := c.attempts()
		_, err := c.scheduled(t)
		if c.attempts() == before && !errors.Is(err, errSkipped) {
			t.Fatalf("minute %d: a run that reached no bucket returned %v, want it skipped", m, err)
		}
		return c.attempts() > before
	}
	c.cfg.System.Hostname = "edge"
	if got := []bool{tries(92), tries(93), tries(94)}; fmt.Sprint(got) != "[true true false]" {
		t.Errorf("after a change the schedule tried the bucket at minutes 92 to 94: %v, want [true true false]", got)
	}
	if _, err := c.asked(t); errors.Is(err, errSkipped) {
		t.Error("a copy somebody asked for waited behind the failures")
	}

	// A copy that goes up starts the wait over.
	c.fail(nil)
	if _, err := c.asked(t); err != nil {
		t.Fatal(err)
	}
	c.fail(errors.New("the bucket did not answer"))
	if _, err := c.asked(t); err == nil {
		t.Fatal("a refused copy reported success")
	}
	if !tries(95) {
		t.Error("after a copy went up, the next failure waited longer than a minute")
	}
}

// A copy that went up and whose prune or rule failed is in the bucket, so
// the schedule runs only those again, on the same wait, rather than sending
// one more copy each time. The failure stands until they go through.
func TestACopyThatWentUpIsNotSentAgainForItsPrune(t *testing.T) {
	t.Parallel()
	c := newCopier(t)
	c.actions.Tidy = c.tidy
	c.cfg.Backup.Remote.Schedule = "* * * * *"
	c.cfg.Backup.Remote.Keep = 3
	c.after = errors.New("the key may not list the bucket")
	start := at(t, "2026-09-16 03:00")
	run := func(m int) (string, error) {
		t.Helper()
		c.set(start.Add(time.Duration(m) * time.Minute))
		return c.scheduled(t)
	}
	if _, err := run(0); err == nil {
		t.Fatal("a refused prune reported success")
	}
	if _, err := run(1); err == nil || errors.Is(err, errSkipped) {
		t.Errorf("the prune tried again at minute 1 = %v, want it refused again", err)
	}
	if _, err := run(2); !errors.Is(err, errSkipped) {
		t.Errorf("minute 2 = %v, want it to wait", err)
	}
	c.after = nil
	out, err := run(3)
	if err != nil {
		t.Fatal(err)
	}
	key := c.uploads()[0]
	if want := "kept " + path.Base(key) + "; deleted 1 older copy; wrote the retention rule"; out != want {
		t.Errorf("output %q, want %q", out, want)
	}
	if out, err := run(4); err != nil || !strings.HasPrefix(out, "nothing changed") {
		t.Errorf("minute 4 = %q, %v, want nothing to do", out, err)
	}
	if got := c.uploads(); len(got) != 1 {
		t.Errorf("uploaded %v, want the one copy", got)
	}
	if fmt.Sprint(c.tidied) != fmt.Sprint([]string{key, key}) {
		t.Errorf("tidied %v, want the copy that went up, twice", c.tidied)
	}
	if last, _ := backup.ReadLast(c.actions.State); last.Key != key || last.Untidy {
		t.Errorf("the record is %+v, want the copy, tidy", last)
	}

	// Somebody asking still gets a copy of their own.
	c.after = errors.New("the key may not list the bucket")
	c.cfg.System.Hostname = "edge"
	if _, err := run(5); err == nil {
		t.Fatal("a refused prune reported success")
	}
	if _, err := c.asked(t); err == nil {
		t.Fatal("a refused prune reported success")
	}
	if got := c.uploads(); len(got) != 3 {
		t.Errorf("uploaded %v, want the change and the copy asked for", got)
	}
}

// untidy leaves a router whose one copy went up at 03:00 and whose prune
// failed, on a schedule that checks every minute.
func untidy(t *testing.T, days int) *copier {
	t.Helper()
	c := newCopier(t)
	c.actions.Tidy = c.tidy
	c.cfg.Backup.Remote.Schedule = "* * * * *"
	c.cfg.Backup.Remote.Keep = 3
	c.cfg.Backup.Remote.Days = days
	c.after = errors.New("the key may not list the bucket")
	if _, err := c.scheduled(t); err == nil {
		t.Fatal("a refused prune reported success")
	}
	c.after = nil
	c.set(at(t, "2026-09-16 03:01"))
	return c
}

// A tidy that finds the copy gone, taken by a rule or by hand, uploads one
// rather than rest on a copy that is not there.
func TestATidyThatFindsTheCopyGoneUploadsOne(t *testing.T) {
	t.Parallel()
	c := untidy(t, 0)
	c.gone = true
	out, err := c.scheduled(t)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.uploads(); len(got) != 2 || !strings.HasPrefix(out, "uploaded ") {
		t.Errorf("uploaded %v with %q, want a second copy", got, out)
	}
	if last, _ := backup.ReadLast(c.actions.State); last.Key != c.uploads()[1] || last.Untidy {
		t.Errorf("the record is %+v, want the new copy", last)
	}
}

// The page drops the record before it deletes the copy. A tidy that ends
// after that leaves the record dropped, so the next run uploads.
func TestATidyDoesNotPutBackARecordThePageDropped(t *testing.T) {
	t.Parallel()
	c := untidy(t, 0)
	c.meanwhile = func() {
		if err := backup.ClearLast(c.actions.State); err != nil {
			t.Error(err)
		}
	}
	if _, err := c.scheduled(t); err != nil {
		t.Fatal(err)
	}
	if got := c.resting(); got != "" {
		t.Errorf("after the page dropped the record the router rests on %q", got)
	}
	c.meanwhile = nil
	c.set(at(t, "2026-09-16 03:02"))
	if _, err := c.scheduled(t); err != nil {
		t.Fatal(err)
	}
	if got := c.uploads(); len(got) != 2 {
		t.Errorf("uploaded %v, want the run after the drop to upload", got)
	}
}

// An untidy copy about to expire is replaced, not tidied; after a restart
// the tidy is tried on the first run, since nothing failed in this life.
func TestAnUntidyCopyIsReplacedBeforeItExpiresAndTidiedAfterARestart(t *testing.T) {
	t.Parallel()
	c := untidy(t, 2)
	c.after = errors.New("the key may not list the bucket")
	c.set(at(t, "2026-09-17 23:30"))
	if _, err := c.scheduled(t); err == nil {
		t.Fatal("a refused prune reported success")
	}
	c.set(at(t, "2026-09-18 02:00"))
	if _, err := c.scheduled(t); err == nil {
		t.Fatal("a refused prune reported success")
	}
	if got := c.uploads(); len(got) != 2 || len(c.tidied) != 1 {
		t.Errorf("uploaded %v and tidied %v, want a tidy, then the expiring copy replaced", got, c.tidied)
	}

	c = untidy(t, 0)
	c.actions = &Actions{
		Config: c.actions.Config, Users: c.actions.Users, Version: "1.0.0",
		State: c.actions.State, Now: c.clock, Remote: c.upload, Tidy: c.tidy,
	}
	if _, err := c.scheduled(t); err != nil {
		t.Fatal(err)
	}
	if len(c.tidied) != 1 || len(c.uploads()) != 1 {
		t.Errorf("after a restart tidied %v and uploaded %v, want one tidy", c.tidied, c.uploads())
	}
}

// A tidy that went through but could not be marked would only be run
// again, so the schedule waits after it as after a failure.
func TestATidyThatCannotBeRecordedWaitsLikeAFailure(t *testing.T) {
	t.Parallel()
	c := untidy(t, 0)
	sealed := &sealable{}
	if raw, err := c.actions.State.ReadState(backup.LastFile); err != nil {
		t.Fatal(err)
	} else if err := sealed.memory.WriteState(backup.LastFile, raw); err != nil {
		t.Fatal(err)
	}
	sealed.sealed = true
	c.actions.State = sealed
	if _, err := c.scheduled(t); err != nil {
		t.Fatal(err)
	}
	c.set(at(t, "2026-09-16 03:02"))
	if _, err := c.scheduled(t); !errors.Is(err, errSkipped) {
		t.Errorf("the minute after a tidy that could not be marked = %v, want it to wait", err)
	}
	if len(c.tidied) != 1 {
		t.Errorf("tidied %v, want once", c.tidied)
	}
}

// The ticks come at the top of the minute and a run takes a moment, so the
// wait counts from the minute the failure ended in.
func TestTheWaitCountsInTicks(t *testing.T) {
	t.Parallel()
	c := newCopier(t)
	c.cfg.Backup.Remote.Schedule = "* * * * *"
	c.fail(errors.New("the key was revoked"))
	c.slow = 200 * time.Millisecond
	start := at(t, "2026-09-16 03:00")
	var tried []int
	for m := 0; m <= 31; m++ {
		c.set(start.Add(time.Duration(m)*time.Minute + 5*time.Millisecond))
		before := c.attempts()
		if _, err := c.scheduled(t); c.attempts() == before && !errors.Is(err, errSkipped) {
			t.Fatalf("minute %d: %v", m, err)
		}
		if c.attempts() > before {
			tried = append(tried, m)
		}
	}
	if fmt.Sprint(tried) != "[0 1 3 7 15 31]" {
		t.Errorf("tried the bucket at minutes %v, want [0 1 3 7 15 31]", tried)
	}
}

// A copy that went up but could not be recorded would be sent again on
// the next run, so the schedule waits after it as after a failure.
func TestACopyThatCannotBeRecordedWaitsLikeAFailure(t *testing.T) {
	t.Parallel()
	for name, state := range map[string]backup.State{"full": &full{}, "read-only": &unwritable{}} {
		c := newCopier(t)
		c.actions.State = state
		c.cfg.Backup.Remote.Schedule = "* * * * *"
		start := at(t, "2026-09-16 03:00")
		var tried []int
		for m := range 4 {
			c.set(start.Add(time.Duration(m) * time.Minute))
			before := c.attempts()
			if _, err := c.scheduled(t); err != nil && !errors.Is(err, errSkipped) {
				t.Fatalf("%s: minute %d: %v", name, m, err)
			}
			if c.attempts() > before {
				tried = append(tried, m)
			}
		}
		if fmt.Sprint(tried) != "[0 1 3]" {
			t.Errorf("%s: uploaded at minutes %v, want [0 1 3]", name, tried)
		}
	}
}

// A client that panics on a reply fails the run like any other, so the
// schedule waits after it too.
func TestACopyThatPanickedWaitsLikeAFailure(t *testing.T) {
	t.Parallel()
	c := newCopier(t)
	c.cfg.Backup.Remote.Schedule = "* * * * *"
	c.crash = true
	func() {
		defer func() { _ = recover() }()
		_, _ = c.scheduled(t)
	}()
	c.crash = false
	if _, err := c.scheduled(t); !errors.Is(err, errSkipped) {
		t.Errorf("the run in the same minute as a copy that panicked = %v, want it skipped", err)
	}
}

// "Back up now" and "Run it now" are somebody asking for a copy, so they
// get one whatever the bucket holds. The schedule's own run then rests on
// that copy.
func TestBackUpNowAlwaysUploads(t *testing.T) {
	t.Parallel()
	c := newCopier(t)
	c.actions.State = &memory{}
	r := NewRunner(c.actions.Config, c.actions, slog.New(slog.DiscardHandler), "")
	id := model.CronIDRemoteBackup
	finished := func(after time.Time) func() bool {
		return func() bool {
			st := statusOf(r, id)
			return st.LastRun != nil && st.LastRun.After(after) && !st.Running
		}
	}

	r.Tick(context.Background(), c.clock())
	waitFor(t, finished(time.Time{}))
	if got := c.uploads(); len(got) != 1 {
		t.Fatalf("the scheduled run uploaded %v, want one copy", got)
	}

	// Later that morning, so the two copies do not share a name.
	c.set(at(t, "2026-09-16 09:00"))
	if err := r.RunNow(context.Background(), id, nil); err != nil {
		t.Fatal(err)
	}
	got := c.uploads()
	if len(got) != 2 {
		t.Fatalf("uploaded %v, want a second copy when one was asked for", got)
	}
	if c.resting() != got[1] {
		t.Errorf("the router rests on %q, want the copy that was asked for, %q", c.resting(), got[1])
	}

	last := *statusOf(r, id).LastRun
	c.set(at(t, "2026-09-17 03:00"))
	r.Tick(context.Background(), at(t, "2026-09-17 03:00"))
	waitFor(t, finished(last))
	if n := c.attempts(); n != 2 {
		t.Errorf("%d runs reached the bucket, want the next scheduled run to send nothing", n)
	}
	st := statusOf(r, id)
	if st.LastError != "" {
		t.Errorf("a run with nothing to send reported %q", st.LastError)
	}
	if !strings.Contains(st.LastOutput, path.Base(got[1])) {
		t.Errorf("the run reported %q, which does not name the copy it rests on, %s", st.LastOutput, got[1])
	}
}

// Only the schedule's own run may find nothing to do. A run started any
// other way was asked for, whoever started it, and uploads.
func TestARunTheScheduleDidNotStartUploads(t *testing.T) {
	t.Parallel()
	c := newCopier(t)
	if _, err := c.scheduled(t); err != nil {
		t.Fatal(err)
	}
	c.set(at(t, "2026-09-16 09:00"))
	if _, err := c.asked(t); err != nil {
		t.Fatal(err)
	}
	if got := c.uploads(); len(got) != 2 {
		t.Errorf("uploaded %v, want a copy for the run that was asked for", got)
	}
}

// A copy asked for while the schedule's run is still going waits for it.
// Side by side, each would prune and record without knowing of the other,
// and the router could end up resting on a copy the other one deleted.
func TestCopiesToTheBucketGoOneAtATime(t *testing.T) {
	t.Parallel()
	c := newCopier(t)
	c.actions.State = &memory{}
	c.hold = make(chan struct{})

	var wg sync.WaitGroup
	run := func(ctx context.Context) {
		defer wg.Done()
		if _, err := c.actions.Run(ctx, c.cron(t)); err != nil {
			t.Error(err)
		}
	}
	wg.Add(1)
	go run(onSchedule(context.Background()))
	waitFor(t, func() bool { return c.attempts() == 1 })

	c.set(at(t, "2026-09-16 03:01"))
	wg.Add(1)
	started := make(chan struct{})
	go func() {
		close(started)
		run(context.Background())
	}()
	<-started
	for deadline := time.Now().Add(200 * time.Millisecond); time.Now().Before(deadline); {
		if c.attempts() != 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := c.attempts(); got != 1 {
		t.Errorf("%d copies were being sent at once", got)
	}

	close(c.hold)
	both := make(chan struct{})
	go func() {
		wg.Wait()
		close(both)
	}()
	await(t, both, "both copies")
	got := c.uploads()
	if len(got) != 2 {
		t.Fatalf("uploaded %v, want both copies in the end", got)
	}
	if n := c.mostAtOnce(); n != 1 {
		t.Errorf("%d copies were at the bucket at once", n)
	}
	if c.resting() != got[1] {
		t.Errorf("the router rests on %q, want the copy sent last, %q", c.resting(), got[1])
	}
}

// Whoever asked for a copy may leave while it waits behind another cron's.
// It is then not taken at all: the record the other run left stays, and
// nothing is sent on a connection nobody is waiting on.
func TestACopyNobodyWaitsForIsNotTaken(t *testing.T) {
	t.Parallel()
	c := newCopier(t)
	c.actions.State = &memory{}
	c.hold = make(chan struct{})

	first := make(chan error, 1)
	go func() {
		_, err := c.actions.Run(onSchedule(context.Background()), c.cron(t))
		first <- err
	}()
	waitFor(t, func() bool { return c.attempts() == 1 })

	ctx, leave := context.WithCancel(context.Background())
	second := make(chan error, 1)
	go func() {
		_, err := c.actions.Run(ctx, c.cron(t))
		second <- err
	}()
	leave()
	close(c.hold)
	if err := await(t, first, "the run somebody waited for"); err != nil {
		t.Fatal(err)
	}
	if err := await(t, second, "the run nobody waited for"); !errors.Is(err, context.Canceled) {
		t.Errorf("the copy nobody waited for ended with %v, want it given up", err)
	}
	if got := c.attempts(); got != 1 {
		t.Errorf("%d runs reached the bucket, want only the one somebody waited for", got)
	}
	if got := c.uploads(); len(got) != 1 || c.resting() != got[0] {
		t.Errorf("uploaded %v and the router rests on %q, want the first run's copy and its record", got, c.resting())
	}
}

// The same through the runner, where "Back up now" meets the schedule's
// own run of the same cron. It waits its turn before anything is noted
// for it, so leaving early records no failure and wipes no record.
func TestBackUpNowAbandonedBehindTheScheduledRunLeavesNoTrace(t *testing.T) {
	t.Parallel()
	c := newCopier(t)
	c.actions.State = &memory{}
	c.hold = make(chan struct{})
	r := NewRunner(c.actions.Config, c.actions, slog.New(slog.DiscardHandler), "")
	id := model.CronIDRemoteBackup

	r.Tick(context.Background(), c.clock())
	waitFor(t, func() bool { return c.attempts() == 1 })

	ctx, leave := context.WithCancel(context.Background())
	asked := make(chan error, 1)
	go func() { asked <- r.RunNow(ctx, id, nil) }()
	leave()
	select {
	case err := <-asked:
		if !errors.Is(err, ErrNotStarted) || !errors.Is(err, context.Canceled) {
			t.Fatalf("the abandoned copy ended with %v, want it given up", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the abandoned copy is still waiting behind the scheduled run")
	}

	close(c.hold)
	waitFor(t, func() bool {
		st := statusOf(r, id)
		return st.LastRun != nil && !st.Running
	})
	if st := statusOf(r, id); st.LastError != "" {
		t.Errorf("the runner reports %q for a copy that went up", st.LastError)
	}
	if got := c.uploads(); c.attempts() != 1 || len(got) != 1 || c.resting() != got[0] {
		t.Errorf("%d runs reached the bucket, %v went up and the router rests on %q", c.attempts(), got, c.resting())
	}
}

// A copy asked for behind the scheduled run goes after it, and what the
// page then shows is that later run: marked as going while it goes, and
// its failure not overwritten by the earlier success.
func TestBackUpNowBehindTheScheduledRunIsWhatThePageShowsLast(t *testing.T) {
	t.Parallel()
	c := newCopier(t)
	c.actions.State = &memory{}
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	c.hold = hold
	r := NewRunner(c.actions.Config, c.actions, slog.New(slog.DiscardHandler), "")
	queued := make(chan struct{}, 1)
	r.waiting = func(string) { queued <- struct{}{} }
	id := model.CronIDRemoteBackup

	r.Tick(context.Background(), c.clock())
	waitFor(t, func() bool { return c.attempts() == 1 })

	// The scheduled copy is already on its way; the next one is refused.
	c.fail(errors.New("the key was revoked"))
	asked := make(chan error, 1)
	go func() { asked <- r.RunNow(context.Background(), id, nil) }()
	select {
	case <-queued:
	case err := <-asked:
		t.Fatalf("the second copy ended before waiting: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for the second copy to queue")
	}
	hold <- struct{}{}
	waitFor(t, func() bool { return c.attempts() == 2 })
	if st := statusOf(r, id); !st.Running || st.LastError != "" {
		t.Errorf("status = %+v, want the second copy marked as going and the first one's success last", st)
	}
	hold <- struct{}{}
	if err := await(t, asked, "the refused copy to finish"); err == nil {
		t.Fatal("a refused copy reported success")
	}

	st := statusOf(r, id)
	if st.Running || !strings.Contains(st.LastError, "revoked") {
		t.Errorf("status = %+v, want the refused copy as the last run", st)
	}
	if n := c.mostAtOnce(); n != 1 {
		t.Errorf("%d copies were at the bucket at once", n)
	}
	if c.attempts() != 2 || c.resting() != "" {
		t.Errorf("%d runs reached the bucket and the router rests on %q, want two and no record", c.attempts(), c.resting())
	}
}

// With days set the bucket expires a copy on its own, changed or not. A
// run uploads again once the run after the next would not come at least
// an hour before that, so the bucket is not left without one even when a
// refresh fails.
func TestRemoteBackupReplacesACopyBeforeTheBucketExpiresIt(t *testing.T) {
	t.Parallel()
	const nightly = "0 3 * * *"
	// The copies below are taken on a Wednesday.
	weekly := fmt.Sprintf("0 3 * * %d", int(time.Wednesday))
	for _, tc := range []struct {
		name     string
		schedule string
		zone     string
		days     int
		// taken is when the copy went up and run when the schedule comes
		// round again, both by the router's clock in UTC.
		taken, run string
		uploads    bool
	}{
		{"nightly, three nights before a week is up", nightly, "", 7, "2026-09-16 03:00", "2026-09-20 03:00", false},
		{"nightly, two nights before a week is up", nightly, "", 7, "2026-09-16 03:00", "2026-09-21 03:00", true},
		{"nightly, the last night before a week is up", nightly, "", 7, "2026-09-16 03:00", "2026-09-22 03:00", true},
		{"nightly, a copy the bucket keeps one day", nightly, "", 1, "2026-09-16 03:00", "2026-09-17 03:00", true},
		{"weekly, the copy outlives the run after next", weekly, "", 30, "2026-09-16 03:00", "2026-09-30 03:00", false},
		{"weekly, the copy would be gone by the run after next", weekly, "", 30, "2026-09-16 03:00", "2026-10-07 03:00", true},
		{"weekly, the last run before the copy is gone", weekly, "", 30, "2026-09-16 03:00", "2026-10-14 03:00", true},
		{"a missed run finds the copy already expired", nightly, "", 7, "2026-09-16 03:00", "2026-09-25 03:00", true},
		{"no days, a year on", nightly, "", 0, "2026-09-16 03:00", "2027-09-16 03:00", false},
		// A copy asked for at half past three expires half an hour after
		// the run a week on, which is too close to leave to that run.
		{"the run after next would come half an hour before the expiry", nightly, "", 7, "2026-09-16 03:30", "2026-09-21 03:00", true},
		// One asked for at half past four expires an hour and a half
		// after that run, which is time enough.
		{"the run after next would come an hour and a half before the expiry", nightly, "", 7, "2026-09-16 04:30", "2026-09-21 03:00", false},
		// New York's clocks go back on 1 November, so the run after the
		// next, from 30 October, is 49 hours on and falls behind the expiry.
		{"the clocks go back before the run after next", nightly, "America/New_York", 7, "2026-10-25 08:30", "2026-10-30 07:00", true},
		// Three in the morning in Brisbane is 17:00 UTC the day before.
		// Read in UTC, the runs would seem to fall fourteen hours sooner.
		{"the schedule is read in the router's zone", nightly, "Australia/Brisbane", 7, "2026-09-15 17:00", "2026-09-20 17:00", true},
		// The clock was a month fast when the copy went up and has been
		// set right since. The bucket counted from its own clock.
		{"a copy dated after now", nightly, "", 7, "2026-10-16 03:00", "2026-09-17 03:00", true},
		{"a copy dated after now, with no days", nightly, "", 0, "2026-10-16 03:00", "2026-09-17 03:00", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := newCopier(t)
			c.cfg.Backup.Remote.Schedule = tc.schedule
			c.cfg.Backup.Remote.Days = tc.days
			c.cfg.System.Timezone = tc.zone
			c.set(at(t, tc.taken))
			if _, err := c.asked(t); err != nil {
				t.Fatal(err)
			}
			c.set(at(t, tc.run))
			if _, err := c.scheduled(t); err != nil {
				t.Fatal(err)
			}
			want := 1
			if tc.uploads {
				want = 2
			}
			if got := c.uploads(); len(got) != want {
				t.Errorf("uploaded %v, want %d in all", got, want)
			}
		})
	}
}

// A weekly copy the bucket keeps 30 days is refreshed two runs before it
// expires, so the refresh that fails on 7 October is tried again on the
// 14th, before the copy of 16 September is gone on the 16th.
func TestARefreshThatFailsIsTriedAgainBeforeTheCopyExpires(t *testing.T) {
	t.Parallel()
	c := newCopier(t)
	c.cfg.Backup.Remote.Schedule = fmt.Sprintf("0 3 * * %d", int(time.Wednesday))
	c.cfg.Backup.Remote.Days = 30
	if _, err := c.scheduled(t); err != nil {
		t.Fatal(err)
	}
	for _, night := range []string{"2026-09-23 03:00", "2026-09-30 03:00"} {
		c.set(at(t, night))
		if _, err := c.scheduled(t); err != nil {
			t.Fatal(err)
		}
	}
	if n := c.attempts(); n != 1 {
		t.Fatalf("%d runs reached the bucket, want the copy left alone while it outlives the run after next", n)
	}
	c.set(at(t, "2026-10-07 03:00"))
	c.fail(errors.New("the bucket did not answer"))
	if _, err := c.scheduled(t); err == nil {
		t.Fatal("the refresh on 7 October was not tried")
	}
	c.fail(nil)
	c.set(at(t, "2026-10-14 03:00"))
	if _, err := c.scheduled(t); err != nil {
		t.Fatal(err)
	}
	if got := c.uploads(); len(got) != 2 {
		t.Errorf("uploaded %v, want the refresh tried again on 14 October", got)
	}
}

// The dashboard warns when the bucket can expire a copy before, or within
// the hour after, the next run replaces it, and says how many days would do.
func TestCopiesThatCanExpireBetweenRunsAreTold(t *testing.T) {
	t.Parallel()
	weekly := fmt.Sprintf("0 3 * * %d", int(time.Wednesday))
	for _, tc := range []struct {
		name, schedule, zone string
		days, need           int
		enabled, short       bool
	}{
		{"weekly, a week", weekly, "", 7, 8, true, true},
		{"weekly, eight days", weekly, "", 8, 8, true, false},
		// Six days and 23 hours from the 04:00 run to the next 03:00 one: the
		// copy would go an hour after it is replaced, which is too close.
		{"weekly, replaced an hour before it goes", "0 3,4 * * 3", "", 7, 8, true, true},
		{"nightly, a day", "0 3 * * *", "", 1, 2, true, true},
		{"nightly, two days", "0 3 * * *", "", 2, 2, true, false},
		{"nightly where the clocks go back, two days", "0 3 * * *", "America/New_York", 2, 2, true, false},
		{"monthly, 31 days", "0 3 1 * *", "", 31, 32, true, true},
		{"monthly, 32 days", "0 3 1 * *", "", 32, 32, true, false},
		{"no rule", weekly, "", 0, 0, true, false},
		{"off", weekly, "", 7, 0, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := config()
			cfg.System.Timezone = tc.zone
			cfg.Backup.Remote = model.RemoteBackup{Enabled: tc.enabled, Schedule: tc.schedule, Days: tc.days}
			_, need, short := ExpiresBetweenRuns(cfg, at(t, "2026-11-28 12:00"))
			if short != tc.short || need != tc.need {
				t.Errorf("short = %v, need = %d, want %v and %d", short, need, tc.short, tc.need)
			}
		})
	}
}

// Without anywhere to remember the last upload there is nothing to rest
// on, and every run uploads.
func TestRemoteBackupWithNoRecordUploadsEveryRun(t *testing.T) {
	t.Parallel()
	c := newCopier(t)
	c.actions.State = nil
	for range 2 {
		if _, err := c.scheduled(t); err != nil {
			t.Fatal(err)
		}
		c.nextNight()
	}
	if got := c.uploads(); len(got) != 2 {
		t.Errorf("uploaded %v, want one copy a run", got)
	}
}

// unwritable is a record that can be read and never changed, as on a
// disk that has gone read-only.
// sealable takes no new record once sealed.
type sealable struct {
	memory
	sealed bool
}

func (s *sealable) WriteState(name string, data []byte) error {
	if s.sealed {
		return errors.New("no space left on device")
	}
	return s.memory.WriteState(name, data)
}

// full takes no new record, as a disk with no room left.
type full struct{ memory }

func (*full) WriteState(string, []byte) error { return errors.New("no space left on device") }

type unwritable struct{ memory }

func (*unwritable) WriteState(string, []byte) error { return errors.New("read-only file system") }
func (*unwritable) RemoveState(string) error        { return errors.New("read-only file system") }

// sticky is a record that refuses to be removed a number of times, as a
// disk does while it is failing and not after.
type sticky struct {
	memory
	refusals int
}

func (s *sticky) RemoveState(name string) error {
	s.mu.Lock()
	refuse := s.refusals > 0
	if refuse {
		s.refusals--
	}
	s.mu.Unlock()
	if refuse {
		return errors.New("input/output error")
	}
	return s.memory.RemoveState(name)
}

// Once a run has written a new record, that one is rested on like any
// other: one bad night does not mean an upload every night after it.
func TestARecordWrittenAfterOneThatStuckIsRestedOn(t *testing.T) {
	t.Parallel()
	c := newCopier(t)
	c.actions.State = &sticky{}
	if _, err := c.scheduled(t); err != nil {
		t.Fatal(err)
	}
	c.actions.State.(*sticky).refusals = 1
	c.nextNight()
	c.cfg.System.Hostname = "edge"
	if _, err := c.scheduled(t); err != nil {
		t.Fatal(err)
	}
	c.nextNight()
	if _, err := c.scheduled(t); err != nil {
		t.Fatal(err)
	}
	if got := c.attempts(); got != 2 {
		t.Errorf("%d runs reached the bucket, want the night after the new record to send nothing", got)
	}
}

// A copy dated after now is replaced, and the replacement is dated by
// the clock as it now stands, so the nights after it rest on it.
func TestACopyDatedAfterNowIsReplacedOnce(t *testing.T) {
	t.Parallel()
	c := newCopier(t)
	c.cfg.Backup.Remote.Days = 30
	c.set(at(t, "2026-10-16 03:00"))
	if _, err := c.scheduled(t); err != nil {
		t.Fatal(err)
	}
	c.set(at(t, "2026-09-17 03:00"))
	for range 3 {
		if _, err := c.scheduled(t); err != nil {
			t.Fatal(err)
		}
		c.nextNight()
	}
	if got := c.attempts(); got != 2 {
		t.Errorf("%d runs reached the bucket, want the first copy and one replacement", got)
	}
}

// A run that could neither drop the old record nor write its own leaves
// the old one on disk, naming a copy the prune may since have deleted.
// It is not rested on, however well the upload went.
func TestAnOldRecordARunCouldNotReplaceIsNotRestedOn(t *testing.T) {
	t.Parallel()
	c := newCopier(t)
	if _, err := c.scheduled(t); err != nil {
		t.Fatal(err)
	}
	raw, err := c.actions.State.ReadState(backup.LastFile)
	if err != nil {
		t.Fatal(err)
	}
	stuck := &unwritable{}
	stuck.files = map[string][]byte{backup.LastFile: raw}
	c.actions.State = stuck

	c.set(at(t, "2026-09-16 09:00"))
	if _, err := c.asked(t); err != nil {
		t.Fatal(err)
	}
	c.nextNight()
	if _, err := c.scheduled(t); err != nil {
		t.Fatal(err)
	}
	if got := c.attempts(); got != 3 {
		t.Errorf("%d runs reached the bucket, want the night after to upload rather than rest on the old record", got)
	}
}

// A record that cannot be removed cannot be rested on either: it would
// still be there after a run that failed.
func TestARecordThatCannotBeRemovedIsNotRestedOn(t *testing.T) {
	t.Parallel()
	c := newCopier(t)
	if _, err := c.scheduled(t); err != nil {
		t.Fatal(err)
	}
	raw, err := c.actions.State.ReadState(backup.LastFile)
	if err != nil {
		t.Fatal(err)
	}
	stuck := &unwritable{}
	stuck.files = map[string][]byte{backup.LastFile: raw}
	c.actions.State = stuck

	c.refuse = errors.New("the key was revoked")
	if _, err := c.asked(t); err == nil {
		t.Fatal("a refused upload reported success")
	}
	c.nextNight()
	if _, err := c.scheduled(t); err == nil {
		t.Error("the night after a refused copy rested on a record it could not remove")
	}
}
