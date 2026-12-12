package cron

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"ostiole/internal/atomicfile"
	"ostiole/internal/auth"
	"ostiole/internal/backup"
	"ostiole/internal/model"
)

// DefaultCommandTimeout bounds a command cron that names no timeout of
// its own. A command that has not finished in five minutes is stuck.
const DefaultCommandTimeout = 5 * time.Minute

// Actions runs the scheduled work: one method per cron kind. Each
// dependency is optional, so a router without a feed refresher simply cannot
// schedule one, and says so instead of failing obscurely.
type Actions struct {
	// Config reads the configuration a backup is taken of.
	Config func() *model.Config
	// Saved reads the configuration as last confirmed, which is the one a
	// remote copy is taken of: one in its confirm window may be rolled
	// back. nil falls back to Config.
	Saved func() *model.Config
	// Users supplies accounts when a backup asks for them.
	Users func() []auth.User
	// AI supplies the AI assistant's settings, which every backup that is
	// not redacted carries; nil carries none. It is read once per run.
	AI func() *backup.AISettings
	// Refresh fetches the address lists and country ranges.
	Refresh func(ctx context.Context) error
	// RefreshBlocklists fetches the DNS blocklists.
	RefreshBlocklists func(ctx context.Context) error
	// Restart restarts a service unit.
	Restart func(ctx context.Context, unit string) error
	// SystemUpdate checks the distro package manager and installs what
	// the mode allows. The mode and the never-upgrade list are read from
	// the configuration here, so there is one place to look.
	SystemUpdate func(ctx context.Context, mode string, exclude []string) (string, error)
	// SelfUpdate does the same for Ostiole's own releases.
	SelfUpdate func(ctx context.Context, mode, channel string) (string, error)
	// SystemCheck asks the package manager what is waiting and records it,
	// installing none of it.
	SystemCheck func(ctx context.Context) (string, error)
	// SelfCheck does the same for Ostiole's own releases.
	SelfCheck func(ctx context.Context, channel string) (string, error)
	// Remote copies an archive to the bucket the configuration names;
	// nil says this router cannot.
	Remote func(ctx context.Context, r model.RemoteBackup, hostname string, archive *backup.Archive) (backup.Report, error)
	// Tidy runs the prune and the rule again for a copy already in the
	// bucket, whose own run failed after the upload; nil uploads again.
	Tidy func(ctx context.Context, r model.RemoteBackup, hostname, kept string) (backup.Report, error)
	// State remembers the last copy that reached the bucket, so a
	// scheduled run with nothing new to copy sends nothing; nil uploads
	// on every run.
	State backup.State
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// Certificates renews what is due and issues what is missing.
	Certificates func(ctx context.Context) (string, error)
	// Report builds the status report and queues it as a notice. nil says
	// this router cannot: the report reads what only the daemon holds, which
	// the command line does not.
	Report func(ctx context.Context) (string, error)
	// Wake sends the magic packet for a machine onto one interface.
	Wake func(iface string, mac net.HardwareAddr) error
	// Version is recorded in the backups this takes.
	Version string
	// BackupDir is where backups are written; empty is backup.Dir.
	BackupDir string
	// Exec runs a command; swapped for a fake in tests.
	Exec func(ctx context.Context, name string, args ...string) ([]byte, error)

	// copying orders the runs that copy to the bucket. The runner already
	// takes one cron's runs in turn; this covers a second cron of the kind
	// written out by hand, which shares the record and the bucket.
	copying sync.Mutex
	// unforgotten says the record could not be removed before a run, so
	// it is not rested on until a run has written a new one.
	unforgotten bool
	// failures counts the copies that failed in a row; failedAt and
	// failedSum say when the last one did and of what.
	failures  int
	failedAt  time.Time
	failedSum string
}

var _ Executor = (*Actions)(nil)

// Run implements Executor.
func (a *Actions) Run(ctx context.Context, c model.Cron) (string, error) {
	switch c.Kind {
	case model.CronBackup:
		return a.backup(c)
	case model.CronRefreshAliases:
		if a.Refresh == nil {
			return "", errors.New("nothing on this router refreshes aliases")
		}
		return "refreshed", a.Refresh(ctx)
	case model.CronRefreshBlocklists:
		if a.RefreshBlocklists == nil {
			return "", errors.New("nothing on this router refreshes blocklists")
		}
		return "refreshed", a.RefreshBlocklists(ctx)
	case model.CronRestartService:
		return a.restart(ctx, c)
	case model.CronWake:
		return a.wake(c)
	case model.CronCommand:
		return a.command(ctx, c)
	case model.CronSystemUpdate:
		return a.systemUpdate(ctx)
	case model.CronOstioleUpdate:
		return a.selfUpdate(ctx)
	case model.CronSystemUpdateCheck:
		return a.systemCheck(ctx)
	case model.CronOstioleUpdateCheck:
		return a.selfCheck(ctx)
	case model.CronRemoteBackup:
		return a.remoteBackup(ctx, c)
	case model.CronCertificates:
		if a.Certificates == nil {
			return "", errors.New("nothing on this router issues certificates")
		}
		return a.Certificates(ctx)
	case model.CronStatusReport:
		if a.Report == nil {
			return "", errors.New("nothing on this router builds reports")
		}
		return a.Report(ctx)
	}
	return "", fmt.Errorf("unknown cron kind %q", c.Kind)
}

// systemCheck asks the package manager what is waiting. It runs whatever
// the mode is, and changes nothing, so the page has a fresh answer on a
// router that installs by hand.
func (a *Actions) systemCheck(ctx context.Context) (string, error) {
	if a.SystemCheck == nil {
		return "", errors.New("this router cannot drive a package manager from here")
	}
	return a.SystemCheck(ctx)
}

// selfCheck asks whether a newer Ostiole release has been published on
// the channel the configuration names.
func (a *Actions) selfCheck(ctx context.Context) (string, error) {
	if a.SelfCheck == nil {
		return "", errors.New("this router cannot check for Ostiole releases from here")
	}
	updates, err := a.updates()
	if err != nil {
		return "", err
	}
	return a.SelfCheck(ctx, updates.OstioleChannel())
}

// systemUpdate patches the Linux underneath Ostiole. The mode decides
// whether it installs anything at all; the check happens either way, so
// the page can say what is waiting.
func (a *Actions) systemUpdate(ctx context.Context) (string, error) {
	if a.SystemUpdate == nil {
		return "", errors.New("this router cannot drive a package manager from here")
	}
	updates, err := a.updates()
	if err != nil {
		return "", err
	}
	return a.SystemUpdate(ctx, string(updates.SystemMode()), updates.System.Exclude)
}

// selfUpdate keeps Ostiole itself current.
func (a *Actions) selfUpdate(ctx context.Context) (string, error) {
	if a.SelfUpdate == nil {
		return "", errors.New("this router cannot update Ostiole from here; run `ostiole update`")
	}
	updates, err := a.updates()
	if err != nil {
		return "", err
	}
	return a.SelfUpdate(ctx, string(updates.OstioleMode()), updates.OstioleChannel())
}

// RemoteBackupTimeout bounds a copy to the bucket. A backup is a few
// tens of kilobytes; five minutes covers a slow line and a retry.
const RemoteBackupTimeout = 5 * time.Minute

// refreshMargin is how far ahead of the bucket's expiry the run after the
// next has to fall for the newest copy to be left alone.
const refreshMargin = time.Hour

// remoteBackup copies the configuration to the bucket. The accounts go
// with it, because a disaster-recovery copy nobody can sign into is half
// a backup, and it is always encrypted.
//
// A scheduled run sends nothing while the bucket already holds a copy of
// what the router runs, and waits a while after a copy that failed. Any
// other run was asked for and always uploads.
//
// The record is cleared before an upload and written once the copy is in
// the bucket, marked untidy when the prune or the rule failed.
func (a *Actions) remoteBackup(ctx context.Context, c model.Cron) (string, error) {
	a.copying.Lock()
	defer a.copying.Unlock()
	// Whoever asked may have left while this waited behind another cron's
	// copy. Nothing is touched for them, the record least of all.
	if err := ctx.Err(); err != nil {
		return "", err
	}
	read := a.Saved
	if read == nil {
		read = a.Config
	}
	if read == nil {
		return "", errors.New("no configuration to back up")
	}
	cfg := read()
	if cfg == nil || !cfg.Backup.Remote.Enabled {
		// Switched on by an apply still in its confirm window: the schedule
		// runs from that one already, and the copy waits for it to be
		// confirmed rather than failing.
		if BySchedule(ctx) && a.pendingOn() {
			return "", ErrSkipped
		}
		if a.pendingOn() {
			return "", errors.New("remote backup is switched on by an apply that is not confirmed yet")
		}
		if cfg == nil {
			return "", errors.New("nothing is configured yet")
		}
		return "", errors.New("remote backup is off")
	}
	r := cfg.Backup.Remote
	if a.Remote == nil {
		return "", errors.New("this router cannot reach a bucket from here")
	}
	var users []auth.User
	if a.Users != nil {
		users = a.Users()
	}
	var ai *backup.AISettings
	if a.AI != nil {
		ai = a.AI()
	}
	sum, err := backup.Fingerprint(cfg, users, ai)
	if err != nil {
		return "", err
	}
	var last backup.Last
	rests := false
	if a.State != nil {
		var ok bool
		last, ok = backup.ReadLast(a.State)
		rests = ok && !a.unforgotten && BySchedule(ctx) && last.Sum == sum && !a.expiring(cfg, c, last)
	}
	if rests && !last.Untidy {
		return fmt.Sprintf("nothing changed since %s; nothing uploaded", path.Base(last.Key)), nil
	}
	if BySchedule(ctx) && a.failures > 0 && sum == a.failedSum && a.now().Before(a.retryAt()) {
		return "", ErrSkipped
	}
	// Deferred, so a client that panics on a reply counts as a failure. A
	// copy that went up but could not be recorded counts too: the next run
	// would only send it again.
	done := false
	defer func() {
		switch {
		case done:
			a.failures = 0
			return
		case sum != a.failedSum:
			a.failures = 0
		}
		a.failures++
		// The minute the run ended in, as the ticks count them: from the
		// moment it ended, every wait would come out a tick longer.
		a.failedAt = a.now().Truncate(time.Minute)
		a.failedSum = sum
	}()
	ctx, cancel := context.WithTimeout(ctx, RemoteBackupTimeout)
	defer cancel()
	if rests && a.Tidy != nil {
		report, err := a.Tidy(ctx, r, cfg.System.Hostname, last.Key)
		// Gone from the bucket: the record is no use, and the upload
		// below replaces it.
		if errors.Is(err, backup.ErrCopyGone) {
			slog.Info("the newest remote backup is gone from the bucket; uploading another", "key", last.Key)
		} else {
			out := "kept " + path.Base(last.Key)
			if report.Deleted > 0 || report.Rule != "" {
				out += "; " + report.String()
			}
			if err != nil {
				return out, err
			}
			// The page drops the record before it deletes the copy, and
			// may have done so while this ran. Writing it back would rest
			// on a copy that is gone.
			if _, ok := backup.ReadLast(a.State); !ok {
				done = true
				return out, nil
			}
			last.Untidy = false
			done = a.record(last)
			return out, nil
		}
	}
	if a.State != nil {
		// Forgotten before anything is sent, so only a copy that went up
		// leaves a record and a failed one is run again in full.
		if err := backup.ClearLast(a.State); err != nil {
			a.unforgotten = true
			slog.Warn("could not forget the last remote backup; every run uploads until one is recorded", "err", err)
		}
	}
	archive, err := backup.Create(cfg, backup.Options{
		Ostiole:    a.Version,
		Note:       "scheduled backup " + model.CronIDRemoteBackup,
		Passphrase: r.Passphrase,
		Users:      users,
		AI:         ai,
		Now:        a.Now,
	})
	if err != nil {
		return "", err
	}
	report, err := a.Remote(ctx, r, cfg.System.Hostname, archive)
	// A copy that went up is recorded even when the prune or the rule
	// after it failed, so the schedule runs only those again rather than
	// sending one more copy each time.
	if report.Key != "" && a.State != nil {
		recorded := a.record(backup.Last{Sum: sum, Key: report.Key, At: archive.CreatedAt, Untidy: err != nil})
		done = err == nil && recorded
	} else {
		done = err == nil
	}
	return report.String(), err
}

// record writes what the bucket now holds, and says whether it could.
func (a *Actions) record(last backup.Last) bool {
	if err := last.Write(a.State); err != nil {
		slog.Warn("could not record the remote backup", "err", err)
		return false
	}
	a.unforgotten = false
	return true
}

// pendingOn says the configuration in force has the copies on. Asked when
// the confirmed one has them off, it means an apply in its confirm window
// switched them on.
func (a *Actions) pendingOn() bool {
	if a.Saved == nil || a.Config == nil {
		return false
	}
	cfg := a.Config()
	return cfg != nil && cfg.Backup.Remote.Enabled
}

// retryAfter is the longest a scheduled copy waits after one that failed.
const retryAfter = 30 * time.Minute

// retryAt is when a scheduled copy of what failed is tried again. The wait
// doubles from a minute, so a schedule that checks every minute does not
// knock on a bucket that refuses it every minute. A change is tried at
// once, and its own failures wait from a minute again.
func (a *Actions) retryAt() time.Time {
	return a.failedAt.Add(min(time.Minute<<min(a.failures-1, 5), retryAfter))
}

// ExpiresBetweenRuns says whether the bucket can expire the newest remote
// copy before, or within the hour after, the next scheduled run replaces
// it. wait is the longest the schedule goes between runs, and need the
// fewest days that leave the bucket a copy throughout.
func ExpiresBetweenRuns(cfg *model.Config, now time.Time) (wait time.Duration, need int, short bool) {
	if cfg == nil || !cfg.Backup.Remote.Enabled || cfg.Backup.Remote.Days <= 0 {
		return 0, 0, false
	}
	s, err := Parse(cfg.Backup.Remote.ScheduleOr())
	if err != nil {
		return 0, 0, false
	}
	wait, ok := s.LongestWait(zoned(cfg, now))
	if !ok {
		return 0, 0, false
	}
	need = int((wait+refreshMargin)/(24*time.Hour)) + 1
	return wait, need, cfg.Backup.Remote.Days < need
}

// expiring says the bucket would expire the newest copy before the run
// after the next could replace it. Refreshing one run early leaves a
// refresh that fails or never runs a second try before the bucket is
// left without a copy.
func (a *Actions) expiring(cfg *model.Config, c model.Cron, last backup.Last) bool {
	days := cfg.Backup.Remote.Days
	if days <= 0 {
		return false
	}
	s, err := Parse(c.Schedule)
	if err != nil {
		return true
	}
	now := a.now()
	// Taken by a clock that has since stepped back. The bucket counts
	// from its own, so when it expires the copy cannot be told from here.
	if last.At.After(now) {
		return true
	}
	next, ok := s.Next(zoned(cfg, now))
	if !ok {
		return true
	}
	after, ok := s.Next(next)
	if !ok {
		return true
	}
	expires := last.At.Add(time.Duration(days) * 24 * time.Hour)
	return !after.Add(refreshMargin).Before(expires)
}

func (a *Actions) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// wake sends the magic packet for the device a wake cron names, read from
// the configuration in force, so a device that was edited is woken where
// it is now.
func (a *Actions) wake(c model.Cron) (string, error) {
	if a.Wake == nil {
		return "", errors.New("this router cannot send a wake from here")
	}
	if a.Config == nil {
		return "", errors.New("nothing is configured yet")
	}
	cfg := a.Config()
	if cfg == nil {
		return "", errors.New("nothing is configured yet")
	}
	d, ok := cfg.WoLDevice(c.Device)
	if !ok {
		return "", fmt.Errorf("no Wake on LAN device has the id %q", c.Device)
	}
	mac, err := cfg.WakeTarget(d.Interface, d.MAC)
	if err != nil {
		return "", err
	}
	if err := a.Wake(d.Interface, mac); err != nil {
		return "", err
	}
	return fmt.Sprintf("sent a wake packet to %s on %s", mac, d.Interface), nil
}

func (a *Actions) updates() (model.Updates, error) {
	if a.Config == nil {
		return model.Updates{}, errors.New("nothing is configured yet")
	}
	cfg := a.Config()
	if cfg == nil {
		return model.Updates{}, errors.New("nothing is configured yet")
	}
	return cfg.Updates, nil
}

// backup writes a configuration backup and prunes the old ones, so a
// directory of them does not grow without limit on a small disk.
func (a *Actions) backup(c model.Cron) (string, error) {
	if a.Config == nil {
		return "", errors.New("no configuration to back up")
	}
	cfg := a.Config()
	if cfg == nil {
		return "", errors.New("nothing is configured yet")
	}
	opts := backup.Options{
		Ostiole:    a.Version,
		Note:       "scheduled backup " + c.ID,
		Passphrase: c.Passphrase,
		Now:        a.Now,
	}
	if c.WithUsers && a.Users != nil {
		opts.Users = a.Users()
	}
	if a.AI != nil {
		opts.AI = a.AI()
	}
	archive, err := backup.Create(cfg, opts)
	if err != nil {
		return "", err
	}
	raw, err := archive.Bytes()
	if err != nil {
		return "", err
	}
	dir := a.BackupDir
	if dir == "" {
		dir = backup.Dir
	}
	// 0700 and 0600: a backup holds tunnel keys, and possibly password
	// hashes.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", sealedBackups(dir, err)
	}
	path := filepath.Join(dir, archive.Filename())
	if err := atomicfile.Write(path, raw, 0o600); err != nil {
		return "", sealedBackups(dir, err)
	}
	removed, err := prune(dir, keepOf(c))
	if err != nil {
		return fmt.Sprintf("wrote %s (%d bytes)", path, len(raw)), err
	}
	out := fmt.Sprintf("wrote %s (%d bytes)", path, len(raw))
	if removed > 0 {
		out += fmt.Sprintf("; removed %d older backup(s)", removed)
	}
	return out, nil
}

// sealedBackups says what to run when the daemon's unit does not open the
// backup directory yet, as on a router whose units an update has not
// rewritten.
func sealedBackups(dir string, err error) error {
	if !errors.Is(err, syscall.EROFS) {
		return err
	}
	return fmt.Errorf("%w (this daemon's unit does not open %s yet: run `ostiole repair`)", err, dir)
}

func keepOf(c model.Cron) int {
	if c.Keep <= 0 {
		return model.DefaultBackupsKept
	}
	return c.Keep
}

// prune removes all but the newest keep backups from a directory. Only
// files a backup cron could have written are considered.
func prune(dir string, keep int) (int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	var names []string
	for _, e := range entries {
		// Both shapes a backup cron writes: plain JSON and the encrypted
		// form, which is the same name with the age suffix on the end.
		if e.IsDir() {
			continue
		}
		if strings.HasSuffix(e.Name(), ".json") || strings.HasSuffix(e.Name(), ".json"+backup.Suffix) {
			names = append(names, e.Name())
		}
	}
	if len(names) <= keep {
		return 0, nil
	}
	// The names carry a timestamp, so sorting them sorts by age.
	sort.Strings(names)
	removed := 0
	for _, name := range names[:len(names)-keep] {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			return removed, err
		}
		removed++
	}
	return removed, nil
}

func (a *Actions) restart(ctx context.Context, c model.Cron) (string, error) {
	if a.Restart == nil {
		return "", errors.New("this router cannot restart services from here")
	}
	if err := a.Restart(ctx, c.Service); err != nil {
		return "", err
	}
	return "restarted " + c.Service, nil
}

// command runs a command without a shell, so there is nothing to quote
// and nothing to inject. It is bounded by a timeout, because a scheduled
// command that hangs is one that never runs again.
func (a *Actions) command(ctx context.Context, c model.Cron) (string, error) {
	timeout := time.Duration(c.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = DefaultCommandTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	run := a.Exec
	if run == nil {
		run = execRun
	}
	out, err := run(ctx, c.Command, c.Args...)
	text := strings.TrimSpace(string(out))
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return text, fmt.Errorf("gave up after %s", timeout)
	}
	return text, err
}

func execRun(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}
