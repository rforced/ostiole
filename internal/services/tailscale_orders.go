package services

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"ostiole/internal/atomicfile"
	"ostiole/internal/network"
)

// The transient units the package jobs run in, one per action.
const (
	TailscaleInstallUnit = "ostiole-tailscale-install"
	TailscaleRemoveUnit  = "ostiole-tailscale-remove"
	TailscaleRepoUnit    = "ostiole-tailscale-repo"

	tailscaleOrdersName = "orders.json"
	// unitAskTimeout bounds one question put to systemd about a job unit, and
	// pkgJobActive's whole question.
	unitAskTimeout = 10 * time.Second
	// A question about a job unit that fails is put again, this many times
	// in all, this long apart.
	unitReadTries = 3
	unitReadPause = time.Second
)

var tailscaleJobUnits = []string{TailscaleInstallUnit, TailscaleRemoveUnit, TailscaleRepoUnit}

// tailscalePackageUnits are the jobs that change what is on the router. The
// repository job rewrites a key and a source file that no apply reads.
var tailscalePackageUnits = []string{TailscaleInstallUnit, TailscaleRemoveUnit}

// TailscaleOrder is work a committed apply left for the package job.
type TailscaleOrder struct {
	Sum     string     `json:"sum"`
	At      time.Time  `json:"at"`
	By      string     `json:"by,omitempty"`
	Started *time.Time `json:"started,omitempty"` // set by the daemon once its job unit is started
}

// TailscaleOrders is orders.json. Remove is done before Install.
type TailscaleOrders struct {
	Remove  *TailscaleOrder `json:"remove,omitempty"`
	Install *TailscaleOrder `json:"install,omitempty"`
}

// Empty reports whether no order is waiting.
func (o TailscaleOrders) Empty() bool { return o.Remove == nil && o.Install == nil }

// LoadTailscaleOrders reads the orders in dir, which is the Tailscale
// directory (TailscaleDir). A missing file is no orders.
func LoadTailscaleOrders(dir string) (TailscaleOrders, error) {
	raw, err := os.ReadFile(filepath.Join(dir, tailscaleOrdersName))
	if errors.Is(err, os.ErrNotExist) {
		return TailscaleOrders{}, nil
	}
	if err != nil {
		return TailscaleOrders{}, err
	}
	var o TailscaleOrders
	if err := json.Unmarshal(raw, &o); err != nil {
		return TailscaleOrders{}, fmt.Errorf("read %s: %w", tailscaleOrdersName, err)
	}
	return o, nil
}

// Save writes the orders into dir, replacing the file in one step, or
// removes the file when no order is left. The caller holds the store's lock.
func (o TailscaleOrders) Save(dir string) error {
	path := filepath.Join(dir, tailscaleOrdersName)
	if o.Empty() {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	raw, err := json.MarshalIndent(o, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return atomicfile.Write(path, append(raw, '\n'), 0o600)
}

// Committed implements Committer. It compares the files the backend held
// before the apply with those the apply gave it, and nothing else: a turn-off
// writes a removal order and drops a waiting install, a turn-on writes an
// install order and drops a removal that has no start stamp.
func (t *Tailscale) Committed(before, after network.Files, c network.Commit) error {
	_, was := before[tailscaleEnvName]
	_, is := after[tailscaleEnvName]
	if was == is {
		return nil
	}
	if c.At.IsZero() {
		c.At = time.Now()
	}
	order := &TailscaleOrder{Sum: c.Sum, At: c.At, By: c.By}
	// An unreadable file holds no order anyone could carry out; the save
	// below replaces it, or fails and says why.
	orders, _ := LoadTailscaleOrders(t.Dir)
	if was {
		orders.Remove, orders.Install = order, nil
	} else {
		orders.Install = order
		// A removal that has started is left to finish and the install
		// follows; one still waiting is cancelled. The stamp is written under
		// the store's lock, which this holds, so it says "started" exactly:
		// a unit started with --no-block can still read inactive for a moment.
		if orders.Remove != nil && orders.Remove.Started == nil {
			orders.Remove = nil
		}
	}
	return orders.Save(t.Dir)
}

// OrderInstall writes an install order by hand: the admin's "Install" button
// on a router whose package went missing. The caller holds the store's lock.
func (t *Tailscale) OrderInstall(by string) error {
	orders, _ := LoadTailscaleOrders(t.Dir)
	orders.Install = &TailscaleOrder{At: time.Now(), By: by}
	return orders.Save(t.Dir)
}

// Applied reports whether env is present: the last apply left Tailscale on.
func (t *Tailscale) Applied() bool {
	_, err := os.Stat(t.EnvPath())
	return err == nil
}

// JobActive reports whether one of the three job units is running, asked of
// systemd so a console command sees a job the daemon started. A question
// systemd does not answer counts as a job: the moment a package transaction
// makes systemd drop its bus is the moment a job runs. The runner asks again
// on its next pass.
func (t *Tailscale) JobActive(ctx context.Context) bool {
	running, err := t.unitsRunning(ctx, tailscaleJobUnits)
	return running || err != nil
}

// pkgJobActive reports whether an install or a removal is running: the jobs
// an apply must not meet half way. A question systemd does not answer is put
// again, then counts as one.
func (t *Tailscale) pkgJobActive(ctx context.Context) bool {
	running, err := t.pkgJobRead(ctx)
	return running || err != nil
}

// pkgJobRead is pkgJobActive's question with a failure to get an answer kept
// apart from a job at work. The whole question, retries included, has one
// deadline, since an apply waits for it under the store's lock. Only a
// turn-on gets its start back after a skip, from the install order its commit
// writes; a change to a daemon that already runs gets none, so a skip on a
// failed read leaves a push owed (Apply).
func (t *Tailscale) pkgJobRead(ctx context.Context) (running bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, unitAskTimeout)
	defer cancel()
	pause := cmp.Or(t.readPause, unitReadPause)
	for try := 1; ; try++ {
		running, err = t.unitsRunning(ctx, tailscalePackageUnits)
		if err == nil || try == unitReadTries {
			return running, err
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(pause):
		}
	}
}

// unitsRunning is true when any of the units runs, and otherwise reports a
// unit that could not be read.
func (t *Tailscale) unitsRunning(ctx context.Context, units []string) (bool, error) {
	var failed error
	for _, unit := range units {
		running, err := JobUnitRunning(ctx, t.cmd(), unit)
		if running {
			return true, nil
		}
		if err != nil && failed == nil {
			failed = err
		}
	}
	return false, failed
}

// JobUnitRunning reads a job unit's state the way the package jobs do: they
// are oneshot units that stay after they exit, so "active" alone says
// nothing. It reports an error when systemctl gave no answer, which is not
// the same as the unit being idle.
func JobUnitRunning(ctx context.Context, run Runner, unit string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, unitAskTimeout)
	defer cancel()
	out, err := run.Run(ctx, "systemctl", "show", unit, "-p", "ActiveState", "-p", "SubState", "-p", "Job")
	if err != nil {
		return false, fmt.Errorf("read %s: %w", unit, err)
	}
	fields := map[string]string{}
	for line := range strings.SplitSeq(string(out), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			fields[k] = v
		}
	}
	// A start queued with --no-block reads inactive until its job runs.
	if queuedJob(fields["Job"]) {
		return true, nil
	}
	switch fields["ActiveState"] {
	case "activating", "deactivating":
		return true, nil
	}
	return fields["SubState"] == "start" || fields["SubState"] == "running", nil
}

// queuedJob says v, the Job property, names a job: only a positive id does.
// A unit with none prints "Job=" and no id is 0.
func queuedJob(v string) bool {
	f := strings.Fields(v)
	if len(f) == 0 {
		return false
	}
	id, err := strconv.ParseUint(f[0], 10, 32)
	return err == nil && id > 0
}
