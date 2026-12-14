package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"ostiole/internal/engine"
	"ostiole/internal/feeds"
	"ostiole/internal/model"
	"ostiole/internal/nft"
)

// engineSets loads the fetched lists through the engine, which builds the
// fragment under its own lock from the configuration in force.
type engineSets struct{ eng *engine.Engine }

// LoadSets implements feeds.SetLoader. No table yet, and another process
// applying, are not failures: the push waits for the next pass.
func (s engineSets) LoadSets(ctx context.Context, build func(cfg *model.Config) string) error {
	err := s.eng.LoadSets(ctx, build)
	if errors.Is(err, engine.ErrPending) || errors.Is(err, nft.ErrNoTable) {
		return fmt.Errorf("%w: %w", feeds.ErrNotNow, err)
	}
	return err
}

// neverPrune keeps a refresher outside the daemon from removing cache
// files: it reads the saved configuration, which a pending apply's new
// alias is not in yet.
func neverPrune() bool { return false }

// loaderSets is the push for a refresher run from the shell or a cron:
// none without root, where nft answers nothing, and none when the engine
// cannot be built, which leaves the lists for the daemon's next pass.
func (g *globals) loaderSets() feeds.SetLoader {
	if os.Geteuid() != 0 {
		return nil
	}
	eng, err := g.engine()
	if err != nil {
		slog.Warn("the fetched lists are saved but not pushed", "err", err)
		return nil
	}
	return engineSets{eng}
}

// canPrune says whether the daemon's refresher may remove the lists of
// aliases the configuration dropped. A pending apply may be reverted to a
// configuration that names one, and one being made or left unfinished may
// not go in.
func canPrune(g engine.Glance) bool { return !g.Busy && g.Idle == engine.IdleRan && !g.Unapplied }

// feedPushTimeout bounds a shell process's push of cached fetched lists.
const feedPushTimeout = 30 * time.Second

// pushFeedSets loads cached fetched lists into the firewall sets on a context
// that outlives a cancelled caller. Without root or a loader it does nothing.
func (g *globals) pushFeedSets(ctx context.Context) {
	if g.pushFeeds != nil {
		g.pushFeeds(ctx)
		return
	}
	g.pushFeedSetsWith(ctx, g.loaderSets())
}

// pushFeedSetsWith runs Refresher.Push through sets on a context that outlives
// a cancelled caller. A nil loader does nothing.
func (g *globals) pushFeedSetsWith(ctx context.Context, sets feeds.SetLoader) {
	if sets == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	run, cancel := context.WithTimeout(context.WithoutCancel(ctx), feedPushTimeout)
	defer cancel()
	r := &feeds.Refresher{
		Cache: g.feeds(),
		Source: func() *model.Config {
			cfg, err := g.store().Load()
			if err != nil {
				return nil
			}
			return cfg
		},
		Sets:     sets,
		CanPrune: neverPrune,
	}
	r.Push(run)
}

// noteRestores records an undo in this shell process. The daemon sets its
// own hook instead. The hook runs under the engine's lock, so it only notes.
func (g *globals) noteRestores(eng *engine.Engine) {
	eng.OnRestore(func() { g.restored.Store(true) })
}

// pushIfRestored pushes the fetched lists when an undo in this process
// loaded an earlier ruleset.
func (g *globals) pushIfRestored(ctx context.Context) {
	if g.restored.Swap(false) {
		g.pushFeedSets(ctx)
	}
}
