package logfile

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"ostiole/internal/logsearch"
)

// Walk streams entries from a log's day files newest-first across members,
// starting strictly before seq (or from the newest when before == 0), stopping
// once entries are older than since, budget is exhausted, or ctx is done.
//
// Each gzip member is streamed line-by-line with bufio.Scanner using a reusable
// 64 KiB buffer so peak memory stays O(64 KiB) even for 65,536-entry members.
// Entry and time budgets are checked only between members so every opened
// member is processed atomically with no half-ingested entries or coverage
// holes; ctx cancellation still aborts mid-member.
func Walk[E any](ctx context.Context, w *Writer, name string, version int,
	before uint64, since time.Time, budget logsearch.Budget,
	parse func([]byte) (E, time.Time, error), seq func(*E) uint64,
	fn func(*E, time.Time) bool,
) (walked int, hitBudget bool, lastAt time.Time, err error) {
	if w == nil || budget.Entries <= 0 {
		return 0, budget.Entries <= 0, time.Time{}, nil
	}
	files, err := dayFiles(filepath.Join(w.Dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, false, time.Time{}, nil
	}
	if err != nil {
		return 0, false, time.Time{}, err
	}
	want := format(name, version)
	started := time.Now()
	scanBuf := make([]byte, 64<<10)

	for fi := len(files) - 1; fi >= 0 && dayEnd(files[fi].day).After(since); fi-- {
		ms, idxErr := w.index(name, files[fi].path)
		if idxErr != nil || len(ms) == 0 {
			continue
		}
		for _, m := range slices.Backward(ms) {
			if m.Format != want || (before != 0 && m.First >= before) || m.To.Before(since) {
				continue
			}
			if err := ctx.Err(); err != nil {
				return walked, false, lastAt, err
			}
			if walked+m.N > budget.Entries {
				return walked, true, lastAt, nil
			}
			if budget.Time > 0 && time.Since(started) >= budget.Time {
				return walked, true, lastAt, nil
			}
			n, stop, mErr := walkMember(ctx, files[fi].path, m, before, since, scanBuf, parse, seq, fn)
			if mErr != nil {
				if errors.Is(mErr, context.Canceled) || errors.Is(mErr, context.DeadlineExceeded) {
					return walked, false, lastAt, mErr
				}
				// Pruned or repaired since its index was read; skip cleanly like Page.
				continue
			}
			walked += n
			if !m.From.IsZero() {
				covered := m.From
				if covered.Before(since) {
					covered = since
				}
				if lastAt.IsZero() || covered.Before(lastAt) {
					lastAt = covered
				}
			}
			if stop {
				return walked, false, lastAt, nil
			}
		}
	}
	return walked, false, lastAt, nil
}

func walkMember[E any](ctx context.Context, path string, m member, before uint64, since time.Time,
	scanBuf []byte, parse func([]byte) (E, time.Time, error), seq func(*E) uint64,
	fn func(*E, time.Time) bool,
) (walked int, stop bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(io.NewSectionReader(f, m.At, m.Size))
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = zr.Close() }()
	zr.Multistream(false)

	sc := bufio.NewScanner(zr)
	sc.Buffer(scanBuf, maxLine)
	lines := 0
	for sc.Scan() {
		lines++
		if lines%256 == 0 {
			if err := ctx.Err(); err != nil {
				return walked, false, err
			}
		}
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		e, at, pErr := parse(line)
		if pErr != nil {
			continue
		}
		s := seq(&e)
		if (before != 0 && s >= before) || at.Before(since) {
			continue
		}
		walked++
		if !fn(&e, at) {
			return walked, true, nil
		}
	}
	if err := sc.Err(); err != nil {
		return walked, false, err
	}
	return walked, false, nil
}
