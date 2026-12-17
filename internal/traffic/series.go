package traffic

import (
	"time"
)

// The windows a series is read over.
const (
	Window5m  = "5m"
	Window24h = "24h"
	Window30d = "30d"
)

// Windows are the windows a page may ask for, shortest first.
var Windows = []string{Window5m, Window24h, Window30d}

// How long each resolution is kept.
const (
	fineKept   = 5 * time.Minute
	minuteKept = 24 * time.Hour
	hourKept   = 30 * 24 * time.Hour
)

// sample is the bytes moved each way in the interval that ended at end.
type sample struct {
	end      int64 // unix milliseconds
	dur      int64 // milliseconds
	down, up uint64
}

// bucket is the bytes moved each way in a minute or an hour from start.
type bucket struct {
	start    int64 // unix seconds
	down, up uint64
}

// series is what a link or a device moved: every sample of the last five
// minutes, then minutes for a day and hours for a month. A bucket is kept
// only where something moved, so a device that sleeps costs nothing.
type series struct {
	fine    []sample
	minutes []bucket
	hours   []bucket
	// since is when counting began, which a window reaching back further
	// says.
	since time.Time
	// written is the start of the last minute handed to the files.
	written int64
}

// newSeries and add take the monotonic reading off since: Go compares two
// times that carry one by it alone, which a clock stepped either way does
// not move.
func newSeries(since time.Time) *series { return &series{since: since.Round(0)} }

// add counts what moved in the interval of dur that ended at end. loc is
// the router's zone, which the hours start in.
func (s *series) add(end time.Time, dur time.Duration, down, up uint64, loc *time.Location) {
	end = end.Round(0)
	// A clock stepped back to before counting began would leave the
	// windows empty until it caught up.
	if end.Before(s.since) {
		s.since = end
	}
	s.fine = append(s.fine, sample{end: end.UnixMilli(), dur: dur.Milliseconds(), down: down, up: up})
	cut := end.Add(-fineKept - time.Minute).UnixMilli()
	drop := 0
	for drop < len(s.fine) && s.fine[drop].end < cut {
		drop++
	}
	if drop > 0 {
		s.fine = append(s.fine[:0], s.fine[drop:]...)
	}
	if down == 0 && up == 0 {
		return
	}
	s.minutes = addBucket(s.minutes, end.Truncate(time.Minute).Unix(), down, up, end.Add(-minuteKept).Unix())
	s.hours = addBucket(s.hours, hourStart(end, loc).Unix(), down, up, end.Add(-hourKept).Unix())
}

// moved reports whether a bucket from cut on counted anything. A clock
// stepped back leaves the buckets out of order, so all are read.
func moved(bs []bucket, cut int64) bool {
	for i := len(bs) - 1; i >= 0; i-- {
		if bs[i].start >= cut && (bs[i].down != 0 || bs[i].up != 0) {
			return true
		}
	}
	return false
}

// touch makes sure the minute from start has a bucket, an empty one when
// nothing moved in it, so the minute is handed to the files.
func (s *series) touch(start int64) {
	s.minutes = addBucket(s.minutes, start, 0, 0, start-int64(minuteKept/time.Second))
}

// hourStart is the start of the hour t falls in, in the router's zone, so
// a month's days break at its midnight. It is taken back from the instant,
// not built from the wall clock, which in the hour repeated when the clocks
// go back names either of the two.
func hourStart(t time.Time, loc *time.Location) time.Time {
	if loc == nil {
		loc = time.UTC
	}
	l := t.In(loc)
	return time.Unix(t.Unix()-int64(l.Minute()*60+l.Second()), 0).In(loc)
}

// addBucket counts into the bucket from start, and lets go of those that
// started before cut.
func addBucket(bs []bucket, start int64, down, up uint64, cut int64) []bucket {
	if n := len(bs); n > 0 && bs[n-1].start == start {
		bs[n-1].down += down
		bs[n-1].up += up
	} else {
		bs = append(bs, bucket{start: start, down: down, up: up})
	}
	drop := 0
	for drop < len(bs) && bs[drop].start < cut {
		drop++
	}
	if drop > 0 {
		bs = append(bs[:0], bs[drop:]...)
	}
	return bs
}

// Point is a rate at a moment: when, and bits per second each way.
type Point [3]float64

// Totals is what moved each way over a window, in bytes.
type Totals struct {
	Down uint64 `json:"down"`
	Up   uint64 `json:"up"`
}

// read is the series over a window ending at now: its points, oldest
// first, and what moved in all. Minutes and hours are dense, a zero where
// nothing moved, from the window's start or the series', whichever is
// later. The five minutes are the samples as they were taken.
func (s *series) read(window string, now time.Time, loc *time.Location) ([]Point, Totals) {
	var pts []Point
	var tot Totals
	switch window {
	case Window24h, Window30d:
		step, bs, kept := time.Minute, s.minutes, minuteKept
		start := func(t time.Time) time.Time { return t.Truncate(time.Minute) }
		if window == Window30d {
			step, bs, kept = time.Hour, s.hours, hourKept
			start = func(t time.Time) time.Time { return hourStart(t, loc) }
		}
		// The slots step back from the one now falls in, so they line up
		// with the zone as it is now.
		last := start(now)
		cut := now.Add(-kept)
		if c := s.since.Add(-step); c.After(cut) {
			cut = c
		}
		if !last.After(cut) {
			break
		}
		first := last.Add(-((last.Sub(cut) - 1) / step) * step)
		// A bucket counts toward the slot it starts in. One from an
		// earlier zone can start partway into a slot, and a clock stepped
		// back leaves them out of order, or two for the same slot.
		sums := make([]Totals, int(last.Sub(first)/step)+1)
		pts = make([]Point, 0, len(sums))
		for _, b := range bs {
			if b.start < first.Unix() {
				continue
			}
			k := (b.start - first.Unix()) / int64(step/time.Second)
			if k >= int64(len(sums)) {
				continue
			}
			sums[k].Down += b.down
			sums[k].Up += b.up
		}
		for k, b := range sums {
			t := first.Add(time.Duration(k) * step)
			// The bucket that is still filling is a rate over what has
			// passed of it.
			secs := step.Seconds()
			if elapsed := now.Sub(t).Seconds(); elapsed < secs {
				secs = max(elapsed, 1)
			}
			pts = append(pts, Point{float64(t.Unix()), bits(b.Down, secs), bits(b.Up, secs)})
			tot.Down += b.Down
			tot.Up += b.Up
		}
	default:
		cut := now.Add(-fineKept).UnixMilli()
		for _, x := range s.fine {
			if x.end < cut {
				continue
			}
			secs := max(float64(x.dur)/1000, 0.001)
			pts = append(pts, Point{float64(x.end) / 1000, bits(x.down, secs), bits(x.up, secs)})
			tot.Down += x.down
			tot.Up += x.up
		}
	}
	return pts, tot
}

// bits is bytes over seconds as bits per second.
func bits(bytes uint64, secs float64) float64 { return float64(bytes) * 8 / secs }
