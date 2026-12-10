package ai

import (
	"slices"
	"testing"
	"time"

	"ostiole/internal/ai/endpoint"
)

func TestModelCache(t *testing.T) {
	t.Parallel()
	const stamp = "2026-12-10T08:00:00Z"
	c := NewModelCache()
	if got := c.Get(stamp); got.State != ModelsNone || got.IDs != nil || !got.At.IsZero() {
		t.Errorf("empty cache: %+v", got)
	}
	at := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	list := endpoint.ModelList{IDs: []string{"a", "b"}, Skipped: 2, Truncated: true}
	c.Put(stamp, list, at)
	got := c.Get(stamp)
	if got.State != ModelsListed || !slices.Equal(got.IDs, list.IDs) || got.Skipped != 2 || !got.Truncated || !got.At.Equal(at) {
		t.Errorf("after Put: %+v", got)
	}
	got.IDs[0] = "changed"
	if c.Get(stamp).IDs[0] != "a" {
		t.Error("the cache hands out its own slice")
	}
	// Other settings read as nothing fetched.
	if got := c.Get("2026-12-10T08:00:01Z"); got.State != ModelsNone || got.IDs != nil {
		t.Errorf("for other settings: %+v", got)
	}
	c.PutUnlisted(stamp, at)
	if got := c.Get(stamp); got.State != ModelsUnlisted || got.IDs != nil || got.Truncated || !got.At.Equal(at) {
		t.Errorf("unlisted: %+v", got)
	}
	c.Drop()
	if got := c.Get(stamp); got.State != ModelsNone {
		t.Errorf("after Drop: %+v", got)
	}
}

// A save that changed neither endpoint nor key moves the list to its stamp; a
// write nobody told the cache about leaves it behind.
func TestModelCacheRebase(t *testing.T) {
	t.Parallel()
	const first, second, third = "2026-12-10T08:00:00Z", "2026-12-10T08:00:05Z", "2026-12-10T08:00:09Z"
	c := NewModelCache()
	c.Put(first, endpoint.ModelList{IDs: []string{"a"}}, time.Now())
	c.Rebase(second, third)
	if c.Get(first).State != ModelsListed {
		t.Error("a rebase from other settings moved the list")
	}
	c.Rebase(first, second)
	if got := c.Get(second); got.State != ModelsListed || len(got.IDs) != 1 {
		t.Errorf("after the rebase: %+v", got)
	}
	if got := c.Get(first); got.State != ModelsNone {
		t.Errorf("the old stamp still answers: %+v", got)
	}
	// Something else wrote the file: the stamp is one the cache never saw.
	if got := c.Get(third); got.State != ModelsNone {
		t.Errorf("a stamp nobody rebased to: %+v", got)
	}
}
