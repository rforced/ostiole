package ai

import (
	"slices"
	"sync"
	"time"

	"ostiole/internal/ai/endpoint"
)

// ModelsState says what the cache knows of the endpoint's models.
type ModelsState string

// The states of a ModelCache answer.
const (
	// ModelsNone is nothing fetched for these settings yet, since they were
	// last written by another save or the daemon started.
	ModelsNone ModelsState = "none"
	// ModelsListed is a list the endpoint sent.
	ModelsListed ModelsState = "listed"
	// ModelsUnlisted is an endpoint that has no model list.
	ModelsUnlisted ModelsState = "unlisted"
)

// Listing is what a ModelCache holds for one settings stamp.
type Listing struct {
	State   ModelsState
	IDs     []string
	Skipped int
	// Truncated says the endpoint's list was longer than what was read.
	Truncated bool
	// At is when the endpoint answered; zero for ModelsNone.
	At time.Time
}

// ModelCache holds the last answer to a model list request, in memory, with
// the stamp of the settings it was fetched with. It is a convenience for the
// model field: nothing consults it to allow or refuse a call, and it fetches
// nothing. A write the cache was not told about, such as the shell's
// `restore --with-ai` in another process, moves the stamp and so empties it.
type ModelCache struct {
	mu    sync.Mutex
	stamp string
	list  Listing
}

// NewModelCache is an empty cache.
func NewModelCache() *ModelCache { return &ModelCache{} }

// Get is the answer last stored for the settings with this stamp, or
// ModelsNone when the cache holds none or holds one for other settings.
func (c *ModelCache) Get(stamp string) Listing {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stamp != stamp || c.list.State == "" {
		return Listing{State: ModelsNone}
	}
	l := c.list
	l.IDs = slices.Clone(l.IDs)
	return l
}

// Put stores the list the endpoint sent at at, for the settings with stamp.
func (c *ModelCache) Put(stamp string, l endpoint.ModelList, at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stamp = stamp
	c.list = Listing{State: ModelsListed, IDs: slices.Clone(l.IDs), Skipped: l.Skipped, Truncated: l.Truncated, At: at}
}

// PutUnlisted stores that the endpoint of the settings with stamp has no model
// list.
func (c *ModelCache) PutUnlisted(stamp string, at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stamp = stamp
	c.list = Listing{State: ModelsUnlisted, At: at}
}

// Rebase moves what is held for the settings with stamp from to the stamp to
// they became in a save that changed neither the endpoint nor the key. Nothing
// held for other settings moves.
func (c *ModelCache) Rebase(from, to string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stamp == from {
		c.stamp = to
	}
}

// Drop forgets the stored answer, as a change of endpoint or key does.
func (c *ModelCache) Drop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stamp, c.list = "", Listing{}
}
