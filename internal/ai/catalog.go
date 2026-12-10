package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"ostiole/internal/backup"
)

const (
	// DefaultModel is what a fresh router asks.
	DefaultModel = "deepseek-ai/DeepSeek-V4.1-Flash-1017"

	catalogFresh  = time.Hour
	catalogUsable = 24 * time.Hour
)

// State is what the catalog says of a model.
type State string

// The states a model can be in.
const (
	// StateOK is listed, zero-retention and not deprecated.
	StateOK State = "ok"
	// StateDeprecated is retired, private, not a structured-output text
	// model, or no longer listed.
	StateDeprecated State = "deprecated"
	// StateNotZDR is not marked zero-retention, or from a vendor that is
	// never allowed.
	StateNotZDR State = "notZdr"
	// StateUnknown is a catalog that is not cached, or is too old to trust.
	StateUnknown State = "unknown"
)

// Model is a catalog entry that passed the filter.
type Model struct {
	ID string
	// InPerM and OutPerM are dollars per million tokens, rounded to the
	// cent; zero when DeepInfra lists no price.
	InPerM, OutPerM float64
	Context         int64
	Reasoning       bool
	Default         bool
}

// Catalog is DeepInfra's list of models, filtered to the ones this feature
// may use and kept in memory. It is fetched only when a caller asks: there
// is no timer, and reading the cache never fetches. A listing is current for
// an hour and usable for a day; past that the models are unknown.
type Catalog struct {
	client *Client
	now    func() time.Time

	// fetching keeps concurrent callers to one fetch.
	fetching sync.Mutex

	mu     sync.RWMutex
	at     time.Time
	models []Model
	states map[string]State
}

// NewCatalog reads the catalog through c.
func NewCatalog(c *Client) *Catalog {
	return &Catalog{client: c, now: time.Now}
}

// Cached is the listing of the last fetch, whatever its age, and when it
// was made. It is empty before the first fetch. It never fetches.
func (c *Catalog) Cached() ([]Model, time.Time) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return slices.Clone(c.models), c.at
}

// State is what the cached catalog says of id. A model it does not list is
// deprecated. It is unknown when nothing is cached or the cache is over 24
// hours old. It never fetches.
func (c *Catalog) State(id string) State {
	if backup.CheckAIModel(id) != nil {
		return StateNotZDR
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.at.IsZero() || c.now().Sub(c.at) > catalogUsable {
		return StateUnknown
	}
	if s, ok := c.states[id]; ok {
		return s
	}
	return StateDeprecated
}

// Refresh fetches the catalog. A failed fetch leaves the cache as it was.
func (c *Catalog) Refresh(ctx context.Context) ([]Model, time.Time, error) {
	c.fetching.Lock()
	defer c.fetching.Unlock()
	return c.fetch(ctx)
}

// Allowed is State, after fetching a catalog that is over an hour old. A
// failed fetch falls back on a cache under 24 hours old. Past that it
// returns StateUnknown with the error, and the caller must refuse: the
// rule is fail-closed. Only StateOK with no error lets a model be used.
func (c *Catalog) Allowed(ctx context.Context, id string) (State, error) {
	if backup.CheckAIModel(id) != nil {
		return StateNotZDR, nil
	}
	if c.fresh() {
		return c.State(id), nil
	}
	c.fetching.Lock()
	defer c.fetching.Unlock()
	if c.fresh() {
		return c.State(id), nil
	}
	if _, _, err := c.fetch(ctx); err != nil {
		if s := c.State(id); s != StateUnknown {
			return s, nil
		}
		return StateUnknown, err
	}
	return c.State(id), nil
}

func (c *Catalog) fresh() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return !c.at.IsZero() && c.now().Sub(c.at) < catalogFresh
}

func (c *Catalog) fetch(ctx context.Context) ([]Model, time.Time, error) {
	// The listing is public, so the key stays home.
	res, err := c.client.get(ctx, "/models/list", "", maxReply)
	if err != nil {
		return nil, time.Time{}, err
	}
	if res.status/100 != 2 {
		return nil, time.Time{}, classify(res)
	}
	models, states, err := parseCatalog(res.body)
	if err != nil {
		return nil, time.Time{}, &Error{Reason: ReasonUpstream, Status: res.status, RequestID: requestID(res), Cause: err}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at, c.models, c.states = c.now(), models, states
	return slices.Clone(models), c.at, nil
}

type listEntry struct {
	Name    string   `json:"model_name"`
	Type    string   `json:"type"`
	Tags    []string `json:"tags"`
	Pricing struct {
		In  *float64 `json:"cents_per_input_token"`
		Out *float64 `json:"cents_per_output_token"`
	} `json:"pricing"`
	MaxTokens  *int64          `json:"max_tokens"`
	Deprecated json.RawMessage `json:"deprecated"`
	Private    json.RawMessage `json:"private"`
	ZDR        json.RawMessage `json:"zdr"`
}

// parseCatalog filters the body of /models/list. An entry that does not
// parse is skipped, so a model is never listed on a guess, and a name that
// appears twice keeps its worse state.
func parseCatalog(body []byte) ([]Model, map[string]State, error) {
	var raw []json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, nil, errors.New("unexpected response")
	}
	states := map[string]State{}
	ok := map[string]Model{}
	for _, r := range raw {
		var e listEntry
		if json.Unmarshal(r, &e) != nil || e.Type != "text-generation" || backup.CheckAIModel(e.Name) != nil {
			continue
		}
		if prev, seen := states[e.Name]; seen && prev != StateOK {
			continue
		}
		switch {
		case !jsonTrue(e.ZDR):
			states[e.Name] = StateNotZDR
		case !jsonFalsy(e.Deprecated) || !jsonFalsy(e.Private) || !slices.Contains(e.Tags, "structured-output"):
			states[e.Name] = StateDeprecated
		default:
			states[e.Name] = StateOK
			m := Model{
				ID:        e.Name,
				InPerM:    perMillion(e.Pricing.In),
				OutPerM:   perMillion(e.Pricing.Out),
				Reasoning: slices.Contains(e.Tags, "reasoning"),
				Default:   e.Name == DefaultModel,
			}
			if e.MaxTokens != nil && *e.MaxTokens > 0 {
				m.Context = *e.MaxTokens
			}
			ok[e.Name] = m
			continue
		}
		delete(ok, e.Name)
	}
	models := make([]Model, 0, len(ok))
	for _, m := range ok {
		models = append(models, m)
	}
	slices.SortFunc(models, func(a, b Model) int {
		if c := strings.Compare(strings.ToLower(a.ID), strings.ToLower(b.ID)); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return models, states, nil
}

func jsonTrue(raw json.RawMessage) bool {
	return string(bytes.TrimSpace(raw)) == "true"
}

// jsonFalsy is absent, null, 0 or false.
func jsonFalsy(raw json.RawMessage) bool {
	switch string(bytes.TrimSpace(raw)) {
	case "", "null", "0", "false":
		return true
	}
	return false
}

// perMillion turns DeepInfra's cents per token into dollars per million
// tokens, rounded to the cent.
func perMillion(centsPerToken *float64) float64 {
	if centsPerToken == nil || math.IsNaN(*centsPerToken) || *centsPerToken < 0 || *centsPerToken > 1e6 {
		return 0
	}
	return math.Round(*centsPerToken*1e4*100) / 100
}
