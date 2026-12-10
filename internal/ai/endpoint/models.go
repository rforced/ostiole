package endpoint

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
)

const (
	maxModels       = 2000
	maxModelEntries = 10000
	maxTopKeys      = 64
)

// ErrNoList says the endpoint has no model list: it answered 404, 405 or 501
// to GET /models.
var ErrNoList = errors.New("ai endpoint: the endpoint has no model list")

// ModelList is what an endpoint lists.
type ModelList struct {
	// IDs are the model names that pass CheckModel, without duplicates,
	// sorted without regard to case, at most 2000.
	IDs []string
	// Skipped counts the objects left out because their id is missing or
	// fails CheckModel. Entries that are not objects are not counted.
	Skipped int
	// Truncated says the list is incomplete: the reader stopped after 10000
	// entries, or more than 2000 usable ids were found.
	Truncated bool
}

// Models asks the endpoint for its models, sending key when it is not empty.
// The list is a convenience and proves nothing about what the endpoint will
// answer. It takes the answer {"data":[{"id":...}]} or a bare array of such
// objects, reads no other field, does not page and reads at most 10000
// entries (ModelList.Truncated says when it stopped). A list whose entries
// are all something else than objects is an upstream error. ErrNoList is the
// endpoint's lack of a list; any other failure is an *Error. A failed dial
// and a 5xx other than 501 are tried once more.
func (c *Client) Models(ctx context.Context, key string) (ModelList, error) {
	res, err := c.send(ctx, wireRequest{method: http.MethodGet, path: "/models", key: key, maxBody: maxModelsReply}, true)
	if err != nil {
		return ModelList{}, err
	}
	switch res.status {
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
		return ModelList{}, ErrNoList
	}
	if res.status/100 != 2 {
		return ModelList{}, classify(res)
	}
	list, ok := parseModels(res.body)
	if !ok {
		return ModelList{}, &Error{Reason: ReasonUpstream, Status: res.status, RequestID: requestID(res), Cause: errors.New("unexpected response")}
	}
	return list, nil
}

// parseModels walks the body as a stream and reads at most maxModelEntries
// entries, so what a hostile list costs does not depend on its size.
func parseModels(body []byte) (ModelList, bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return ModelList{}, false
	}
	var b listBuilder
	switch tok {
	case json.Delim('['):
		if !b.entries(dec) {
			return ModelList{}, false
		}
	case json.Delim('{'):
		if !b.object(dec) {
			return ModelList{}, false
		}
	default:
		return ModelList{}, false
	}
	if !b.truncated {
		if _, err := dec.Token(); err != io.EOF {
			return ModelList{}, false
		}
	}
	if b.objects == 0 && b.others > 0 {
		return ModelList{}, false
	}
	return b.finish(), true
}

type listBuilder struct {
	ids       []string
	seen      map[string]struct{}
	skipped   int
	truncated bool
	// objects and others count the entries that were objects and the rest.
	objects, others int
}

// object finds the "data" array among the keys of the top-level object.
func (b *listBuilder) object(dec *json.Decoder) bool {
	found := false
	for keys := 0; dec.More(); keys++ {
		tok, err := dec.Token()
		key, isKey := tok.(string)
		if err != nil || !isKey || keys >= maxTopKeys {
			return false
		}
		if key != "data" {
			var skip json.RawMessage
			if dec.Decode(&skip) != nil {
				return false
			}
			continue
		}
		if t, err := dec.Token(); found || err != nil || t != json.Delim('[') {
			return false
		}
		found = true
		if !b.entries(dec) {
			return false
		}
		if b.truncated {
			return true
		}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return false
	}
	return found
}

// listEntry is one element of the list. It reads the id of an object and
// notes that it was one; anything else is left empty, and costs no copy.
type listEntry struct {
	object bool
	id     string
}

func (e *listEntry) UnmarshalJSON(b []byte) error {
	*e = listEntry{}
	b = bytes.TrimSpace(b)
	if len(b) == 0 || b[0] != '{' {
		return nil
	}
	e.object = true
	var o struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(b, &o) == nil {
		e.id = o.ID
	}
	return nil
}

// entries reads the elements of an array whose opening bracket is consumed.
func (b *listBuilder) entries(dec *json.Decoder) bool {
	for n := 0; dec.More(); n++ {
		if n >= maxModelEntries {
			b.truncated = true
			return true
		}
		var e listEntry
		if err := dec.Decode(&e); err != nil {
			return false
		}
		switch {
		case !e.object:
			b.others++
			continue
		case CheckModel(e.id) != nil:
			b.objects++
			b.skipped++
			continue
		}
		b.objects++
		if _, dup := b.seen[e.id]; dup {
			continue
		}
		if b.seen == nil {
			b.seen = map[string]struct{}{}
		}
		b.seen[e.id] = struct{}{}
		b.ids = append(b.ids, e.id)
	}
	t, err := dec.Token()
	return err == nil && t == json.Delim(']')
}

func (b *listBuilder) finish() ModelList {
	slices.SortFunc(b.ids, compareFold)
	if len(b.ids) > maxModels {
		b.ids = slices.Clone(b.ids[:maxModels])
		b.truncated = true
	}
	return ModelList{IDs: b.ids, Skipped: b.skipped, Truncated: b.truncated}
}

// compareFold orders ASCII names without regard to case, and by case among
// names that differ only in it, so the order is the same on every run.
func compareFold(a, b string) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if x, y := lower(a[i]), lower(b[i]); x != y {
			return int(x) - int(y)
		}
	}
	if len(a) != len(b) {
		return len(a) - len(b)
	}
	return strings.Compare(a, b)
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}
