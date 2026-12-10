package endpoint

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ostiole/internal/ai/endpoint/endpointtest"
)

func TestModelsBothShapes(t *testing.T) {
	t.Parallel()
	for name, mode := range map[string]endpointtest.ListMode{"object": endpointtest.ListObject, "array": endpointtest.ListArray} {
		c, fake := newFake(t, endpointtest.Config{List: mode, Key: testKey})
		got, err := c.Models(t.Context(), testKey)
		if err != nil || !slices.Equal(got.IDs, []string{"example-model-a", "example-model-b"}) || got.Skipped != 0 {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		r := fake.Requests()
		if len(r) != 1 || r[0].Method != http.MethodGet || r[0].Path != "/v1/models" || len(r[0].Body) != 0 {
			t.Errorf("%s: requests %+v", name, r)
		}
	}
}

func TestModelsNeedNoKey(t *testing.T) {
	t.Parallel()
	c, fake := newFake(t, endpointtest.Config{})
	if _, err := c.Models(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if v := fake.Requests()[0].Header.Values("Authorization"); len(v) != 0 {
		t.Errorf("Authorization = %v", v)
	}
}

func TestModelsListShape(t *testing.T) {
	t.Parallel()
	many := make([]string, 0, 2500)
	for i := range 2500 {
		many = append(many, fmt.Sprintf("m%04d", i))
	}
	for _, tc := range []struct {
		name    string
		models  []string
		raw     string
		want    []string
		skipped int
	}{
		{"sorted without regard to case", []string{"b-model", "A-model", "a-Model", "B-model", "c"}, "", []string{"A-model", "a-Model", "B-model", "b-model", "c"}, 0},
		{"duplicates", []string{"x", "y", "x", "x"}, "", []string{"x", "y"}, 0},
		{"bad ids are counted", []string{"ok", "has space", "", "semi;colon", "é"}, "", []string{"ok"}, 4},
		{"the three local shapes", []string{"llama3.1:8b-instruct-q4_K_M", "Qwen2.5-7B-Instruct-Q4_K_M.gguf", "/models/example-7b.Q4_K_M.gguf"}, "", []string{"/models/example-7b.Q4_K_M.gguf", "llama3.1:8b-instruct-q4_K_M", "Qwen2.5-7B-Instruct-Q4_K_M.gguf"}, 0},
		{"the cap of kept ids", many, "", many[:2000], 0},
		{"too long", []string{strings.Repeat("a", 201), "fine"}, "", []string{"fine"}, 1},
		{"an empty list", []string{}, "", nil, 0},
		{"entries that are not models", nil, `{"data":[{"id":5},{"name":"x"},null,"text",7,{"id":"ok","extra":{"a":[1]}}]}`, []string{"ok"}, 2},
		{"only id is read", nil, `{"object":"list","data":[{"id":"a","owned_by":"x","created":1},{"id":"b"}],"next":"p2"}`, []string{"a", "b"}, 0},
		{"leading space", nil, " \n[{\"id\":\"a\"}]\n", []string{"a"}, 0},
	} {
		c, _ := newFake(t, endpointtest.Config{Models: tc.models, RawList: tc.raw, List: endpointtest.ListArray})
		got, err := c.Models(t.Context(), "")
		if err != nil || !slices.Equal(got.IDs, tc.want) || got.Skipped != tc.skipped || got.Truncated != (len(tc.models) > maxModels) {
			t.Errorf("%s: %d ids %v, skipped %d, truncated %v, %v", tc.name, len(got.IDs), got.IDs[:min(len(got.IDs), 4)], got.Skipped, got.Truncated, err)
		}
	}
}

func TestModelsOtherAnswersAreUpstreamErrors(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"not json":       "<html>oops</html>",
		"blank":          " ",
		"a string":       `"models"`,
		"a number":       `7`,
		"no data":        `{"object":"list"}`,
		"data is null":   `{"data":null}`,
		"data is object": `{"data":{"id":"a"}}`,
		"native shape":   `{"models":[{"name":"a"}]}`,
		"truncated":      `{"data":[{"id":"a"}`,
		"cut mid entry":  `[{"id":"a"},{"id":`,
		"trailing":       `[{"id":"a"}] x`,
		"two lists":      `{"data":[{"id":"a"}],"data":[{"id":"b"}]}`,
		"no close":       `{"data":[{"id":"a"}]`,
		"key not string": `{1:2}`,
	} {
		c, _ := newFake(t, endpointtest.Config{RawList: body})
		_, err := c.Models(t.Context(), "")
		if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonUpstream || strings.Contains(err.Error(), "oops") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestModelsOversizedBody(t *testing.T) {
	t.Parallel()
	c, _ := newFake(t, endpointtest.Config{Oversize: true})
	_, err := c.Models(t.Context(), "")
	if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonUpstream {
		t.Errorf("err = %v", err)
	}
}

func TestModelsNoList(t *testing.T) {
	t.Parallel()
	for _, status := range []int{404, 405, 501} {
		c, hits := newHandler(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })
		_, err := c.Models(t.Context(), testKey)
		if !errors.Is(err, ErrNoList) {
			t.Errorf("%d: err = %v", status, err)
		}
		if hits.Load() != 1 {
			t.Errorf("%d: %d requests, want 1", status, hits.Load())
		}
	}
	c, _ := newFake(t, endpointtest.Config{List: endpointtest.ListNone})
	if _, err := c.Models(t.Context(), ""); !errors.Is(err, ErrNoList) {
		t.Errorf("err = %v", err)
	}
}

func TestModelsStatusErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		status int
		reason Reason
		hits   int32
	}{
		{401, ReasonAuth, 1},
		{403, ReasonAuth, 1},
		{402, ReasonQuota, 1},
		{429, ReasonUpstream, 1},
		{400, ReasonRequest, 1},
		{500, ReasonUpstream, 2},
		{503, ReasonUpstream, 2},
	} {
		c, hits := newHandler(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = fmt.Fprint(w, `{"error":{"code":"x","message":"LEAKME `+testKey+`"}}`)
		})
		_, err := c.Models(t.Context(), testKey)
		e, ok := errors.AsType[*Error](err)
		if !ok || e.Reason != tc.reason || e.Status != tc.status {
			t.Errorf("%d: err = %v", tc.status, err)
			continue
		}
		if s := fmt.Sprintf("%+v", err); strings.Contains(s, "LEAKME") || strings.Contains(s, testKey) {
			t.Errorf("%d: the error leaks: %s", tc.status, s)
		}
		if hits.Load() != tc.hits {
			t.Errorf("%d: %d requests, want %d", tc.status, hits.Load(), tc.hits)
		}
	}
}

func TestModelsRetriesOnceOnA5xx(t *testing.T) {
	t.Parallel()
	c, fake := newFake(t, endpointtest.Config{FailFirst: 1, FailStatus: 502})
	got, err := c.Models(t.Context(), "")
	if err != nil || len(got.IDs) != 2 || len(fake.Requests()) != 2 {
		t.Errorf("got %+v, %v after %d requests", got, err, len(fake.Requests()))
	}
}

func TestModelsRetriesADialFailureOnce(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		err   error
		calls int32
	}{
		{"failed dial", &net.OpError{Op: "dial", Err: errors.New("refused")}, 2},
		{"timeout", &net.OpError{Op: "dial", Err: timeoutErr{}}, 1},
		{"reset", &net.OpError{Op: "read", Err: errors.New("reset")}, 1},
		{"refused by the rule", &net.OpError{Op: "dial", Err: errRefusedByRule}, 1},
	} {
		var calls atomic.Int32
		hc := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			if calls.Add(1) == 1 || tc.calls == 1 {
				return nil, tc.err
			}
			return statusReply(200, `{"data":[{"id":"a"}]}`), nil
		})}
		c := New(hc, "https://api.example.com/v1", Options{RetryWait: time.Millisecond, Permanent: func(err error) bool { return errors.Is(err, errRefusedByRule) }})
		got, err := c.Models(t.Context(), "")
		if calls.Load() != tc.calls {
			t.Errorf("%s: %d calls, want %d (%v)", tc.name, calls.Load(), tc.calls, err)
		}
		if tc.calls == 2 && (err != nil || !slices.Equal(got.IDs, []string{"a"})) {
			t.Errorf("%s: %+v, %v", tc.name, got, err)
		}
	}
}

func TestModelsDeadlineAndCancel(t *testing.T) {
	t.Parallel()
	c, fake := newFake(t, endpointtest.Config{Delay: time.Minute})
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, err := c.Models(ctx, "")
	if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonTimeout {
		t.Errorf("err = %v", err)
	}
	if n := len(fake.Requests()); n != 1 {
		t.Errorf("%d requests, want 1: a timeout is never asked again", n)
	}
	ctx2, cancel2 := context.WithCancel(t.Context())
	cancel2()
	if _, err := c.Models(ctx2, ""); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
}

func TestModelsAcceptsTheListAfterOtherKeys(t *testing.T) {
	t.Parallel()
	body := `{"object":"list","meta":{"a":[1,{"b":null}],"c":"d"},"data":[{"id":"x"}],"after":[[]]}`
	got, ok := parseModels([]byte(body))
	if !ok || !slices.Equal(got.IDs, []string{"x"}) || got.Truncated {
		t.Errorf("%+v, %v", got, ok)
	}
	if _, ok := parseModels([]byte(`{"object":"list",` + strings.Repeat(`"k":1,`, 70) + `"data":[]}`)); ok {
		t.Error("a list behind 70 other keys was accepted")
	}
}

func TestModelsStopsAtTheEntryCap(t *testing.T) {
	t.Parallel()
	entries := func(n int) string {
		return `[` + strings.TrimSuffix(strings.Repeat(`{"id":"m"},`, n), ",") + `]`
	}
	got, ok := parseModels([]byte(entries(maxModelEntries)))
	if !ok || got.Truncated {
		t.Errorf("exactly the cap: %+v, %v", got, ok)
	}
	got, ok = parseModels([]byte(entries(maxModelEntries + 1)))
	if !ok || !got.Truncated || len(got.IDs) != 1 {
		t.Errorf("one over the cap: %+v, %v", got, ok)
	}
	// What follows the cap is never read, so it cannot refuse the list.
	got, ok = parseModels([]byte(`{"data":[` + strings.Repeat(`{"id":"m"},`, maxModelEntries) + `{"id":"n"}, not json`))
	if !ok || !got.Truncated {
		t.Errorf("garbage after the cap: %+v, %v", got, ok)
	}
}

// Entries that are not objects are not models and not counted as skipped; a
// list of nothing else is not a model list at all.
func TestModelsEntriesThatAreNotObjects(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"bare strings":     `["a","b"]`,
		"numbers":          `[1,2,3]`,
		"nulls":            `{"data":[null]}`,
		"arrays":           `[[],[{"id":"a"}]]`,
		"numbers past cap": `[` + strings.Repeat(`1,`, maxModelEntries+5) + `1]`,
		"strings in data":  `{"data":["a"],"object":"list"}`,
	} {
		if got, ok := parseModels([]byte(body)); ok || len(got.IDs) != 0 || got.Skipped != 0 {
			t.Errorf("%s: %+v, %v", name, got, ok)
		}
	}
	for name, tc := range map[string]struct {
		body    string
		ids     []string
		skipped int
	}{
		"empty list":            {`[]`, nil, 0},
		"empty data":            {`{"data":[]}`, nil, 0},
		"objects without ids":   {`[{},{"name":"x"},{"id":5},{"id":null},{"id":""}]`, nil, 5},
		"bad names only":        {`[{"id":"a b"},{"id":"é"}]`, nil, 2},
		"one object among junk": {`[1,"x",null,[],{"id":"ok"}]`, []string{"ok"}, 0},
		"junk beside bad ids":   {`[7,{"id":"a b"}]`, nil, 1},
	} {
		got, ok := parseModels([]byte(tc.body))
		if !ok || !slices.Equal(got.IDs, tc.ids) || got.Skipped != tc.skipped {
			t.Errorf("%s: %+v, %v", name, got, ok)
		}
	}
	c, _ := newFake(t, endpointtest.Config{RawList: `["a","b"]`})
	_, err := c.Models(t.Context(), "")
	if e, ok := errors.AsType[*Error](err); !ok || e.Reason != ReasonUpstream {
		t.Errorf("bare strings: err = %v", err)
	}
}

func allocated(f func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// What a hostile reply costs to read does not follow its size: the walk stops
// at the entry cap. These tests run alone, since the count is of the whole
// process. A reply decoded whole took 800 MiB; the budget leaves room for the
// per-entry work of the cap, which the race detector makes several times
// dearer by dropping pooled buffers.
func TestHostileModelListsCostLittle(t *testing.T) {
	const budget = 32 << 20
	body := 4 << 20
	for name, b := range map[string][]byte{
		"numbers":     []byte("[" + strings.Repeat("1,", body/2) + "1]"),
		"empty":       []byte(`{"data":[` + strings.Repeat("{},", body/3) + "{}]}"),
		"one id":      []byte(`{"data":[` + strings.Repeat(`{"id":"a"},`, body/11) + `{"id":"b"}]}`),
		"nulls":       []byte(`{"data":[` + strings.Repeat("null,", body/5) + "null]}"),
		"nested":      []byte(`{"data":[` + strings.Repeat(`{"id":[[[]]]},`, body/14) + "{}]}"),
		"top keys":    []byte(`{` + strings.Repeat(`"a":1,`, body/6) + `"data":[]}`),
		"deep":        []byte(`{"data":[{"x":` + strings.Repeat("[", 9000) + strings.Repeat("]", 9000) + `}]}`),
		"too deep":    []byte(`{"data":` + strings.Repeat("[", body/2) + strings.Repeat("]", body/2) + `}`),
		"long string": []byte(`[{"id":"` + strings.Repeat("a", body-20) + `"}]`),
	} {
		var list ModelList
		got := allocated(func() { list, _ = parseModels(b) })
		if got > budget {
			t.Errorf("%s: a %d byte list took %d bytes to read (%d ids)", name, len(b), got, len(list.IDs))
		}
	}
}

func TestHostileChatReplyCostsLittle(t *testing.T) {
	const budget = 2 << 20
	body := maxChatReply
	for name, b := range map[string][]byte{
		"empty choices":               []byte(`{"choices":[` + strings.Repeat("{},", body/3) + `{}]}`),
		"null choices":                []byte(`{"choices":[` + strings.Repeat("null,", body/5) + `null]}`),
		"usage arrays":                []byte(`{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":[` + strings.Repeat(`{"aa":1},`, body/18) + `{}],"completion_tokens":[` + strings.Repeat(`{"aa":1},`, body/18) + `{}]}}`),
		"usage strings":               []byte(`{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":"` + strings.Repeat("9", body/2) + `"}}`),
		"content parts":               []byte(`{"choices":[{"message":{"content":[` + strings.Repeat("{},", body/3) + `{}]},"finish_reason":"stop"}]}`),
		"reasoning parts":             []byte(`{"choices":[{"message":{"content":"","reasoning_content":[` + strings.Repeat(`{"type":"text"},`, body/17) + `{}]},"finish_reason":"stop"}]}`),
		"an unknown key holds a list": []byte(`{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}],"x":[` + strings.Repeat("1,", body/2-100) + `1]}`),
	} {
		var reply ChatReply
		var err error
		got := allocated(func() { reply, err = parseChat(wireResponse{status: 200, body: b}) })
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if got > budget {
			t.Errorf("%s: a %d byte reply took %d bytes to read (%q)", name, len(b), got, reply.Text)
		}
	}
}

func FuzzModels(f *testing.F) {
	for _, s := range []string{
		`{"data":[{"id":"a"},{"id":"B"}]}`,
		`[{"id":"llama3.1:8b-instruct-q4_K_M"},{"id":"Qwen2.5-7B-Instruct-Q4_K_M.gguf"},{"id":"/models/example-7b.Q4_K_M.gguf"}]`,
		`{"data":[{"id":5},null,"x",{"id":"a b"}]}`,
		`{"data":null}`, `[`, ``, `7`, `{"data":[{"id":"a"},{"id":"a"}]}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		list, ok := parseModels(body)
		if !ok {
			if len(list.IDs) != 0 || list.Skipped != 0 {
				t.Fatalf("a refused list holds %+v", list)
			}
			return
		}
		if len(list.IDs) > maxModels {
			t.Fatalf("%d ids", len(list.IDs))
		}
		seen := map[string]bool{}
		for i, id := range list.IDs {
			if CheckModel(id) != nil || seen[id] {
				t.Fatalf("id %q is bad or repeated", id)
			}
			seen[id] = true
			if i > 0 && compareFold(list.IDs[i-1], id) >= 0 {
				t.Fatalf("%q before %q", list.IDs[i-1], id)
			}
		}
	})
}
