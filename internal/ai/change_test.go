package ai

import (
	"testing"

	"ostiole/internal/ai/endpoint"
)

// The key is bound to the endpoint it was saved with: any difference in the
// normal form drops it, and only a key typed in the same save is kept.
func TestChange(t *testing.T) {
	t.Parallel()
	cur := ready()
	same := ChangeRequest{Enabled: true, Endpoint: cur.Endpoint, Model: cur.Model}
	with := func(f func(*ChangeRequest)) ChangeRequest {
		r := same
		f(&r)
		return r
	}
	for name, tc := range map[string]struct {
		req         ChangeRequest
		key         string
		mode        endpoint.Mode
		enabled     bool
		keyCleared  bool
		model, base string
	}{
		"nothing changed":    {req: same, key: testKey, mode: endpoint.ModeSchema, enabled: true},
		"a typed key":        {req: with(func(r *ChangeRequest) { r.Key = "typed-key-1" }), key: "typed-key-1", enabled: true},
		"the same key typed": {req: with(func(r *ChangeRequest) { r.Key = testKey }), key: testKey, mode: endpoint.ModeSchema, enabled: true},
		"another model":      {req: with(func(r *ChangeRequest) { r.Model = "example-org/model-2" }), key: testKey, enabled: true},
		"switched off":       {req: with(func(r *ChangeRequest) { r.Enabled = false }), key: testKey, mode: endpoint.ModeSchema},
		"clear the key":      {req: with(func(r *ChangeRequest) { r.ClearKey = true }), key: ""},
		"another scheme":     {req: with(func(r *ChangeRequest) { r.Endpoint = "http://api.example.com/v1" }), keyCleared: true},
		"another host":       {req: with(func(r *ChangeRequest) { r.Endpoint = "https://api.example.org/v1" }), keyCleared: true},
		"another port":       {req: with(func(r *ChangeRequest) { r.Endpoint = "https://api.example.com:8443/v1" }), keyCleared: true},
		"another path":       {req: with(func(r *ChangeRequest) { r.Endpoint = "https://api.example.com/v2" }), keyCleared: true},
		"a tenant path":      {req: with(func(r *ChangeRequest) { r.Endpoint = "https://api.example.com/t1/v1" }), keyCleared: true},
		"endpoint, new key":  {req: with(func(r *ChangeRequest) { r.Endpoint = "https://llm.example.org/v1"; r.Key = "typed-key-2" }), key: "typed-key-2"},
		"endpoint and clear": {req: with(func(r *ChangeRequest) { r.Endpoint = "https://llm.example.org/v1"; r.ClearKey = true }), key: ""},
		"endpoint, off":      {req: with(func(r *ChangeRequest) { r.Endpoint = "https://llm.example.org/v1"; r.Enabled = false }), keyCleared: true},
	} {
		next, cleared := Change(cur, tc.req)
		if next.Key != tc.key || next.Mode != tc.mode || next.Enabled != tc.enabled || cleared != tc.keyCleared {
			t.Errorf("%s: key %q, mode %q, enabled %t, cleared %t; want %q, %q, %t, %t", name, next.Key, next.Mode, next.Enabled, cleared, tc.key, tc.mode, tc.enabled, tc.keyCleared)
		}
		if next.Endpoint != tc.req.Endpoint || next.Model != tc.req.Model {
			t.Errorf("%s: endpoint %q, model %q", name, next.Endpoint, next.Model)
		}
	}
}

// A save that changes the endpoint leaves the assistant off, whatever it asks,
// and an empty endpoint is not set up whatever else is sent.
func TestChangeOfEndpointLeavesTheAssistantOff(t *testing.T) {
	t.Parallel()
	cur := ready()
	next, _ := Change(cur, ChangeRequest{Enabled: true, Endpoint: "https://llm.example.org/v1", Model: cur.Model, Key: testKey})
	if next.Enabled || next.Key != testKey || next.Model != cur.Model || next.Mode != "" {
		t.Errorf("next = %+v", next)
	}
	next, cleared := Change(cur, ChangeRequest{Enabled: false, Endpoint: "", Model: cur.Model, Key: "typed", ClearKey: true})
	if next != (Settings{}) || cleared {
		t.Errorf("an empty endpoint kept %+v (cleared %t)", next, cleared)
	}
	if first, _ := Change(Settings{}, ChangeRequest{Enabled: true, Endpoint: testEndpoint, Model: testModel}); first.Enabled {
		t.Error("a first save turned it on")
	}
}

// With no stored key there is nothing to drop, so nothing is said to be.
func TestChangeWithoutAKeyClearsNothing(t *testing.T) {
	t.Parallel()
	cur := Settings{Endpoint: testEndpoint, Model: testModel}
	next, cleared := Change(cur, ChangeRequest{Endpoint: "https://llm.example.org/v1", Model: testModel})
	if cleared || next.Key != "" {
		t.Errorf("key %q, cleared %t", next.Key, cleared)
	}
}

// A first save: nothing stored, the typed key goes with the endpoint.
func TestChangeFirstSave(t *testing.T) {
	t.Parallel()
	next, cleared := Change(Settings{}, ChangeRequest{Endpoint: testEndpoint, Key: testKey})
	if cleared || next.Key != testKey || next.Endpoint != testEndpoint || next.Mode != "" {
		t.Errorf("next = %+v, cleared %t", next, cleared)
	}
}

// The report switch is the assistant's own kind of consent: the recipient is
// the endpoint, so a new endpoint, a removed key or no endpoint takes it
// away, and a model or a key typed in place keeps it.
func TestChangeCarriesTheReportSwitch(t *testing.T) {
	t.Parallel()
	on, off := true, false
	cur := ready()
	cur.Report = true
	same := ChangeRequest{Enabled: true, Endpoint: cur.Endpoint, Model: cur.Model}
	with := func(f func(*ChangeRequest)) ChangeRequest {
		r := same
		f(&r)
		return r
	}
	for name, tc := range map[string]struct {
		cur  Settings
		req  ChangeRequest
		want bool
	}{
		"nil keeps it":                     {cur, same, true},
		"nil keeps it off":                 {ready(), same, false},
		"set on":                           {ready(), with(func(r *ChangeRequest) { r.Report = &on }), true},
		"set off":                          {cur, with(func(r *ChangeRequest) { r.Report = &off }), false},
		"the assistant off keeps it":       {cur, with(func(r *ChangeRequest) { r.Enabled = false }), true},
		"another model keeps it":           {cur, with(func(r *ChangeRequest) { r.Model = "example-org/model-2" }), true},
		"a key typed in place keeps it":    {cur, with(func(r *ChangeRequest) { r.Key = "typed-key-1" }), true},
		"the same key typed keeps it":      {cur, with(func(r *ChangeRequest) { r.Key = testKey }), true},
		"another host clears it":           {cur, with(func(r *ChangeRequest) { r.Endpoint = "https://api.example.org/v1" }), false},
		"another path clears it":           {cur, with(func(r *ChangeRequest) { r.Endpoint = "https://api.example.com/v2" }), false},
		"another port clears it":           {cur, with(func(r *ChangeRequest) { r.Endpoint = "https://api.example.com:8443/v1" }), false},
		"a new endpoint with a new key":    {cur, with(func(r *ChangeRequest) { r.Endpoint = "https://llm.example.org/v1"; r.Key = "typed-key-2" }), false},
		"a new endpoint asked to set it":   {cur, with(func(r *ChangeRequest) { r.Endpoint = "https://llm.example.org/v1"; r.Report = &on }), false},
		"a first endpoint asked to set it": {Settings{}, ChangeRequest{Endpoint: testEndpoint, Report: &on}, false},
		"remove the key clears it":         {cur, with(func(r *ChangeRequest) { r.ClearKey = true }), false},
		"remove the key asked to set it":   {cur, with(func(r *ChangeRequest) { r.ClearKey = true; r.Report = &on }), false},
		"an empty endpoint clears it":      {cur, ChangeRequest{Report: &on}, false},
	} {
		next, _ := Change(tc.cur, tc.req)
		if next.Report != tc.want {
			t.Errorf("%s: report %t, want %t (next %v)", name, next.Report, tc.want, next)
		}
		if next.Endpoint == "" && next != (Settings{}) {
			t.Errorf("%s: an empty endpoint kept %v", name, next)
		}
	}
	// Removing the key turns both switches off together.
	if next, _ := Change(cur, with(func(r *ChangeRequest) { r.ClearKey = true })); next.Enabled || next.Report {
		t.Errorf("removing the key left %v", next)
	}
}

// The log lines switch follows the same recipient consent rule as Report, and
// each switch can be set alone without flipping the other.
func TestChangeCarriesTheSendLogsSwitch(t *testing.T) {
	t.Parallel()
	on, off := true, false
	cur := ready()
	cur.SendLogs = true
	same := ChangeRequest{Enabled: true, Endpoint: cur.Endpoint, Model: cur.Model}
	with := func(f func(*ChangeRequest)) ChangeRequest {
		r := same
		f(&r)
		return r
	}
	for name, tc := range map[string]struct {
		cur  Settings
		req  ChangeRequest
		want bool
	}{
		"nil keeps it":                     {cur, same, true},
		"nil keeps it off":                 {ready(), same, false},
		"set on":                           {ready(), with(func(r *ChangeRequest) { r.SendLogs = &on }), true},
		"set off":                          {cur, with(func(r *ChangeRequest) { r.SendLogs = &off }), false},
		"the assistant off keeps it":       {cur, with(func(r *ChangeRequest) { r.Enabled = false }), true},
		"another model keeps it":           {cur, with(func(r *ChangeRequest) { r.Model = "example-org/model-2" }), true},
		"a key typed in place keeps it":    {cur, with(func(r *ChangeRequest) { r.Key = "typed-key-1" }), true},
		"the same key typed keeps it":      {cur, with(func(r *ChangeRequest) { r.Key = testKey }), true},
		"another host clears it":           {cur, with(func(r *ChangeRequest) { r.Endpoint = "https://api.example.org/v1" }), false},
		"another path clears it":           {cur, with(func(r *ChangeRequest) { r.Endpoint = "https://api.example.com/v2" }), false},
		"another port clears it":           {cur, with(func(r *ChangeRequest) { r.Endpoint = "https://api.example.com:8443/v1" }), false},
		"a new endpoint with a new key":    {cur, with(func(r *ChangeRequest) { r.Endpoint = "https://llm.example.org/v1"; r.Key = "typed-key-2" }), false},
		"a new endpoint asked to set it":   {cur, with(func(r *ChangeRequest) { r.Endpoint = "https://llm.example.org/v1"; r.SendLogs = &on }), false},
		"a first endpoint asked to set it": {Settings{}, ChangeRequest{Endpoint: testEndpoint, SendLogs: &on}, false},
		"remove the key clears it":         {cur, with(func(r *ChangeRequest) { r.ClearKey = true }), false},
		"remove the key asked to set it":   {cur, with(func(r *ChangeRequest) { r.ClearKey = true; r.SendLogs = &on }), false},
		"an empty endpoint clears it":      {cur, ChangeRequest{SendLogs: &on}, false},
	} {
		next, _ := Change(tc.cur, tc.req)
		if next.SendLogs != tc.want || next.Report {
			t.Errorf("%s: sendLogs %t report %t, want %t false (next %v)", name, next.SendLogs, next.Report, tc.want, next)
		}
		if next.Endpoint == "" && next != (Settings{}) {
			t.Errorf("%s: an empty endpoint kept %v", name, next)
		}
	}
	// Each switch alone leaves the other untouched, and ClearKey / endpoint change clear all three.
	onlyReport, _ := Change(ready(), with(func(r *ChangeRequest) { r.Report = &on }))
	if !onlyReport.Report || onlyReport.SendLogs {
		t.Errorf("report alone = %v", onlyReport)
	}
	both, _ := Change(onlyReport, with(func(r *ChangeRequest) { r.SendLogs = &on }))
	if !both.Report || !both.SendLogs {
		t.Errorf("adding sendLogs = %v", both)
	}
	if next, _ := Change(both, with(func(r *ChangeRequest) { r.ClearKey = true })); next.Enabled || next.Report || next.SendLogs {
		t.Errorf("removing the key left %v", next)
	}
	if next, _ := Change(both, with(func(r *ChangeRequest) { r.Endpoint = "https://llm.example.org/v1" })); next.Enabled || next.Report || next.SendLogs {
		t.Errorf("changing the endpoint left %v", next)
	}
}

func TestChangeCarriesTheLogAnalysisSwitch(t *testing.T) {
	t.Parallel()
	on, off := true, false
	cur := ready()
	cur.LogAnalysis = true
	same := ChangeRequest{Enabled: true, Endpoint: cur.Endpoint, Model: cur.Model}
	with := func(f func(*ChangeRequest)) ChangeRequest {
		r := same
		f(&r)
		return r
	}
	for name, tc := range map[string]struct {
		cur  Settings
		req  ChangeRequest
		want bool
	}{
		"nil keeps it":                  {cur, same, true},
		"set on":                        {ready(), with(func(r *ChangeRequest) { r.LogAnalysis = &on }), true},
		"set off":                       {cur, with(func(r *ChangeRequest) { r.LogAnalysis = &off }), false},
		"the assistant off keeps it":    {cur, with(func(r *ChangeRequest) { r.Enabled = false }), true},
		"a key typed in place keeps it": {cur, with(func(r *ChangeRequest) { r.Key = "typed-key-1" }), true},
		"another endpoint clears it":    {cur, with(func(r *ChangeRequest) { r.Endpoint = "https://llm.example.org/v1"; r.LogAnalysis = &on }), false},
		"remove the key clears it":      {cur, with(func(r *ChangeRequest) { r.ClearKey = true; r.LogAnalysis = &on }), false},
		"an empty endpoint clears it":   {cur, ChangeRequest{LogAnalysis: &on}, false},
	} {
		next, _ := Change(tc.cur, tc.req)
		if next.LogAnalysis != tc.want || next.Report || next.SendLogs {
			t.Errorf("%s: logAnalysis %t report %t logs %t, want %t false false", name, next.LogAnalysis, next.Report, next.SendLogs, tc.want)
		}
	}
}

// The effort is kept unless set, dropped with a new endpoint, and the probed
// mode goes only when the effective effort moves.
func TestChangeCarriesTheEffort(t *testing.T) {
	t.Parallel()
	eff := func(e endpoint.Effort) *endpoint.Effort { return &e }
	high := ready()
	high.Effort = endpoint.EffortHigh
	same := ChangeRequest{Enabled: true, Endpoint: testEndpoint, Model: testModel}
	with := func(f func(*ChangeRequest)) ChangeRequest {
		r := same
		f(&r)
		return r
	}
	for name, tc := range map[string]struct {
		cur    Settings
		req    ChangeRequest
		effort endpoint.Effort
		mode   endpoint.Mode
	}{
		"nil keeps it":                      {high, same, endpoint.EffortHigh, endpoint.ModeSchema},
		"nil keeps a legacy file":           {ready(), same, "", endpoint.ModeSchema},
		"low over a legacy file keeps mode": {ready(), with(func(r *ChangeRequest) { r.Effort = eff(endpoint.EffortLow) }), endpoint.EffortLow, endpoint.ModeSchema},
		"the same effort keeps the mode":    {high, with(func(r *ChangeRequest) { r.Effort = eff(endpoint.EffortHigh) }), endpoint.EffortHigh, endpoint.ModeSchema},
		"another effort drops the mode":     {high, with(func(r *ChangeRequest) { r.Effort = eff(endpoint.EffortDefault) }), endpoint.EffortDefault, ""},
		"medium over a legacy file":         {ready(), with(func(r *ChangeRequest) { r.Effort = eff(endpoint.EffortMedium) }), endpoint.EffortMedium, ""},
		"remove the key keeps it":           {high, with(func(r *ChangeRequest) { r.ClearKey = true }), endpoint.EffortHigh, ""},
		"another model keeps it":            {high, with(func(r *ChangeRequest) { r.Model = "example-org/model-2" }), endpoint.EffortHigh, ""},
		"a new endpoint resets it":          {high, with(func(r *ChangeRequest) { r.Endpoint = "https://llm.example.org/v1"; r.Key = "typed-key-2" }), "", ""},
		"a new endpoint takes a set one": {high, with(func(r *ChangeRequest) {
			r.Endpoint = "https://llm.example.org/v1"
			r.Effort = eff(endpoint.EffortMedium)
		}), endpoint.EffortMedium, ""},
		"a first save takes a set one": {Settings{}, ChangeRequest{Endpoint: testEndpoint, Effort: eff(endpoint.EffortDefault)}, endpoint.EffortDefault, ""},
		"an empty endpoint drops it":   {high, ChangeRequest{Effort: eff(endpoint.EffortHigh)}, "", ""},
	} {
		next, _ := Change(tc.cur, tc.req)
		if next.Effort != tc.effort || next.Mode != tc.mode {
			t.Errorf("%s: effort %q mode %q, want %q %q", name, next.Effort, next.Mode, tc.effort, tc.mode)
		}
	}
}
