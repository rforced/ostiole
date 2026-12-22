package main

import (
	"testing"

	"github.com/corazawaf/coraza/v3"
)

// Browsers disagree on repeated and comma-joined Content-Type values, on quotes
// and on backslashes, so a second line that differs from the first, or a comma
// or a backslash anywhere, always has the body inspected, as
// scripts/coraza/1765-response-mime-case-insensitive.patch makes it. One plain
// type is inspected when it is in SecResponseBodyMimeType or when browsers
// sniff it. RESPONSE_CONTENT_TYPE is the last value that parses as a media
// type, each line read on its own. Pooled transactions must not carry either
// over to the next response.
func TestCorazaReadsEveryResponseContentType(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
SecRuleEngine On
SecResponseBodyAccess On
SecResponseBodyMimeType text/html
SecAction "id:1,phase:3,pass,log,msg:'ct=%{RESPONSE_CONTENT_TYPE}'"
SecRule RESPONSE_BODY "@contains planted" "id:2,phase:4,deny,status:403,log"
`))
	if err != nil {
		t.Fatal(err)
	}
	type header struct{ name, value string }
	ct := func(values ...string) []header {
		hs := make([]header, len(values))
		for i, v := range values {
			hs[i] = header{"Content-Type", v}
		}
		return hs
	}
	cases := []struct {
		name      string
		headers   []header
		inspected bool
		ct        string
	}{
		{"one listed type", ct("text/html"), true, "text/html"},
		{"unlisted then listed", ct("text/plain", "text/html"), true, "text/html"},
		{"listed then unlisted", ct("text/html", "text/plain"), true, "text/plain"},
		{"binary then listed", ct("application/octet-stream", "text/html"), true, "text/html"},
		{"empty then listed", ct("", "text/html"), true, "text/html"},
		{"listed then empty", ct("text/html; charset=utf-8", " "), true, "text/html"},
		{"parameters only then listed", ct("; charset=utf-8", "text/html"), true, "text/html"},
		{"unparseable then unlisted", ct("html", "text/plain"), true, "text/plain"},
		{"unlisted then unparseable", ct("text/plain", "text / html"), true, "text/plain"},
		{"trailing junk", ct("text/html junk"), true, "text/html"},
		{"comment", ct("text/html(c)"), true, "text/html"},
		{"tab then junk", ct("text/html\tx"), true, "text/html"},
		{"wildcard after listed", ct("text/html", "*/*"), true, "text/html"},
		{"wildcard after unlisted", ct("text/plain", "*/*"), true, "text/plain"},
		{"two in one header", ct(`text/plain;charset="a,b", text/html`), true, "text/html"},
		{"uppercase", []header{{"CONTENT-TYPE", "TEXT/HTML ; charset=utf-8"}}, true, "TEXT/HTML"},
		{"unlisted alone", ct("application/json"), false, "application/json"},
		{"octet-stream alone", ct("application/octet-stream"), false, "application/octet-stream"},
		{"none", nil, true, ""},
		{"empty alone", ct(""), true, ""},
		{"unparseable alone", ct("html"), true, ""},
		{"parameters only alone", ct("; charset=utf-8"), true, ""},
		{"wildcard alone", ct("*/*"), true, ""},
		{"unknown/unknown", ct("unknown/unknown"), true, "unknown/unknown"},
		{"unknown/unknown uppercase", ct("UNKNOWN/UNKNOWN; charset=utf-8"), true, "UNKNOWN/UNKNOWN"},
		{"application/unknown", ct("application/unknown"), true, "application/unknown"},
		{"unlisted then unknown", ct("application/octet-stream", "unknown/unknown"), true, "unknown/unknown"},
		{"unknown then unlisted", ct("unknown/unknown", "application/octet-stream"), true, "application/octet-stream"},
		{"quote split to listed", ct(`application/octet-stream; a="`, `", text/html`), true, "application/octet-stream"},
		{"quote split to unknown", ct(`application/octet-stream; a="`, `", unknown/unknown`), true, "application/octet-stream"},
		{"quote split trailing backslash", ct(`application/octet-stream; a="x\`, `", text/html`), true, "application/octet-stream"},
		{"open quote then listed", ct(`application/octet-stream; a="`, "text/html"), true, "text/html"},
		{"open quote then unknown", ct(`application/octet-stream; a="`, "unknown/unknown"), true, "unknown/unknown"},
		{"open quote then unlisted", ct(`application/octet-stream; a="`, "image/png"), true, "image/png"},
		{"quote split to unlisted", ct(`application/octet-stream; a="`, `", image/png`), true, "application/octet-stream"},
		{"x-unknown-content-type", ct("application/x-unknown-content-type"), true, "application/x-unknown-content-type"},
		{"unlisted then x-unknown-content-type", ct("application/octet-stream", "Application/X-Unknown-Content-Type"), true, "Application/X-Unknown-Content-Type"},
		{"application/unknown then unlisted", ct("application/unknown", "application/octet-stream"), true, "application/octet-stream"},
		{"unparseable then octet-stream", ct("html", "application/octet-stream"), true, "application/octet-stream"},
		{"empty then unlisted", ct("", "application/octet-stream"), true, "application/octet-stream"},
		{"wildcard then unlisted", ct("*/*", "application/octet-stream"), true, "application/octet-stream"},
		{"unknown and unlisted in one header", ct("unknown/unknown, application/octet-stream"), true, "application/octet-stream"},
		{"unparseable and unlisted in one header", ct("html, application/octet-stream"), true, "application/octet-stream"},
		{"escaped quote then listed", ct(`application/octet-stream; a="`, `x\", text/html`), true, "application/octet-stream"},
		{"escaped quote then unknown", ct(`application/octet-stream; a="`, `x\", unknown/unknown`), true, "application/octet-stream"},
		{"escaped quote in one header", ct(`application/octet-stream; a="\", text/html`), true, "application/octet-stream"},
		{"backslash alone", ct(`application/octet-stream; a="\b"`), true, "application/octet-stream"},
		{"quoted comma", ct(`application/octet-stream; a="b,c"`), true, "application/octet-stream"},
		{"two unlisted", ct("application/json", "image/png"), true, "image/png"},
		{"unlisted, other parameters", ct("application/json", "application/json; charset=utf-8"), true, "application/json"},
		{"unlisted repeated", ct("text/event-stream", "text/event-stream"), false, "text/event-stream"},
		{"unlisted repeated with edge spaces", ct("text/event-stream", " text/event-stream\t"), false, "text/event-stream"},
		{"unlisted repeated, header name in another case", []header{{"Content-Type", "text/event-stream"}, {"content-type", "text/event-stream"}}, false, "text/event-stream"},
		{"differs after a repeat", ct("image/png", "image/png", "application/json"), true, "application/json"},
		{"quoted parameter", ct(`multipart/x-mixed-replace; boundary="b"`), false, "multipart/x-mixed-replace"},
	}
	for i := range 20 {
		for _, c := range cases {
			tx := waf.NewTransaction()
			tx.ProcessURI("/", "GET", "HTTP/1.1")
			tx.ProcessRequestHeaders()
			if _, err := tx.ProcessRequestBody(); err != nil {
				t.Fatal(err)
			}
			for _, h := range c.headers {
				tx.AddResponseHeader(h.name, h.value)
			}
			tx.ProcessResponseHeaders(200, "HTTP/1.1")
			got := "(no rule 1)"
			for _, mr := range tx.MatchedRules() {
				if mr.Rule().ID() == 1 {
					got = mr.Message()
				}
			}
			processable := tx.IsResponseBodyProcessable()
			if _, _, err := tx.WriteResponseBody([]byte("<p>planted</p>")); err != nil {
				t.Fatal(err)
			}
			it, err := tx.ProcessResponseBody()
			if err != nil {
				t.Fatal(err)
			}
			_ = tx.Close()
			if processable != c.inspected || (it != nil) != c.inspected {
				t.Errorf("round %d, %s %q: processable %v, denied %v, want %v", i, c.name, c.headers, processable, it != nil, c.inspected)
			}
			if got != "ct="+c.ct {
				t.Errorf("round %d, %s %q: RESPONSE_CONTENT_TYPE logged as %q, want %q", i, c.name, c.headers, got, "ct="+c.ct)
			}
		}
		if t.Failed() {
			return
		}
	}

	clearedWAF, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
SecRuleEngine On
SecResponseBodyAccess On
SecResponseBodyMimeTypesClear
`))
	if err != nil {
		t.Fatal(err)
	}
	for _, headers := range [][]header{nil, ct("text/html"), ct("unknown/unknown"), ct("text/html", "image/png"), ct("text/plain, text/html")} {
		tx := clearedWAF.NewTransaction()
		for _, h := range headers {
			tx.AddResponseHeader(h.name, h.value)
		}
		if tx.IsResponseBodyProcessable() {
			t.Errorf("cleared list, %q: processable, want not", headers)
		}
		_ = tx.Close()
	}

	offWAF, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
SecRuleEngine On
SecResponseBodyAccess Off
SecRule RESPONSE_BODY "@contains planted" "id:2,phase:4,deny,status:403,log"
`))
	if err != nil {
		t.Fatal(err)
	}
	tx := offWAF.NewTransaction()
	tx.ProcessURI("/", "GET", "HTTP/1.1")
	tx.ProcessRequestHeaders()
	if _, err := tx.ProcessRequestBody(); err != nil {
		t.Fatal(err)
	}
	tx.ProcessResponseHeaders(200, "HTTP/1.1")
	if _, _, err := tx.WriteResponseBody([]byte("<p>planted</p>")); err != nil {
		t.Fatal(err)
	}
	it, err := tx.ProcessResponseBody()
	if err != nil {
		t.Fatal(err)
	}
	_ = tx.Close()
	if it != nil {
		t.Errorf("SecResponseBodyAccess Off with no Content-Type: denied, want pass")
	}
}
