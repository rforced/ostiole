package main

import (
	"testing"

	"github.com/corazawaf/coraza/v3"
)

// A response body is inspected when any of its Content-Type values is in
// SecResponseBodyMimeType, and RESPONSE_CONTENT_TYPE is the last value that
// parses as a media type, the one browsers render, as
// scripts/coraza/1765-response-mime-case-insensitive.patch makes it. A value
// sent before or after that one must not hide the body from phase 4. The
// type ends at the first space, tab, '(' or ';', as Chromium reads it.
// Pooled transactions must not carry either over to the next response.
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
		{"unparseable then unlisted", ct("html", "text/plain"), false, "text/plain"},
		{"unlisted then unparseable", ct("text/plain", "text / html"), false, "text/plain"},
		{"trailing junk", ct("text/html junk"), true, "text/html"},
		{"comment", ct("text/html(c)"), true, "text/html"},
		{"tab then junk", ct("text/html\tx"), true, "text/html"},
		{"wildcard after listed", ct("text/html", "*/*"), true, "text/html"},
		{"two in one header", ct(`text/plain;charset="a,b", text/html`), true, "text/html"},
		{"uppercase", []header{{"CONTENT-TYPE", "TEXT/HTML ; charset=utf-8"}}, true, "TEXT/HTML"},
		{"unlisted alone", ct("application/json"), false, "application/json"},
		{"none", nil, false, ""},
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
}
