package main

import (
	"net/http"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

// XML-RPC's <param> and RSS's <link> are HTML's empty elements, which
// upstream's reader closes as they open, so their end tags did not parse.
// The in-tree copy leaves that out (scripts/coraza/xml-no-html-autoclose.patch),
// and a value in a <param> is in XML:/*, where a rule finds it.
func TestTheWAFReadsHTMLsEmptyElementsInXML(t *testing.T) {
	t.Parallel()
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(strings.Join([]string{
		"SecRuleEngine On",
		"SecRequestBodyAccess On",
		`SecRule REQUEST_HEADERS:Content-Type "@rx xml" "id:1001,phase:1,pass,nolog,ctl:requestBodyProcessor=XML"`,
		`SecRule REQBODY_ERROR "!@eq 0" "id:1002,phase:2,deny,status:400"`,
		`SecRule XML:/* "@streq evil" "id:1003,phase:2,deny,status:403"`,
	}, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		value string
		rule  int
	}{{"evil", 1003}, {"fine", 0}} {
		tx := waf.NewTransaction()
		tx.ProcessURI("/xmlrpc.php", http.MethodPost, "HTTP/1.1")
		tx.AddRequestHeader("Content-Type", "text/xml")
		if it := tx.ProcessRequestHeaders(); it != nil {
			t.Fatalf("headers: %+v", it)
		}
		body := `<methodCall><methodName>demo.echo</methodName><params><param><value><string>` + c.value +
			`</string></value></param></params></methodCall>`
		if it, _, err := tx.WriteRequestBody([]byte(body)); it != nil || err != nil {
			t.Fatalf("%s: body: %+v, %v", c.value, it, err)
		}
		it, err := tx.ProcessRequestBody()
		if err != nil {
			t.Fatal(err)
		}
		rule := 0
		if it != nil {
			rule = it.RuleID
		}
		if rule != c.rule {
			t.Errorf("%s: stopped by %d, want %d", c.value, rule, c.rule)
		}
		if err := tx.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
