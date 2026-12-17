package main

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

// CRS chains read their parent's last match, so a collection read in a new
// order on each request can refuse one request and pass the same one next.
// Coraza files a form name again under its PHP name (x.1 as x_1); those
// aliases, and repeated header lines joined into one value, are kept in
// insertion order by scripts/coraza/1834-collection-order.patch, whose tests
// the in-tree copy does not carry.
func TestCorazaReadsCollectionsInOneOrder(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
SecRuleEngine On
SecRequestBodyAccess On
SecRule ARGS_NAMES "@rx ." "id:1,phase:2,pass,log"
SecRule ARGS:/^x_/ "@rx ." "id:2,phase:2,pass,log"
SecRule REQUEST_HEADERS:/^x-/ "@rx ." "id:3,phase:1,pass,log"
`))
	if err != nil {
		t.Fatal(err)
	}
	var form []string
	for i := range 12 {
		form = append(form, "x."+strconv.Itoa(i)+"=v")
	}
	body := strings.Join(form, "&")
	var first map[int][]string
	for range 60 {
		tx := waf.NewTransaction()
		tx.ProcessURI("/", "POST", "HTTP/1.1")
		tx.AddRequestHeader("Content-Type", "application/x-www-form-urlencoded")
		for i := range 6 {
			name := "X-H" + strconv.Itoa(i)
			tx.AddRequestHeader(name, "a")
			tx.AddRequestHeader(name, "b")
		}
		tx.ProcessRequestHeaders()
		if _, _, err := tx.WriteRequestBody([]byte(body)); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ProcessRequestBody(); err != nil {
			t.Fatal(err)
		}
		got := map[int][]string{}
		for _, mr := range tx.MatchedRules() {
			for _, md := range mr.MatchedDatas() {
				got[mr.Rule().ID()] = append(got[mr.Rule().ID()], md.Key()+"="+md.Value())
			}
		}
		_ = tx.Close()
		if first == nil {
			first = got
			for _, id := range []int{1, 2, 3} {
				if len(got[id]) == 0 {
					t.Fatalf("rule %d matched nothing: %v", id, got)
				}
			}
			continue
		}
		for _, id := range []int{1, 2, 3} {
			if !slices.Equal(got[id], first[id]) {
				t.Fatalf("rule %d read\n%v\nafter\n%v", id, got[id], first[id])
			}
		}
	}
}
