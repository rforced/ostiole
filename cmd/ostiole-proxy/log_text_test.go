package main

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/macro"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// What Coraza keeps of a rule's msg and logdata, in bytes.
const logTextKept = 280

func logTextTx(t *testing.T, rules string, args map[string]string) types.Transaction {
	t.Helper()
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecRuleEngine On\n" + rules))
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	t.Cleanup(func() { _ = tx.Close() })
	for name, value := range args {
		tx.AddGetRequestArgument(name, value)
	}
	return tx
}

// Coraza stops expanding msg and logdata where it would cut them
// (scripts/coraza/log-text-bounded.patch). What it keeps is the start of the
// whole expansion, byte for byte, and no part of a long value.
func TestCorazaKeepsTheStartOfTheLogText(t *testing.T) {
	args := map[string]string{"long": strings.Repeat("l", 5000), "accents": strings.Repeat("é", 200), "short": "s", "empty": ""}
	for n := logTextKept - 3; n <= logTextKept+3; n++ {
		args[fmt.Sprint("n", n)] = strings.Repeat("v", n)
	}
	texts := []string{"%{ARGS.long}", "%{ARGS.accents}", "%{ARGS.short}", "%{ARGS.empty}", "%{ARGS.unset}", "%{TX.unset}", "text", strings.Repeat("t", 400),
		"a%{ARGS.accents}", "%{ARGS.short}%{ARGS.accents}%{ARGS.long}", "a %{ARGS.unset} b %{ARGS.short} c", "%{ARGS.unset}%{ARGS.long}%{ARGS.short}",
		"%{ARGS.long}%{ARGS.unset}", "%{ARGS.short}%{ARGS.unset}", "%{ARGS.unset}%{TX.unset}", strings.Repeat("t", 400) + "%{ARGS.long}"}
	for n := logTextKept - 3; n <= logTextKept+3; n++ {
		value := fmt.Sprintf("%%{ARGS.n%d}", n)
		texts = append(texts, value, value+"%{ARGS.short}", value+"%{ARGS.unset}", "é"+value, value+"é", strings.Repeat("t", n), strings.Repeat("t", n)+"%{ARGS.short}")
	}
	var rules strings.Builder
	for i, text := range texts {
		// An action's text, a match's and a chain's are expanded in different places.
		fmt.Fprintf(&rules, "SecAction \"id:%d,phase:1,pass,log,msg:'%s',logdata:'%s'\"\n", 3*i+1, text, text)
		fmt.Fprintf(&rules, "SecRule ARGS:short \"@rx s\" \"id:%d,phase:1,pass,log,msg:'%s',logdata:'%s'\"\n", 3*i+2, text, text)
		fmt.Fprintf(&rules, "SecRule ARGS:short \"@rx s\" \"id:%d,phase:1,pass,log,msg:'%s',logdata:'%s',chain\"\nSecRule ARGS:short \"@rx s\" \"msg:'%s',logdata:'%s'\"\n", 3*i+3, text, text, text, text)
	}
	tx := logTextTx(t, rules.String(), args)
	tx.ProcessRequestHeaders()
	matched := tx.MatchedRules()
	if len(matched) != 3*len(texts) {
		t.Fatalf("%d rules matched, want %d", len(matched), 3*len(texts))
	}
	for _, mr := range matched {
		text := texts[(mr.Rule().ID()-1)/3]
		m, err := macro.NewMacro(text)
		if err != nil {
			t.Fatal(err)
		}
		whole := m.Expand(tx.(plugintypes.TransactionState))
		want := whole[:min(len(whole), logTextKept)]
		for _, md := range mr.MatchedDatas() {
			if md.Message() != want || md.Data() != want {
				t.Errorf("rule %d, %.40s: msg %q, logdata %q, want %q", mr.Rule().ID(), text, md.Message(), md.Data(), want)
			}
			if text != "%{ARGS.long}" {
				continue
			}
			at, start := uintptr(unsafe.Pointer(unsafe.StringData(md.Data()))), uintptr(unsafe.Pointer(unsafe.StringData(args["long"])))
			if at >= start && at < start+uintptr(len(args["long"])) {
				t.Errorf("rule %d: the log text is a part of the value and keeps all of it", mr.Rule().ID())
			}
		}
	}
}

// A long value must not be copied whole for each rule that logs it.
func TestCorazaLogTextOfALongValueIsCheap(t *testing.T) {
	const size, count = 8 << 20, 20
	var rules strings.Builder
	for i := range count {
		fmt.Fprintf(&rules, "SecRule ARGS:long \"@rx ^l\" \"id:%d,phase:1,pass,log,msg:'found %%{MATCHED_VAR}',logdata:'%%{MATCHED_VAR_NAME}: %%{MATCHED_VAR}'\"\n", i+1)
	}
	tx := logTextTx(t, rules.String(), map[string]string{"long": strings.Repeat("l", size)})
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	tx.ProcessRequestHeaders()
	runtime.ReadMemStats(&after)
	if n := len(tx.MatchedRules()); n != count {
		t.Fatalf("%d rules matched, want %d", n, count)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > size {
		t.Errorf("%d rules on a value of %d bytes allocated %d", count, size, got)
	}
}
