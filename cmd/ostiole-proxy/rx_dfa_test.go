package main

import (
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"

	coreruleset "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
)

func closeWAF(w coraza.WAF) {
	if c, ok := w.(io.Closer); ok {
		_ = c.Close()
	}
}

func loadCRSPatterns(t *testing.T) []string {
	t.Helper()
	files, err := fs.Glob(coreruleset.FS, "@owasp_crs/*.conf")
	if err != nil {
		t.Fatal(err)
	}
	comment := regexp.MustCompile(`(?m)^[ \t]*#.*\n`)
	continued := regexp.MustCompile(`\\\n[ \t]*`)
	opRe := regexp.MustCompile(`^SecRule[ \t]+(?:"[^"]*"|[^ \t"]+)[ \t]+"((?:[^"\\]|\\.)*)"`)
	seen := map[string]bool{}
	var out []string
	for _, f := range files {
		raw, err := fs.ReadFile(coreruleset.FS, f)
		if err != nil {
			t.Fatal(err)
		}
		src := continued.ReplaceAllString(comment.ReplaceAllString(string(raw), ""), "")
		for line := range strings.Lines(src) {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "SecRule ") {
				continue
			}
			m := opRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			op := strings.TrimPrefix(m[1], "!")
			var pat string
			if p, ok := strings.CutPrefix(op, "@rx "); ok {
				pat = p
			} else if !strings.HasPrefix(op, "@") {
				pat = op
			} else {
				continue
			}
			if !seen[pat] {
				seen[pat] = true
				out = append(out, pat)
			}
		}
	}
	return out
}

// Every CRS @rx pattern (both UTF-8 rx and all 10 binaryRX patterns) plus edge
// regex shapes must produce identical match results and TX:0..9 captures with
// SecRxPreFilter On (prefilter + lazy DFA) vs Off (baseline Go regexp).
func TestCorazaDFAEquivalenceAcrossCRSAndEdgePatterns(t *testing.T) {
	t.Parallel()
	patterns := loadCRSPatterns(t)
	if len(patterns) < 250 {
		t.Fatalf("only %d CRS patterns loaded", len(patterns))
	}
	// Edge shapes covering epsilon-cycles, anchors, bytewise retry, binaryRX
	// captures (>9 groups & optional groups), empty classes, !@rx, and (?m).
	extra := []string{
		`(?:a*)*b`,
		`(?:\b)*foo`,
		`^$`,
		`^a?$`,
		`^.{2}a$`,
		`^[^x]{2}$`,
		`[^\s\S]`,
		`^[^\s\S]$`,
		`(?m)^foo$`,
		`\bword\b`,
		`\Bword\B`,
		`(?i)\pZ?task`,
		`\xac\xed\x00\x05`,
		`\x80(a)?(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)`,
		`^\x80.$`,
		`(?i)\x80(?:abc|def)`,
		`(?i)(?:[^a-z]){4}`,
	}
	patterns = append(patterns, extra...)

	buildWAF := func(pre string, capture bool) coraza.WAF {
		var b strings.Builder
		b.WriteString("SecRuleEngine On\nSecRxPreFilter " + pre + "\n")
		capAct := "nolog"
		if capture {
			capAct = "capture,log,logdata:'0=%{TX.0}|1=%{TX.1}|2=%{TX.2}|3=%{TX.3}|4=%{TX.4}|5=%{TX.5}|6=%{TX.6}|7=%{TX.7}|8=%{TX.8}|9=%{TX.9}'"
		}
		for i, p := range patterns {
			fmt.Fprintf(&b, "SecRule ARGS_GET:a \"@rx %s\" \"id:%d,phase:1,pass,%s\"\n", p, i+1, capAct)
		}
		// Add negated rules (!@rx) for both normal, bytewise and binaryRX.
		base := len(patterns) + 100
		fmt.Fprintf(&b, "SecRule ARGS_GET:a \"!@rx ^[^a-z]{4}$\" \"id:%d,phase:1,pass,nolog\"\n", base)
		fmt.Fprintf(&b, "SecRule ARGS_GET:a \"!@rx \\xac\\xed\\x00\\x05\" \"id:%d,phase:1,pass,nolog\"\n", base+1)
		// Add a macro @rx rule (tests allowDFA=false path).
		fmt.Fprintf(&b, "SecRule ARGS_GET:a \"@rx %%{ARGS_GET.m}\" \"id:%d,phase:1,pass,nolog\"\n", base+2)
		w, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(b.String()))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { closeWAF(w) })
		return w
	}

	r := rand.New(rand.NewPCG(42, 99))
	tokens := []string{
		"", "a", "b", "foo", "bar", "select", "SELECT", "union", "script",
		"system", "base64_decode", "task", "taſK", "é", "éa", "éé", "ééé",
		"\n", "\r", "\v", "\x00", "\xff", "\xc3", "\x80", "\xbc", "\xbe",
		"\xac\xed\x00\x05", "\x80bcdefghijk", "\x80abcdefghijk",
		"http://127.0.0.1:8080/", "$var(1)", "1' OR 1=1--", "<script>alert(1)</script>",
		"word", "xwordx", "a\nfoo\nb", "!!!!@@@@####$$$$",
	}
	inputs := make([]string, 0, len(tokens)+120)
	inputs = append(inputs, tokens...)
	for range 120 {
		var sb strings.Builder
		for range 1 + r.IntN(6) {
			sb.WriteString(tokens[r.IntN(len(tokens))])
		}
		inputs = append(inputs, sb.String())
	}

	for _, capture := range []bool{false, true} {
		t.Run(fmt.Sprintf("capture=%v", capture), func(t *testing.T) {
			t.Parallel()
			on := buildWAF("On", capture)
			off := buildWAF("Off", capture)
			eval := func(w coraza.WAF, v string) string {
				tx := w.NewTransaction()
				defer func() { _ = tx.Close() }()
				tx.AddGetRequestArgument("a", v)
				tx.AddGetRequestArgument("m", "^foo")
				tx.ProcessRequestHeaders()
				var sb strings.Builder
				for _, mr := range tx.MatchedRules() {
					fmt.Fprintf(&sb, "%d", mr.Rule().ID())
					if capture && len(mr.MatchedDatas()) > 0 {
						fmt.Fprintf(&sb, ":%q", mr.MatchedDatas()[0].Data())
					}
					sb.WriteByte(',')
				}
				return sb.String()
			}
			for _, in := range inputs {
				got := eval(on, in)
				want := eval(off, in)
				if got != want {
					t.Fatalf("mismatch on %q:\nOn:  %s\nOff: %s", in, got, want)
				}
			}
		})
	}
}

// Concurrent goroutines hammering shared rx and binaryRX DFAs with benign,
// matching, and state-exploding inputs must stay race-free and exact.
func TestCorazaDFAConcurrentAndHostileInputs(t *testing.T) {
	t.Parallel()
	directives := strings.Join([]string{
		"SecRuleEngine On",
		"SecRxPreFilter On",
		`SecRule ARGS_GET "@rx (?i)a.{18}b" "id:1,phase:1,pass,nolog,capture"`,
		`SecRule ARGS_GET "@rx \x80.{18}\x81" "id:2,phase:1,pass,nolog,capture"`,
		`SecRule ARGS_GET "@rx (?i)(?:select|union|sleep|system)\s*\(" "id:3,phase:1,pass,nolog,capture"`,
		`SecRule ARGS_GET "@rx ^[^a-z]{4}$" "id:4,phase:1,pass,nolog"`,
	}, "\n") + "\n"
	on, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
	if err != nil {
		t.Fatal(err)
	}
	defer closeWAF(on)
	off, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(strings.Replace(directives, "SecRxPreFilter On", "SecRxPreFilter Off", 1)))
	if err != nil {
		t.Fatal(err)
	}
	defer closeWAF(off)

	// Build hostile inputs designed to explode NFA states for a.{18}b and \x80.{18}\x81.
	r := rand.New(rand.NewPCG(7, 13))
	hostile := make([]string, 32)
	for i := range hostile {
		b := make([]byte, 512)
		for j := range b {
			switch r.IntN(4) {
			case 0:
				b[j] = 'a'
			case 1:
				b[j] = 'x'
			case 2:
				b[j] = 0x80
			default:
				b[j] = 'y'
			}
		}
		if i%5 == 0 {
			b[len(b)-1] = 'b'
		}
		if i%7 == 0 {
			b[len(b)-1] = 0x81
		}
		hostile[i] = string(b)
	}
	hostile = append(hostile, "SELECT(1)", "éé", "éSYSTEM(1)", "benign payload")

	want := make([]string, len(hostile))
	for i, in := range hostile {
		tx := off.NewTransaction()
		tx.AddGetRequestArgument("v", in)
		tx.ProcessRequestHeaders()
		var ids []string
		for _, mr := range tx.MatchedRules() {
			ids = append(ids, strconv.Itoa(mr.Rule().ID()))
		}
		_ = tx.Close()
		want[i] = strings.Join(ids, ",")
	}

	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			for iter := range 40 {
				idx := (g*7 + iter) % len(hostile)
				tx := on.NewTransaction()
				tx.AddGetRequestArgument("v", hostile[idx])
				tx.ProcessRequestHeaders()
				var ids []string
				for _, mr := range tx.MatchedRules() {
					ids = append(ids, strconv.Itoa(mr.Rule().ID()))
				}
				_ = tx.Close()
				if got := strings.Join(ids, ","); got != want[idx] {
					t.Errorf("goroutine %d iter %d: got %q, want %q", g, iter, got, want[idx])
				}
			}
		})
	}
	wg.Wait()
}

// Repeated WAF creation, evaluation and Close() must release memoized DFA
// tables so heap does not grow unboundedly across reloads. Each cycle drives
// every rule's state table with distinct state-exploding inputs (~3-6 MiB per
// cycle), so leaking across 8 cycles would exceed the growth threshold.
func TestCorazaDFAReloadReleasesMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	r := rand.New(rand.NewPCG(101, 202))
	tails := make([]string, 24)
	for i := range tails {
		b := make([]byte, 48)
		for j := range b {
			if r.IntN(2) == 0 {
				b[j] = 'a'
			} else {
				b[j] = 'x'
			}
		}
		tails[i] = string(b)
	}
	runCycle := func(salt int) {
		var b strings.Builder
		b.WriteString("SecRuleEngine On\nSecRxPreFilter On\n")
		for i := range 24 {
			// Optional trailing group keeps every pattern distinct with no
			// >= 2 byte required literal, so every rule enters the DFA.
			fmt.Fprintf(&b, `SecRule ARGS_GET "@rx a.{15}b(?:x%d_%d)?" "id:%d,phase:1,pass,nolog"`+"\n", salt, i, i+1)
		}
		w, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(b.String()))
		if err != nil {
			t.Fatal(err)
		}
		for _, tail := range tails {
			tx := w.NewTransaction()
			tx.AddGetRequestArgument("v", tail)
			tx.ProcessRequestHeaders()
			_ = tx.Close()
		}
		closeWAF(w)
	}
	for i := range 1 {
		runCycle(i)
	}
	runtime.GC()
	runtime.GC()
	var m1, m2 runtime.MemStats
	runtime.ReadMemStats(&m1)
	for i := 1; i < 9; i++ {
		runCycle(i)
	}
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m2)
	if m2.HeapAlloc > m1.HeapAlloc+8<<20 {
		t.Errorf("heap grew from %d MiB to %d MiB across closed WAF reloads", m1.HeapAlloc>>20, m2.HeapAlloc>>20)
	}
}

// Loading hundreds of distinct state-exploding patterns and hammering them
// must stay bounded under the 24 MiB global DFA cap, stay fast, and match
// SecRxPreFilter Off exactly.
func TestCorazaDFAGlobalCapUnderHostilePatterns(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	var b strings.Builder
	b.WriteString("SecRuleEngine On\nSecRxPreFilter On\n")
	for i := range 250 {
		// No literal >= 2 bytes, so the pre-filter passes every input straight
		// into the DFA and exercises both per-pattern and global caps.
		fmt.Fprintf(&b, `SecRule ARGS_GET "@rx a.{%d}b(?:x%d)?" "id:%d,phase:1,pass,nolog"`+"\n", 15+(i%6), i, i+1)
	}
	directives := b.String()

	runtime.GC()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	on, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
	if err != nil {
		t.Fatal(err)
	}
	defer closeWAF(on)
	off, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(strings.Replace(directives, "SecRxPreFilter On", "SecRxPreFilter Off", 1)))
	if err != nil {
		t.Fatal(err)
	}
	defer closeWAF(off)

	r := rand.New(rand.NewPCG(303, 404))
	inputs := make([]string, 48)
	for i := range inputs {
		buf := make([]byte, 128)
		for j := range buf {
			if r.IntN(2) == 0 {
				buf[j] = 'a'
			} else {
				buf[j] = 'z'
			}
		}
		if i%6 == 0 {
			buf[len(buf)-1] = 'b'
		}
		inputs[i] = string(buf)
	}

	eval := func(w coraza.WAF, in string) string {
		tx := w.NewTransaction()
		defer func() { _ = tx.Close() }()
		tx.AddGetRequestArgument("v", in)
		tx.ProcessRequestHeaders()
		var ids []string
		for _, mr := range tx.MatchedRules() {
			ids = append(ids, strconv.Itoa(mr.Rule().ID()))
		}
		return strings.Join(ids, ",")
	}
	for _, in := range inputs {
		if got, want := eval(on, in), eval(off, in); got != want {
			t.Fatalf("mismatch on %q: got %q, want %q", in, got, want)
		}
	}

	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&after)
	// Live heap delta for 250 hostile patterns + both WAFs should stay well
	// below the 24 MiB global DFA cap plus WAF baseline (~30 MiB total).
	if after.HeapAlloc > before.HeapAlloc+64<<20 {
		t.Errorf("hostile patterns heap grew from %d MiB to %d MiB", before.HeapAlloc>>20, after.HeapAlloc>>20)
	}
}
