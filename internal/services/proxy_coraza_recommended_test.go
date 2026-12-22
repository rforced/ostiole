package services

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"ostiole/internal/model"
)

// recommended is what each rule of Coraza's recommended configuration became
// here: Ostiole writes its own, by its own IDs, so a new or changed one does
// not come along with a new Coraza.
var recommended = map[string]struct {
	text string   // the start of the SHA-256 of its text
	ours []string // what wafDirectives writes for it
	why  string   // or why it writes nothing
}{
	"200000": {text: "2055b28b79dc", ours: []string{"ctl:requestBodyProcessor=XML"}},
	"200001": {text: "d415159b0045", ours: []string{"ctl:requestBodyProcessor=JSON"}},
	"200002": {text: "c73c4a242fea", ours: []string{"id:10005,"}},
	"200003": {text: "ed986fff2037", ours: []string{"id:10008,"}},
	"200004": {text: "5aa1fe0e2cc0", ours: []string{"id:10006,"}},
	"200005": {text: "b2bbbfecd23f", ours: []string{"id:10007,"}},
	"200006": {text: "83a3a7ff36c0", ours: []string{"ctl:requestBodyProcessor=JSON"}},
	"200007": {text: "06c97ee1cc19", ours: []string{"id:19012,"}},
	"200009": {text: "350239c9aa2e", ours: []string{"id:19013,"}},
	"200010": {text: "247d6c2460d0", why: "CRS 920480 lists the charsets, at paranoia 1"},
	"200011": {text: "60390c8b80b7", why: "CRS 920530 refuses a second charset, at paranoia 1"},
	"200012": {text: "022808b66229", why: "nothing here reads RESPONSE_ARGS"},
	"200013": {text: "2e53e5d21500", ours: []string{"id:19010,"}},
	"200016": {text: "78f8ac7c350a", ours: []string{"id:19011,"}},
}

// recommendedSettings are its directives that are no rules. wafDirectives and
// the proxy set their own, or keep the same default.
var recommendedSettings = []string{
	`SecRuleEngine DetectionOnly`,
	`SecRxPreFilter Off`,
	`SecRequestBodyAccess On`,
	`SecRequestBodyJsonDepthLimit 1024`,
	`SecArgumentsLimit 1000`,
	`SecUploadFileLimit 100`,
	`SecRequestBodyLimit 13107200`,
	`SecRequestBodyInMemoryLimit 131072`,
	`SecRequestBodyLimitAction Reject`,
	`SecResponseBodyAccess On`,
	`SecResponseBodyMimeType text/plain text/html text/xml`,
	`SecResponseBodyJsonDepthLimit 1024`,
	`SecResponseBodyLimit 524288`,
	`SecResponseBodyLimitAction ProcessPartial`,
	`SecDataDir /tmp/`,
	`SecAuditEngine RelevantOnly`,
	`SecAuditLogRelevantStatus "^(?:(5|4)(0|1)[0-9])$"`,
	`SecAuditLogParts ABIJDEFHZ`,
	`SecAuditLogType Serial`,
	`SecAuditLogFormat Native`,
}

// A new Coraza may recommend another rule, or another setting. This fails
// then: take it into wafDirectives or say here why not, and write its new text.
func TestEveryRuleCorazaRecommendsIsAnswered(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../third_party/coraza/coraza.conf-recommended")
	if err != nil {
		t.Fatal(err)
	}
	text := regexp.MustCompile(`(?m)^\s*#.*\n`).ReplaceAllString(string(raw), "")
	text = regexp.MustCompile(`\\\n\s*`).ReplaceAllString(text, "")
	rules := map[string]string{}
	var settings []string
	last := ""
	for line := range strings.Lines(text) {
		line = strings.Join(strings.Fields(line), " ")
		switch {
		case line == "":
		case !strings.HasPrefix(line, "SecRule ") && !strings.HasPrefix(line, "SecAction "):
			settings = append(settings, line)
		default:
			if id := regexp.MustCompile(`\bid:'?(\d+)`).FindStringSubmatch(line); id != nil {
				last = id[1]
			}
			rules[last] += line + "\n"
		}
	}
	directives := wafDirectives("/x", model.WAFProfile{}, "s")
	for id, rule := range rules {
		sum := sha256.Sum256([]byte(rule))
		known, ok := recommended[id]
		if got := hex.EncodeToString(sum[:6]); !ok || known.text != got {
			t.Errorf("%s is new or has changed (%s):\n%s", id, got, rule)
			continue
		}
		if len(known.ours) == 0 && known.why == "" {
			t.Errorf("%s has neither a rule of ours nor a reason", id)
		}
		for _, ours := range known.ours {
			if !strings.Contains(directives, ours) {
				t.Errorf("%s: wafDirectives does not write %s", id, ours)
			}
		}
	}
	for id := range recommended {
		if _, ok := rules[id]; !ok {
			t.Errorf("%s is no longer recommended", id)
		}
	}
	if !slices.Equal(settings, recommendedSettings) {
		t.Errorf("the settings are now:\n%s", strings.Join(settings, "\n"))
	}
}
