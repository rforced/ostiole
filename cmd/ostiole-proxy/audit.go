package main

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"

	"ostiole/internal/wafevent"
)

// The WAF writes its audit log as the lines the daemon reads back for the
// Events tab: SecAuditLogFormat ostiole. Coraza's JSON repeats each rule's
// text and error line for every match, tens of kilobytes an event, which
// journald cuts into pieces.
func init() {
	plugins.RegisterAuditLogFormatter(wafevent.Format, auditFormat{})
}

type auditFormat struct{}

const crsScoreReport = 980170

func (auditFormat) MIME() string { return "text/plain" }

// Format writes one audit log entry as a line. A part the configuration
// leaves out comes back from its accessor as a nil pointer rather than a
// nil value, so a panic here is an error, not the end of the request.
func (auditFormat) Format(al plugintypes.AuditLog) (line []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			line, err = nil, fmt.Errorf("audit log entry: %v", r)
		}
	}()
	return wafevent.Line(event(al))
}

// event is what the Events tab shows of an audit log entry: the producer,
// which names the site, the engine's mode and the path prefixes to hide,
// comes with part H, the response status with part F, and the rules that
// matched with part K. Without part H no prefix is known and none is hidden.
func event(al plugintypes.AuditLog) wafevent.Event {
	tx := al.Transaction()
	ev := wafevent.Event{
		Time:   time.Unix(0, tx.UnixTimestamp()).UTC(),
		ID:     tx.ID(),
		Client: tx.ClientIP(),
		Rules:  []wafevent.Hit{},
	}
	if tx.HasRequest() {
		ev.Method, ev.URI = tx.Request().Method(), originForm(tx.Request().URI())
	}
	// Coraza records what the site answered, which a blocked client never
	// got. The anomaly-score rules deny without a status, and coraza-caddy
	// answers that with 403.
	switch {
	case tx.IsInterrupted():
		ev.Status = http.StatusForbidden
	case tx.HasResponse():
		ev.Status = tx.Response().Status()
	}
	parts := al.Parts()
	var hide []string
	if slices.Contains(parts, types.AuditLogPartAuditLogTrailer) {
		p := tx.Producer()
		ev.Engine = p.RuleEngine()
		for _, name := range p.Rulesets() {
			if site, ok := strings.CutPrefix(name, wafevent.SiteSignature); ok {
				ev.Site = site
			}
			if prefix, ok := strings.CutPrefix(name, wafevent.RedactSignature); ok {
				hide = append(hide, prefix)
			}
		}
	}
	if slices.Contains(parts, types.AuditLogPartRulesMatched) {
		for _, m := range al.Messages() {
			d := m.Data()
			// CRS's anomaly score summary marks itself noauditlog, which
			// Coraza lists anyway since upstream #1824. It detects nothing,
			// so an exclusion of it would lift nothing.
			if d.ID() == crsScoreReport {
				continue
			}
			hit := wafevent.Hit{ID: d.ID(), Message: d.Msg(), Data: d.Data()}
			if s := d.Severity(); s != types.RuleSeverityUnset {
				hit.Severity = s.String()
			}
			ev.Rules = append(ev.Rules, hit)
		}
	}
	ev.Verdict = wafevent.Verdict(tx.IsInterrupted(), ev.Rules)
	return ev.HidingPaths(hide)
}

// originForm is a request target that names a scheme, "http://host/path" or
// "http:/path", as its path and query, which the hidden prefixes and an
// exclusion's path are compared with, and any other target as it was sent.
func originForm(uri string) string {
	scheme, rest, ok := strings.Cut(uri, ":/")
	if !ok || strings.ContainsAny(scheme, "/?") {
		return uri
	}
	rest, authority := strings.CutPrefix(rest, "/")
	if !authority {
		return "/" + rest
	}
	i := strings.IndexAny(rest, "/?")
	if i < 0 {
		return "/"
	}
	if rest[i] == '?' {
		return "/" + rest[i:]
	}
	return rest[i:]
}
