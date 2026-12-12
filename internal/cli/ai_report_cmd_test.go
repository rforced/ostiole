package cli

import (
	"log/slog"
	"strings"
	"testing"

	"ostiole/internal/audit"
	"ostiole/internal/engine"
	"ostiole/internal/nft/nfttest"
)

const aiReportSection = `{"enabled":false,"report":true,"endpoint":"` + aiTestEndpoint + `","model":"example-org/model-1","mode":"schema","key":"` + aiTestKey + `"}`

// The report switch is in the preview, comes back with the settings in the
// state the backup had it, and the audit line says so.
func TestRestoreWithAICarriesTheReportSwitch(t *testing.T) {
	t.Parallel()
	file := aiBackupFile(t, aiReportSection)
	g := aiRouter(t)
	g.eng = engine.New(g.store(), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))

	out, err := runCmd(t, newRestoreCmd(g), file)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "AI assistant settings: off, example-org/model-1 at api.example.com, with a key, status report summaries on, effective only while the assistant is on\n") ||
		strings.Contains(out, aiTestKey) {
		t.Errorf("the preview was\n%s", out)
	}

	if _, err := runCmd(t, newRestoreCmd(g), file, "--apply", "--yes", "--with-ai"); err != nil {
		t.Fatal(err)
	}
	if got := g.aiStore().Get(); got.Enabled || !got.Report {
		t.Errorf("settings = %+v, want the assistant off and the report switch on as archived", got)
	}
	got := aiAuditEvents(t, g.configDir)
	if len(got) != 1 {
		t.Fatalf("events = %+v, want one", got)
	}
	if want := "restored from a backup, off, report summaries on, endpoint api.example.com, model example-org/model-1, key set"; got[0].Detail != want || got[0].By.Kind != audit.Shell {
		t.Errorf("event = %+v, want detail %q", got[0], want)
	}
}
