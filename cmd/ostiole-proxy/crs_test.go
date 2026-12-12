package main

import (
	"io/fs"
	"os"
	"runtime/debug"
	"strings"
	"testing"

	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
)

// The proxy must embed third_party/coreruleset, not upstream's module,
// also after coraza-caddy moves to another module path for the rules.
func TestEmbeddedCRSIsOurs(t *testing.T) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("no build info")
	}
	for _, dep := range info.Deps {
		path, found := strings.CutPrefix(dep.Path, "github.com/corazawaf/coraza-coreruleset/")
		if !found {
			continue
		}
		switch path {
		case "coraza/v3":
		case "crs/v4":
			if dep.Replace == nil || dep.Replace.Path != "./third_party/coreruleset" {
				t.Errorf("crs/v4 is %+v, want it replaced by ./third_party/coreruleset", dep)
			}
		default:
			t.Errorf("the proxy links %s, which is not the CRS in third_party/coreruleset", dep.Path)
		}
	}

	raw, err := os.ReadFile("../../third_party/coreruleset/VERSION")
	if err != nil {
		t.Fatal(err)
	}
	var want string
	for _, line := range strings.Split(string(raw), "\n") {
		if fields := strings.Fields(line); len(fields) > 0 && !strings.HasPrefix(line, "#") {
			want = fields[0]
			break
		}
	}
	if want == "" {
		t.Fatal("no release in third_party/coreruleset/VERSION")
	}
	if crs.Version != want {
		t.Errorf("crs.Version = %q, VERSION says %q", crs.Version, want)
	}
	conf, err := fs.ReadFile(crs.FS, "@owasp_crs/REQUEST-901-INITIALIZATION.conf")
	if err != nil {
		t.Fatal(err)
	}
	if sig := `SecComponentSignature "OWASP_CRS/` + strings.TrimPrefix(want, "v") + `"`; !strings.Contains(string(conf), sig) {
		t.Errorf("the embedded rules do not carry %s", sig)
	}
}
