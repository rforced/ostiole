package server

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ostiole/internal/auth"
	"ostiole/internal/engine"
	"ostiole/internal/logging"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/store"
)

// setupSite is a handler with no account, called from addresses the test
// picks, with the tokens store on or off.
type setupSite struct {
	h   http.Handler
	dir string
	as  *auth.Service
}

func newSetupSite(t *testing.T, withTokens bool) *setupSite {
	t.Helper()
	dir := t.TempDir()
	eng := engine.New(store.New(dir), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
	as, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	deps := Deps{Engine: eng, Auth: as}
	if withTokens {
		if deps.Tokens, err = auth.NewTokens(dir); err != nil {
			t.Fatal(err)
		}
	}
	return &setupSite{h: Handler(deps), dir: dir, as: as}
}

func (s *setupSite) call(t *testing.T, method, remote string, body any) (int, errorResponse, []byte) {
	t.Helper()
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, "/api/v1/setup", bytes.NewReader(raw))
	req.RemoteAddr = remote
	req.Header.Set(RequestHeader, RequestHeaderValue)
	rec := httptest.NewRecorder()
	s.h.ServeHTTP(rec, req)
	var e errorResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &e)
	return rec.Code, e, rec.Body.Bytes()
}

func (s *setupSite) status(t *testing.T) setupStatusReply {
	t.Helper()
	code, _, raw := s.call(t, http.MethodGet, "192.0.2.1:4000", nil)
	var got setupStatusReply
	if code != http.StatusOK || json.Unmarshal(raw, &got) != nil {
		t.Fatalf("setup status: %d %s", code, raw)
	}
	return got
}

func TestSetupStatusSaysWhetherACodeIsOnFile(t *testing.T) {
	t.Parallel()
	s := newSetupSite(t, false)
	if got := s.status(t); !got.Needed || got.Code {
		t.Errorf("before any code: %+v, want needed and no code", got)
	}
	_, _, raw := s.call(t, http.MethodGet, "192.0.2.1:4000", nil)
	if !strings.Contains(string(raw), `"code":false`) {
		t.Errorf("the reply leaves out code: %s", raw)
	}
	if _, err := s.as.IssueSetupCode(); err != nil {
		t.Fatal(err)
	}
	if got := s.status(t); !got.Needed || !got.Code {
		t.Errorf("with a code: %+v, want needed and a code", got)
	}
	if err := os.WriteFile(filepath.Join(s.dir, auth.SetupCodeFile), []byte(`{"hash":"`+strings.Repeat("0", 64)+`","created":"2001-01-01T00:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := s.status(t); got.Code {
		t.Errorf("an expired code is ready: %+v", got)
	}
}

func TestSetupNeedsTheCodeFromEverySource(t *testing.T) {
	t.Parallel()
	for _, tokens := range []bool{false, true} {
		s := newSetupSite(t, tokens)
		code, err := s.as.IssueSetupCode()
		if err != nil {
			t.Fatal(err)
		}
		for _, remote := range []string{"127.0.0.1:4000", "[::1]:4000", "198.51.100.7:4000", "[2001:db8::7]:4000"} {
			for name, body := range map[string]any{
				"no code field": credentials{Username: "admin", Password: testPassword},
				"empty code":    setupRequest{Username: "admin", Password: testPassword},
				"wrong code":    setupRequest{Username: "admin", Password: testPassword, Code: "AAAA-AAAA-AAAA"},
			} {
				status, e, raw := s.call(t, http.MethodPost, remote, body)
				if status != http.StatusForbidden || e.Error != "setup code is wrong or missing" {
					t.Errorf("tokens %v, %s, %s: %d %s, want 403 setup code is wrong or missing", tokens, remote, name, status, raw)
				}
			}
		}
		if !s.status(t).Needed {
			t.Fatalf("tokens %v: an account was made without the code", tokens)
		}
		if status, _, raw := s.call(t, http.MethodPost, "127.0.0.1:4000", setupRequest{Username: "admin", Password: testPassword, Code: code}); status != http.StatusCreated {
			t.Fatalf("tokens %v: the code from the loopback: %d %s", tokens, status, raw)
		}
		if got := s.status(t); got.Needed || got.Code {
			t.Errorf("tokens %v: after setup %+v, want no setup and no code", tokens, got)
		}
		if _, err := os.Stat(filepath.Join(s.dir, auth.SetupCodeFile)); !os.IsNotExist(err) {
			t.Errorf("tokens %v: the code file is still there: %v", tokens, err)
		}
	}
}

func TestSetupLimitsWrongCodesPerAddress(t *testing.T) {
	t.Parallel()
	s := newSetupSite(t, false)
	code, err := s.as.IssueSetupCode()
	if err != nil {
		t.Fatal(err)
	}
	wrong := setupRequest{Username: "admin", Password: testPassword, Code: "AAAA-AAAA-AAAA"}
	for i := range auth.MaxFailures {
		if status, _, raw := s.call(t, http.MethodPost, "192.0.2.1:4000", wrong); status != http.StatusForbidden {
			t.Fatalf("wrong code %d: %d %s, want 403", i+1, status, raw)
		}
	}
	status, e, raw := s.call(t, http.MethodPost, "192.0.2.1:4001", wrong)
	if status != http.StatusTooManyRequests || e.Error == "" {
		t.Fatalf("sixth wrong code: %d %s, want 429", status, raw)
	}
	good := setupRequest{Username: "admin", Password: testPassword, Code: code}
	if status, _, raw := s.call(t, http.MethodPost, "192.0.2.1:4002", good); status != http.StatusTooManyRequests {
		t.Errorf("the right code from the limited address: %d %s, want 429", status, raw)
	}
	if status, _, raw := s.call(t, http.MethodPost, "[::ffff:192.0.2.1]:4002", good); status != http.StatusTooManyRequests {
		t.Errorf("the same address, mapped: %d %s, want 429", status, raw)
	}
	if status, _, raw := s.call(t, http.MethodPost, "192.0.2.2:4000", good); status != http.StatusCreated {
		t.Errorf("the right code from another address: %d %s, want 201", status, raw)
	}
}

func TestSetupAfterSetupIs409EvenWithAWrongCode(t *testing.T) {
	t.Parallel()
	s := newSetupSite(t, false)
	code, err := s.as.IssueSetupCode()
	if err != nil {
		t.Fatal(err)
	}
	if status, _, raw := s.call(t, http.MethodPost, "192.0.2.1:4000", setupRequest{Username: "admin", Password: testPassword, Code: code}); status != http.StatusCreated {
		t.Fatalf("setup: %d %s", status, raw)
	}
	for range 2 * auth.MaxFailures {
		if status, _, raw := s.call(t, http.MethodPost, "192.0.2.3:4000", setupRequest{Username: "other", Password: testPassword, Code: "AAAA-AAAA-AAAA"}); status != http.StatusConflict {
			t.Fatalf("setup after setup: %d %s, want 409", status, raw)
		}
	}
}

// A code left on file beside an account is not reported: the page asks for one
// only where setup is still to be done.
func TestSetupStatusReportsNoCodeOnceAnAccountExists(t *testing.T) {
	t.Parallel()
	s := newSetupSite(t, false)
	code, err := s.as.IssueSetupCode()
	if err != nil {
		t.Fatal(err)
	}
	if status, _, raw := s.call(t, http.MethodPost, "192.0.2.1:4000", setupRequest{Username: "admin", Password: testPassword, Code: code}); status != http.StatusCreated {
		t.Fatalf("setup: %d %s", status, raw)
	}
	stale := `{"hash":"` + strings.Repeat("0", 64) + `","created":"` + time.Now().UTC().Format(time.RFC3339) + `"}`
	if err := os.WriteFile(filepath.Join(s.dir, auth.SetupCodeFile), []byte(stale), 0o600); err != nil {
		t.Fatal(err)
	}
	if !s.as.SetupCodeReady() {
		t.Fatal("the stale code does not read as on file")
	}
	if got := s.status(t); got.Needed || got.Code {
		t.Errorf("status = %+v, want no setup and no code", got)
	}
}

// The page counts a code's length without any space, and the server reads it
// the same way.
func TestSetupReadsACodeWithAnyWhitespaceAround(t *testing.T) {
	t.Parallel()
	s := newSetupSite(t, false)
	code, err := s.as.IssueSetupCode()
	if err != nil {
		t.Fatal(err)
	}
	typed := " \t" + strings.ReplaceAll(strings.ToLower(code), "-", "\u00a0") + "\n\u3000"
	if status, _, raw := s.call(t, http.MethodPost, "192.0.2.1:4000", setupRequest{Username: "admin", Password: testPassword, Code: typed}); status != http.StatusCreated {
		t.Errorf("code %q: %d %s, want 201", typed, status, raw)
	}
}

// A refused setup is kept in the log at every level, with where it came from
// and why, and never with the code. Not parallel: it takes the default logger.
func TestSetupRefusalsAreLoggedAtEveryLevelWithoutTheCode(t *testing.T) {
	logged := &lockedBuffer{}
	was := slog.Default()
	slog.SetDefault(slog.New(logging.Handler(slog.NewTextHandler(logged, &slog.HandlerOptions{Level: slog.LevelError}))))
	t.Cleanup(func() { slog.SetDefault(was) })
	s := newSetupSite(t, false)
	code, err := s.as.IssueSetupCode()
	if err != nil {
		t.Fatal(err)
	}
	wrong := setupRequest{Username: "admin", Password: testPassword, Code: "AAAA-BBBB-CCCC"}
	for range auth.MaxFailures {
		s.call(t, http.MethodPost, "198.51.100.7:4000", wrong)
	}
	s.call(t, http.MethodPost, "198.51.100.7:4001", setupRequest{Username: "admin", Password: testPassword, Code: code})
	lines := strings.Split(strings.TrimSpace(logged.String()), "\n")
	refused, limited := 0, 0
	for _, line := range lines {
		if !strings.Contains(line, "setup refused") {
			t.Errorf("an unexpected record: %s", line)
			continue
		}
		if !strings.Contains(line, "level=WARN") || !strings.Contains(line, "address=198.51.100.7") {
			t.Errorf("record %q: want a warning with the address", line)
		}
		switch {
		case strings.Contains(line, "setup code is wrong or missing"):
			refused++
		case strings.Contains(line, "too many wrong setup codes"):
			limited++
		}
	}
	if refused != auth.MaxFailures || limited != 1 {
		t.Errorf("%d refusals and %d limits logged, want %d and 1:\n%s", refused, limited, auth.MaxFailures, logged.String())
	}
	for _, secret := range []string{code, strings.ReplaceAll(code, "-", ""), wrong.Code, testPassword} {
		if strings.Contains(logged.String(), secret) {
			t.Errorf("the log holds %q", secret)
		}
	}
}
