package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"ostiole/internal/audit"
	"ostiole/internal/auth"
	"ostiole/internal/engine"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/store"
	"ostiole/internal/webauthn/webauthntest"
)

// brokenUsers is a users.json that will not parse.
var brokenUsers = []byte("{\"users\": [oops")

// unreadableAnswer checks a refusal for a stored file that cannot be read:
// 503, the code, and a message that names the file by its base name and
// nothing of the host's paths or the parser's words.
func unreadableAnswer(t *testing.T, resp *http.Response, raw []byte, dir, file string) {
	t.Helper()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("%d %s, want 503", resp.StatusCode, raw)
		return
	}
	var got errorResponse
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if want := file + " cannot be read, so nothing was saved"; got.Code != "store_unreadable" || got.Error != want {
		t.Errorf("answer = %+v, want code store_unreadable and %q", got, want)
	}
	if strings.Contains(string(raw), dir) {
		t.Errorf("the answer names the host's path: %s", raw)
	}
}

// A write that is refused because users.json cannot be read answers 503
// with its own code, naming the file, and signing in goes on.
func TestAccountWriteAnswers503WhileTheFileCannotBeRead(t *testing.T) {
	t.Parallel()
	srv, as, _ := roleServer(t)
	path := filepath.Join(as.Dir(), auth.UsersFile)
	if err := os.WriteFile(path, brokenUsers, 0o600); err != nil {
		t.Fatal(err)
	}

	body := map[string]string{"username": "watcher", "password": testPassword, "role": "viewer"}
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/users", body)
	unreadableAnswer(t, resp, raw, as.Dir(), auth.UsersFile)
	if now, _ := os.ReadFile(path); !bytes.Equal(now, brokenUsers) {
		t.Errorf("the broken file was written over: %q", now)
	}
	if resp, raw := do(t, srv, http.MethodGet, "/api/v1/auth/me", nil); resp.StatusCode != http.StatusOK {
		t.Errorf("the session stopped working: %d %s", resp.StatusCode, raw)
	}
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/auth/login", credentials{Username: "admin", Password: testPassword}); resp.StatusCode != http.StatusOK {
		t.Errorf("signing in from memory: %d %s", resp.StatusCode, raw)
	}
}

// First-run setup writes the first account, so it refuses too.
func TestSetupAnswers503WhileTheFileCannotBeRead(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	eng := engine.New(store.New(dir), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
	as, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(Handler(Deps{Engine: eng, Auth: as}))
	t.Cleanup(srv.Close)
	body := setupBody(t, dir)
	path := filepath.Join(dir, auth.UsersFile)
	if err := os.WriteFile(path, brokenUsers, 0o600); err != nil {
		t.Fatal(err)
	}
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/setup", body)
	unreadableAnswer(t, resp, raw, dir, auth.UsersFile)
	if now, _ := os.ReadFile(path); !bytes.Equal(now, brokenUsers) {
		t.Errorf("the broken file was written over: %q", now)
	}
}

// writeRequest is a request made once users.json cannot be read.
type writeRequest struct {
	host, method, path string
	body               any
}

// accountWrites is every route that writes an account, each with what it
// needs set up while the file is good.
var accountWrites = []struct {
	name    string
	prepare func(t *testing.T, s *factorSite) writeRequest
}{
	{"create an account", func(*testing.T, *factorSite) writeRequest {
		return writeRequest{"", http.MethodPost, "/api/v1/users", map[string]string{"username": "watcher", "password": testPassword, "role": "viewer"}}
	}},
	{"delete an account", func(*testing.T, *factorSite) writeRequest {
		return writeRequest{"", http.MethodDelete, "/api/v1/users/bob", nil}
	}},
	{"change a role", func(*testing.T, *factorSite) writeRequest {
		return writeRequest{"", http.MethodPost, "/api/v1/users/bob/role", map[string]string{"role": "operator"}}
	}},
	{"set another's password", func(*testing.T, *factorSite) writeRequest {
		return writeRequest{"", http.MethodPost, "/api/v1/users/bob/password", map[string]string{"password": "another good password"}}
	}},
	{"rename an account", func(*testing.T, *factorSite) writeRequest {
		return writeRequest{"", http.MethodPost, "/api/v1/users/bob/username", map[string]string{"username": "robert"}}
	}},
	{"clear another's MFA", func(*testing.T, *factorSite) writeRequest {
		return writeRequest{"", http.MethodDelete, "/api/v1/users/bob/mfa", nil}
	}},
	{"change your own password", func(*testing.T, *factorSite) writeRequest {
		return writeRequest{"", http.MethodPost, "/api/v1/auth/password", map[string]string{"current": testPassword, "new": "another good password"}}
	}},
	{"clear your own MFA", func(*testing.T, *factorSite) writeRequest {
		return writeRequest{"", http.MethodPost, "/api/v1/auth/mfa/clear", withPassword}
	}},
	{"confirm an authenticator app", func(t *testing.T, s *factorSite) writeRequest {
		made := jsonOf[struct {
			Secret string `json:"secret"`
		}](t, s.expect(t, http.StatusOK, "", http.MethodPost, "/api/v1/auth/mfa/totp/start", nil))
		return writeRequest{"", http.MethodPost, "/api/v1/auth/mfa/totp/confirm", map[string]string{"code": codeAt(t, made.Secret, 0)}}
	}},
	{"start a passkey", func(t *testing.T, s *factorSite) writeRequest {
		s.enableTOTP(t, "admin")
		return writeRequest{passkeyHost, http.MethodPost, "/api/v1/auth/mfa/passkeys/options", withPassword}
	}},
	{"add a passkey", func(t *testing.T, s *factorSite) writeRequest {
		s.enableTOTP(t, "admin")
		raw := s.expect(t, http.StatusOK, passkeyHost, http.MethodPost, "/api/v1/auth/mfa/passkeys/options", withPassword)
		return writeRequest{passkeyHost, http.MethodPost, "/api/v1/auth/mfa/passkeys", map[string]any{
			"name": "Work laptop", "credential": webauthntest.New("es256").Register(jsonOf[map[string]any](t, raw), passkeyOrigin),
		}}
	}},
	{"rename a passkey", func(t *testing.T, s *factorSite) writeRequest {
		s.enableTOTP(t, "admin")
		added := s.addPasskey(t, "Work laptop", webauthntest.New("es256"))
		return writeRequest{"", http.MethodPatch, "/api/v1/auth/mfa/passkeys/" + added.ID, map[string]string{"name": "Desk"}}
	}},
	{"remove a passkey", func(t *testing.T, s *factorSite) writeRequest {
		s.enableTOTP(t, "admin")
		added := s.addPasskey(t, "Work laptop", webauthntest.New("es256"))
		return writeRequest{"", http.MethodDelete, "/api/v1/auth/mfa/passkeys/" + added.ID, nil}
	}},
	{"sign in with an authenticator app", func(t *testing.T, s *factorSite) writeRequest {
		secret := s.enableTOTP(t, "admin")
		step := s.asked(t, "")
		return writeRequest{"", http.MethodPost, "/api/v1/auth/login/totp", map[string]string{"pending": step.Token, "code": codeAt(t, secret, 0)}}
	}},
	{"sign in with a passkey after the password", func(t *testing.T, s *factorSite) writeRequest {
		s.enableTOTP(t, "admin")
		key := webauthntest.New("es256")
		s.addPasskey(t, "Work laptop", key)
		key.SignCount = 1
		step := s.asked(t, passkeyHost)
		raw := s.expect(t, http.StatusOK, passkeyHost, http.MethodPost, "/api/v1/auth/login/passkey/options", map[string]string{"pending": step.Token})
		return writeRequest{passkeyHost, http.MethodPost, "/api/v1/auth/login/passkey", map[string]any{
			"pending": step.Token, "credential": key.Assert(jsonOf[map[string]any](t, raw), passkeyOrigin),
		}}
	}},
	{"sign in with a passkey alone", func(t *testing.T, s *factorSite) writeRequest {
		s.enableTOTP(t, "admin")
		key := webauthntest.New("es256")
		s.addPasskey(t, "Work laptop", key)
		key.SignCount = 1
		offer := s.start(t)
		return writeRequest{passkeyHost, http.MethodPost, "/api/v1/auth/login/passkey", map[string]any{
			"pending": offer.Token, "credential": key.Assert(map[string]any{"publicKey": offer.PublicKey}, passkeyOrigin),
		}}
	}},
}

// Every route that writes an account answers 503 with the code while
// users.json cannot be read, and leaves the file as it was.
func TestEveryAccountWriteAnswers503WhileTheFileCannotBeRead(t *testing.T) {
	t.Parallel()
	for _, w := range accountWrites {
		t.Run(w.name, func(t *testing.T) {
			t.Parallel()
			s := newFactorSite(t)
			if err := s.as.CreateUser("bob", testPassword, auth.RoleViewer); err != nil {
				t.Fatal(err)
			}
			req := w.prepare(t, s)
			path := filepath.Join(s.dir, auth.UsersFile)
			if err := os.WriteFile(path, brokenUsers, 0o600); err != nil {
				t.Fatal(err)
			}
			resp, raw := s.call(t, req.host, req.method, req.path, req.body)
			unreadableAnswer(t, resp, raw, s.dir, auth.UsersFile)
			if now, _ := os.ReadFile(path); !bytes.Equal(now, brokenUsers) {
				t.Errorf("the broken file was written over: %q", now)
			}
		})
	}
}

// A code that was right is not spent by a step the router could not save,
// and the sign-in stays open for another try once the file is mended.
func TestTheAppStepStaysOpenWhileTheFileCannotBeRead(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	secret := s.enableTOTP(t, "admin")
	step := s.asked(t, "")
	path := filepath.Join(s.dir, auth.UsersFile)
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, brokenUsers, 0o600); err != nil {
		t.Fatal(err)
	}

	code := codeAt(t, secret, 0)
	resp, raw := s.codeSignIn(t, step.Token, code)
	unreadableAnswer(t, resp, raw, s.dir, auth.UsersFile)
	if c := sessionCookieOf(resp); c != nil {
		t.Errorf("a session was made: %+v", c)
	}

	if err := os.WriteFile(path, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if resp, raw := s.codeSignIn(t, step.Token, code); resp.StatusCode != http.StatusOK || sessionCookieOf(resp) == nil {
		t.Errorf("the same code after the file was mended: %d %s", resp.StatusCode, raw)
	}
	if got := s.events(t, audit.SignIn); len(got) != 1 {
		t.Errorf("%d sign-ins recorded, want the one", len(got))
	}
}

// The answer names the file and nothing of the host; the full error goes to
// the log, once.
func TestStoreUnreadableLogsTheFullErrorOnce(t *testing.T) {
	var logged bytes.Buffer
	was := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(was) })

	cause := &fs.PathError{Op: "open", Path: "/etc/router/tokens.json", Err: syscall.EACCES}
	err := fmt.Errorf("%w: %w", auth.ErrStoreUnreadable, cause)
	w := httptest.NewRecorder()
	if !storeUnreadable(w, err) {
		t.Fatal("storeUnreadable did not answer")
	}
	unreadableAnswer(t, w.Result(), w.Body.Bytes(), "/etc/router", auth.TokensFile)
	if n := strings.Count(logged.String(), "/etc/router/tokens.json"); n != 1 {
		t.Errorf("the full error was logged %d times, want once: %s", n, logged.String())
	}
	if storeUnreadable(httptest.NewRecorder(), auth.ErrInvalidCredentials) {
		t.Error("an error that is not about a stored file was answered")
	}
}

// unsavedAnswer checks the answer to a write that could not be saved: 500,
// the code, a message that names the file by its base name, and no trace of
// the host's paths in the body. The path is in the log once.
func unsavedAnswer(t *testing.T, resp *http.Response, raw []byte, root, file, logged string) {
	t.Helper()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("%d %s, want 500", resp.StatusCode, raw)
		return
	}
	var got errorResponse
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if want := file + " could not be saved, so nothing was changed"; got.Code != "store_unsaved" || got.Error != want {
		t.Errorf("answer = %+v, want code store_unsaved and %q", got, want)
	}
	if strings.Contains(string(raw), "/") || strings.Contains(string(raw), root) {
		t.Errorf("the answer names the host's path: %s", raw)
	}
	n := 0
	for line := range strings.SplitSeq(logged, "\n") {
		if strings.Contains(line, root) {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d log records hold the path, want one: %s", n, logged)
	}
}

// lockedBuffer is a log destination the server's goroutines and the test
// may both reach.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// captureLog sends the default logger to the buffer it returns until the test
// ends. The default logger is the whole process's, so a test that calls it
// does not run in parallel.
func captureLog(t *testing.T) *lockedBuffer {
	t.Helper()
	logged := &lockedBuffer{}
	was := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logged, nil)))
	t.Cleanup(func() { slog.SetDefault(was) })
	return logged
}

// storeDirs makes the directories of a server that keeps its accounts and
// tokens in a subdirectory of their own, and everything else (the audit log,
// the engine's files) in root.
func storeDirs(t *testing.T) (root, dir string) {
	t.Helper()
	root = t.TempDir()
	dir = filepath.Join(root, "auth")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return root, dir
}

// newStoreSite is newFactorSite with the accounts, and the tokens when
// asked, in the subdirectory storeDirs makes. Its dir is that subdirectory.
func newStoreSite(t *testing.T, withTokens bool) (s *factorSite, root string) {
	t.Helper()
	root, dir := storeDirs(t)
	eng := engine.New(store.New(root), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
	as, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	log := audit.Open(root)
	deps := Deps{Engine: eng, Auth: as, Audit: log}
	if withTokens {
		if deps.Tokens, err = auth.NewTokens(dir); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(Handler(deps))
	t.Cleanup(srv.Close)
	s = &factorSite{srv: srv, as: as, log: log, dir: dir}
	s.expect(t, http.StatusCreated, "", http.MethodPost, "/api/v1/setup", setupBody(t, dir))
	return s, root
}

// breakStore puts a regular file where the store's directory was. Reads go on
// from memory, since a stat that fails for any reason but a missing file is
// ignored, and every write fails in os.MkdirAll with ENOTDIR, root too. It
// returns what puts the directory back.
func breakStore(t *testing.T, dir string) (mend func()) {
	t.Helper()
	away := dir + ".away"
	if err := os.Rename(dir, away); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := os.Remove(dir); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(away, dir); err != nil {
			t.Fatal(err)
		}
	}
}

// Setup answers 500 with the code when the first account cannot be written,
// and works once the directory is back.
func TestSetupAnswers500WhileTheStoreCannotBeSaved(t *testing.T) {
	root, dir := storeDirs(t)
	eng := engine.New(store.New(root), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
	as, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(Handler(Deps{Engine: eng, Auth: as}))
	t.Cleanup(srv.Close)
	logged := captureLog(t)

	// The setup code has to stay readable, so the directory stays and the
	// lock the save takes is the part that fails: a link to nowhere.
	body := setupBody(t, dir)
	lock := filepath.Join(dir, ".users.lock")
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "gone", "lock"), lock); err != nil {
		t.Fatal(err)
	}
	resp, raw := do(t, srv, http.MethodPost, "/api/v1/setup", body)
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	unsavedAnswer(t, resp, raw, root, auth.UsersFile, logged.String())
	if !as.NeedsSetup() {
		t.Error("an account was made")
	}
	if resp, raw := do(t, srv, http.MethodPost, "/api/v1/setup", body); resp.StatusCode != http.StatusCreated {
		t.Errorf("setup after the directory was back: %d %s", resp.StatusCode, raw)
	}
}

// Every route that writes an account answers 500 with the code when the
// write fails, and leaves the file as it was.
func TestEveryAccountWriteAnswers500WhileTheStoreCannotBeSaved(t *testing.T) {
	for _, w := range accountWrites {
		t.Run(w.name, func(t *testing.T) {
			s, root := newStoreSite(t, false)
			if err := s.as.CreateUser("bob", testPassword, auth.RoleViewer); err != nil {
				t.Fatal(err)
			}
			req := w.prepare(t, s)
			path := filepath.Join(s.dir, auth.UsersFile)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			logged := captureLog(t)

			mend := breakStore(t, s.dir)
			resp, raw := s.call(t, req.host, req.method, req.path, req.body)
			mend()
			unsavedAnswer(t, resp, raw, root, auth.UsersFile, logged.String())
			if now, _ := os.ReadFile(path); !bytes.Equal(now, before) {
				t.Errorf("the file changed: %q", now)
			}
		})
	}
}
