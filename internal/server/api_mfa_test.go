package server

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ostiole/internal/audit"
	"ostiole/internal/auth"
	"ostiole/internal/engine"
	"ostiole/internal/nft/nfttest"
	"ostiole/internal/store"
	"ostiole/internal/totp"
	"ostiole/internal/webauthn"
	"ostiole/internal/webauthn/webauthntest"
)

// A passkey needs a host name, and the test server answers on an address.
// Requests meant for a passkey arrive at this name instead, which the client
// sends as the Host header and the software authenticator signs for.
const (
	passkeyHost   = "router.test"
	passkeyOrigin = "http://router.test"
)

// factorSite is a server with an audit log and its administrator, "admin",
// signed in. Its client keeps the session cookie itself, because a cookie
// jar files cookies by the Host header and a request for passkeyHost would
// not find the one from the test server's address.
type factorSite struct {
	srv     *httptest.Server
	as      *auth.Service
	log     *audit.Log
	dir     string
	session string
	// agent is the User-Agent the client sends, when not empty.
	agent string
}

func newFactorSite(t *testing.T) *factorSite {
	t.Helper()
	dir := t.TempDir()
	eng := engine.New(store.New(dir), &nfttest.Fake{}, nil, slog.New(slog.DiscardHandler))
	as, err := auth.NewService(dir)
	if err != nil {
		t.Fatal(err)
	}
	log := audit.Open(dir)
	srv := httptest.NewServer(Handler(Deps{Engine: eng, Auth: as, Audit: log}))
	t.Cleanup(srv.Close)
	s := &factorSite{srv: srv, as: as, log: log, dir: dir}
	s.expect(t, http.StatusCreated, "", http.MethodPost, "/api/v1/setup", setupBody(t, dir))
	return s
}

// call sends a request as the site's client, arriving at host: the test
// server's own address when that is empty.
func (s *factorSite) call(t *testing.T, host, method, path string, body any) (*http.Response, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, s.srv.URL+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(RequestHeader, RequestHeaderValue)
	if s.agent != "" {
		req.Header.Set("User-Agent", s.agent)
	}
	if host != "" {
		req.Host = host
	}
	if s.session != "" {
		req.AddCookie(&http.Cookie{Name: SessionCookie, Value: s.session})
	}
	resp, err := s.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	for _, c := range resp.Cookies() {
		if c.Name == SessionCookie {
			s.session = c.Value
		}
	}
	raw, _ := io.ReadAll(resp.Body)
	return resp, raw
}

// expect is call that fails the test unless the status is the wanted one.
func (s *factorSite) expect(t *testing.T, status int, host, method, path string, body any) []byte {
	t.Helper()
	resp, raw := s.call(t, host, method, path, body)
	if resp.StatusCode != status {
		t.Fatalf("%s %s: %d %s, want %d", method, path, resp.StatusCode, raw, status)
	}
	return raw
}

// refused checks that a request is turned down with the status and the words.
func (s *factorSite) refused(t *testing.T, status int, message, host, method, path string, body any) {
	t.Helper()
	resp, raw := s.call(t, host, method, path, body)
	if resp.StatusCode != status || errorOf(raw) != message {
		t.Errorf("%s %s: %d %s, want %d %q", method, path, resp.StatusCode, raw, status, message)
	}
}

func errorOf(raw []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(raw, &e)
	return e.Error
}

func jsonOf[T any](t *testing.T, raw []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	return v
}

func sessionCookieOf(resp *http.Response) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == SessionCookie && c.Value != "" {
			return c
		}
	}
	return nil
}

func (s *factorSite) signOut(t *testing.T) {
	t.Helper()
	s.expect(t, http.StatusNoContent, "", http.MethodPost, "/api/v1/auth/logout", nil)
}

func (s *factorSite) signIn(t *testing.T, host, user string) (*http.Response, []byte) {
	t.Helper()
	return s.call(t, host, http.MethodPost, "/api/v1/auth/login", credentials{Username: user, Password: testPassword})
}

// stepTwo is what a sign-in that passed the password answers with.
type stepTwo struct {
	Token    string `json:"token"`
	TOTP     bool   `json:"totp"`
	Passkeys bool   `json:"passkeys"`
	RPID     string `json:"rpId"`
}

// asked signs in as admin and gives the second step that is asked for,
// failing if a session came instead.
func (s *factorSite) asked(t *testing.T, host string) stepTwo {
	t.Helper()
	resp, raw := s.signIn(t, host, "admin")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sign in as admin: %d %s", resp.StatusCode, raw)
	}
	if c := sessionCookieOf(resp); c != nil {
		t.Fatalf("the password alone made a session: %+v", c)
	}
	step := jsonOf[struct {
		Pending *stepTwo `json:"pending"`
	}](t, raw)
	if step.Pending == nil || step.Pending.Token == "" {
		t.Fatalf("no second step in %s", raw)
	}
	return *step.Pending
}

func (s *factorSite) codeSignIn(t *testing.T, pending, code string) (*http.Response, []byte) {
	t.Helper()
	return s.call(t, "", http.MethodPost, "/api/v1/auth/login/totp", map[string]string{"pending": pending, "code": code})
}

// passkeySignIn asks for the challenge of a pending sign-in and answers it as
// a browser at passkeyHost would, claiming origin.
func (s *factorSite) passkeySignIn(t *testing.T, pending, origin string, key *webauthntest.Authenticator) (*http.Response, []byte) {
	t.Helper()
	raw := s.expect(t, http.StatusOK, passkeyHost, http.MethodPost, "/api/v1/auth/login/passkey/options", map[string]string{"pending": pending})
	return s.call(t, passkeyHost, http.MethodPost, "/api/v1/auth/login/passkey", map[string]any{
		"pending": pending, "credential": key.Assert(jsonOf[map[string]any](t, raw), origin),
	})
}

// addPasskey makes a passkey for the signed-in account on passkeyHost.
func (s *factorSite) addPasskey(t *testing.T, name string, key *webauthntest.Authenticator) passkeyView {
	t.Helper()
	raw := s.expect(t, http.StatusOK, passkeyHost, http.MethodPost, "/api/v1/auth/mfa/passkeys/options", withPassword)
	raw = s.expect(t, http.StatusCreated, passkeyHost, http.MethodPost, "/api/v1/auth/mfa/passkeys", map[string]any{
		"name": name, "credential": key.Register(jsonOf[map[string]any](t, raw), passkeyOrigin),
	})
	return jsonOf[passkeyView](t, raw)
}

// withPassword is the body of a request that asks for the account's password.
var withPassword = map[string]string{"password": testPassword}

// enableTOTP gives an account an authenticator app, and returns its secret.
func (s *factorSite) enableTOTP(t *testing.T, user string) string {
	t.Helper()
	secret, err := totp.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.as.EnableTOTP(user, secret, time.Now()); err != nil {
		t.Fatal(err)
	}
	return secret
}

// events lists what was recorded under an action, oldest first.
func (s *factorSite) events(t *testing.T, action string) []audit.Event {
	t.Helper()
	all, err := s.log.Events()
	if err != nil {
		t.Fatal(err)
	}
	var out []audit.Event
	for _, e := range all {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

// sessionBody is the account as sign-in and /auth/me describe it.
type sessionBody struct {
	Username    string    `json:"username"`
	MFA         bool      `json:"mfa"`
	BypassUntil time.Time `json:"bypassUntil"`
	BypassBy    string    `json:"bypassBy"`
}

// factorState is what /auth/mfa says.
type factorState struct {
	TOTP *struct {
		EnabledAt time.Time `json:"enabledAt"`
		LastUsed  time.Time `json:"lastUsed"`
	} `json:"totp"`
	Passkeys []struct {
		ID       string    `json:"id"`
		Name     string    `json:"name"`
		RPID     string    `json:"rpId"`
		LastUsed time.Time `json:"lastUsed"`
	} `json:"passkeys"`
	RPID        string    `json:"rpId"`
	BypassUntil time.Time `json:"bypassUntil"`
	BypassBy    string    `json:"bypassBy"`
}

func (s *factorSite) state(t *testing.T, host string) (factorState, []byte) {
	t.Helper()
	raw := s.expect(t, http.StatusOK, host, http.MethodGet, "/api/v1/auth/mfa", nil)
	return jsonOf[factorState](t, raw), raw
}

// codeAt is the code an authenticator app shows steps 30 second steps from now.
// A test sending a code twice keeps the first: a later call can fall in the next step.
func codeAt(t *testing.T, secret string, steps int64) string {
	t.Helper()
	code, err := totp.Code(secret, totp.Step(time.Now())+steps)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// wrongCode is a six digit code that is right at none of the steps near now.
func wrongCode(t *testing.T, secret string) string {
	t.Helper()
	right := map[string]bool{}
	for steps := int64(-3); steps <= 3; steps++ {
		right[codeAt(t, secret, steps)] = true
	}
	for _, code := range []string{"000000", "111111"} {
		if !right[code] {
			return code
		}
	}
	t.Fatal("every wrong code was right")
	return ""
}

func TestSignInWithAnAuthenticatorAppTakesTheCode(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	secret := s.enableTOTP(t, "admin")
	s.signOut(t)

	step := s.asked(t, "")
	if !step.TOTP || step.Passkeys || step.RPID != "" {
		t.Errorf("second step = %+v, want the app alone, reached by address", step)
	}
	s.refused(t, http.StatusUnauthorized, "authentication required", "", http.MethodGet, "/api/v1/auth/me", nil)
	if n := len(s.events(t, audit.SignIn)); n != 0 {
		t.Errorf("%d sign-ins recorded before the code", n)
	}
	// By address there is no passkey to ask for.
	s.refused(t, http.StatusBadRequest, errNeedsAName.Error(), "", http.MethodPost, "/api/v1/auth/login/passkey/options", map[string]string{"pending": step.Token})

	resp, raw := s.codeSignIn(t, step.Token, wrongCode(t, secret))
	if resp.StatusCode != http.StatusUnauthorized || errorOf(raw) != "invalid code" || sessionCookieOf(resp) != nil {
		t.Fatalf("wrong code: %d %s", resp.StatusCode, raw)
	}
	code := codeAt(t, secret, 0)
	resp, raw = s.codeSignIn(t, step.Token, code)
	if resp.StatusCode != http.StatusOK || sessionCookieOf(resp) == nil {
		t.Fatalf("right code: %d %s", resp.StatusCode, raw)
	}
	if me := jsonOf[sessionBody](t, raw); me.Username != "admin" || !me.MFA {
		t.Errorf("session = %+v", me)
	}
	s.expect(t, http.StatusOK, "", http.MethodGet, "/api/v1/auth/me", nil)
	if got := s.events(t, audit.SignIn); len(got) != 1 || got[0].By.Name != "admin" || got[0].By.Kind != audit.Account {
		t.Errorf("sign-ins recorded = %+v, want admin's, once", got)
	}
	s.refused(t, http.StatusUnauthorized, "authentication required", "", http.MethodPost, "/api/v1/auth/login/totp",
		map[string]string{"pending": step.Token, "code": code})

	// The code that signed in is spent for the rest of its half minute.
	s.signOut(t)
	again := s.asked(t, "")
	resp, raw = s.codeSignIn(t, again.Token, code)
	if resp.StatusCode != http.StatusUnauthorized || errorOf(raw) != auth.ErrCodeUsed.Error() || sessionCookieOf(resp) != nil {
		t.Errorf("a code used twice: %d %s", resp.StatusCode, raw)
	}
}

func TestFiveWrongCodesEndTheSignIn(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	secret := s.enableTOTP(t, "admin")
	s.signOut(t)
	step := s.asked(t, "")

	for i := range auth.MaxFailures {
		resp, raw := s.codeSignIn(t, step.Token, wrongCode(t, secret))
		if resp.StatusCode != http.StatusUnauthorized || errorOf(raw) != "invalid code" {
			t.Fatalf("wrong code %d: %d %s", i+1, resp.StatusCode, raw)
		}
	}
	// The right code is too late, and the password is turned away from the
	// address that guessed.
	s.refused(t, http.StatusTooManyRequests, auth.ErrRateLimited.Error(), "", http.MethodPost, "/api/v1/auth/login/totp",
		map[string]string{"pending": step.Token, "code": codeAt(t, secret, 0)})
	if _, _, ok := s.as.PendingUser(step.Token); ok {
		t.Error("the step is still open after five wrong codes")
	}
	if resp, raw := s.signIn(t, "", "admin"); resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("password after five wrong codes: %d %s, want 429", resp.StatusCode, raw)
	}
	if n := len(s.events(t, audit.SignIn)); n != 0 {
		t.Errorf("%d sign-ins recorded", n)
	}
}

// A code checked against an app that was replaced or removed before the spend
// is answered as a wrong code, and counted. The store does not change an app
// on cue, so the spend is swapped for one that changes it first. These tests
// are not parallel because they swap a variable.
func TestACodeForAnAppThatChangedIsAWrongCode(t *testing.T) {
	replace := func(t *testing.T, svc *auth.Service) {
		secret, err := totp.NewSecret()
		if err != nil {
			t.Error(err)
			return
		}
		if err := svc.EnableTOTP("admin", secret, time.Now()); err != nil {
			t.Error(err)
		}
	}
	remove := func(t *testing.T, svc *auth.Service) {
		if err := svc.ClearMFA("admin"); err != nil {
			t.Error(err)
		}
	}
	rows := []struct {
		name   string
		change func(t *testing.T, svc *auth.Service)
	}{
		{"replaced", replace},
		{"removed", remove},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			s := newFactorSite(t)
			secret := s.enableTOTP(t, "admin")
			s.signOut(t)
			step := s.asked(t, "")

			was := useTOTPStep
			t.Cleanup(func() { useTOTPStep = was })
			useTOTPStep = func(svc *auth.Service, user, secret string, step int64) error {
				row.change(t, svc)
				return was(svc, user, secret, step)
			}
			resp, raw := s.codeSignIn(t, step.Token, codeAt(t, secret, 0))
			if resp.StatusCode != http.StatusUnauthorized || errorOf(raw) != "invalid code" || sessionCookieOf(resp) != nil {
				t.Errorf("a code for an app that changed: %d %s, want 401 \"invalid code\" and no session", resp.StatusCode, raw)
			}
			if got, _ := s.as.MFAOf("admin"); row.name == "replaced" && (got == nil || got.LastStep != 0) {
				t.Errorf("the new app after the refusal: %+v, want its last step untouched", got)
			}
			if n := len(s.events(t, audit.SignIn)); n != 0 {
				t.Errorf("%d sign-ins recorded", n)
			}
			failuresCounted(t, s.as, "127.0.0.1")
		})
	}
}

func TestABypassSkipsTheSecondStep(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	s.enableTOTP(t, "admin")
	s.signOut(t)

	until := time.Now().Add(time.Minute).UTC().Truncate(time.Second)
	if err := auth.WriteBypass(s.dir, auth.Bypass{Until: until, By: "root"}); err != nil {
		t.Fatal(err)
	}
	resp, raw := s.signIn(t, "", "admin")
	if resp.StatusCode != http.StatusOK || sessionCookieOf(resp) == nil {
		t.Fatalf("sign-in during a bypass: %d %s", resp.StatusCode, raw)
	}
	if me := jsonOf[sessionBody](t, raw); !me.MFA || !me.BypassUntil.Equal(until) || me.BypassBy != "root" {
		t.Errorf("session during a bypass = %+v", me)
	}
	if state, _ := s.state(t, ""); state.TOTP == nil || !state.BypassUntil.Equal(until) || state.BypassBy != "root" {
		t.Errorf("MFA during a bypass = %+v", state)
	}
	s.signOut(t)

	if err := auth.ClearBypass(s.dir); err != nil {
		t.Fatal(err)
	}
	s.asked(t, "")
	if err := auth.WriteBypass(s.dir, auth.Bypass{Until: time.Now().Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	s.asked(t, "")
}

func TestSettingUpAnAuthenticatorApp(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)

	made := jsonOf[struct {
		Secret string `json:"secret"`
		URI    string `json:"uri"`
	}](t, s.expect(t, http.StatusOK, "", http.MethodPost, "/api/v1/auth/mfa/totp/start", nil))
	uri, err := url.Parse(made.URI)
	if err != nil {
		t.Fatal(err)
	}
	q := uri.Query()
	if uri.Scheme != "otpauth" || uri.Host != "totp" || uri.Path != "/Ostiole:admin" ||
		q.Get("secret") != made.Secret || q.Get("issuer") != "Ostiole" || q.Get("digits") != "6" || q.Get("period") != "30" {
		t.Errorf("uri = %s", made.URI)
	}
	if state, _ := s.state(t, ""); state.TOTP != nil || s.as.HasMFA("admin") {
		t.Fatal("the app was on before a code was confirmed")
	}

	// A typo costs nothing: the secret waits for the right code.
	s.refused(t, http.StatusBadRequest, "invalid code", "", http.MethodPost, "/api/v1/auth/mfa/totp/confirm", map[string]string{"code": wrongCode(t, made.Secret)})
	if s.as.HasMFA("admin") {
		t.Fatal("a wrong code turned the app on")
	}
	setup := codeAt(t, made.Secret, 0)
	s.expect(t, http.StatusNoContent, "", http.MethodPost, "/api/v1/auth/mfa/totp/confirm", map[string]string{"code": setup})
	state, raw := s.state(t, "")
	if state.TOTP == nil || len(state.Passkeys) != 0 {
		t.Errorf("MFA = %+v", state)
	}
	if strings.Contains(string(raw), made.Secret) {
		t.Errorf("the secret is in the account's page: %s", raw)
	}
	if got := s.events(t, audit.MFATOTP); len(got) != 1 || got[0].By.Name != "admin" {
		t.Errorf("recorded %+v, want the app set up once by admin", got)
	}
	s.refused(t, http.StatusBadRequest, "the setup timed out; start it again", "", http.MethodPost, "/api/v1/auth/mfa/totp/confirm",
		map[string]string{"code": setup})

	// The code that proved the setup is spent, the next one is not.
	s.signOut(t)
	step := s.asked(t, "")
	if resp, raw := s.codeSignIn(t, step.Token, setup); resp.StatusCode != http.StatusUnauthorized || errorOf(raw) != auth.ErrCodeUsed.Error() {
		t.Errorf("the setup's code signed in: %d %s", resp.StatusCode, raw)
	}
	if resp, raw := s.codeSignIn(t, step.Token, codeAt(t, made.Secret, 1)); resp.StatusCode != http.StatusOK {
		t.Errorf("the next code: %d %s", resp.StatusCode, raw)
	}
}

// A setup whose save failed is still there once the store can be written, so
// the app that already holds the secret does not have to be set up again.
func TestASetupWhoseSaveFailedStaysForAnotherTry(t *testing.T) {
	s, _ := newStoreSite(t, false)
	made := jsonOf[struct {
		Secret string `json:"secret"`
	}](t, s.expect(t, http.StatusOK, "", http.MethodPost, "/api/v1/auth/mfa/totp/start", nil))
	confirm := func(steps int64) (*http.Response, []byte) {
		return s.call(t, "", http.MethodPost, "/api/v1/auth/mfa/totp/confirm", map[string]string{"code": codeAt(t, made.Secret, steps)})
	}

	mend := breakStore(t, s.dir)
	resp, raw := confirm(0)
	mend()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("confirm while the store could not be saved: %d %s", resp.StatusCode, raw)
	}
	if s.as.HasMFA("admin") {
		t.Fatal("the app was on after a failed save")
	}
	if resp, raw := confirm(1); resp.StatusCode != http.StatusNoContent {
		t.Errorf("confirm once the store was back: %d %s", resp.StatusCode, raw)
	}
	if !s.as.HasMFA("admin") {
		t.Error("the app is off")
	}
}

func TestAPasskeyNeedsTheAppAndAName(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	s.refused(t, http.StatusBadRequest, auth.ErrTOTPFirst.Error(), passkeyHost, http.MethodPost, "/api/v1/auth/mfa/passkeys/options", withPassword)

	s.enableTOTP(t, "admin")
	s.refused(t, http.StatusBadRequest, errNeedsAName.Error(), "", http.MethodPost, "/api/v1/auth/mfa/passkeys/options", withPassword)
	options := jsonOf[struct {
		PublicKey struct {
			RP struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"rp"`
			User struct {
				Name string `json:"name"`
			} `json:"user"`
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}](t, s.expect(t, http.StatusOK, passkeyHost+":8443", http.MethodPost, "/api/v1/auth/mfa/passkeys/options", withPassword)).PublicKey
	if options.RP.ID != passkeyHost || options.RP.Name != "Ostiole" || options.User.Name != "admin" || options.Challenge == "" {
		t.Errorf("creation options = %+v", options)
	}

	// The name is looked at before the browser's answer is.
	for name, message := range map[string]string{
		"":                      "the name must be 1 to 40 characters",
		"   ":                   "the name must be 1 to 40 characters",
		strings.Repeat("a", 41): "the name must be 1 to 40 characters",
		"laptop\x1b[2J":         "the name may not contain control characters",
		"tab\there":             "the name may not contain control characters",
		strings.Repeat("é", 41): "the name must be 1 to 40 characters",
	} {
		s.refused(t, http.StatusBadRequest, message, passkeyHost, http.MethodPost, "/api/v1/auth/mfa/passkeys",
			map[string]any{"name": name, "credential": map[string]any{}})
	}
}

func TestAPasskeyCannotBeAddedOnceTheAppIsGone(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	s.enableTOTP(t, "admin")
	options := s.expect(t, http.StatusOK, passkeyHost, http.MethodPost, "/api/v1/auth/mfa/passkeys/options", withPassword)
	if err := s.as.ClearMFA("admin"); err != nil {
		t.Fatal(err)
	}
	s.refused(t, http.StatusBadRequest, auth.ErrTOTPFirst.Error(), passkeyHost, http.MethodPost, "/api/v1/auth/mfa/passkeys",
		map[string]any{"name": "Work laptop", "credential": webauthntest.New("es256").Register(jsonOf[map[string]any](t, options), passkeyOrigin)})
	if s.as.HasMFA("admin") {
		t.Error("a passkey was kept for an account with no authenticator app")
	}
}

func TestAddingAPasskeyAndSigningInWithIt(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	s.enableTOTP(t, "admin")
	key := webauthntest.New("es256")

	added := s.addPasskey(t, "Work laptop", key)
	if added.Name != "Work laptop" || added.RPID != passkeyHost || added.ID != b64url(key.CredentialID) {
		t.Errorf("added passkey = %+v", added)
	}
	state, raw := s.state(t, passkeyHost)
	if state.TOTP == nil || len(state.Passkeys) != 1 || state.Passkeys[0].ID != added.ID || state.RPID != passkeyHost {
		t.Errorf("MFA = %+v", state)
	}
	if strings.Contains(string(raw), "publicKey") || strings.Contains(string(raw), "signCount") {
		t.Errorf("the account's page carries the passkey's key: %s", raw)
	}
	if got := s.events(t, audit.PasskeyAdd); len(got) != 1 || got[0].Target != "Work laptop" || got[0].By.Name != "admin" {
		t.Errorf("recorded %+v, want the passkey added once by admin", got)
	}
	// The same device cannot be added twice.
	options := s.expect(t, http.StatusOK, passkeyHost, http.MethodPost, "/api/v1/auth/mfa/passkeys/options", withPassword)
	s.refused(t, http.StatusBadRequest, "that passkey is already registered", passkeyHost, http.MethodPost, "/api/v1/auth/mfa/passkeys",
		map[string]any{"name": "Again", "credential": key.Register(jsonOf[map[string]any](t, options), passkeyOrigin)})

	s.signOut(t)
	step := s.asked(t, passkeyHost)
	if !step.TOTP || !step.Passkeys || step.RPID != passkeyHost {
		t.Errorf("second step by name = %+v", step)
	}
	byAddress := s.asked(t, "")
	if !byAddress.TOTP || byAddress.Passkeys || byAddress.RPID != "" {
		t.Errorf("second step by address = %+v", byAddress)
	}

	key.SignCount = 3
	resp, raw := s.passkeySignIn(t, step.Token, passkeyOrigin, key)
	if resp.StatusCode != http.StatusOK || sessionCookieOf(resp) == nil {
		t.Fatalf("sign-in with the passkey: %d %s", resp.StatusCode, raw)
	}
	if me := jsonOf[sessionBody](t, raw); me.Username != "admin" || !me.MFA {
		t.Errorf("session = %+v", me)
	}
	if got := s.events(t, audit.SignIn); len(got) != 1 {
		t.Errorf("sign-ins recorded = %+v, want one", got)
	}
	if state, _ := s.state(t, passkeyHost); state.Passkeys[0].LastUsed.IsZero() {
		t.Error("the passkey does not say it was used")
	}
	s.refused(t, http.StatusUnauthorized, "authentication required", passkeyHost, http.MethodPost, "/api/v1/auth/login/passkey/options",
		map[string]string{"pending": step.Token})
}

func TestAPasskeySignInThatDoesNotCheckOut(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	s.enableTOTP(t, "admin")
	key := webauthntest.New("es256")
	s.addPasskey(t, "Phone", key)
	s.signOut(t)

	first := s.asked(t, passkeyHost)
	// Signed for another site, or made by a device the account never added.
	resp, raw := s.passkeySignIn(t, first.Token, "http://elsewhere.test", key)
	if resp.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(errorOf(raw), "passkey refused") || sessionCookieOf(resp) != nil {
		t.Errorf("a passkey signed for another origin: %d %s", resp.StatusCode, raw)
	}
	resp, raw = s.passkeySignIn(t, first.Token, passkeyOrigin, webauthntest.New("es256"))
	if resp.StatusCode != http.StatusUnauthorized || errorOf(raw) != auth.ErrNoSuchPasskey.Error() {
		t.Errorf("a passkey the account does not have: %d %s", resp.StatusCode, raw)
	}
	key.SignCount = 4
	if resp, raw = s.passkeySignIn(t, first.Token, passkeyOrigin, key); resp.StatusCode != http.StatusOK {
		t.Fatalf("the real passkey, after those: %d %s", resp.StatusCode, raw)
	}

	// A device whose counter has not moved is a copy of one that has.
	s.signOut(t)
	second := s.asked(t, passkeyHost)
	resp, raw = s.passkeySignIn(t, second.Token, passkeyOrigin, key)
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(errorOf(raw), "counter") {
		t.Errorf("a passkey whose counter stood still: %d %s", resp.StatusCode, raw)
	}
	key.SignCount = 5
	if resp, raw = s.passkeySignIn(t, second.Token, passkeyOrigin, key); resp.StatusCode != http.StatusOK {
		t.Errorf("the counter moving on: %d %s", resp.StatusCode, raw)
	}
}

func TestFiveBadPasskeysEndTheSignIn(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	s.enableTOTP(t, "admin")
	key := webauthntest.New("es256")
	s.addPasskey(t, "Work laptop", key)
	s.signOut(t)
	step := s.asked(t, passkeyHost)

	for i := range auth.MaxFailures {
		resp, raw := s.passkeySignIn(t, step.Token, "http://elsewhere.test", key)
		if resp.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(errorOf(raw), "passkey refused") {
			t.Fatalf("bad passkey %d: %d %s", i+1, resp.StatusCode, raw)
		}
	}
	s.refused(t, http.StatusTooManyRequests, auth.ErrRateLimited.Error(), passkeyHost, http.MethodPost, "/api/v1/auth/login/passkey/options",
		map[string]string{"pending": step.Token})
	if _, _, ok := s.as.PendingUser(step.Token); ok {
		t.Error("the step is still open after five bad passkeys")
	}
}

// failuresCounted checks that the address has had exactly one failure
// counted since the test began: four more do not block it, a fifth does.
func failuresCounted(t *testing.T, as *auth.Service, address string) {
	t.Helper()
	for range auth.MaxFailures - 2 {
		_ = as.Authenticate("", "not the password", address)
	}
	if as.Blocked(address) {
		t.Error("the address is blocked with more than one failure counted")
	}
	_ = as.Authenticate("", "not the password", address)
	if !as.Blocked(address) {
		t.Error("the refusal was not counted as a failure")
	}
}

// A count that rose under the sign-in, between the check and the write, is
// refused as a counter that stood still is. The store does not move a count
// on cue, so the write is swapped for one that raises it first. These tests
// are not parallel because they swap a variable.
func TestAPasskeyCountThatLostARaceIsRefused(t *testing.T) {
	rows := []struct {
		name   string
		signIn func(t *testing.T, s *factorSite, key *webauthntest.Authenticator) (*http.Response, []byte)
	}{
		{"after the password", func(t *testing.T, s *factorSite, key *webauthntest.Authenticator) (*http.Response, []byte) {
			return s.passkeySignIn(t, s.asked(t, passkeyHost).Token, passkeyOrigin, key)
		}},
		{"a passkey alone", func(t *testing.T, s *factorSite, key *webauthntest.Authenticator) (*http.Response, []byte) {
			return s.passkeyAloneSignIn(t, s.start(t), key)
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			s := newFactorSite(t)
			s.enableTOTP(t, "admin")
			key := webauthntest.New("es256")
			added := s.addPasskey(t, "Phone", key)
			s.signOut(t)
			key.SignCount = 1

			was := passkeyUsed
			t.Cleanup(func() { passkeyUsed = was })
			passkeyUsed = func(svc *auth.Service, user, id string, count uint32, at time.Time) error {
				if err := svc.PasskeyUsed(user, id, 5, at); err != nil {
					t.Error(err)
				}
				return was(svc, user, id, count, at)
			}
			resp, raw := row.signIn(t, s, key)
			if want := "passkey refused: " + webauthn.ErrCounter.Error(); resp.StatusCode != http.StatusUnauthorized || errorOf(raw) != want || sessionCookieOf(resp) != nil {
				t.Errorf("a count that lost a race: %d %s, want 401 %q and no session", resp.StatusCode, raw, want)
			}
			if got := s.as.Passkeys("admin"); len(got) != 1 || got[0].ID != added.ID || got[0].SignCount != 5 {
				t.Errorf("passkeys after the refusal: %+v, want the count the other write left", got)
			}
			if n := len(s.events(t, audit.SignIn)); n != 0 {
				t.Errorf("%d sign-ins recorded", n)
			}
			failuresCounted(t, s.as, "127.0.0.1")
		})
	}
}

func TestRemovingAPasskey(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	s.enableTOTP(t, "admin")
	added := s.addPasskey(t, "Work laptop", webauthntest.New("es256"))

	s.expect(t, http.StatusNoContent, "", http.MethodDelete, "/api/v1/auth/mfa/passkeys/"+added.ID, nil)
	if state, _ := s.state(t, passkeyHost); state.TOTP == nil || len(state.Passkeys) != 0 {
		t.Errorf("MFA after the removal = %+v, want the app alone", state)
	}
	if got := s.events(t, audit.PasskeyRemove); len(got) != 1 || got[0].Target != "Work laptop" {
		t.Errorf("recorded %+v, want the removal of Work laptop", got)
	}
	s.refused(t, http.StatusNotFound, auth.ErrNoSuchPasskey.Error(), "", http.MethodDelete, "/api/v1/auth/mfa/passkeys/"+added.ID, nil)

	s.signOut(t)
	if step := s.asked(t, passkeyHost); step.Passkeys {
		t.Errorf("a removed passkey is still offered: %+v", step)
	}
}

func TestAnAdminClearsAnotherAccountsMFA(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	if err := s.as.CreateUser("watcher", testPassword, auth.RoleViewer); err != nil {
		t.Fatal(err)
	}
	secret := s.enableTOTP(t, "watcher")
	s.enableTOTP(t, "admin")
	key := auth.Passkey{ID: "d2F0Y2hlcg", Name: "Pocket key", PublicKey: "cHVibGlj", RPID: passkeyHost}
	if err := s.as.AddPasskey("watcher", key); err != nil {
		t.Fatal(err)
	}

	type mfaRow struct {
		TOTP     bool `json:"totp"`
		Passkeys int  `json:"passkeys"`
	}
	rows := func(raw []byte) map[string]mfaRow {
		out := map[string]mfaRow{}
		for _, r := range jsonOf[[]struct {
			Username string `json:"username"`
			MFA      mfaRow `json:"mfa"`
		}](t, raw) {
			out[r.Username] = r.MFA
		}
		return out
	}
	raw := s.expect(t, http.StatusOK, "", http.MethodGet, "/api/v1/users", nil)
	if got, want := rows(raw), (map[string]mfaRow{"admin": {TOTP: true}, "watcher": {TOTP: true, Passkeys: 1}}); !maps.Equal(got, want) {
		t.Errorf("MFA in the account list = %+v, want %+v", got, want)
	}
	for _, leak := range []string{secret, key.ID, key.PublicKey, key.Name, "hash"} {
		if strings.Contains(string(raw), leak) {
			t.Errorf("the account list carries %q: %s", leak, raw)
		}
	}

	// Your own goes through the password.
	resp, body := s.call(t, "", http.MethodDelete, "/api/v1/users/admin/mfa", nil)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(errorOf(body), "password") || !s.as.HasMFA("admin") {
		t.Errorf("clearing your own: %d %s", resp.StatusCode, body)
	}

	raw = s.expect(t, http.StatusOK, "", http.MethodDelete, "/api/v1/users/watcher/mfa", nil)
	if got, want := rows(raw), (map[string]mfaRow{"admin": {TOTP: true}, "watcher": {}}); !maps.Equal(got, want) {
		t.Errorf("MFA in the account list after the clear = %+v, want %+v", got, want)
	}
	if s.as.HasMFA("watcher") {
		t.Error("the account kept its MFA")
	}
	cleared := s.events(t, audit.AccountMFAClear)
	if len(cleared) != 1 || cleared[0].Target != "watcher" || cleared[0].By.Name != "admin" {
		t.Errorf("recorded %+v, want watcher's cleared by admin", cleared)
	}
	page := jsonOf[struct {
		Entries []struct {
			Action string `json:"action"`
			Text   string `json:"text"`
		} `json:"entries"`
	}](t, s.expect(t, http.StatusOK, "", http.MethodGet, "/api/v1/audit", nil))
	var text string
	for _, e := range page.Entries {
		if e.Action == audit.AccountMFAClear {
			text = e.Text
		}
	}
	if text != "Turned off multi-factor authentication for watcher" {
		t.Errorf("the audit page says %q", text)
	}

	// Nothing left to clear is not worth a line in the log.
	s.expect(t, http.StatusOK, "", http.MethodDelete, "/api/v1/users/watcher/mfa", nil)
	if n := len(s.events(t, audit.AccountMFAClear)); n != 1 {
		t.Errorf("%d clears recorded, want one", n)
	}
	if resp, body := s.call(t, "", http.MethodDelete, "/api/v1/users/ghost/mfa", nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("clearing an account that is not there: %d %s", resp.StatusCode, body)
	}

	s.signOut(t)
	if resp, body := s.signIn(t, "", "watcher"); resp.StatusCode != http.StatusOK || sessionCookieOf(resp) == nil {
		t.Errorf("sign-in after the clear: %d %s", resp.StatusCode, body)
	}
}

func TestTurningMFAOffAsksForThePassword(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	s.enableTOTP(t, "admin")

	s.refused(t, http.StatusUnauthorized, auth.ErrInvalidCredentials.Error(), "", http.MethodPost, "/api/v1/auth/mfa/clear",
		map[string]string{"password": "not the password"})
	if !s.as.HasMFA("admin") {
		t.Fatal("a wrong password turned MFA off")
	}
	s.expect(t, http.StatusNoContent, "", http.MethodPost, "/api/v1/auth/mfa/clear", map[string]string{"password": testPassword})
	if s.as.HasMFA("admin") {
		t.Error("MFA is still on")
	}
	if got := s.events(t, audit.MFAClear); len(got) != 1 || got[0].By.Name != "admin" {
		t.Errorf("recorded %+v, want admin's turned off once", got)
	}

	s.signOut(t)
	resp, raw := s.signIn(t, "", "admin")
	if resp.StatusCode != http.StatusOK || sessionCookieOf(resp) == nil || jsonOf[sessionBody](t, raw).MFA {
		t.Errorf("sign-in after turning it off: %d %s", resp.StatusCode, raw)
	}
}

func TestADeadSignInIsRefusedAtEveryStep(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	for path, body := range map[string]any{
		"/api/v1/auth/login/totp":            map[string]string{"pending": "gone", "code": "123456"},
		"/api/v1/auth/login/passkey/options": map[string]string{"pending": "gone"},
		"/api/v1/auth/login/passkey":         map[string]any{"pending": "gone", "credential": map[string]any{}},
	} {
		s.refused(t, http.StatusUnauthorized, "authentication required", passkeyHost, http.MethodPost, path, body)
	}
}

func TestPasskeysAreBoundToTheHostName(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		host, rpID, origin string
		tls                bool
	}{
		{"router.test", "router.test", "http://router.test", false},
		{"router.test:8443", "router.test", "http://router.test:8443", false},
		{"Router.Test", "router.test", "http://router.test", false},
		{"router.test", "router.test", "https://router.test", true},
		{"192.0.2.1", "", "http://192.0.2.1", false},
		{"192.0.2.1:8443", "", "http://192.0.2.1:8443", false},
		{"[2001:db8::1]:8443", "", "http://[2001:db8::1]:8443", false},
		{"[2001:db8::1]", "", "http://[2001:db8::1]", false},
	} {
		r := &http.Request{Host: tc.host}
		if tc.tls {
			r.TLS = &tls.ConnectionState{}
		}
		if got := relyingParty(r).ID; got != tc.rpID {
			t.Errorf("host %q: relying party %q, want %q", tc.host, got, tc.rpID)
		}
		if got := originOf(r); got != tc.origin {
			t.Errorf("host %q: origin %q, want %q", tc.host, got, tc.origin)
		}
	}
}

func TestTheMFAEntriesReadAsSentences(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		event audit.Event
		want  string
	}{
		{audit.Event{Action: audit.MFATOTP}, "Set up an authenticator app"},
		{audit.Event{Action: audit.MFAClear}, "Turned off multi-factor authentication"},
		{audit.Event{Action: audit.PasskeyAdd, Target: "Work laptop"}, "Added the passkey Work laptop"},
		{audit.Event{Action: audit.PasskeyRemove, Target: "Work laptop"}, "Removed the passkey Work laptop"},
		{audit.Event{Action: audit.PasskeyRename, Target: "Work laptop", Detail: "Desk key"}, "Renamed the passkey Work laptop to Desk key"},
		{audit.Event{Action: audit.MFAPasskeyLogin, Detail: "on"}, "Turned on passkey sign-in"},
		{audit.Event{Action: audit.MFAPasskeyLogin, Detail: "off"}, "Turned off passkey sign-in"},
		{audit.Event{Action: audit.SignIn, Detail: "passkey"}, "Signed in with a passkey"},
		{audit.Event{Action: audit.SignIn}, "Signed in"},
		{audit.Event{Action: audit.AccountMFAClear, Target: "watcher"}, "Turned off multi-factor authentication for watcher"},
		{audit.Event{Action: audit.MFABypass, Detail: "15m0s"}, "Bypassed MFA for 15 minutes"},
		{audit.Event{Action: audit.MFABypass, Detail: "3600"}, "Bypassed MFA for 1 hour"},
		{audit.Event{Action: audit.MFABypass, Detail: "45s"}, "Bypassed MFA for 45 seconds"},
		{audit.Event{Action: audit.MFABypass}, "Bypassed MFA"},
		{audit.Event{Action: audit.MFABypassEnd}, "Ended the MFA bypass"},
	} {
		if got := tc.event.Sentence(); got != tc.want {
			t.Errorf("%s reads %q, want %q", tc.event.Action, got, tc.want)
		}
	}
}

// passkeyAlone is what login/start offers: a token and the request options.
type passkeyAlone struct {
	Token     string         `json:"token"`
	PublicKey map[string]any `json:"publicKey"`
}

// start opens a sign-in with a passkey alone at passkeyHost.
func (s *factorSite) start(t *testing.T) passkeyAlone {
	t.Helper()
	return jsonOf[passkeyAlone](t, s.expect(t, http.StatusOK, passkeyHost, http.MethodPost, "/api/v1/auth/login/start", nil))
}

// passkeyAloneSignIn answers what login/start offered as a browser at
// passkeyHost would.
func (s *factorSite) passkeyAloneSignIn(t *testing.T, offer passkeyAlone, key *webauthntest.Authenticator) (*http.Response, []byte) {
	t.Helper()
	return s.finishAlone(t, offer.Token, key.Assert(map[string]any{"publicKey": offer.PublicKey}, passkeyOrigin))
}

func (s *factorSite) finishAlone(t *testing.T, token string, credential webauthn.AssertionResponse) (*http.Response, []byte) {
	t.Helper()
	return s.call(t, passkeyHost, http.MethodPost, "/api/v1/auth/login/passkey", map[string]any{"pending": token, "credential": credential})
}

func TestSigningInWithAPasskeyAlone(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	secret := s.enableTOTP(t, "admin")
	key := webauthntest.New("es256")
	added := s.addPasskey(t, "Work laptop", key)
	s.signOut(t)

	offer := s.start(t)
	if offer.Token == "" || offer.PublicKey["rpId"] != passkeyHost {
		t.Fatalf("offer = %+v", offer)
	}
	if uv := offer.PublicKey["userVerification"]; uv != "required" {
		t.Errorf("userVerification = %v, want required", uv)
	}
	// No passkey is named, so the browser offers each it keeps for the host name.
	if allow, ok := offer.PublicKey["allowCredentials"].([]any); !ok || len(allow) != 0 {
		t.Errorf("allowCredentials = %v, want an empty list", offer.PublicKey["allowCredentials"])
	}
	if n := len(s.events(t, audit.SignIn)); n != 0 {
		t.Errorf("%d sign-ins recorded before the passkey answered", n)
	}

	key.SignCount = 1
	resp, raw := s.passkeyAloneSignIn(t, offer, key)
	if resp.StatusCode != http.StatusOK || sessionCookieOf(resp) == nil {
		t.Fatalf("sign-in with the passkey alone: %d %s", resp.StatusCode, raw)
	}
	if me := jsonOf[sessionBody](t, raw); me.Username != "admin" {
		t.Errorf("session = %+v", me)
	}
	s.expect(t, http.StatusOK, "", http.MethodGet, "/api/v1/auth/me", nil)
	if got := s.events(t, audit.SignIn); len(got) != 1 || got[0].Detail != "passkey" || got[0].By.Name != "admin" {
		t.Errorf("sign-ins recorded = %+v, want admin's with a passkey", got)
	}
	if state, _ := s.state(t, passkeyHost); state.Passkeys[0].ID != added.ID || state.Passkeys[0].LastUsed.IsZero() {
		t.Errorf("the passkey does not say it was used: %+v", state.Passkeys)
	}

	// A token that has not passed the password finishes with a passkey or not at all.
	other := s.start(t)
	s.refused(t, http.StatusUnauthorized, "authentication required", "", http.MethodPost, "/api/v1/auth/login/totp",
		map[string]string{"pending": other.Token, "code": codeAt(t, secret, 0)})
	s.refused(t, http.StatusUnauthorized, "authentication required", passkeyHost, http.MethodPost, "/api/v1/auth/login/passkey/options",
		map[string]string{"pending": other.Token})
	if n := len(s.events(t, audit.SignIn)); n != 1 {
		t.Errorf("%d sign-ins recorded, want the one", n)
	}

	// Removing the authenticator app takes the passkey with it.
	s.expect(t, http.StatusNoContent, "", http.MethodPost, "/api/v1/auth/mfa/clear", withPassword)
	s.signOut(t)
	key.SignCount = 2
	if resp, raw := s.passkeyAloneSignIn(t, s.start(t), key); resp.StatusCode != http.StatusUnauthorized || errorOf(raw) != auth.ErrNoSuchPasskey.Error() {
		t.Errorf("the passkey after the clear: %d %s", resp.StatusCode, raw)
	}
}

func TestEachAccountSignsInWithItsOwnPasskey(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	s.enableTOTP(t, "admin")
	desk := webauthntest.New("es256")
	s.addPasskey(t, "Work laptop", desk)
	if err := s.as.CreateUser("watcher", testPassword, auth.RoleViewer); err != nil {
		t.Fatal(err)
	}
	s.signOut(t)
	if resp, raw := s.signIn(t, "", "watcher"); resp.StatusCode != http.StatusOK {
		t.Fatalf("sign in as watcher: %d %s", resp.StatusCode, raw)
	}
	s.enableTOTP(t, "watcher")
	pocket := webauthntest.New("eddsa")
	s.addPasskey(t, "Pocket key", pocket)
	s.signOut(t)

	for _, tc := range []struct {
		key  *webauthntest.Authenticator
		want string
	}{{pocket, "watcher"}, {desk, "admin"}, {pocket, "watcher"}} {
		tc.key.SignCount++
		resp, raw := s.passkeyAloneSignIn(t, s.start(t), tc.key)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("sign-in as %s: %d %s", tc.want, resp.StatusCode, raw)
		}
		if me := jsonOf[sessionBody](t, raw); me.Username != tc.want {
			t.Errorf("signed in as %q, want %q", me.Username, tc.want)
		}
		s.signOut(t)
	}
}

func TestTheSignInPageSaysWhereAPasskeySignsIn(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	offered := func(host string) bool {
		t.Helper()
		return jsonOf[loginPageResponse](t, s.expect(t, http.StatusOK, host, http.MethodGet, "/api/v1/auth/login", nil)).Passkeys
	}
	if offered(passkeyHost) {
		t.Error("a passkey is offered before there is one")
	}
	s.enableTOTP(t, "admin")
	s.addPasskey(t, "Work laptop", webauthntest.New("es256"))
	s.signOut(t)
	if !offered(passkeyHost) {
		t.Error("no passkey is offered where one was made")
	}
	for _, host := range []string{"", "192.0.2.1", "elsewhere.test"} {
		if offered(host) {
			t.Errorf("a passkey is offered at %q", host)
		}
	}
}

func TestLoginStart(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	if err := s.as.CreateUser("watcher", testPassword, auth.RoleViewer); err != nil {
		t.Fatal(err)
	}
	s.signOut(t)

	// WebAuthn has no use for an address.
	for _, host := range []string{"", "192.0.2.1", "[2001:db8::1]:8443"} {
		s.refused(t, http.StatusBadRequest, errNeedsAName.Error(), host, http.MethodPost, "/api/v1/auth/login/start", nil)
	}

	// Each start is its own sign-in, and asking is not counted against the
	// address, though no account has a passkey.
	first, second := s.start(t), s.start(t)
	if first.Token == second.Token || first.PublicKey["challenge"] == second.PublicKey["challenge"] {
		t.Errorf("two starts share a token or a challenge: %+v, %+v", first, second)
	}
	for range 2 * auth.MaxFailures {
		s.start(t)
	}
	if resp, raw := s.signIn(t, "", "watcher"); resp.StatusCode != http.StatusOK {
		t.Errorf("sign-in after many starts: %d %s", resp.StatusCode, raw)
	}
	if got := s.events(t, audit.SignIn); len(got) != 1 {
		t.Errorf("sign-ins recorded = %+v, want watcher's alone", got)
	}

	// An address shut out by the limiter is told so.
	for range auth.MaxFailures {
		s.call(t, "", http.MethodPost, "/api/v1/auth/login", credentials{Username: "watcher", Password: "not the password"})
	}
	s.refused(t, http.StatusTooManyRequests, auth.ErrRateLimited.Error(), passkeyHost, http.MethodPost, "/api/v1/auth/login/start", nil)
}

func TestAPasskeyAloneNeedsTheDeviceToCheckTheUser(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	s.enableTOTP(t, "admin")
	key := webauthntest.New("es256")
	s.addPasskey(t, "Work laptop", key)
	s.signOut(t)

	// After the password a touch is enough.
	key.UserVerified = false
	key.SignCount = 1
	if resp, raw := s.passkeySignIn(t, s.asked(t, passkeyHost).Token, passkeyOrigin, key); resp.StatusCode != http.StatusOK {
		t.Fatalf("second step without verification: %d %s", resp.StatusCode, raw)
	}
	s.signOut(t)

	for i := range auth.MaxFailures {
		key.SignCount++
		resp, raw := s.passkeyAloneSignIn(t, s.start(t), key)
		if resp.StatusCode != http.StatusUnauthorized || errorOf(raw) != "passkey refused: "+errNotVerified.Error() || sessionCookieOf(resp) != nil {
			t.Fatalf("passkey alone without verification %d: %d %s", i+1, resp.StatusCode, raw)
		}
	}
	if n := len(s.events(t, audit.SignIn)); n != 1 {
		t.Errorf("%d sign-ins recorded, want the one after the password", n)
	}
	s.refused(t, http.StatusTooManyRequests, auth.ErrRateLimited.Error(), passkeyHost, http.MethodPost, "/api/v1/auth/login/start", nil)
}

// The passkey names the account, so it has to be one the account holds for
// this host name, and the device has to keep it for that account.
func TestAPasskeyAloneHasToBeTheAccounts(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	s.enableTOTP(t, "admin")
	key := webauthntest.New("es256")
	s.addPasskey(t, "Work laptop", key)
	// A passkey made on another host name is the account's, but not here.
	elsewhere := webauthntest.New("es256")
	raw := s.expect(t, http.StatusOK, "elsewhere.test", http.MethodPost, "/api/v1/auth/mfa/passkeys/options", withPassword)
	s.expect(t, http.StatusCreated, "elsewhere.test", http.MethodPost, "/api/v1/auth/mfa/passkeys", map[string]any{
		"name": "Old laptop", "credential": elsewhere.Register(jsonOf[map[string]any](t, raw), "http://elsewhere.test"),
	})
	if err := s.as.CreateUser("watcher", testPassword, auth.RoleViewer); err != nil {
		t.Fatal(err)
	}
	theirs, err := s.as.UserID("watcher")
	if err != nil {
		t.Fatal(err)
	}
	s.signOut(t)

	answer := func(key *webauthntest.Authenticator, handle *string) (string, webauthn.AssertionResponse) {
		offer := s.start(t)
		key.SignCount++
		cred := key.Assert(map[string]any{"publicKey": offer.PublicKey}, passkeyOrigin)
		if handle != nil {
			cred.Response.UserHandle = *handle
		}
		return offer.Token, cred
	}
	none, other := "", b64url([]byte(theirs))
	for _, tc := range []struct {
		why    string
		key    *webauthntest.Authenticator
		handle *string
		want   string
	}{
		{"a passkey no account holds", webauthntest.New("es256"), nil, auth.ErrNoSuchPasskey.Error()},
		{"a passkey made on another host name", elsewhere, nil, auth.ErrNoSuchPasskey.Error()},
		{"no user handle", key, &none, "passkey refused: " + errNotItsHandle.Error()},
		{"another account's user handle", key, &other, "passkey refused: " + errNotItsHandle.Error()},
	} {
		token, cred := answer(tc.key, tc.handle)
		resp, raw := s.finishAlone(t, token, cred)
		if resp.StatusCode != http.StatusUnauthorized || errorOf(raw) != tc.want || sessionCookieOf(resp) != nil {
			t.Errorf("%s: %d %s, want 401 %q", tc.why, resp.StatusCode, raw, tc.want)
		}
		// One try a sign-in.
		if resp, raw := s.finishAlone(t, token, cred); resp.StatusCode != http.StatusUnauthorized || errorOf(raw) != "authentication required" {
			t.Errorf("%s, again: %d %s", tc.why, resp.StatusCode, raw)
		}
	}
	if n := len(s.events(t, audit.SignIn)); n != 0 {
		t.Errorf("%d sign-ins recorded, want none", n)
	}
	if resp, raw := s.passkeyAloneSignIn(t, s.start(t), key); resp.StatusCode != http.StatusOK {
		t.Errorf("the right passkey after the wrong ones: %d %s", resp.StatusCode, raw)
	}
}

func TestAddingAPasskeyAsksForThePassword(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	s.enableTOTP(t, "admin")
	for _, body := range []any{map[string]string{"password": "not the password"}, map[string]string{}} {
		s.refused(t, http.StatusUnauthorized, errWrongPassword.Error(), passkeyHost, http.MethodPost, "/api/v1/auth/mfa/passkeys/options", body)
	}
	// No challenge was handed out, so nothing can be added.
	s.refused(t, http.StatusBadRequest, "that passkey request timed out; try again", passkeyHost, http.MethodPost, "/api/v1/auth/mfa/passkeys",
		map[string]any{"name": "Work laptop", "credential": map[string]any{}})
	if _, keys := s.as.MFAOf("admin"); len(keys) != 0 {
		t.Errorf("passkeys = %+v, want none", keys)
	}
	s.addPasskey(t, "Work laptop", webauthntest.New("es256"))
}

func TestRenamingAPasskey(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	s.enableTOTP(t, "admin")
	added := s.addPasskey(t, "Work laptop", webauthntest.New("es256"))
	path := "/api/v1/auth/mfa/passkeys/" + added.ID

	renamed := jsonOf[passkeyView](t, s.expect(t, http.StatusOK, "", http.MethodPatch, path, map[string]string{"name": "  Desk key "}))
	if renamed.ID != added.ID || renamed.Name != "Desk key" || renamed.RPID != passkeyHost {
		t.Errorf("renamed passkey = %+v", renamed)
	}
	if state, _ := s.state(t, passkeyHost); len(state.Passkeys) != 1 || state.Passkeys[0].Name != "Desk key" {
		t.Errorf("passkeys after the rename = %+v", state.Passkeys)
	}
	got := s.events(t, audit.PasskeyRename)
	if len(got) != 1 || got[0].Target != "Work laptop" || got[0].Detail != "Desk key" || got[0].By.Name != "admin" {
		t.Errorf("recorded %+v, want Work laptop renamed Desk key by admin", got)
	}

	// The same name again changes nothing and is not recorded.
	s.expect(t, http.StatusOK, "", http.MethodPatch, path, map[string]string{"name": "Desk key"})
	if n := len(s.events(t, audit.PasskeyRename)); n != 1 {
		t.Errorf("%d renames recorded, want one", n)
	}
	s.refused(t, http.StatusBadRequest, "the name must be 1 to 40 characters", "", http.MethodPatch, path, map[string]string{"name": " "})
	s.refused(t, http.StatusBadRequest, "the name may not contain control characters", "", http.MethodPatch, path, map[string]string{"name": "desk\x07"})
	s.refused(t, http.StatusNotFound, auth.ErrNoSuchPasskey.Error(), "", http.MethodPatch, "/api/v1/auth/mfa/passkeys/bm9uZQ", map[string]string{"name": "Spare"})
}

func TestTheAppSaysWhenItWasSetUpAndLastUsed(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	if _, raw := s.state(t, ""); !strings.Contains(string(raw), `"totp":null`) {
		t.Errorf("no app reads %s", raw)
	}
	s.enableTOTP(t, "admin")
	state, raw := s.state(t, "")
	if state.TOTP == nil || state.TOTP.EnabledAt.IsZero() || strings.Contains(string(raw), "lastUsed") {
		t.Errorf("an app never used reads %s", raw)
	}
	step := totp.Step(time.Now())
	secret, _ := s.as.TOTPSecret("admin")
	if err := s.as.UseTOTPStep("admin", secret, step); err != nil {
		t.Fatal(err)
	}
	if state, _ := s.state(t, ""); state.TOTP == nil || !state.TOTP.LastUsed.Equal(time.Unix(step*30, 0)) {
		t.Errorf("an app used at step %d reads %+v", step, state.TOTP)
	}
}

func postJSON(client *http.Client, baseURL, host, path string, body any) (int, []byte, []*http.Cookie, error) {
	rawBody, err := json.Marshal(body)
	if err != nil {
		return 0, nil, nil, err
	}
	req, err := http.NewRequest(http.MethodPost, baseURL+path, bytes.NewReader(rawBody))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set(RequestHeader, RequestHeaderValue)
	if host != "" {
		req.Host = host
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	return resp.StatusCode, raw, resp.Cookies(), err
}

func hasSessionCookie(cookies []*http.Cookie) bool {
	for _, c := range cookies {
		if c.Name == SessionCookie && c.Value != "" {
			return true
		}
	}
	return false
}

// Not parallel: swaps verifyTOTP.
func TestConcurrentTOTPGuessesStopAtMaxFailuresAndDoNotLeakRightCode(t *testing.T) {
	t.Run("held at cap", func(t *testing.T) {
		s := newFactorSite(t)
		secret := s.enableTOTP(t, "admin")
		s.signOut(t)
		step := s.asked(t, "")
		rightCode := codeAt(t, secret, 0)
		wrong := wrongCode(t, secret)

		var checks atomic.Int32
		entered := make(chan struct{}, 32)
		release := make(chan struct{})
		was := verifyTOTP
		t.Cleanup(func() { verifyTOTP = was })
		verifyTOTP = func(sec, given string, at time.Time, skew int) (int64, bool, error) {
			checks.Add(1)
			entered <- struct{}{}
			select {
			case <-release:
			case <-time.After(5 * time.Second):
			}
			return was(sec, given, at, skew)
		}

		type outcome struct {
			status  int
			raw     []byte
			session bool
			err     error
		}
		client := s.srv.Client()
		outcomes := make([]outcome, auth.MaxFailures)
		var wg sync.WaitGroup
		for i := range auth.MaxFailures {
			wg.Add(1)
			go func() {
				defer wg.Done()
				st, raw, cookies, err := postJSON(client, s.srv.URL, "", "/api/v1/auth/login/totp", map[string]string{
					"pending": step.Token, "code": wrong,
				})
				outcomes[i] = outcome{status: st, raw: raw, session: hasSessionCookie(cookies), err: err}
			}()
		}

		deadline := time.After(5 * time.Second)
		for range auth.MaxFailures {
			select {
			case <-entered:
			case <-deadline:
				close(release)
				wg.Wait()
				t.Fatal("timed out waiting for in-flight TOTP checks")
			}
		}

		rightStatus, rightRaw, rightCookies, err := postJSON(client, s.srv.URL, "", "/api/v1/auth/login/totp", map[string]string{
			"pending": step.Token, "code": rightCode,
		})
		if err != nil {
			close(release)
			wg.Wait()
			t.Fatal(err)
		}
		wrongStatus, wrongRaw, wrongCookies, err := postJSON(client, s.srv.URL, "", "/api/v1/auth/login/totp", map[string]string{
			"pending": step.Token, "code": wrong,
		})
		close(release)
		wg.Wait()
		if err != nil {
			t.Fatal(err)
		}

		if rightStatus != http.StatusTooManyRequests || wrongStatus != http.StatusTooManyRequests {
			t.Errorf("blocked right=%d wrong=%d, want 429 each", rightStatus, wrongStatus)
		}
		if string(rightRaw) != string(wrongRaw) || errorOf(rightRaw) != auth.ErrRateLimited.Error() {
			t.Errorf("blocked bodies differ: right=%s wrong=%s", rightRaw, wrongRaw)
		}
		if hasSessionCookie(rightCookies) || hasSessionCookie(wrongCookies) {
			t.Error("a blocked TOTP request set a session cookie")
		}
		for i, o := range outcomes {
			if o.err != nil {
				t.Errorf("worker %d: %v", i, o.err)
			}
			if o.status != http.StatusUnauthorized || o.session {
				t.Errorf("worker %d = %d %s (session %v), want 401 and no session", i, o.status, o.raw, o.session)
			}
		}
		if got := checks.Load(); got != auth.MaxFailures {
			t.Errorf("verifyTOTP calls = %d, want %d", got, auth.MaxFailures)
		}
		if totpState, _ := s.as.MFAOf("admin"); totpState == nil || totpState.LastStep != 0 {
			t.Errorf("TOTP state = %+v, want LastStep 0", totpState)
		}
		if n := len(s.events(t, audit.SignIn)); n != 0 {
			t.Errorf("%d sign-ins recorded, want 0", n)
		}
		if !s.as.Blocked("127.0.0.1") {
			t.Error("address not blocked after five wrong TOTP codes")
		}
	})

	t.Run("smoke burst", func(t *testing.T) {
		s := newFactorSite(t)
		secret := s.enableTOTP(t, "admin")
		s.signOut(t)
		step := s.asked(t, "")
		wrong := wrongCode(t, secret)

		var checks atomic.Int32
		was := verifyTOTP
		t.Cleanup(func() { verifyTOTP = was })
		verifyTOTP = func(sec, given string, at time.Time, skew int) (int64, bool, error) {
			checks.Add(1)
			return was(sec, given, at, skew)
		}

		const total = 20
		client := s.srv.Client()
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range total {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, _, _, _ = postJSON(client, s.srv.URL, "", "/api/v1/auth/login/totp", map[string]string{
					"pending": step.Token, "code": wrong,
				})
			}()
		}
		close(start)
		wg.Wait()

		if got := checks.Load(); got > auth.MaxFailures {
			t.Errorf("verifyTOTP calls = %d, want <= %d", got, auth.MaxFailures)
		}
		if n := len(s.events(t, audit.SignIn)); n != 0 {
			t.Errorf("%d sign-ins recorded, want 0", n)
		}
	})
}

// Not parallel: swaps useTOTPStep and passkeyUsed.
func TestRightSecretRefundedOnPostCheckErrors(t *testing.T) {
	t.Run("TOTP store error refunded", func(t *testing.T) {
		s := newFactorSite(t)
		secret := s.enableTOTP(t, "admin")
		s.signOut(t)
		step := s.asked(t, "")
		code := codeAt(t, secret, 0)

		was := useTOTPStep
		t.Cleanup(func() { useTOTPStep = was })
		useTOTPStep = func(*auth.Service, string, string, int64) error {
			return errors.New("disk full")
		}
		for i := range auth.MaxFailures {
			resp, raw := s.codeSignIn(t, step.Token, code)
			if resp.StatusCode != http.StatusInternalServerError {
				t.Fatalf("attempt %d: %d %s, want 500", i+1, resp.StatusCode, raw)
			}
		}
		useTOTPStep = was
		resp, raw := s.codeSignIn(t, step.Token, code)
		if resp.StatusCode != http.StatusOK || sessionCookieOf(resp) == nil {
			t.Fatalf("after store recovers: %d %s, want 200 and session", resp.StatusCode, raw)
		}
	})

	t.Run("passkey store error refunded", func(t *testing.T) {
		s := newFactorSite(t)
		s.enableTOTP(t, "admin")
		key := webauthntest.New("es256")
		s.addPasskey(t, "Phone", key)
		s.signOut(t)
		step := s.asked(t, passkeyHost)

		was := passkeyUsed
		t.Cleanup(func() { passkeyUsed = was })
		passkeyUsed = func(*auth.Service, string, string, uint32, time.Time) error {
			return errors.New("disk full")
		}
		for i := range auth.MaxFailures {
			key.SignCount++
			resp, raw := s.passkeySignIn(t, step.Token, passkeyOrigin, key)
			if resp.StatusCode != http.StatusInternalServerError {
				t.Fatalf("attempt %d: %d %s, want 500", i+1, resp.StatusCode, raw)
			}
		}
		passkeyUsed = was
		key.SignCount++
		resp, raw := s.passkeySignIn(t, step.Token, passkeyOrigin, key)
		if resp.StatusCode != http.StatusOK || sessionCookieOf(resp) == nil {
			t.Fatalf("after store recovers: %d %s, want 200 and session", resp.StatusCode, raw)
		}
	})

	t.Run("passwordless BlockedFor during flood refunded", func(t *testing.T) {
		s := newFactorSite(t)
		s.enableTOTP(t, "admin")
		key := webauthntest.New("es256")
		s.addPasskey(t, "Phone", key)
		if err := s.as.CreateUser("watcher", testPassword, auth.RoleViewer); err != nil {
			t.Fatal(err)
		}
		s.signOut(t)
		if resp, raw := s.signIn(t, "", "watcher"); resp.StatusCode != http.StatusOK {
			t.Fatalf("sign in watcher: %d %s", resp.StatusCode, raw)
		}
		s.signOut(t)
		for i := range auth.MaxFailuresAll {
			_, _ = s.as.Login("watcher", "not the password", fmt.Sprintf("198.51.100.%d", i+1))
		}

		for i := range auth.MaxFailures {
			key.SignCount++
			resp, raw := s.passkeyAloneSignIn(t, s.start(t), key)
			if resp.StatusCode != http.StatusTooManyRequests || sessionCookieOf(resp) != nil {
				t.Fatalf("attempt %d: %d %s, want 429 and no session", i+1, resp.StatusCode, raw)
			}
		}
		if _, keys := s.as.MFAOf("admin"); len(keys) != 1 || keys[0].SignCount != 0 {
			t.Errorf("admin passkey count moved: %+v", keys)
		}
		if resp, raw := s.signIn(t, "", "watcher"); resp.StatusCode != http.StatusOK {
			t.Errorf("watcher blocked after refunded flood refusals: %d %s", resp.StatusCode, raw)
		}
	})

	t.Run("passwordless BlockedFor during in-flight flood refunded", func(t *testing.T) {
		s := newFactorSite(t)
		s.enableTOTP(t, "admin")
		key := webauthntest.New("es256")
		s.addPasskey(t, "Phone", key)
		if err := s.as.CreateUser("watcher", testPassword, auth.RoleViewer); err != nil {
			t.Fatal(err)
		}
		s.signOut(t)
		step := s.asked(t, "")
		if resp, raw := s.signIn(t, "", "watcher"); resp.StatusCode != http.StatusOK {
			t.Fatalf("sign in watcher: %d %s", resp.StatusCode, raw)
		}
		s.signOut(t)
		for i := range auth.MaxFailuresAll - 1 {
			_, _ = s.as.Login("watcher", "not the password", fmt.Sprintf("198.51.100.%d", i+1))
		}
		other, err := s.as.BeginPending(step.Token, "198.51.100.200")
		if err != nil {
			t.Fatalf("BeginPending for other address: %v", err)
		}
		defer other.Cancel()

		key.SignCount = 3
		resp, raw := s.passkeyAloneSignIn(t, s.start(t), key)
		if resp.StatusCode != http.StatusTooManyRequests || sessionCookieOf(resp) != nil {
			t.Fatalf("in-flight flood passwordless: %d %s, want 429 and no session", resp.StatusCode, raw)
		}
		if _, keys := s.as.MFAOf("admin"); len(keys) != 1 || keys[0].SignCount != 0 {
			t.Errorf("admin passkey count moved during in-flight flood: %+v", keys)
		}
		if resp, raw := s.signIn(t, "", "watcher"); resp.StatusCode != http.StatusOK {
			t.Errorf("watcher blocked after refunded in-flight flood refusal: %d %s", resp.StatusCode, raw)
		}
	})
}

// Not parallel: swaps verifyAssertion.
func TestConcurrentNamedPasskeyGuessesStopAtMaxFailures(t *testing.T) {
	s := newFactorSite(t)
	s.enableTOTP(t, "admin")
	key := webauthntest.New("es256")
	s.addPasskey(t, "Work laptop", key)
	s.signOut(t)

	type reqBody struct {
		pending string
		cred    webauthn.AssertionResponse
	}
	prepared := make([]reqBody, auth.MaxFailures+2)
	for i := range prepared {
		step := s.asked(t, passkeyHost)
		raw := s.expect(t, http.StatusOK, passkeyHost, http.MethodPost, "/api/v1/auth/login/passkey/options", map[string]string{"pending": step.Token})
		opts := jsonOf[map[string]any](t, raw)
		origin := "http://elsewhere.test"
		if i == auth.MaxFailures {
			key.SignCount = 3
			origin = passkeyOrigin
		}
		prepared[i] = reqBody{pending: step.Token, cred: key.Assert(opts, origin)}
	}

	var checks atomic.Int32
	entered := make(chan struct{}, 32)
	release := make(chan struct{})
	was := verifyAssertion
	t.Cleanup(func() { verifyAssertion = was })
	verifyAssertion = func(resp webauthn.AssertionResponse, cred webauthn.Credential, challenge []byte, rp webauthn.RelyingParty, origin string) (webauthn.Assertion, error) {
		checks.Add(1)
		entered <- struct{}{}
		select {
		case <-release:
		case <-time.After(5 * time.Second):
		}
		return was(resp, cred, challenge, rp, origin)
	}

	client := s.srv.Client()
	var wg sync.WaitGroup
	for i := range auth.MaxFailures {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _, _ = postJSON(client, s.srv.URL, passkeyHost, "/api/v1/auth/login/passkey", map[string]any{
				"pending": prepared[i].pending, "credential": prepared[i].cred,
			})
		}()
	}

	deadline := time.After(5 * time.Second)
	for range auth.MaxFailures {
		select {
		case <-entered:
		case <-deadline:
			close(release)
			wg.Wait()
			t.Fatal("timed out waiting for in-flight named passkey checks")
		}
	}

	validStatus, validRaw, validCookies, err := postJSON(client, s.srv.URL, passkeyHost, "/api/v1/auth/login/passkey", map[string]any{
		"pending": prepared[auth.MaxFailures].pending, "credential": prepared[auth.MaxFailures].cred,
	})
	if err != nil {
		close(release)
		wg.Wait()
		t.Fatal(err)
	}
	badStatus, badRaw, badCookies, err := postJSON(client, s.srv.URL, passkeyHost, "/api/v1/auth/login/passkey", map[string]any{
		"pending": prepared[auth.MaxFailures+1].pending, "credential": prepared[auth.MaxFailures+1].cred,
	})
	close(release)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}

	if validStatus != http.StatusTooManyRequests || badStatus != http.StatusTooManyRequests {
		t.Errorf("blocked valid=%d bad=%d, want 429 each", validStatus, badStatus)
	}
	if string(validRaw) != string(badRaw) || errorOf(validRaw) != auth.ErrRateLimited.Error() {
		t.Errorf("blocked bodies differ: valid=%s bad=%s", validRaw, badRaw)
	}
	if hasSessionCookie(validCookies) || hasSessionCookie(badCookies) {
		t.Error("a blocked named passkey request set a session cookie")
	}
	if got := checks.Load(); got != auth.MaxFailures {
		t.Errorf("verifyAssertion calls = %d, want %d", got, auth.MaxFailures)
	}
	if _, keys := s.as.MFAOf("admin"); len(keys) != 1 || keys[0].SignCount != 0 {
		t.Errorf("admin passkey count moved: %+v", keys)
	}
	if n := len(s.events(t, audit.SignIn)); n != 0 {
		t.Errorf("%d sign-ins recorded, want 0", n)
	}
}

// Not parallel: swaps verifyAssertion.
func TestConcurrentPasswordlessPasskeyGuessesStopAtMaxFailures(t *testing.T) {
	s := newFactorSite(t)
	s.enableTOTP(t, "admin")
	key := webauthntest.New("es256")
	s.addPasskey(t, "Work laptop", key)
	s.signOut(t)

	type reqBody struct {
		pending string
		cred    webauthn.AssertionResponse
	}
	prepared := make([]reqBody, auth.MaxFailures+2)
	for i := range prepared {
		offer := s.start(t)
		origin := "http://elsewhere.test"
		if i == auth.MaxFailures {
			key.SignCount = 3
			origin = passkeyOrigin
		}
		prepared[i] = reqBody{
			pending: offer.Token,
			cred:    key.Assert(map[string]any{"publicKey": offer.PublicKey}, origin),
		}
	}

	var checks atomic.Int32
	entered := make(chan struct{}, 32)
	release := make(chan struct{})
	was := verifyAssertion
	t.Cleanup(func() { verifyAssertion = was })
	verifyAssertion = func(resp webauthn.AssertionResponse, cred webauthn.Credential, challenge []byte, rp webauthn.RelyingParty, origin string) (webauthn.Assertion, error) {
		checks.Add(1)
		entered <- struct{}{}
		select {
		case <-release:
		case <-time.After(5 * time.Second):
		}
		return was(resp, cred, challenge, rp, origin)
	}

	client := s.srv.Client()
	var wg sync.WaitGroup
	for i := range auth.MaxFailures {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _, _ = postJSON(client, s.srv.URL, passkeyHost, "/api/v1/auth/login/passkey", map[string]any{
				"pending": prepared[i].pending, "credential": prepared[i].cred,
			})
		}()
	}

	deadline := time.After(5 * time.Second)
	for range auth.MaxFailures {
		select {
		case <-entered:
		case <-deadline:
			close(release)
			wg.Wait()
			t.Fatal("timed out waiting for in-flight passwordless passkey checks")
		}
	}

	validStatus, validRaw, validCookies, err := postJSON(client, s.srv.URL, passkeyHost, "/api/v1/auth/login/passkey", map[string]any{
		"pending": prepared[auth.MaxFailures].pending, "credential": prepared[auth.MaxFailures].cred,
	})
	if err != nil {
		close(release)
		wg.Wait()
		t.Fatal(err)
	}
	badStatus, badRaw, badCookies, err := postJSON(client, s.srv.URL, passkeyHost, "/api/v1/auth/login/passkey", map[string]any{
		"pending": prepared[auth.MaxFailures+1].pending, "credential": prepared[auth.MaxFailures+1].cred,
	})
	close(release)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}

	if validStatus != http.StatusTooManyRequests || badStatus != http.StatusTooManyRequests {
		t.Errorf("blocked valid=%d bad=%d, want 429 each", validStatus, badStatus)
	}
	if string(validRaw) != string(badRaw) || errorOf(validRaw) != auth.ErrRateLimited.Error() {
		t.Errorf("blocked bodies differ: valid=%s bad=%s", validRaw, badRaw)
	}
	if hasSessionCookie(validCookies) || hasSessionCookie(badCookies) {
		t.Error("a blocked passwordless passkey request set a session cookie")
	}
	if got := checks.Load(); got != auth.MaxFailures {
		t.Errorf("verifyAssertion calls = %d, want %d", got, auth.MaxFailures)
	}
	if _, keys := s.as.MFAOf("admin"); len(keys) != 1 || keys[0].SignCount != 0 {
		t.Errorf("admin passkey count moved: %+v", keys)
	}
	if n := len(s.events(t, audit.SignIn)); n != 0 {
		t.Errorf("%d sign-ins recorded, want 0", n)
	}
}

// Smoke test for uniform 429 responses on concurrent password logins.
// TestLimiterConcurrentPasswordGuessesStopAtMaxFailures in internal/auth proves the bound.
func TestConcurrentPasswordLoginStopsAtMaxFailures(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	s.signOut(t)

	const total = auth.MaxFailures + 3
	client := s.srv.Client()
	type outcome struct {
		status  int
		session bool
		err     error
	}
	outcomes := make([]outcome, total)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range total {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			st, _, cookies, err := postJSON(client, s.srv.URL, "", "/api/v1/auth/login", credentials{
				Username: "admin", Password: "not the password",
			})
			outcomes[i] = outcome{status: st, session: hasSessionCookie(cookies), err: err}
		}()
	}
	close(start)
	wg.Wait()

	limited := 0
	for i, o := range outcomes {
		if o.err != nil {
			t.Errorf("worker %d: %v", i, o.err)
		}
		if o.session {
			t.Errorf("worker %d set a session cookie", i)
		}
		switch o.status {
		case http.StatusUnauthorized:
		case http.StatusTooManyRequests:
			limited++
		default:
			t.Errorf("worker %d status = %d, want 401 or 429", i, o.status)
		}
	}
	if limited == 0 {
		t.Error("none of the concurrent password guesses were rate limited")
	}

	rightStatus, rightRaw, rightCookies, err := postJSON(client, s.srv.URL, "", "/api/v1/auth/login", credentials{
		Username: "admin", Password: testPassword,
	})
	if err != nil {
		t.Fatal(err)
	}
	wrongStatus, wrongRaw, wrongCookies, err := postJSON(client, s.srv.URL, "", "/api/v1/auth/login", credentials{
		Username: "admin", Password: "not the password",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rightStatus != http.StatusTooManyRequests || wrongStatus != http.StatusTooManyRequests {
		t.Errorf("blocked right=%d wrong=%d, want 429 each", rightStatus, wrongStatus)
	}
	if string(rightRaw) != string(wrongRaw) || errorOf(rightRaw) != auth.ErrRateLimited.Error() {
		t.Errorf("blocked bodies differ: right=%s wrong=%s", rightRaw, wrongRaw)
	}
	if hasSessionCookie(rightCookies) || hasSessionCookie(wrongCookies) {
		t.Error("a blocked password login set a session cookie")
	}
	if n := len(s.events(t, audit.SignIn)); n != 0 {
		t.Errorf("%d sign-ins recorded, want 0", n)
	}
}
