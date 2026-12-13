package server

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"ostiole/internal/auth"
	"ostiole/internal/webauthn"
	"ostiole/internal/webauthn/webauthntest"
)

// secondStepRow is one route that ends a sign-in with a second factor.
type secondStepRow struct {
	name string
	host string
	path string
	body func(token, code string, credential webauthn.AssertionResponse) any
}

func secondStepRows() []secondStepRow {
	return []secondStepRow{
		{"app code", "", "/api/v1/auth/login/totp", func(token, code string, _ webauthn.AssertionResponse) any {
			return map[string]string{"pending": token, "code": code}
		}},
		{"passkey options", passkeyHost, "/api/v1/auth/login/passkey/options", func(token, _ string, _ webauthn.AssertionResponse) any {
			return map[string]string{"pending": token}
		}},
		{"passkey assertion", passkeyHost, "/api/v1/auth/login/passkey", func(token, _ string, credential webauthn.AssertionResponse) any {
			return map[string]any{"pending": token, "credential": credential}
		}},
	}
}

// An address the limiter has shut out is turned away at every step of a
// sign-in, with the same words whether the pending token is valid or not, and
// a right answer from it neither signs in nor lifts the block.
func TestABlockedAddressIsTurnedAwayAtTheSecondStep(t *testing.T) {
	t.Parallel()
	rows := secondStepRows()
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			s := newFactorSite(t)
			secret := s.enableTOTP(t, "admin")
			key := webauthntest.New("es256")
			s.addPasskey(t, "Work laptop", key)
			if err := s.as.CreateUser("watcher", testPassword, auth.RoleViewer); err != nil {
				t.Fatal(err)
			}
			s.signOut(t)
			step := s.asked(t, passkeyHost)

			key.SignCount = 3
			options := jsonOf[map[string]any](t, s.expect(t, http.StatusOK, passkeyHost, http.MethodPost,
				"/api/v1/auth/login/passkey/options", map[string]string{"pending": step.Token}))
			credential := key.Assert(options, passkeyOrigin)
			code := codeAt(t, secret, 0)

			for range auth.MaxFailures {
				s.call(t, "", http.MethodPost, "/api/v1/auth/login", credentials{Username: "watcher", Password: "not the password"})
			}

			resp, valid := s.call(t, row.host, http.MethodPost, row.path, row.body(step.Token, code, credential))
			if resp.StatusCode != http.StatusTooManyRequests || errorOf(valid) != auth.ErrRateLimited.Error() || sessionCookieOf(resp) != nil {
				t.Errorf("valid token: %d %s, want 429 and no session", resp.StatusCode, valid)
			}
			resp, unknown := s.call(t, row.host, http.MethodPost, row.path, row.body("no-such-token", code, credential))
			if resp.StatusCode != http.StatusTooManyRequests || string(unknown) != string(valid) {
				t.Errorf("unknown token: %d %s, want the same 429 as %s", resp.StatusCode, unknown, valid)
			}
			if resp, raw := s.signIn(t, "", "admin"); resp.StatusCode != http.StatusTooManyRequests {
				t.Errorf("password after the step: %d %s, want the address still blocked", resp.StatusCode, raw)
			}
			if _, _, ok := s.as.PendingUser(step.Token); !ok {
				t.Error("the refused request spent the pending step")
			}
		})
	}
}

// During a flood, an address trusted for one account is turned away at the
// second step of another, and the step is left for its owner.
func TestAFloodTurnsAwayTheSecondStepOfANameTheAddressNeverSignedIn(t *testing.T) {
	t.Parallel()
	for _, row := range secondStepRows() {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			s := newFactorSite(t)
			secret := s.enableTOTP(t, "admin")
			key := webauthntest.New("es256")
			s.addPasskey(t, "Work laptop", key)
			if err := s.as.CreateUser("watcher", testPassword, auth.RoleViewer); err != nil {
				t.Fatal(err)
			}
			s.signOut(t)
			step := s.asked(t, passkeyHost)

			key.SignCount = 3
			options := jsonOf[map[string]any](t, s.expect(t, http.StatusOK, passkeyHost, http.MethodPost,
				"/api/v1/auth/login/passkey/options", map[string]string{"pending": step.Token}))
			credential := key.Assert(options, passkeyOrigin)
			code := codeAt(t, secret, 0)

			s.expect(t, http.StatusOK, "", http.MethodPost, "/api/v1/auth/login", credentials{Username: "watcher", Password: testPassword})
			for i := range auth.MaxFailuresAll {
				_, _ = s.as.Login("watcher", "not the password", fmt.Sprintf("198.51.100.%d", i+1))
			}
			if s.as.Blocked("127.0.0.1") || !s.as.BlockedFor("127.0.0.1", "admin") {
				t.Fatalf("Blocked %v, BlockedFor admin %v: want the address open for watcher only",
					s.as.Blocked("127.0.0.1"), s.as.BlockedFor("127.0.0.1", "admin"))
			}

			resp, raw := s.call(t, row.host, http.MethodPost, row.path, row.body(step.Token, code, credential))
			if resp.StatusCode != http.StatusTooManyRequests || sessionCookieOf(resp) != nil {
				t.Errorf("right answer for admin: %d %s, want 429 and no session", resp.StatusCode, raw)
			}
			if _, _, ok := s.as.PendingUser(step.Token); !ok {
				t.Error("the refused request spent the pending step")
			}
			totp, passkeys := s.as.MFAOf("admin")
			if totp.LastStep != 0 || len(passkeys) != 1 || passkeys[0].SignCount >= 3 {
				t.Errorf("the refused request spent the code (step %d) or the passkey (%+v)", totp.LastStep, passkeys)
			}
		})
	}
}

// During a flood, a passkey alone that answers for an account the address
// never signed in as is turned away before its count is spent.
func TestAFloodTurnsAwayAPasskeyAloneForANameTheAddressNeverSignedIn(t *testing.T) {
	t.Parallel()
	s := newFactorSite(t)
	s.enableTOTP(t, "admin")
	key := webauthntest.New("es256")
	s.addPasskey(t, "Work laptop", key)
	if err := s.as.CreateUser("watcher", testPassword, auth.RoleViewer); err != nil {
		t.Fatal(err)
	}
	s.signOut(t)
	s.expect(t, http.StatusOK, "", http.MethodPost, "/api/v1/auth/login", credentials{Username: "watcher", Password: testPassword})
	for i := range auth.MaxFailuresAll {
		_, _ = s.as.Login("watcher", "not the password", fmt.Sprintf("198.51.100.%d", i+1))
	}

	key.SignCount = 3
	resp, raw := s.passkeyAloneSignIn(t, s.start(t), key)
	if resp.StatusCode != http.StatusTooManyRequests || sessionCookieOf(resp) != nil {
		t.Errorf("admin's passkey alone: %d %s, want 429 and no session", resp.StatusCode, raw)
	}
	if _, passkeys := s.as.MFAOf("admin"); len(passkeys) != 1 || passkeys[0].SignCount >= 3 {
		t.Errorf("the refused passkey's count was spent: %+v", passkeys)
	}
}

// firstRead runs do when the body is first read, which a handler does only
// once it has passed its look at the address.
type firstRead struct {
	io.ReadCloser
	once sync.Once
	do   func()
}

func (b *firstRead) Read(p []byte) (int, error) {
	b.once.Do(b.do)
	return b.ReadCloser.Read(p)
}

// A block that lands while a request's body is still being read turns that
// request away too: it neither signs in nor lifts the block.
func TestABlockThatLandsWhileTheBodyIsReadHolds(t *testing.T) {
	t.Parallel()
	for _, row := range secondStepRows() {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			s := newFactorSite(t)
			secret := s.enableTOTP(t, "admin")
			key := webauthntest.New("es256")
			s.addPasskey(t, "Work laptop", key)
			if err := s.as.CreateUser("watcher", testPassword, auth.RoleViewer); err != nil {
				t.Fatal(err)
			}
			s.signOut(t)
			step := s.asked(t, passkeyHost)

			key.SignCount = 3
			options := jsonOf[map[string]any](t, s.expect(t, http.StatusOK, passkeyHost, http.MethodPost,
				"/api/v1/auth/login/passkey/options", map[string]string{"pending": step.Token}))
			credential := key.Assert(options, passkeyOrigin)
			code := codeAt(t, secret, 0)

			var armed, fired atomic.Bool
			inner := s.srv.Config.Handler
			parked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == row.path && armed.Load() {
					r.Body = &firstRead{ReadCloser: r.Body, do: func() {
						fired.Store(true)
						for range auth.MaxFailures {
							_, _ = s.as.Login("watcher", "not the password", "127.0.0.1")
						}
					}}
				}
				inner.ServeHTTP(w, r)
			}))
			t.Cleanup(parked.Close)
			site := *s
			site.srv = parked

			armed.Store(true)
			resp, raw := site.call(t, row.host, http.MethodPost, row.path, row.body(step.Token, code, credential))
			if !fired.Load() {
				t.Fatal("the body was not read")
			}
			if resp.StatusCode != http.StatusTooManyRequests || errorOf(raw) != auth.ErrRateLimited.Error() || sessionCookieOf(resp) != nil {
				t.Errorf("%d %s, want 429 and no session", resp.StatusCode, raw)
			}
			if !s.as.Blocked("127.0.0.1") {
				t.Error("the block was lifted")
			}
			if _, _, ok := s.as.PendingUser(step.Token); !ok {
				t.Error("the refused request spent the pending step")
			}
		})
	}
}
