package server

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"ostiole/internal/audit"
	"ostiole/internal/auth"
)

func (a *api) registerUsers(mux *router) {
	mux.HandleFunc("GET /api/v1/users", a.admin(a.listUsers))
	mux.HandleFunc("POST /api/v1/users", a.admin(a.createUser))
	mux.HandleFunc("DELETE /api/v1/users/{name}", a.admin(a.deleteUser))
	mux.HandleFunc("POST /api/v1/users/{name}/role", a.admin(a.setUserRole))
	mux.HandleFunc("POST /api/v1/users/{name}/password", a.admin(a.setUserPassword))
	mux.HandleFunc("POST /api/v1/users/{name}/username", a.admin(a.renameUser))
	mux.HandleFunc("DELETE /api/v1/users/{name}/mfa", a.admin(a.clearUserMFA))
}

// errSelfAccount refuses the two account changes that can leave a router
// with nobody able to manage it: an administrator demoting or deleting
// themselves. The last-administrator rules alone are not enough, because
// with two administrators each can strip the other and then themselves.
var errSelfAccount = errors.New("you cannot do that to your own account; ask another administrator")

// self reports whether the caller is signed in as this account. An API
// token is not an account, so it is never "self": what protects the router
// from a token is the last-administrator rule, not this one.
func (a *api) self(r *http.Request, username string) bool {
	p, ok := a.authenticate(r)
	return ok && !p.Token && p.Name == username
}

// account is a row of the account list: no password hash, and of the
// MFA only what there is.
type account struct {
	Username  string     `json:"username"`
	Role      auth.Role  `json:"role"`
	CreatedAt time.Time  `json:"createdAt"`
	UpdatedAt time.Time  `json:"updatedAt"`
	MFA       accountMFA `json:"mfa"`
}

// accountMFA is an account's MFA as the account list shows it.
type accountMFA struct {
	TOTP     bool `json:"totp"`
	Passkeys int  `json:"passkeys"`
}

// users answers with the whole account list, which is what every change
// here returns: the table the UI redraws is never a guess about what the
// server did.
func (a *api) users(w http.ResponseWriter, status int) error {
	list := a.auth.Accounts()
	out := make([]account, len(list))
	for i, u := range list {
		out[i] = account{
			Username: u.Username, Role: u.Role, CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt,
			MFA: accountMFA{TOTP: u.TOTP != nil, Passkeys: len(u.Passkeys)},
		}
	}
	writeJSON(w, status, out)
	return nil
}

func (a *api) requireAuth() error {
	if a.auth == nil {
		return &unavailable{errors.New("authentication not available")}
	}
	return nil
}

func (a *api) listUsers(w http.ResponseWriter, _ *http.Request) error {
	if err := a.requireAuth(); err != nil {
		return err
	}
	return a.users(w, http.StatusOK)
}

// createUserRequest is a new account.
type createUserRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

// setUserRoleRequest is a role to give.
type setUserRoleRequest struct {
	Role string `json:"role"`
}

// setUserPasswordRequest is a password to set.
type setUserPasswordRequest struct {
	Password string `json:"password"`
}

// renameUserRequest is the name an account takes.
type renameUserRequest struct {
	Username string `json:"username"`
}

func (a *api) createUser(w http.ResponseWriter, r *http.Request) error {
	if err := a.requireAuth(); err != nil {
		return err
	}
	var req createUserRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	role := auth.Role(req.Role)
	if req.Role == "" {
		role = auth.RoleViewer
	}
	if !role.Valid() {
		return &badRequest{fmt.Errorf("unknown role %q", req.Role)}
	}
	if err := auth.CreateAccount(a.auth, a.tokens, req.Username, req.Password, role); err != nil {
		if storeUnreadable(w, err) {
			return nil
		}
		return err
	}
	a.record(r, audit.AccountCreate, req.Username, string(role))
	return a.users(w, http.StatusCreated)
}

// The account changes the handlers make, as variables so that a test can fail
// them after the tokens have changed, which a real store does not do on cue.
var (
	deleteAccount = auth.DeleteAccount
	renameAccount = auth.RenameAccount
)

func (a *api) deleteUser(w http.ResponseWriter, r *http.Request) error {
	if err := a.requireAuth(); err != nil {
		return err
	}
	name := r.PathValue("name")
	if a.self(r, name) {
		return fmt.Errorf("%w: %w", errForbidden, errSelfAccount)
	}
	// Its tokens go with it, or neither does.
	switch err := deleteAccount(a.auth, a.tokens, name); {
	case err == nil:
		a.record(r, audit.AccountDelete, name, "")
	case errors.Is(err, auth.ErrUndoFailed):
		slog.ErrorContext(r.Context(), "an account delete failed after its tokens were revoked, and they could not be put back", "account", name, "error", err)
		a.record(r, audit.TokensRevoked, name, "")
		return fmt.Errorf("deleting %q failed, and its tokens could not be put back: the account is still there, and its tokens are revoked", name)
	default:
		if storeUnreadable(w, err) {
			return nil
		}
		return err
	}
	return a.users(w, http.StatusOK)
}

func (a *api) setUserRole(w http.ResponseWriter, r *http.Request) error {
	if err := a.requireAuth(); err != nil {
		return err
	}
	var req setUserRoleRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	role := auth.Role(req.Role)
	if !role.Valid() {
		return &badRequest{fmt.Errorf("unknown role %q", req.Role)}
	}
	name := r.PathValue("name")
	if a.self(r, name) {
		return fmt.Errorf("%w: %w", errForbidden, errSelfAccount)
	}
	was := a.auth.Role(name)
	if err := a.auth.SetRole(name, role); err != nil {
		if storeUnreadable(w, err) {
			return nil
		}
		return err
	}
	if role != was {
		a.record(r, audit.AccountRole, name, string(role))
	}
	return a.users(w, http.StatusOK)
}

// setUserPassword is an administrator setting somebody else's password,
// which ends every session that account had. Your own password goes
// through POST /api/v1/auth/password instead, because that one checks the
// current password and hands you a fresh session rather than signing you
// out mid-change.
func (a *api) setUserPassword(w http.ResponseWriter, r *http.Request) error {
	if err := a.requireAuth(); err != nil {
		return err
	}
	var req setUserPasswordRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	name := r.PathValue("name")
	if a.self(r, name) {
		return fmt.Errorf("%w: change your own password under Change password, which keeps you signed in", errForbidden)
	}
	if _, ok := a.auth.Account(name); !ok {
		return fmt.Errorf("%w %q", auth.ErrNoSuchUser, name)
	}
	if err := a.auth.SetPassword(name, req.Password); err != nil {
		if storeUnreadable(w, err) {
			return nil
		}
		return err
	}
	a.record(r, audit.AccountPassword, name, "")
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// renameUser is allowed on your own account: a new name cannot cost you
// the administrator role, and the session follows the name.
func (a *api) renameUser(w http.ResponseWriter, r *http.Request) error {
	if err := a.requireAuth(); err != nil {
		return err
	}
	var req renameUserRequest
	if err := decodeJSON(r, &req); err != nil {
		return err
	}
	name := r.PathValue("name")
	// Its tokens move with it, or neither does.
	if err := renameAccount(a.auth, a.tokens, name, req.Username); err != nil {
		if errors.Is(err, auth.ErrUndoFailed) {
			slog.ErrorContext(r.Context(), "an account rename failed after its tokens moved, and they could not be moved back", "account", name, "to", req.Username, "error", err)
			a.record(r, audit.TokensMoved, name, req.Username)
			return fmt.Errorf("renaming %q failed, and its tokens could not be moved back: the account keeps its name, and its tokens are owned by %q", name, req.Username)
		}
		if storeUnreadable(w, err) {
			return nil
		}
		return err
	}
	if req.Username != name {
		a.record(r, audit.AccountRename, name, req.Username)
	}
	return a.users(w, http.StatusOK)
}

// clearUserMFA takes another account's authenticator app and
// passkeys away, for somebody who lost their phone. Your own go through
// POST /api/v1/auth/mfa/clear, which asks for your password.
func (a *api) clearUserMFA(w http.ResponseWriter, r *http.Request) error {
	if err := a.requireAuth(); err != nil {
		return err
	}
	name := r.PathValue("name")
	if a.self(r, name) {
		return fmt.Errorf("%w: remove your own authenticator app on the Account page, which asks for your password", errForbidden)
	}
	had := a.auth.HasMFA(name)
	if err := a.auth.ClearMFA(name); err != nil {
		if storeUnreadable(w, err) {
			return nil
		}
		return err
	}
	if had {
		a.record(r, audit.AccountMFAClear, name, "")
	}
	return a.users(w, http.StatusOK)
}
