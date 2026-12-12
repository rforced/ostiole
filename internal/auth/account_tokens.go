package auth

import (
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"time"
)

// Errors CreateOwnedToken returns when the owner may not have the token.
var (
	ErrTokenAboveOwner  = errors.New("a token cannot have more than its owner's role")
	ErrCertificateOwner = errors.New("a certificate token hands out private keys, so only an administrator can own one")
)

// ErrTokensNotRevoked is what a console reset reports, with the cause, when it
// made an account and could not revoke the tokens its name owned.
var ErrTokensNotRevoked = errors.New("tokens the name owned were not revoked")

// tokensLockWait is how long a console reset that makes an account waits for
// the tokens lock. A test shortens it.
var tokensLockWait = 3 * time.Second

// DeleteAccount deletes an account and revokes its tokens, so that an account
// and its tokens part together or not at all. Both stores are locked first
// and every check on the account has passed before a token is touched, so a
// delete the accounts refuse (the last account, the last administrator, a
// file that cannot be read) revokes nothing, and nothing can make a token for
// the account in between. When the accounts cannot then be saved, the tokens
// are put back; if that fails too, the error joins ErrUndoFailed and the
// tokens stay revoked. tokens may be nil.
func DeleteAccount(svc *Service, tokens *Tokens, username string) error {
	if tokens == nil {
		return svc.DeleteUser(username)
	}
	return lockBoth(svc, tokens, func() error {
		return svc.deleteLocked(username, func() (func() error, error) {
			return tokens.revokeLocked(username)
		})
	})
}

// CreateAccount adds an account as Service.CreateUser does, and revokes the
// tokens that name the new account as their owner, which an account of that
// name made earlier left. Both stores are locked and read first, so a
// tokens.json that cannot be read refuses the account (ErrStoreUnreadable). The
// tokens go after every check on the name has passed, so a name that is taken
// revokes nothing; they are not put back when the accounts then cannot be
// saved, since a name with no account owns none. tokens may be nil.
func CreateAccount(svc *Service, tokens *Tokens, username, password string, role Role) error {
	if tokens == nil {
		return svc.CreateUser(username, password, role)
	}
	hash, err := svc.createHash(username, password, role)
	if err != nil {
		return err
	}
	return lockBoth(svc, tokens, func() error {
		return svc.createLocked(username, hash, role, tokens.revokeStraysLocked(username))
	})
}

// SetupAccount makes the first account as Service.Setup does, and revokes the
// tokens that name it as their owner, as CreateAccount does. It needs the setup
// code, which every caller owes, the loopback too. A setup after setup is
// refused before it costs anything. Then the address's limit, the code and the
// count of a wrong one are checked in one step, before the password is hashed
// and whether or not tokens is nil, and the code is checked again under the
// locks that save the account, so a code rotated while the password was hashing
// is dead. remote is the client's address. tokens may be nil.
func SetupAccount(svc *Service, tokens *Tokens, username, password, code, remote string) error {
	if !svc.NeedsSetup() {
		return ErrSetupDone
	}
	if err := svc.admitSetup(code, remote); err != nil {
		return err
	}
	hash, err := svc.setupHash(username, password)
	if err != nil {
		return err
	}
	admit := func() error { return svc.setupCodeHolds(code) }
	if tokens == nil {
		return svc.exclusive(func() error { return svc.setupLocked(username, hash, nil, admit) })
	}
	return lockBoth(svc, tokens, func() error {
		return svc.setupLocked(username, hash, tokens.revokeStraysLocked(username), admit)
	})
}

// ResetOrCreateAdminAccount is the console's recovery as
// Service.ResetOrCreateAdmin does it, and when it makes the account it revokes
// the tokens that name the new account as their owner. Recovery depends on the
// users lock alone: an account that exists is reset under that lock, and no
// token file or lock is looked at. A name with no account takes the tokens
// lock, waiting for it up to tokensLockWait, then the users lock, and looks
// again. When the tokens lock stays busy, or tokens.json cannot be read or
// saved, the account is made all the same and kept wraps ErrTokensNotRevoked
// and the cause. kept is set only when an account was made; err means none was
// made or changed, though strays may already be revoked. tokens may be nil.
func ResetOrCreateAdminAccount(svc *Service, tokens *Tokens, username, password string) (created bool, kept, err error) {
	if tokens == nil {
		created, err = svc.ResetOrCreateAdmin(username, password)
		return created, nil, err
	}
	if !usernameRe.MatchString(username) {
		return false, nil, ErrInvalidUsername
	}
	hash, err := svc.hash(password)
	if err != nil {
		return false, nil, err
	}
	found := false
	err = svc.exclusive(func() (err error) {
		found, err = svc.resetLocked(username, hash)
		return err
	})
	if err != nil || found {
		return false, nil, err
	}
	return createResetAdmin(svc, tokens, username, hash)
}

// createResetAdmin is the second phase of ResetOrCreateAdminAccount, for a name
// that had no account when the first looked. The locks are taken in the order of
// lockBoth, and the tokens mutex is never taken under the accounts'.
func createResetAdmin(svc *Service, tokens *Tokens, username, hash string) (created bool, kept, err error) {
	releaseTokens, cause := lockTokensWithin(filepath.Dir(tokens.path), tokensLockWait)
	if cause == nil {
		defer releaseTokens()
	}
	releaseUsers, err := lockFile(filepath.Dir(svc.path), usersLockFile)
	if err != nil {
		return false, nil, &UnsavedError{File: UsersFile, Err: err}
	}
	defer releaseUsers()

	var strays carry
	if cause == nil {
		tokens.mu.Lock()
		defer tokens.mu.Unlock()
		strays = func() (func() error, error) {
			if err := tokens.reloadLocked(true); err != nil {
				cause = err
				return nil, nil
			}
			if _, err := tokens.revokeLocked(username); err != nil {
				cause = err
			}
			return nil, nil
		}
	}
	err = svc.exclusiveHeld(func() error {
		found, err := svc.resetLocked(username, hash)
		if err != nil || found {
			return err
		}
		if err := svc.bornLocked(User{Username: username, Hash: hash, Role: RoleAdmin}, strays); err != nil {
			return err
		}
		created = true
		return nil
	})
	if err != nil {
		return false, nil, err
	}
	if created && cause != nil {
		kept = fmt.Errorf("%w: %w", ErrTokensNotRevoked, cause)
	}
	return created, kept, nil
}

// RenameAccount renames an account and moves its tokens to the new name, or
// does neither, as DeleteAccount does. The tokens that name the new name as
// their owner, which an account of that name made earlier left, are revoked in
// the same save, and not put back if the accounts then cannot be saved. tokens
// may be nil.
func RenameAccount(svc *Service, tokens *Tokens, username, next string) error {
	if tokens == nil {
		return svc.Rename(username, next)
	}
	if !usernameRe.MatchString(next) {
		return ErrInvalidUsername
	}
	return lockBoth(svc, tokens, func() error {
		return svc.renameLocked(username, next, func() (func() error, error) {
			return tokens.moveLocked(username, next)
		})
	})
}

// RestoreAccounts replaces every account as Service.Restore does, and revokes
// every token an account owns, since each belonged to an account the backup
// replaces; tokens with no owner stay. Both stores are locked and read first,
// so a tokens.json that cannot be read refuses the restore (ErrStoreUnreadable).
// When the accounts then cannot be saved the old accounts and the old epoch
// stand and the tokens are put back; if that fails too, the error joins
// ErrUndoFailed and revoked counts the tokens left revoked, which is 0 for any
// other error. cleared is why the stored sessions could not be ended, when they
// could not: the restore stands. tokens may be nil.
func RestoreAccounts(svc *Service, tokens *Tokens, users []User) (revoked int, cleared, err error) {
	if err := checkRestore(users); err != nil {
		return 0, nil, err
	}
	if tokens == nil {
		err = svc.exclusive(func() (err error) {
			cleared, err = svc.restoreLocked(users, nil)
			return err
		})
		return 0, cleared, err
	}
	err = lockBoth(svc, tokens, func() (err error) {
		cleared, err = svc.restoreLocked(users, func() (func() error, error) {
			n, undo, err := tokens.revokeOwnedLocked()
			revoked = n
			return undo, err
		})
		return err
	})
	if err != nil && !errors.Is(err, ErrUndoFailed) {
		revoked = 0
	}
	return revoked, cleared, err
}

// CreateOwnedToken mints a token that belongs to owner, as Tokens.Create does.
// The owner is checked with both stores locked, as DeleteAccount locks them,
// so an account deleted, renamed or demoted before the token is saved refuses
// it: ErrNoSuchUser, ErrTokenAboveOwner or ErrCertificateOwner. No token is
// left for an account that is gone, for a later account of that name to find.
func CreateOwnedToken(svc *Service, tokens *Tokens, name string, role Role, ttl time.Duration, createdBy, owner string, limits Limits) (Token, string, error) {
	tok, secret, err := tokens.mint(name, role, ttl, createdBy, owner, limits)
	if err != nil {
		return Token{}, "", err
	}
	err = lockBoth(svc, tokens, func() error {
		u, ok := svc.users[owner]
		if !ok {
			return fmt.Errorf("%w %q", ErrNoSuchUser, owner)
		}
		// The rules a token in use meets (the server's ownerRole), so none is
		// made that would be refused or capped from its first request.
		has := u.RoleOf()
		if !has.Allows(role) {
			return ErrTokenAboveOwner
		}
		if len(limits.Certificates) > 0 && !has.Allows(RoleAdmin) {
			return ErrCertificateOwner
		}
		return tokens.insertLocked(tok)
	})
	if err != nil {
		return Token{}, "", err
	}
	return withoutHash(tok), secret, nil
}

// lockBoth runs fn with both stores locked against other processes and read
// fresh, and locked against this one. It takes the locks in the order every
// writer does: both file locks, the tokens' first, and only then the mutexes,
// the tokens' first. A mutex is never held while a file lock is waited for,
// so a process that holds a file lock for long stalls the changes that need
// it and nothing that only reads.
func lockBoth(svc *Service, tokens *Tokens, fn func() error) error {
	releaseTokens, err := lockFile(filepath.Dir(tokens.path), tokensLockFile)
	if err != nil {
		return &UnsavedError{File: TokensFile, Err: err}
	}
	defer releaseTokens()
	releaseUsers, err := lockFile(filepath.Dir(svc.path), usersLockFile)
	if err != nil {
		return &UnsavedError{File: UsersFile, Err: err}
	}
	defer releaseUsers()
	return tokens.exclusiveHeld(func() error { return svc.exclusiveHeld(fn) })
}

// revokeStraysLocked is a carry that revokes the tokens owned by a name that
// has no account, with t.mu held, and offers no undo: nothing owns them.
func (t *Tokens) revokeStraysLocked(name string) carry {
	return func() (func() error, error) {
		_, err := t.revokeLocked(name)
		return nil, err
	}
}

// revokeLocked deletes the tokens the owner has and saves, with t.mu held.
// It returns what puts them back, or nil when there were none.
func (t *Tokens) revokeLocked(owner string) (undo func() error, err error) {
	had := t.ownedLocked(owner)
	if len(had) == 0 {
		return nil, nil
	}
	if err := t.patchLocked(had, nil); err != nil {
		return nil, err
	}
	return func() error { return t.patchLocked(nil, had) }, nil
}

// revokeOwnedLocked deletes every token that has an owner and saves, with t.mu
// held. It returns how many there were and what puts them back, or nil when
// there were none.
func (t *Tokens) revokeOwnedLocked() (n int, undo func() error, err error) {
	had := map[string]Token{}
	for id, tok := range t.tokens {
		if tok.Owner != "" {
			had[id] = tok
		}
	}
	if len(had) == 0 {
		return 0, nil, nil
	}
	if err := t.patchLocked(had, nil); err != nil {
		return 0, nil, err
	}
	return len(had), func() error { return t.patchLocked(nil, had) }, nil
}

// moveLocked gives the tokens the owner has to next and saves, with t.mu held,
// and takes out the tokens next owns already in the same save: next has no
// account, so they are strays. It returns what gives the moved tokens back, or
// nil when there were none; the strays are not part of it.
func (t *Tokens) moveLocked(owner, next string) (undo func() error, err error) {
	had := t.ownedLocked(owner)
	strays := t.ownedLocked(next)
	if len(had) == 0 && len(strays) == 0 {
		return nil, nil
	}
	moved := make(map[string]Token, len(had))
	for id, tok := range had {
		tok.Owner = next
		moved[id] = tok
	}
	out := maps.Clone(had)
	maps.Copy(out, strays)
	if err := t.patchLocked(out, moved); err != nil {
		return nil, err
	}
	if len(moved) == 0 {
		return nil, nil
	}
	return func() error { return t.patchLocked(moved, had) }, nil
}

// ownedLocked is the tokens an owner has, by ID. No owner has none.
func (t *Tokens) ownedLocked(owner string) map[string]Token {
	had := map[string]Token{}
	if owner == "" {
		return had
	}
	for id, tok := range t.tokens {
		if tok.Owner == owner {
			had[id] = tok
		}
	}
	return had
}

// patchLocked takes out the tokens in out and puts in the ones in in, then
// saves. Memory is what the file holds: when the save fails every ID it
// touched gets back the entry it had, or none, whatever out and in hold.
func (t *Tokens) patchLocked(out, in map[string]Token) error {
	type prior struct {
		tok Token
		had bool
	}
	was := make(map[string]prior, len(out)+len(in))
	for _, m := range []map[string]Token{out, in} {
		for id := range m {
			if _, seen := was[id]; !seen {
				tok, had := t.tokens[id]
				was[id] = prior{tok, had}
			}
		}
	}
	for id := range out {
		delete(t.tokens, id)
	}
	maps.Copy(t.tokens, in)
	if err := t.save(); err != nil {
		for id, p := range was {
			if p.had {
				t.tokens[id] = p.tok
			} else {
				delete(t.tokens, id)
			}
		}
		return err
	}
	return nil
}
