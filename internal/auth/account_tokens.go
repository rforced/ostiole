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

// RenameAccount renames an account and moves its tokens to the new name, or
// does neither, as DeleteAccount does. tokens may be nil.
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

// moveLocked gives the tokens the owner has to next and saves, with t.mu
// held. It returns what gives them back, or nil when there were none.
func (t *Tokens) moveLocked(owner, next string) (undo func() error, err error) {
	had := t.ownedLocked(owner)
	if len(had) == 0 {
		return nil, nil
	}
	moved := make(map[string]Token, len(had))
	for id, tok := range had {
		tok.Owner = next
		moved[id] = tok
	}
	if err := t.patchLocked(had, moved); err != nil {
		return nil, err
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
