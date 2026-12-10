package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"ostiole/internal/auth"
	"ostiole/internal/model"
	"ostiole/internal/store"
)

// LastFile is where the last copy to reach the bucket is recorded, beside
// the configuration.
const LastFile = "remote-backup.json"

// State keeps a small file beside the configuration; the store is one.
type State interface {
	ReadState(name string) ([]byte, error)
	WriteState(name string, data []byte) error
	RemoveState(name string) error
}

// Last is the copy a run left in the bucket.
type Last struct {
	// Sum is the Fingerprint of what the copy holds.
	Sum string `json:"sum"`
	Key string `json:"key"`
	// At is when the copy was taken; the bucket's expiry counts from it.
	At time.Time `json:"at"`
	// Untidy says the copy went up and the prune or the rule after it
	// did not, so only those are run again.
	Untidy bool `json:"untidy,omitempty"`
}

// ReadLast reads the record. A missing or unreadable one is no record,
// which makes the next run upload.
func ReadLast(s State) (Last, bool) {
	raw, err := s.ReadState(LastFile)
	if err != nil {
		return Last{}, false
	}
	var l Last
	if err := json.Unmarshal(raw, &l); err != nil || l.Sum == "" || l.Key == "" || l.At.IsZero() {
		return Last{}, false
	}
	return l, true
}

// Names says whether the record names key. A record that is there and
// cannot be read might, so it says yes: a caller about to delete the copy
// then drops the record rather than leave it resting on nothing.
func Names(s State, key string) bool {
	raw, err := s.ReadState(LastFile)
	if errors.Is(err, store.ErrNotFound) {
		return false
	}
	if err != nil {
		return true
	}
	var l Last
	return json.Unmarshal(raw, &l) == nil && l.Key == key
}

// Write records the copy.
func (l Last) Write(s State) error {
	raw, err := json.Marshal(l)
	if err != nil {
		return err
	}
	return s.WriteState(LastFile, append(raw, '\n'))
}

// ClearLast forgets the record, so the next run uploads.
func ClearLast(s State) error {
	return s.RemoveState(LastFile)
}

// Fingerprint identifies what a copy of cfg, users and the AI assistant's
// settings would hold. Two that match would restore the same router, so the
// second need not be uploaded. The settings save outside Apply, so without
// them a new key would never reach the bucket and a removed one would stay
// in the newest copy. A router with none hashes as it did before they
// existed.
func Fingerprint(cfg *model.Config, users []auth.User, ai *AISettings) (string, error) {
	if cfg == nil {
		return "", ErrNoConfig
	}
	// A sign-in moves these and changes nothing a restore needs: an older
	// count still signs in, since only one that went backwards is refused.
	steady := make([]auth.User, len(users))
	for i, u := range users {
		if u.TOTP != nil {
			t := *u.TOTP
			t.LastStep = 0
			u.TOTP = &t
		}
		u.Passkeys = slices.Clone(u.Passkeys)
		for j := range u.Passkeys {
			u.Passkeys[j].SignCount, u.Passkeys[j].LastUsed = 0, time.Time{}
		}
		steady[i] = u
	}
	raw, err := json.Marshal(struct {
		Config *model.Config `json:"config"`
		Users  []auth.User   `json:"users"`
		AI     *AISettings   `json:"ai,omitempty"`
	}{cfg, steady, ai.OrNil()})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
