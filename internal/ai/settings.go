package ai

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"ostiole/internal/atomicfile"
	"ostiole/internal/backup"
)

// SettingsFile is the assistant's settings inside the config directory. It
// is separate from config.json: the key it holds would otherwise reach
// every operator's browser and every revision.
const SettingsFile = "ai.json"

// Settings is what the admin chose. The zero state is off, with the default
// model and no key.
type Settings struct {
	Enabled bool   `json:"enabled"`
	Model   string `json:"model"`
	// Key is stored as written, like the MaxMind licence key. It leaves the
	// store only as the Authorization header and in an unredacted backup.
	Key     string    `json:"key"`
	Updated time.Time `json:"updated,omitzero"`
}

// String hides the key, so a log line or an error that formats the settings
// cannot carry it.
func (s Settings) String() string {
	key := "unset"
	if s.Key != "" {
		key = "set"
	}
	return fmt.Sprintf("{enabled:%t model:%s key:%s}", s.Enabled, s.Model, key)
}

// GoString is String for %#v.
func (s Settings) GoString() string { return s.String() }

// Store keeps the settings file. It re-reads the file when it is not the one
// it last read (another inode, time or size), so a write by another process
// (`restore --with-ai`) shows at once and the next save does not put the old
// content back over it.
type Store struct {
	path string
	now  func() time.Time
	// readFile reads the file; os.ReadFile unless a test says otherwise.
	readFile func(string) ([]byte, error)

	mu     sync.Mutex
	cur    Settings
	info   os.FileInfo
	loaded bool
	// warned is the last fault logged, so one that stays is logged once.
	warned string
}

// NewStore keeps the settings in dir. A missing file means off.
func NewStore(dir string) *Store {
	return &Store{path: filepath.Join(dir, SettingsFile), now: time.Now, readFile: os.ReadFile}
}

func defaults() Settings { return Settings{Model: DefaultModel} }

// Get is the current settings. A file that is missing, unreadable or not
// valid reads as off, so a damaged file can never switch the feature on; it
// is logged once per fault, never its content.
func (s *Store) Get() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	return s.cur
}

func sameFile(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.ModTime().Equal(b.ModTime()) && a.Size() == b.Size()
}

func (s *Store) warn(msg string, err error) {
	key := msg
	if err != nil {
		key += ": " + err.Error()
	}
	if key == s.warned {
		return
	}
	s.warned = key
	if err != nil {
		slog.Warn(msg, "err", err)
		return
	}
	slog.Warn(msg, "path", s.path)
}

// refresh reads the file again when it is not the one last read. A read that
// fails is not remembered, so the next call tries again. Called with mu held.
func (s *Store) refresh() {
	info, err := os.Stat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.cur, s.info, s.loaded, s.warned = defaults(), nil, true, ""
		return
	}
	if err != nil {
		s.cur, s.loaded = defaults(), false
		s.warn("could not read the AI assistant settings", err)
		return
	}
	if s.loaded && s.info != nil && sameFile(s.info, info) {
		return
	}
	raw, err := s.readFile(s.path)
	if err != nil {
		s.cur, s.loaded = defaults(), false
		s.warn("could not read the AI assistant settings", err)
		return
	}
	s.info, s.loaded = info, true
	s.cur = defaults()
	var f Settings
	if err := json.Unmarshal(raw, &f); err != nil {
		// A parse error can quote the text it choked on, which holds the key.
		s.warn("the AI assistant settings file is not valid JSON; the feature stays off", nil)
		return
	}
	if f.Model == "" {
		f.Model = DefaultModel
	}
	if f.Key != "" && backup.CheckAIKey(f.Key) != nil || backup.CheckAIModel(f.Model) != nil {
		s.warn("the AI assistant settings file holds a key or model that is not allowed; the feature stays off", nil)
		return
	}
	s.warned = ""
	s.cur = f
}

// Set writes the settings at once, outside Apply, with mode 0600, and stamps
// them. It checks the key's and the model's shape, the same checks the
// archive section gets; an empty key is allowed.
func (s *Store) Set(v Settings) error {
	if v.Model == "" {
		v.Model = DefaultModel
	}
	if v.Key != "" {
		if err := backup.CheckAIKey(v.Key); err != nil {
			return err
		}
	}
	if err := backup.CheckAIModel(v.Model); err != nil {
		return err
	}
	if v.Enabled && v.Key == "" {
		return errors.New("the AI assistant needs a key before it can be turned on")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v.Updated = s.now().UTC().Truncate(time.Second)
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	if err := atomicfile.Write(s.path, append(raw, '\n'), 0o600); err != nil {
		return fmt.Errorf("write the AI assistant settings: %w", err)
	}
	s.cur, s.warned = v, ""
	if info, err := os.Stat(s.path); err == nil {
		s.info, s.loaded = info, true
	}
	return nil
}
