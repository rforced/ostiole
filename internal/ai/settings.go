// Package ai keeps the AI rule assistant's settings file, which binds the key
// to the endpoint it was saved for, the cache of the endpoint's model list and
// the archive section. The wire client is the ai/endpoint package; nothing
// here makes a call, and nothing here keeps or logs what was asked or answered.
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

	"ostiole/internal/ai/endpoint"
	"ostiole/internal/atomicfile"
	"ostiole/internal/backup"
)

// SettingsFile is the assistant's settings inside the config directory. It
// is separate from config.json: the key it holds would otherwise reach
// every operator's browser and every revision.
const SettingsFile = "ai.json"

// Settings is what the admin chose. The zero state is not set up: off, with
// no endpoint, key, model or mode.
type Settings struct {
	Enabled bool `json:"enabled"`
	// Report is the second switch: status report data may go to Endpoint. It
	// is stored as set and takes effect only while Enabled is on.
	Report bool `json:"report,omitempty"`
	// SendLogs is the switch for sending firewall log lines to Endpoint. It is
	// stored as set and takes effect only while Enabled is on.
	SendLogs bool `json:"sendLogs,omitempty"`
	// LogAnalysis is the switch for sending log analysis digests to Endpoint.
	// It is stored as set and takes effect only while Enabled is on.
	LogAnalysis bool `json:"logAnalysis,omitempty"`
	// Endpoint is the base URL of an OpenAI-compatible API, in the normal
	// form endpoint.Parse gives; empty until one is saved.
	Endpoint string `json:"endpoint"`
	// Key is stored as written, like the MaxMind licence key. It leaves the
	// store only as the Authorization header to Endpoint and in an
	// unredacted backup, and it is bound to Endpoint: Change drops it when
	// the endpoint changes.
	Key   string `json:"key"`
	Model string `json:"model"`
	// Effort is the reasoning effort asked for; empty is low, as before the
	// choice existed, so an untouched file keeps its bytes.
	Effort endpoint.Effort `json:"effort,omitempty"`
	// Mode is the request shape the endpoint accepted when it was probed.
	Mode endpoint.Mode `json:"mode"`
	// Updated is the stamp of the last write. The store keeps it strictly
	// increasing, so a form built from an older read can be told apart.
	Updated time.Time `json:"updated,omitzero"`
}

// Stamp is Updated as the text a client sends back as basedOn; empty when
// the settings were never saved.
func (s Settings) Stamp() string {
	if s.Updated.IsZero() {
		return ""
	}
	return s.Updated.UTC().Format(time.RFC3339)
}

// Host is where the endpoint is, without its path.
func (s Settings) Host() string { return endpoint.Host(s.Endpoint) }

// String hides the key and the endpoint's path, so a log line or an error
// that formats the settings cannot carry either.
func (s Settings) String() string {
	key := "unset"
	if s.Key != "" {
		key = "set"
	}
	return fmt.Sprintf("{enabled:%t report:%t logs:%t analysis:%t host:%s model:%s mode:%s key:%s}", s.Enabled, s.Report, s.SendLogs, s.LogAnalysis, s.Host(), s.Model, s.Mode, key)
}

// GoString is String for %#v.
func (s Settings) GoString() string { return s.String() }

// check is the invariants of a stored file: the endpoint is a normal form or
// empty, a key, a model, an effort, a mode, the report switch or the log lines
// switch needs an endpoint, the shapes hold, and the feature is not on without
// a model and a mode. The error never holds a value.
func (s Settings) check() error {
	if s.Endpoint == "" {
		if s.Key != "" || s.Model != "" || s.Effort != "" || s.Mode != "" || s.Enabled || s.Report || s.SendLogs || s.LogAnalysis {
			return errors.New("settings without an endpoint")
		}
		return nil
	}
	if n, err := endpoint.Parse(s.Endpoint); err != nil || n != s.Endpoint {
		return errors.New("the endpoint is not in its normal form")
	}
	if s.Key != "" {
		if err := backup.CheckAIKey(s.Key); err != nil {
			return err
		}
	}
	if s.Model != "" {
		if err := endpoint.CheckModel(s.Model); err != nil {
			return err
		}
	}
	if s.Effort != "" && !s.Effort.Valid() {
		return errors.New("an unknown reasoning effort")
	}
	if s.Mode != "" && !s.Mode.Valid() {
		return errors.New("an unknown request mode")
	}
	// The probe never tries that rung without an effort to send.
	if s.Mode == endpoint.ModeSchemaCompletionEffort && s.Effort == endpoint.EffortDefault {
		return errors.New("an invalid mode for endpoint default effort")
	}
	if s.Enabled && (s.Model == "" || s.Mode == "") {
		return errors.New("the assistant is on without a model or a probed mode")
	}
	return nil
}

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
	// damaged is a file that exists and does not read as valid settings;
	// heldKey says it was valid JSON with a key in it. A file that is not
	// JSON cannot be told.
	damaged, heldKey bool
}

// NewStore keeps the settings in dir. A missing file means not set up.
func NewStore(dir string) *Store {
	return &Store{path: filepath.Join(dir, SettingsFile), now: time.Now, readFile: os.ReadFile}
}

// Get is the current settings. A file that is missing, unreadable, not valid
// or without an endpoint reads as not set up, so a damaged file can never
// switch the feature on; it is logged once per fault, never its content.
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
		s.cur, s.info, s.loaded, s.warned, s.damaged, s.heldKey = Settings{}, nil, true, "", false, false
		return
	}
	if err != nil {
		s.cur, s.loaded, s.damaged, s.heldKey = Settings{}, false, true, false
		s.warn("could not read the AI assistant settings", err)
		return
	}
	if s.loaded && s.info != nil && sameFile(s.info, info) {
		return
	}
	raw, err := s.readFile(s.path)
	if err != nil {
		s.cur, s.loaded, s.damaged, s.heldKey = Settings{}, false, true, false
		s.warn("could not read the AI assistant settings", err)
		return
	}
	s.info, s.loaded, s.damaged, s.heldKey = info, true, true, false
	s.cur = Settings{}
	var f Settings
	if err := json.Unmarshal(raw, &f); err != nil {
		// A parse error can quote the text it choked on, which holds the key.
		s.warn("the AI assistant settings file is not valid JSON; the feature stays off", nil)
		return
	}
	if f.check() != nil {
		s.heldKey = f.Key != ""
		s.warn("the AI assistant settings file holds an endpoint, key, model or mode that is not allowed, or none of them; the feature stays off", nil)
		return
	}
	s.warned, s.damaged, s.heldKey = "", false, false
	s.cur = f
}

// Snapshot is Get and what Get hides, read at once. damaged says the file
// exists and does not read as valid settings, which Get shows as not set up
// while the file may still hold a key; hadKey says it did, when the file
// could be read far enough to see. A write of the zero settings replaces it.
func (s *Store) Snapshot() (cur Settings, damaged, hadKey bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	return s.cur, s.damaged, s.damaged && s.heldKey
}

// Set writes the settings at once, outside Apply, with mode 0600, and stamps
// them: a second after the last stamp when the clock has not moved on, so the
// stamp only grows. It refuses what a stored file may not hold (check).
func (s *Store) Set(v Settings) error {
	if err := v.check(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	v.Updated = s.now().UTC().Truncate(time.Second)
	if last := s.cur.Updated; !last.IsZero() && !v.Updated.After(last) {
		v.Updated = last.UTC().Truncate(time.Second).Add(time.Second)
	}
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
	s.cur, s.warned, s.damaged, s.heldKey = v, "", false, false
	if info, err := os.Stat(s.path); err == nil {
		s.info, s.loaded = info, true
	}
	return nil
}

// ChangeRequest is what a save asks for. Endpoint is a normal form.
type ChangeRequest struct {
	Enabled  bool
	Endpoint string
	Model    string
	// Report sets the report switch; nil keeps the saved one.
	Report *bool
	// SendLogs sets the firewall log lines switch; nil keeps the saved one.
	SendLogs *bool
	// LogAnalysis sets the log analysis switch; nil keeps the saved one.
	LogAnalysis *bool
	// Key is the key typed in this save, trimmed; empty keeps the saved one.
	Key string
	// ClearKey removes the key and turns the assistant off.
	ClearKey bool
	// Effort sets the reasoning effort; nil keeps the saved one, or none
	// when the endpoint changes.
	Effort *endpoint.Effort
}

// Change builds the settings a save leaves, and is the one place the key is
// bound to its endpoint. A key is sent only to the endpoint it was saved
// with, so when the endpoint differs the stored key and the probed mode are
// dropped and only a key typed in the same save is kept; keyCleared says a
// stored key was dropped that way. A save that changes the endpoint also
// leaves the assistant off, whatever it asked: the model and the request
// format are the new endpoint's to prove, and turning it on probes. With the
// same endpoint the stored key stays unless one is typed, and the mode stays
// only while the key, the model and the effective effort do. ClearKey empties the key and turns the
// assistant off. An empty endpoint is not set up: nothing is kept.
//
// The report and log lines switches are carried as they were unless Report or
// SendLogs sets them, and go off with the key and Enabled when the endpoint
// changes, on ClearKey and with an empty endpoint: a new endpoint is a new
// recipient. A key typed in place of the old one and a model change keep them,
// as they keep Enabled.
func Change(cur Settings, req ChangeRequest) (next Settings, keyCleared bool) {
	if req.Endpoint == "" {
		return Settings{}, false
	}
	next = Settings{Enabled: req.Enabled, Report: cur.Report, SendLogs: cur.SendLogs, LogAnalysis: cur.LogAnalysis, Endpoint: req.Endpoint, Model: req.Model, Key: req.Key}
	if req.Report != nil {
		next.Report = *req.Report
	}
	if req.SendLogs != nil {
		next.SendLogs = *req.SendLogs
	}
	if req.LogAnalysis != nil {
		next.LogAnalysis = *req.LogAnalysis
	}
	if req.Endpoint == cur.Endpoint {
		next.Mode, next.Effort = cur.Mode, cur.Effort
		if req.Key == "" {
			next.Key = cur.Key
		}
	} else {
		keyCleared = cur.Key != "" && req.Key == ""
		next.Enabled, next.Report, next.SendLogs, next.LogAnalysis = false, false, false, false
	}
	if req.Effort != nil {
		next.Effort = *req.Effort
	}
	if req.ClearKey {
		next.Key, next.Enabled, next.Report, next.SendLogs, next.LogAnalysis, keyCleared = "", false, false, false, false, false
	}
	if next.Key != cur.Key || next.Model != cur.Model || next.Effort.Effective() != cur.Effort.Effective() {
		next.Mode = ""
	}
	return next, keyCleared
}
