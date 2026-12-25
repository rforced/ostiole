// Package backup reads and writes portable copies of an appliance's
// configuration. A backup is plain JSON so it can be read, diffed, and
// kept in version control; restoring it loads the configuration as a draft
// that still goes through the ordinary commit-confirmed apply.
package backup

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"ostiole/internal/ai/endpoint"
	"ostiole/internal/auth"
	"ostiole/internal/diff"
	"ostiole/internal/model"
)

// Kind identifies the file, so restoring the wrong JSON says so plainly
// instead of failing somewhere deep in validation.
const Kind = "ostiole-backup"

// Version is the backup envelope's own version, separate from the
// configuration schema it carries.
const Version = 1

// Dir is where backup crons write. The install creates it and the
// daemon's unit opens it.
const Dir = "/var/backups/ostiole"

// Errors returned when parsing a file.
var (
	ErrNotABackup       = errors.New("this is not an Ostiole backup file")
	ErrUnknownVersion   = errors.New("this backup was written by a newer Ostiole")
	ErrNoConfig         = errors.New("the backup contains no configuration")
	ErrPassphraseNeeded = errors.New("this backup is encrypted; its passphrase is needed")
	ErrBadPassphrase    = errors.New("the passphrase does not open this backup")
	ErrTooCostly        = errors.New("this file asks for more work to open than a backup Ostiole writes")
	ErrRedactedUsers    = errors.New("a redacted backup cannot carry accounts")
)

// Archive is the file itself.
type Archive struct {
	Kind      string    `json:"kind"`
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"createdAt"`
	// Ostiole is the version that wrote the file, for support questions.
	Ostiole  string `json:"ostiole,omitempty"`
	Hostname string `json:"hostname,omitempty"`
	// Note is whatever the operator typed when taking the backup.
	Note   string        `json:"note,omitempty"`
	Config *model.Config `json:"config"`
	// Users carries administrator accounts, password hashes included, so a
	// rebuilt router can be signed into. It is left out unless asked for.
	Users []auth.User `json:"users,omitempty"`
	// AI carries the AI assistant's settings and key, which live in their
	// own file and not in the configuration. It is left out of a redacted
	// backup, and of one from a router that never set the feature up. Its
	// key in the file is not "ai": a build that read the section an earlier
	// build wrote under that name must see none here.
	AI *AISettings `json:"assistant,omitempty"`
	// Redacted says every secret was blanked before the file was written,
	// so restoring it loads a draft that needs them typed back in.
	Redacted bool `json:"redacted,omitempty"`
	// Blanked lists the configuration paths redaction changed or cleared.
	Blanked []string `json:"blanked,omitempty"`
	// AIInvalid says the file had an assistant section that could not be read, so
	// Parse dropped it. It is never written.
	AIInvalid bool `json:"-"`

	// passphrase is what Bytes encrypts with. It has no tag because it
	// never goes in the file.
	passphrase string
}

// AISettings is the AI assistant's section of an archive: the switches, the
// endpoint, the model, the effort, the request mode and the key, as the settings file
// holds them. It is defined here so this package does not import the
// assistant's.
type AISettings struct {
	Enabled bool `json:"enabled"`
	// Report is the switch for sending status report data to the endpoint.
	Report bool `json:"report,omitempty"`
	// SendLogs is the switch for sending firewall log lines to the endpoint.
	SendLogs bool `json:"sendLogs,omitempty"`
	// LogAnalysis is the switch for sending log analysis digests to the endpoint.
	LogAnalysis bool   `json:"logAnalysis,omitempty"`
	Endpoint    string `json:"endpoint"`
	Model       string `json:"model,omitempty"`
	// Effort is carried so a restore brings it back; nothing prints it.
	Effort endpoint.Effort `json:"effort,omitempty"`
	Mode   endpoint.Mode   `json:"mode,omitempty"`
	Key    string          `json:"key,omitempty"`
}

// String hides the key and the path of the endpoint, so a log line or an
// error that formats the section cannot carry either.
func (s AISettings) String() string {
	key := "unset"
	if s.Key != "" {
		key = "set"
	}
	return fmt.Sprintf("{enabled:%t report:%t logs:%t analysis:%t host:%s model:%s mode:%s key:%s}",
		s.Enabled, s.Report, s.SendLogs, s.LogAnalysis, aiHost(s.Endpoint), s.Model, s.Mode, key)
}

// aiHost is the host of an endpoint that is in its normal form, and
// "invalid" for any other that is not empty, since only a normal form is
// known to hold no credential.
func aiHost(raw string) string {
	if raw == "" {
		return ""
	}
	if n, err := endpoint.Parse(raw); err != nil || n != raw {
		return "invalid"
	}
	return endpoint.Host(raw)
}

// GoString is String for %#v.
func (s AISettings) GoString() string { return s.String() }

// OrNil is the section as an archive carries it: nil when there is no
// endpoint, so a router that never set the feature up writes the archive it
// always did.
func (s *AISettings) OrNil() *AISettings {
	if s == nil || s.Endpoint == "" {
		return nil
	}
	c := *s
	return &c
}

// valid says the section is one a restore may write: the endpoint is a
// normal form, the key, the model, the effort and the mode have the right
// shape, the mode is one the probe can reach with that effort, and the
// feature is not on without a model and a mode.
func (s *AISettings) valid() bool {
	if n, err := endpoint.Parse(s.Endpoint); err != nil || n != s.Endpoint {
		return false
	}
	return (s.Key == "" || CheckAIKey(s.Key) == nil) &&
		(s.Model == "" || CheckAIModel(s.Model) == nil) &&
		(s.Effort == "" || s.Effort.Valid()) &&
		(s.Mode == "" || s.Mode.Valid()) &&
		(s.Mode != endpoint.ModeSchemaCompletionEffort || s.Effort != endpoint.EffortDefault) &&
		(!s.Enabled || s.Model != "" && s.Mode != "")
}

// Options tune what Create puts in the archive.
type Options struct {
	Ostiole  string
	Hostname string
	Note     string
	Users    []auth.User
	// AI is the assistant's settings. Create leaves them out of a redacted
	// archive and when they are empty, which OrNil decides.
	AI  *AISettings
	Now func() time.Time
	// Passphrase encrypts the file; empty writes plain JSON.
	Passphrase string
	// Redact blanks every secret and drops the accounts.
	Redact bool
}

// Create builds an archive around cfg.
func Create(cfg *model.Config, opts Options) (*Archive, error) {
	if cfg == nil {
		return nil, ErrNoConfig
	}
	if opts.Redact && len(opts.Users) > 0 {
		return nil, ErrRedactedUsers
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	hostname := opts.Hostname
	if hostname == "" {
		hostname = cfg.System.Hostname
	}
	ai := opts.AI.OrNil()
	var blanked []string
	if opts.Redact {
		orig := cfg
		cfg = orig.Redacted()
		if cfg != nil {
			for i := range cfg.Crons {
				if i >= len(orig.Crons) {
					break
				}
				c, was := &cfg.Crons[i], orig.Crons[i]
				// An encrypted backup cron left without its passphrase would
				// write plain files, holding every secret, until it is typed in.
				scrubbed := c.Kind == model.CronCommand && !slices.Equal(c.Args, was.Args)
				unlocked := c.Kind == model.CronBackup && was.Passphrase != "" && c.Passphrase == ""
				if scrubbed || unlocked {
					c.Enabled = false
				}
			}
		}
		changes, err := diff.Compare(orig, cfg)
		if err != nil {
			return nil, err
		}
		if len(changes) > 0 {
			blanked = make([]string, len(changes))
			for i, ch := range changes {
				blanked[i] = ch.Path
			}
			slices.Sort(blanked)
			blanked = slices.Compact(blanked)
		}
		ai = nil
	}
	return &Archive{
		Kind:       Kind,
		Version:    Version,
		CreatedAt:  now().UTC().Truncate(time.Second),
		Ostiole:    opts.Ostiole,
		Hostname:   hostname,
		Note:       opts.Note,
		Config:     cfg,
		Users:      opts.Users,
		AI:         ai,
		Redacted:   opts.Redact,
		Blanked:    blanked,
		passphrase: opts.Passphrase,
	}, nil
}

// Marshal renders the archive as JSON.
func (a *Archive) Marshal() ([]byte, error) {
	raw, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// Bytes renders the archive as the bytes that go in the file: JSON, or
// the encrypted form when Create was given a passphrase.
func (a *Archive) Bytes() ([]byte, error) {
	raw, err := a.Marshal()
	if err != nil {
		return nil, err
	}
	if a.passphrase == "" {
		return raw, nil
	}
	return Encrypt(raw, a.passphrase)
}

// Encrypted reports whether Bytes will encrypt.
func (a *Archive) Encrypted() bool { return a.passphrase != "" }

// Parse reads a backup file and checks that the configuration inside it is
// valid, so a restore cannot leave a draft that can never be applied.
func Parse(raw []byte) (*Archive, error) {
	// The configuration is read on its own, so one an older Ostiole wrote
	// is brought up to date and restores like one saved today.
	// The assistant section is read on its own too: a wrong type in it must
	// not fail a restore of the configuration, which an operator may press.
	// An "ai" section, the key an earlier build wrote, is not read.
	var file struct {
		Archive
		Config  json.RawMessage `json:"config"`
		AI      json.RawMessage `json:"assistant"`
		Blanked json.RawMessage `json:"blanked"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotABackup, err)
	}
	a := file.Archive
	if a.Kind != Kind {
		return nil, ErrNotABackup
	}
	if a.Version > Version {
		return nil, ErrUnknownVersion
	}
	if len(file.Config) == 0 || string(file.Config) == "null" {
		return nil, ErrNoConfig
	}
	cfg, err := model.ParseConfig(file.Config)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotABackup, err)
	}
	a.Config = cfg
	if len(file.AI) > 0 && string(file.AI) != "null" {
		var ai AISettings
		if err := json.Unmarshal(file.AI, &ai); err != nil || !ai.valid() {
			a.AIInvalid = true
		} else {
			a.AI = ai.OrNil()
		}
	}
	if a.Redacted && len(file.Blanked) > 0 && string(file.Blanked) != "null" {
		var list []string
		if err := json.Unmarshal(file.Blanked, &list); err == nil {
			a.Blanked = cleanBlanked(list)
		}
	}
	// A redacted backup may be invalid or incomplete by design: secrets and
	// scrubbed cron args were left out so the file could be shared. It loads
	// as a draft, and Blanked lists what was cleared or changed.
	if !a.Redacted {
		if err := a.Config.Validate(); err != nil {
			return nil, fmt.Errorf("the configuration in this backup is not valid: %w", err)
		}
	}
	return &a, nil
}

func cleanBlanked(in []string) []string {
	var out []string
	for _, p := range in {
		if strings.TrimSpace(p) == "" || len(p) > 512 || !isPrintable(p) {
			continue
		}
		out = append(out, p)
	}
	return out
}

func isPrintable(s string) bool {
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

var (
	unsafeName = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)
	// A dotted hostname is fine in a filename, a run of dots is not.
	dotRun = regexp.MustCompile(`\.{2,}`)
)

// SafeHostname is the router's name as it appears in a filename. The
// remote copies are found by it, so the caller that lists them and the
// archive that writes them have to agree.
func SafeHostname(hostname string) string {
	host := unsafeName.ReplaceAllString(hostname, "-")
	host = dotRun.ReplaceAllString(host, ".")
	host = strings.Trim(host, "-.")
	if host == "" {
		host = "ostiole"
	}
	return host
}

// Stamp is the time in a backup's name, to the second and in UTC.
const Stamp = "20060102-150405"

// Filename is what a download is called: hostname and timestamp, so a
// directory of backups sorts and reads sensibly.
func (a *Archive) Filename() string {
	when := a.CreatedAt
	if when.IsZero() {
		when = time.Now()
	}
	name := fmt.Sprintf("%s-%s.json", SafeHostname(a.Hostname), when.UTC().Format(Stamp))
	if a.passphrase != "" {
		// The suffix age(1) expects, so the file opens anywhere.
		name += Suffix
	}
	return name
}

// Summary describes a parsed backup without handing over its contents, so
// the UI can say what is about to be restored.
type Summary struct {
	CreatedAt time.Time `json:"createdAt"`
	Ostiole   string    `json:"ostiole,omitempty"`
	Hostname  string    `json:"hostname,omitempty"`
	Note      string    `json:"note,omitempty"`
	// Counts are the parts of the configuration worth a number.
	Zones      int `json:"zones"`
	Interfaces int `json:"interfaces"`
	Rules      int `json:"rules"`
	Aliases    int `json:"aliases"`
	Gateways   int `json:"gateways"`
	Users      int `json:"users"`
	// Redacted says secrets were left out of the backup; Blanked lists
	// what was cleared or changed.
	Redacted bool `json:"redacted,omitempty"`
	// Blanked lists the configuration paths redaction changed or cleared.
	Blanked []string `json:"blanked,omitempty"`
	// AI says what the AI assistant section holds, never the key.
	AI *AISummary `json:"ai,omitempty"`
}

// AISummary describes the AI assistant section of a backup.
type AISummary struct {
	Enabled bool `json:"enabled"`
	// Report is the switch for status report data, as stored.
	Report bool `json:"report,omitempty"`
	// SendLogs is the switch for firewall log lines, as stored.
	SendLogs bool `json:"sendLogs,omitempty"`
	// LogAnalysis is the switch for log analysis, as stored.
	LogAnalysis bool `json:"logAnalysis,omitempty"`
	// Host is where the endpoint is, without its path.
	Host   string `json:"host,omitempty"`
	Model  string `json:"model,omitempty"`
	KeySet bool   `json:"keySet"`
	// Invalid says the file had a section that could not be read.
	Invalid bool `json:"invalid,omitempty"`
}

// Summary counts what the archive holds.
func (a *Archive) Summary() Summary {
	s := Summary{
		CreatedAt: a.CreatedAt,
		Ostiole:   a.Ostiole,
		Hostname:  a.Hostname,
		Note:      a.Note,
		Users:     len(a.Users),
		Redacted:  a.Redacted,
		Blanked:   slices.Clone(a.Blanked),
	}
	if a.Config != nil {
		s.Zones = len(a.Config.Zones)
		s.Interfaces = len(a.Config.Interfaces)
		s.Rules = len(a.Config.Rules)
		s.Aliases = len(a.Config.Aliases)
		s.Gateways = len(a.Config.Gateways) + len(a.Config.GatewayGroups)
	}
	switch {
	case a.AI != nil:
		s.AI = &AISummary{Enabled: a.AI.Enabled, Report: a.AI.Report, SendLogs: a.AI.SendLogs, LogAnalysis: a.AI.LogAnalysis, Host: aiHost(a.AI.Endpoint), Model: a.AI.Model, KeySet: a.AI.Key != ""}
	case a.AIInvalid:
		s.AI = &AISummary{Invalid: true}
	}
	return s
}
