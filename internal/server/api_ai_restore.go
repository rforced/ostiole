package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"ostiole/internal/audit"
	"ostiole/internal/backup"
)

// aiRestoreRequest names the backup whose AI assistant section is restored:
// the file's bytes with their passphrase, or the name of a copy in the
// bucket.
type aiRestoreRequest struct {
	Data       []byte `json:"data,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
	Remote     string `json:"remote,omitempty"`
}

// aiArchive is the settings as every backup carries them; nil when the
// assistant is off with no key, or not built into this daemon.
func (a *api) aiArchive() *backup.AISettings {
	if a.assistant.Store == nil {
		return nil
	}
	return a.assistant.Store.Archive()
}

// restoreAISettings writes the AI assistant section of a backup to the
// settings file at once, as archived: on or off, the endpoint, the model, the
// mode and the key, as one set. The configuration restores never do, since
// the section saves outside Apply. It makes no call to the endpoint.
func (a *api) restoreAISettings(w http.ResponseWriter, r *http.Request) error {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBackupBytes))
	if err != nil {
		return &badRequest{fmt.Errorf("could not read the uploaded file: %w", err)}
	}
	var req aiRestoreRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return &badRequest{fmt.Errorf("could not read the uploaded file: %w", err)}
	}
	var plain []byte
	switch {
	case req.Remote != "" && len(req.Data) > 0:
		return &badRequest{errors.New("send a backup file or the name of a remote copy, not both")}
	case req.Remote != "":
		if plain, err = a.remoteBackup(r.Context(), req.Remote, req.Passphrase); err != nil {
			return err
		}
	case len(req.Data) > 0:
		if plain, err = backup.Decrypt(req.Data, req.Passphrase); err != nil {
			return &badRequest{err}
		}
	default:
		return &badRequest{errors.New("send a backup file or the name of a remote copy")}
	}
	archive, err := backup.Parse(plain)
	switch {
	case err != nil:
		return &badRequest{err}
	case archive.AIInvalid:
		return &badRequest{errors.New("the AI assistant settings in this backup cannot be read")}
	case archive.AI == nil:
		return &badRequest{errors.New("this backup holds no AI assistant settings")}
	}
	a.aiSave.Lock()
	defer a.aiSave.Unlock()
	if err := a.assistant.Store.Restore(archive.AI); err != nil {
		return err
	}
	a.assistant.Models.Drop()
	got := a.assistant.Store.Get()
	a.record(r, audit.AISettings, "", audit.AIDetail("restored from a backup", got.Enabled, got.Report, got.SendLogs, got.LogAnalysis, got.Host(), got.Model, audit.AIKeyState(got.Key != "")))
	writeJSON(w, http.StatusOK, a.aiReply(true))
	return nil
}

// remoteBackup reads one copy out of the bucket the running configuration
// names and opens it, with the configured passphrase unless an older copy
// was locked with another.
func (a *api) remoteBackup(ctx context.Context, name, passphrase string) ([]byte, error) {
	if a.engine == nil {
		return nil, &unavailable{errors.New("engine not available")}
	}
	remote, settings, err := a.remoteBucket()
	if err != nil {
		return nil, err
	}
	if remote == nil {
		return nil, &badRequest{errors.New("remote backup is off")}
	}
	raw, err := remote.Fetch(ctx, name)
	switch {
	case errors.Is(err, backup.ErrNotACopy):
		return nil, &badRequest{err}
	case err != nil:
		return nil, &upstream{err}
	}
	if passphrase == "" {
		passphrase = settings.Passphrase
	}
	plain, err := backup.Decrypt(raw, passphrase)
	if err != nil {
		return nil, &badRequest{err}
	}
	return plain, nil
}
