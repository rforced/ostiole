package ai

import (
	"errors"

	"ostiole/internal/backup"
)

// Archive is the settings as a backup section, nil while no endpoint is
// saved. It is what every backup writer passes.
func (s *Store) Archive() *backup.AISettings {
	v := s.Get()
	return (&backup.AISettings{Enabled: v.Enabled, Report: v.Report, SendLogs: v.SendLogs, LogAnalysis: v.LogAnalysis, Endpoint: v.Endpoint, Model: v.Model, Effort: v.Effort, Mode: v.Mode, Key: v.Key}).OrNil()
}

// Restore writes a backup's section as archived: the switches, the endpoint,
// the model, the effort, the mode and the key, as one pair. It makes no call to the
// endpoint, and it cannot move the stored key to another endpoint, since the
// key comes with the endpoint it was saved for.
func (s *Store) Restore(a *backup.AISettings) error {
	if a == nil {
		return errors.New("this backup holds no AI assistant settings")
	}
	return s.Set(Settings{Enabled: a.Enabled, Report: a.Report, SendLogs: a.SendLogs, LogAnalysis: a.LogAnalysis, Endpoint: a.Endpoint, Key: a.Key, Model: a.Model, Effort: a.Effort, Mode: a.Mode})
}
