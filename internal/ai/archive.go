package ai

import (
	"errors"

	"ostiole/internal/backup"
)

// Archive is the settings as a backup section, nil while the feature is off
// and holds no key. It is what every backup writer passes.
func (s *Store) Archive() *backup.AISettings {
	v := s.Get()
	return (&backup.AISettings{Enabled: v.Enabled, Model: v.Model, Key: v.Key}).OrNil()
}

// Restore writes a backup's section as archived: on or off, the model and
// the key. It makes no call to DeepInfra.
func (s *Store) Restore(a *backup.AISettings) error {
	if a == nil {
		return errors.New("this backup holds no AI assistant settings")
	}
	return s.Set(Settings{Enabled: a.Enabled, Model: a.Model, Key: a.Key})
}
