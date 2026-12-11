package server

import (
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"

	"ostiole/internal/auth"
)

// storeUnreadable answers a write that was refused because a stored file
// cannot be read: 503, with a code the UI can tell it by. The answer names
// the file by its base name; the path and the parser's or the system's words
// go to the log. It reports whether it answered.
func storeUnreadable(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, auth.ErrStoreUnreadable) {
		return false
	}
	slog.Error("a write was refused because a stored file cannot be read", "error", err)
	writeJSON(w, http.StatusServiceUnavailable, errorResponse{
		Error: storeFile(err) + " cannot be read, so nothing was saved",
		Code:  "store_unreadable",
	})
	return true
}

// storeFile is the base name of the file an unreadable-store error is about.
func storeFile(err error) string {
	if pe, ok := errors.AsType[*fs.PathError](err); ok {
		return filepath.Base(pe.Path)
	}
	// A file that would not parse is named in the error's text.
	for _, name := range []string{auth.UsersFile, auth.TokensFile} {
		if strings.Contains(err.Error(), name) {
			return name
		}
	}
	return "a stored file"
}
