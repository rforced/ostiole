package backup

import (
	"errors"
	"strings"
	"unicode"
)

// Errors from the AI assistant's shape checks. They carry no value.
var (
	ErrAIKeyFormat      = errors.New("this is not a valid API key")
	ErrAIModelShape     = errors.New("this is not a valid model name")
	ErrAIModelForbidden = errors.New("models from this vendor are not allowed")
)

const (
	// maxAIKeyLen leaves room for DeepInfra's scoped "jwt:" keys, which carry
	// their model list and limits.
	maxAIKeyLen   = 2048
	maxAIModelLen = 128
)

// CheckAIKey is a shape check only; DeepInfra verifies the key.
func CheckAIKey(key string) error {
	if key == "" || len(key) > maxAIKeyLen || strings.ContainsFunc(key, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || r > unicode.MaxASCII
	}) {
		return ErrAIKeyFormat
	}
	return nil
}

// CheckAIModel checks a model name's shape and refuses the vendors whose
// retention rules differ from DeepInfra's own: DeepInfra forwards
// anthropic/ and google/ models to them.
func CheckAIModel(id string) error {
	if id == "" || len(id) > maxAIModelLen || strings.ContainsFunc(id, notModelRune) {
		return ErrAIModelShape
	}
	lower := strings.ToLower(id)
	if strings.HasPrefix(lower, "anthropic/") || strings.HasPrefix(lower, "google/") {
		return ErrAIModelForbidden
	}
	return nil
}

func notModelRune(r rune) bool {
	letter := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
	return !letter && (r < '0' || r > '9') && !strings.ContainsRune("._/:+-", r)
}
