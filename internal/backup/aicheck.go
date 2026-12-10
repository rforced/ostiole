package backup

import (
	"errors"
	"strings"
	"unicode"

	"ostiole/internal/ai/endpoint"
)

// ErrAIKeyFormat is a key of the wrong shape. It carries no value.
var ErrAIKeyFormat = errors.New("this is not a valid API key")

// maxAIKeyLen leaves room for a signed token, which some endpoints issue as
// a key.
const maxAIKeyLen = 2048

// CheckAIKey is a shape check only; the endpoint verifies the key.
func CheckAIKey(key string) error {
	if key == "" || len(key) > maxAIKeyLen || strings.ContainsFunc(key, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || r > unicode.MaxASCII
	}) {
		return ErrAIKeyFormat
	}
	return nil
}

// CheckAIModel checks a model name's shape. It is endpoint.CheckModel.
func CheckAIModel(id string) error { return endpoint.CheckModel(id) }
