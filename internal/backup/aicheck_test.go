package backup

import (
	"errors"
	"strings"
	"testing"

	"ostiole/internal/ai/endpoint"
)

func TestCheckAIKey(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		key  string
		ok   bool
	}{
		{"plain", "k3y-Abc_123.xyz", true},
		{"scoped token", "jwt:" + strings.Repeat("a", 1500), true},
		{"at the limit", strings.Repeat("a", 2048), true},
		{"empty", "", false},
		{"too long", strings.Repeat("a", 2049), false},
		{"space", "abc def", false},
		{"leading newline", "\nabc", false},
		{"tab", "abc\tdef", false},
		{"control", "abc\x00", false},
		{"non ascii", "abcé", false},
	} {
		err := CheckAIKey(tc.key)
		if tc.ok != (err == nil) || err != nil && !errors.Is(err, ErrAIKeyFormat) {
			t.Errorf("%s: CheckAIKey = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

func TestCheckAIKeyErrorHoldsNoKey(t *testing.T) {
	t.Parallel()
	if err := CheckAIKey("secret value"); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("error %v must not carry the key", err)
	}
}

func TestCheckAIModel(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		id string
		ok bool
	}{
		{"example-org/Model_3:8b+x", true},
		{"llama3.1:8b-instruct-q4_K_M", true},
		{"Qwen2.5-7B-Instruct-Q4_K_M.gguf", true},
		{"/models/example-7b.Q4_K_M.gguf", true},
		{"example-model@2026", true},
		{"anthropic/claude-example", true},
		{"google/gemma-example", true},
		{strings.Repeat("a", 200), true},
		{"", false},
		{strings.Repeat("a", 201), false},
		{"a b", false},
		{"a\"b", false},
		{"model\n", false},
		{"mödel", false},
	} {
		if err := CheckAIModel(tc.id); (err == nil) != tc.ok || err != nil && !errors.Is(err, endpoint.ErrModelShape) {
			t.Errorf("CheckAIModel(%q) = %v, want ok=%v", tc.id, err, tc.ok)
		}
	}
}
