package backup

import (
	"errors"
	"strings"
	"testing"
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
		id   string
		want error
	}{
		{"deepseek-ai/DeepSeek-V4.1-Flash-1017", nil},
		{"example-org/Model_3:8b+x", nil},
		{"", ErrAIModelShape},
		{strings.Repeat("a", 129), ErrAIModelShape},
		{"a b", ErrAIModelShape},
		{"a\"b", ErrAIModelShape},
		{"model\n", ErrAIModelShape},
		{"mödel", ErrAIModelShape},
		{"anthropic/claude-example", ErrAIModelForbidden},
		{"Anthropic/Claude-Example", ErrAIModelForbidden},
		{"GOOGLE/gemma-example", ErrAIModelForbidden},
		{"google/gemma-example", ErrAIModelForbidden},
		{"notgoogle/model", nil},
		{"google-ish/model", nil},
	} {
		if err := CheckAIModel(tc.id); !errors.Is(err, tc.want) {
			t.Errorf("CheckAIModel(%q) = %v, want %v", tc.id, err, tc.want)
		}
	}
}
