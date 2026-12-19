package endpointtest

import "testing"

func TestModeOf(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]string{
		`{"max_tokens":1,"response_format":{"type":"json_schema"},"reasoning_effort":"low"}`: "schema-effort",
		`{"max_completion_tokens":1,"response_format":{"type":"json_schema"}}`:               "schema",
		`{"max_tokens":1,"response_format":{"type":"json_object"}}`:                          "object",
		`{"max_tokens":1}`:                                                                              "prompt",
		`{"max_tokens":1,"max_completion_tokens":1}`:                                                    "",
		`{"max_tokens":1,"response_format":{"type":"json_schema"}}`:                                     "schema-effort",
		`{"max_tokens":1,"response_format":{"type":"text"}}`:                                            "",
		`{"max_completion_tokens":1,"response_format":{"type":"json_schema"},"reasoning_effort":"low"}`: "schema-completion-effort",
		`{}`: "",
		`[`:  "",
		`{"max_tokens":1,"reasoning_effort":"low"}`: "",
	} {
		if got := ModeOf([]byte(body)); got != want {
			t.Errorf("ModeOf(%s) = %q, want %q", body, got, want)
		}
	}
}
