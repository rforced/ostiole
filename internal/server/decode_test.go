package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDecodeJSONRefusesTrailingData(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		body string
		ok   bool
	}{
		{`{"a":1}`, true},
		{"{\"a\":1}\n", true},
		{`{"a":1}  `, true},
		{`{"a":1}{}`, false},
		{`{"a":1}}`, false},
		{`{"a":1}]`, false},
		{`{"a":1} x`, false},
		{`{"a":1},`, false},
		{`{"a":1} "b"`, false},
	} {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body))
		var v struct {
			A int `json:"a"`
		}
		err := decodeJSON(r, &v)
		if (err == nil) != tc.ok {
			t.Errorf("decodeJSON(%q) = %v, want ok %v", tc.body, err, tc.ok)
		}
		if err == nil && v.A != 1 {
			t.Errorf("decodeJSON(%q) read a = %d", tc.body, v.A)
		}
	}
}

func TestDecodeJSONNamesTheSizeAfterTheValue(t *testing.T) {
	t.Parallel()
	body := `{"a":1}` + strings.Repeat(" ", maxBodyBytes)
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	var v struct {
		A int `json:"a"`
	}
	err := decodeJSON(r, &v)
	if tooLarge := (*http.MaxBytesError)(nil); !errors.As(err, &tooLarge) {
		t.Errorf("decodeJSON of an oversized body = %v, want the size error", err)
	}
}
