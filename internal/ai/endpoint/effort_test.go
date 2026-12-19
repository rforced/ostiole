package endpoint

import (
	"slices"
	"testing"
)

func TestEffort(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		e         Effort
		valid     bool
		effective Effort
		wire      string
		tokens    int
	}{
		{"", false, EffortLow, "low", 16000},
		{EffortDefault, true, EffortDefault, "", 16000},
		{EffortLow, true, EffortLow, "low", 16000},
		{EffortMedium, true, EffortMedium, "medium", 32000},
		{EffortHigh, true, EffortHigh, "high", 48000},
		{"none", false, "none", "none", 16000},
	} {
		if got := c.e.Valid(); got != c.valid {
			t.Errorf("Effort(%q).Valid() = %v, want %v", c.e, got, c.valid)
		}
		if got := c.e.Effective(); got != c.effective {
			t.Errorf("Effort(%q).Effective() = %q, want %q", c.e, got, c.effective)
		}
		if got := c.e.Wire(); got != c.wire {
			t.Errorf("Effort(%q).Wire() = %q, want %q", c.e, got, c.wire)
		}
		if got := c.e.MaxTokens(); got != c.tokens {
			t.Errorf("Effort(%q).MaxTokens() = %d, want %d", c.e, got, c.tokens)
		}
	}
}

func TestEfforts(t *testing.T) {
	t.Parallel()
	got := Efforts()
	if want := []Effort{EffortDefault, EffortLow, EffortMedium, EffortHigh}; !slices.Equal(got, want) {
		t.Fatalf("Efforts() = %v, want %v", got, want)
	}
	for _, e := range got {
		if !e.Valid() {
			t.Errorf("Effort(%q) from Efforts is not valid", e)
		}
	}
	got[0] = "x"
	if Efforts()[0] != EffortDefault {
		t.Error("Efforts shares its backing array")
	}
}
