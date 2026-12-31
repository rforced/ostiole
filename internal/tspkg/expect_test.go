package tspkg

import (
	"testing"

	"ostiole/internal/tailscale"
)

func TestStatusExpect(t *testing.T) {
	t.Parallel()
	cases := []struct {
		state string
		want  tailscale.Expect
	}{
		{StateInstalled, tailscale.ExpectYes},
		{StateWaitingConfirmOff, tailscale.ExpectHold},
		{StateWaitingApply, tailscale.ExpectHold},
		{StateWaitingUpdates, tailscale.ExpectHold},
		{StateBlocked, tailscale.ExpectHold},
		{StateAbsent, tailscale.ExpectNo},
		{StateUnused, tailscale.ExpectNo},
		{StateMissing, tailscale.ExpectNo},
		{StateWaitingConfirmOn, tailscale.ExpectNo},
		{StateInstalling, tailscale.ExpectNo},
		{StateInstallFailed, tailscale.ExpectNo},
		{StateRemoving, tailscale.ExpectNo},
		{StateRemoveFailed, tailscale.ExpectNo},
		{StateUnavailable, tailscale.ExpectNo},
	}
	for _, tc := range cases {
		if got := (Status{State: tc.state}).Expect(); got != tc.want {
			t.Errorf("Status{%q}.Expect() = %v, want %v", tc.state, got, tc.want)
		}
	}
}
