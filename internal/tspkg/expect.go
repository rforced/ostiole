package tspkg

import "ostiole/internal/tailscale"

// Expect reports whether the package state expects tailscaled to be running.
func (s Status) Expect() tailscale.Expect {
	switch s.State {
	case StateInstalled:
		return tailscale.ExpectYes
	case StateWaitingConfirmOff, StateWaitingApply, StateWaitingUpdates, StateBlocked:
		return tailscale.ExpectHold
	default:
		return tailscale.ExpectNo
	}
}
