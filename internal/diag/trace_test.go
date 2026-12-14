package diag

import (
	"testing"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

func TestATimeExceededReadKeepsItsICMPHeader(t *testing.T) {
	quoted := []byte{
		0x45, 0, 0, 39, 0, 0, 0, 0, 1, 1, 0, 0, 192, 0, 2, 2, 203, 0, 113, 9,
		8, 0, 0, 0, 0x12, 0x34, 0, 2, 'o', 's', 't', 'i', 'o', 'l', 'e', '-', 'h', 'o', 'p',
	}
	raw, err := (&icmp.Message{Type: ipv4.ICMPTypeTimeExceeded, Body: &icmp.TimeExceeded{Data: quoted}}).Marshal(nil)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := icmp.ParseMessage(protocolNumber(true), stripIPv4Header(raw))
	if err != nil {
		t.Fatal(err)
	}
	b, ok := msg.Body.(*icmp.TimeExceeded)
	if !ok || !matchesOurProbe(b.Data, 0x1234, 2, true) {
		t.Fatalf("message = %+v, want a Time Exceeded quoting id 0x1234 seq 2", msg)
	}
}
