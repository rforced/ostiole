package model

import (
	"errors"
	"testing"
)

func TestValidateIPv6Token(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		ipv6 IPv6
		want bool
	}{
		{"empty", IPv6{Mode: AddrSLAAC}, true},
		{"eui64 under slaac", IPv6{Mode: AddrSLAAC, Token: "eui64"}, true},
		{"eui64 under dhcp", IPv6{Mode: AddrDHCP, Token: "eui64"}, true},
		{"literal", IPv6{Mode: AddrSLAAC, Token: "::a00:27ff:fe12:3456"}, true},
		{"literal in capitals", IPv6{Mode: AddrSLAAC, Token: "::A:B"}, true},
		{"static mode", IPv6{Mode: AddrStatic, Address: "2001:db8::1/64", Token: "eui64"}, false},
		{"none mode", IPv6{Mode: AddrNone, Token: "::1"}, false},
		{"not an address", IPv6{Mode: AddrSLAAC, Token: "stable"}, false},
		{"IPv4", IPv6{Mode: AddrSLAAC, Token: "192.0.2.1"}, false},
		{"upper bits set", IPv6{Mode: AddrSLAAC, Token: "2001:db8::1"}, false},
		{"prefix length", IPv6{Mode: AddrSLAAC, Token: "::1/64"}, false},
		{"zone", IPv6{Mode: AddrSLAAC, Token: "::1%eth0"}, false},
		{"all zero", IPv6{Mode: AddrSLAAC, Token: "::"}, false},
		{"newline", IPv6{Mode: AddrSLAAC, Token: "::1\nToken=eui64"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			cfg := Starter(StarterOptions{LAN: "lan0", LANAddress: "192.168.1.1/24", WAN: "wan0"})
			cfg.Interfaces[1].IPv6 = c.ipv6
			err := cfg.Validate()
			var ve *ValidationError
			switch {
			case c.want && err != nil:
				t.Errorf("refused: %v", err)
			case !c.want && !errors.As(err, &ve):
				t.Errorf("accepted, error = %v", err)
			case !c.want && (len(ve.Issues) != 1 || ve.Issues[0].Path != "interfaces[1].ipv6.token"):
				t.Errorf("issues = %+v, want one at interfaces[1].ipv6.token", ve.Issues)
			}
		})
	}
}
