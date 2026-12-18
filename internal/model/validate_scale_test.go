package model

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// claimIndex.overlaps and claimIndex.firstOverlap must match brute-force
// netip.Prefix.Overlaps on every prefix length, duplicate, and IP family.
func TestClaimIndexMatchesBruteForce(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(42, 99))
	randomPrefix := func(v4 bool) netip.Prefix {
		if v4 {
			var b [4]byte
			b[0] = byte(10 + rng.IntN(4))
			b[1] = byte(rng.IntN(8))
			b[2] = byte(rng.IntN(8))
			b[3] = byte(rng.IntN(8))
			bits := []int{0, 8, 12, 16, 20, 24, 28, 32}[rng.IntN(8)]
			return netip.PrefixFrom(netip.AddrFrom4(b), bits).Masked()
		}
		var b [16]byte
		b[0] = 0xfd
		b[1] = byte(rng.IntN(4))
		b[7] = byte(rng.IntN(8))
		b[15] = byte(rng.IntN(8))
		bits := []int{0, 16, 48, 64, 96, 128}[rng.IntN(6)]
		return netip.PrefixFrom(netip.AddrFrom16(b), bits).Masked()
	}

	var idx claimIndex
	var brute []sharedClaim
	// Include invalid, unmasked, and IPv4-mapped IPv6 edge cases alongside random prefixes.
	idx.add(sharedClaim{})
	for _, edge := range []netip.Prefix{
		netip.MustParsePrefix("10.0.0.5/24"), // unmasked host bits
		netip.MustParsePrefix("::ffff:10.0.0.0/104"),
		netip.MustParsePrefix("10.0.0.0/8"),
	} {
		cl := sharedClaim{prefix: edge, iface: "edge"}
		idx.add(cl)
		brute = append(brute, cl)
	}
	for i := range 200 {
		cl := sharedClaim{
			prefix: randomPrefix(i%2 == 0),
			iface:  fmt.Sprintf("if%d", i%10),
			peer:   fmt.Sprintf("p%d", i%5),
			mapped: i%3 == 0,
		}
		idx.add(cl)
		brute = append(brute, cl)
	}

	var hits []int
	queries := []netip.Prefix{
		{},
		netip.MustParsePrefix("10.0.0.9/24"),
		netip.MustParsePrefix("::ffff:10.0.0.1/128"),
		netip.MustParsePrefix("10.0.0.1/32"),
	}
	for q := range 400 {
		queries = append(queries, randomPrefix(q%2 == 0))
	}
	for _, p := range queries {
		hits = idx.overlaps(p, hits)
		var want []int
		for id, cl := range brute {
			if p.IsValid() && cl.prefix.Overlaps(p) {
				want = append(want, id)
			}
		}
		if !slices.Equal(hits, want) {
			t.Fatalf("overlaps(%s) = %v, want %v", p, hits, want)
		}
		gotFirst, gotOK := idx.firstOverlap(p)
		if len(want) == 0 {
			if gotOK {
				t.Fatalf("firstOverlap(%s) = %+v, want none", p, gotFirst)
			}
		} else if !gotOK || gotFirst.iface != brute[want[0]].iface || gotFirst.peer != brute[want[0]].peer || gotFirst.prefix != brute[want[0]].prefix.Masked() {
			t.Fatalf("firstOverlap(%s) = %+v (%v), want %+v", p, gotFirst, gotOK, brute[want[0]])
		}
	}
}

func TestPrefixTrieHasAncestorMatchesBruteForce(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(7, 13))
	randomV4 := func() netip.Prefix {
		var b [4]byte
		b[0] = byte(10 + rng.IntN(2))
		b[1] = byte(rng.IntN(4))
		b[2] = byte(rng.IntN(8))
		b[3] = byte(rng.IntN(8))
		bits := []int{8, 12, 16, 24, 32}[rng.IntN(5)]
		return netip.PrefixFrom(netip.AddrFrom4(b), bits)
	}
	var trie prefixTrie
	trie.insert(netip.Prefix{})
	var inserted []netip.Prefix
	for range 100 {
		p := randomV4()
		trie.insert(p)
		inserted = append(inserted, p.Masked())
	}
	if trie.hasAncestor(netip.Prefix{}) {
		t.Error("hasAncestor(invalid) = true, want false")
	}
	for range 300 {
		q := randomV4()
		want := false
		for _, p := range inserted {
			if p.Bits() <= q.Bits() && p.Contains(q.Addr()) {
				want = true
				break
			}
		}
		if got := trie.hasAncestor(q); got != want {
			t.Fatalf("hasAncestor(%s) = %v, want %v", q, got, want)
		}
	}
}

func TestCoverIndexMatchesCoversName(t *testing.T) {
	t.Parallel()
	names := []string{
		"router.home.lan",
		"Sub.Home.Lan.",
		"  proxy.example.com  ",
		"alpha.beta.example.com",
		"weird..dot",
	}
	idx := coverIndex(names)
	queries := []string{
		"router.home.lan",
		"home.lan",
		"lan",
		"LAN.",
		"ome.lan",
		"sub.home.lan",
		"example.com",
		"beta.example.com",
		"alpha.beta.example.com",
		"other.example.com",
		"dot",
		"weird..dot",
		"",
		"...",
		"   ",
	}
	for _, q := range queries {
		want, wantOK := "", false
		for _, n := range names {
			if CoversName(q, n) {
				want, wantOK = n, true
				break
			}
		}
		got, gotOK := idx[NormalizeDomain(q)]
		if gotOK != wantOK || got != want {
			t.Errorf("coverIndex[%q] = (%q, %v), want (%q, %v)", q, got, gotOK, want, wantOK)
		}
	}
	if _, hasLeadingDot := idx[".dot"]; hasLeadingDot {
		t.Error("coverIndex stored unmatchable leading-dot key")
	}
}

func TestValidateHotspotsScaleAndCorrectness(t *testing.T) {
	t.Parallel()

	t.Run("tunnel routes with many allowed IPs and theirs maps", func(t *testing.T) {
		t.Parallel()
		const nAllowed = 15000
		const nTheirs = 5000
		cfg := Starter(StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
		cfg.Zones = append(cfg.Zones, Zone{Name: "sites"})
		allowed := make([]string, nAllowed)
		theirs := make([]NetMap, nTheirs)
		for i := range nAllowed {
			allowed[i] = fmt.Sprintf("10.%d.%d.0/24", 1+i/256, i%256)
		}
		for i := range nTheirs {
			theirs[i] = NetMap{
				Network: allowed[i],
				As:      fmt.Sprintf("100.%d.%d.0/24", 64+i/256, i%256),
			}
		}
		cfg.Interfaces = append(cfg.Interfaces, Interface{
			Name: "wg0", Zone: "sites", Enabled: true,
			IPv4: IPv4{Mode: AddrStatic, Address: "198.18.0.1/24"},
			IPv6: IPv6{Mode: AddrNone},
			WireGuard: &WireGuard{
				PrivateKey: newKey(t),
				Peers: []WireGuardPeer{{
					Name: "p", Enabled: true, PublicKey: newKey(t),
					Endpoint:   "203.0.113.10:51820",
					AllowedIPs: allowed,
					Theirs:     theirs,
				}},
			},
		})
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
	})

	t.Run("many overlapping tunnel allowed IPs report exact paths without quadratic re-parsing", func(t *testing.T) {
		t.Parallel()
		const n = 15000
		cfg := Starter(StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "10.0.0.1/8", WAN: "eth0"})
		cfg.Zones = append(cfg.Zones, Zone{Name: "sites"})
		allowed := make([]string, n)
		for i := range n {
			allowed[i] = fmt.Sprintf("10.1.%d.%d/32", i/256, i%256)
		}
		cfg.Interfaces = append(cfg.Interfaces, Interface{
			Name: "wg0", Zone: "sites", Enabled: true,
			IPv4: IPv4{Mode: AddrStatic, Address: "198.18.0.1/24"},
			IPv6: IPv6{Mode: AddrNone},
			WireGuard: &WireGuard{
				PrivateKey: newKey(t),
				Peers:      []WireGuardPeer{{Name: "p", Enabled: true, PublicKey: newKey(t), AllowedIPs: allowed}},
			},
		})
		err := cfg.Validate()
		var verr *ValidationError
		if !errors.As(err, &verr) {
			t.Fatalf("Validate() = %v, want *ValidationError", err)
		}
		if len(verr.Issues) != n {
			t.Fatalf("Validate issues = %d, want %d", len(verr.Issues), n)
		}
		if verr.Issues[0].Path != "interfaces[2].wireguard.peers[0].allowedIps[0]" {
			t.Errorf("first issue path = %q", verr.Issues[0].Path)
		}
	})

	t.Run("many mapped overlaps hidden by ours validate cleanly without building paths", func(t *testing.T) {
		t.Parallel()
		const n = 5000
		cfg := Starter(StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "10.0.0.1/8", WAN: "eth0"})
		cfg.Zones = append(cfg.Zones, Zone{Name: "sites"})
		allowed := make([]string, n)
		theirs := make([]NetMap, n)
		for i := range n {
			allowed[i] = fmt.Sprintf("10.1.%d.%d/32", i/256, i%256)
			theirs[i] = NetMap{Network: allowed[i], As: fmt.Sprintf("100.64.%d.%d/32", i/256, i%256)}
		}
		cfg.Interfaces = append(cfg.Interfaces, Interface{
			Name: "wg0", Zone: "sites", Enabled: true,
			IPv4: IPv4{Mode: AddrStatic, Address: "198.18.0.1/24"},
			IPv6: IPv6{Mode: AddrNone},
			WireGuard: &WireGuard{
				PrivateKey: newKey(t),
				Peers: []WireGuardPeer{{
					Name: "p", Enabled: true, PublicKey: newKey(t),
					AllowedIPs: allowed,
					Theirs:     theirs,
					Ours:       []NetMap{{Network: "10.0.0.0/8", As: "172.16.0.0/8"}},
				}},
			},
		})
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
	})

	t.Run("cross-tunnel disjoint routes scale across many tunnels", func(t *testing.T) {
		t.Parallel()
		const tunnels = 10
		const perTunnel = 3000
		cfg := Starter(StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
		cfg.Zones = append(cfg.Zones, Zone{Name: "sites"})
		for k := range tunnels {
			allowed := make([]string, perTunnel)
			for i := range perTunnel {
				allowed[i] = fmt.Sprintf("10.%d.%d.%d/32", 10+k, i/256, i%256)
			}
			cfg.Interfaces = append(cfg.Interfaces, Interface{
				Name: fmt.Sprintf("wg%d", k), Zone: "sites", Enabled: true,
				IPv4: IPv4{Mode: AddrStatic, Address: fmt.Sprintf("198.18.%d.1/24", k)},
				IPv6: IPv6{Mode: AddrNone},
				WireGuard: &WireGuard{
					PrivateKey: newKey(t),
					Peers:      []WireGuardPeer{{Name: "p", Enabled: true, PublicKey: newKey(t), AllowedIPs: allowed}},
				},
			})
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
	})

	t.Run("proxy allowFrom with large written and fetched aliases", func(t *testing.T) {
		t.Parallel()
		entries := make([]string, 20000)
		for i := range entries {
			entries[i] = fmt.Sprintf("198.18.%d.%d/32", i/256, i%256)
		}
		allowFrom := make([]string, 5000)
		for i := range allowFrom {
			allowFrom[i] = "big_hosts"
		}
		cfg := proxyStarter()
		cfg.Services.Proxy = workingProxy()
		cfg.Aliases = []Alias{
			{Name: "big_hosts", Type: AliasHosts, Entries: entries},
			{Name: "fetched_hosts", Type: AliasHosts, Entries: []string{"https://lists.example.com/ips.txt"}},
			// Duplicate alias name: first (fetched) must win as Config.Alias does.
			{Name: "fetched_hosts", Type: AliasHosts, Entries: []string{"192.0.2.1/32"}},
		}
		cfg.Services.Proxy.Sites[0].AllowFrom = allowFrom
		// Keep a valid config for the first check (drop the duplicate alias).
		dup := cfg.Aliases[2]
		cfg.Aliases = cfg.Aliases[:2]
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate valid allowFrom: %v", err)
		}
		cfg.Aliases = append(cfg.Aliases, dup)
		cfg.Services.Proxy.Sites[0].AllowFrom = []string{"fetched_hosts"}
		err := cfg.Validate()
		var verr *ValidationError
		if !errors.As(err, &verr) {
			t.Fatalf("expected validation error for fetched alias")
		}
		found := false
		for _, iss := range verr.Issues {
			if iss.Path == "services.proxy.sites[0].allowFrom[0]" && strings.Contains(iss.Message, "is fetched") {
				found = true
			}
		}
		if !found {
			t.Errorf("issues = %v, want fetched alias error on allowFrom[0]", verr.Issues)
		}
	})

	t.Run("blocking deny against many delegated domains", func(t *testing.T) {
		t.Parallel()
		const nOverrides = 5000
		const nDeny = 10000
		cfg := Starter(StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
		cfg.Services.DNS.DomainOverrides = make([]DomainOverride, nOverrides)
		for i := range nOverrides {
			cfg.Services.DNS.DomainOverrides[i] = DomainOverride{
				Domain:  fmt.Sprintf("sub%d.corp.example", i),
				Servers: []string{"192.168.1.53"},
			}
		}
		cfg.Blocking.Deny = make([]string, nDeny+1)
		for i := range nDeny {
			cfg.Blocking.Deny[i] = fmt.Sprintf("ads%d.other.example", i)
		}
		cfg.Blocking.Deny[nDeny] = "corp.example"
		err := cfg.Validate()
		var verr *ValidationError
		if !errors.As(err, &verr) || len(verr.Issues) != 1 {
			t.Fatalf("Validate issues = %v, want single delegated-domain coverage error", err)
		}
		wantPath := fmt.Sprintf("blocking.deny[%d]", nDeny)
		if verr.Issues[0].Path != wantPath || !strings.Contains(verr.Issues[0].Message, `"sub0.corp.example"`) {
			t.Errorf("issue = %+v, want %s naming first covered sub0.corp.example", verr.Issues[0], wantPath)
		}
	})
}

func BenchmarkValidateHotspots(b *testing.B) {
	b.Run("TunnelRoutesTheirs", func(b *testing.B) {
		cfg := Starter(StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
		cfg.Zones = append(cfg.Zones, Zone{Name: "sites"})
		allowed := make([]string, 15000)
		theirs := make([]NetMap, 5000)
		for i := range allowed {
			allowed[i] = fmt.Sprintf("10.%d.%d.0/24", 1+i/256, i%256)
		}
		for i := range theirs {
			theirs[i] = NetMap{Network: allowed[i], As: fmt.Sprintf("100.%d.%d.0/24", 64+i/256, i%256)}
		}
		cfg.Interfaces = append(cfg.Interfaces, Interface{
			Name: "wg0", Zone: "sites", Enabled: true,
			IPv4: IPv4{Mode: AddrStatic, Address: "198.18.0.1/24"},
			IPv6: IPv6{Mode: AddrNone},
			WireGuard: &WireGuard{
				PrivateKey: newKey(b),
				Peers: []WireGuardPeer{{
					Name: "p", Enabled: true, PublicKey: newKey(b),
					Endpoint: "203.0.113.10:51820", AllowedIPs: allowed, Theirs: theirs,
				}},
			},
		})
		b.ResetTimer()
		for b.Loop() {
			if err := cfg.Validate(); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("CrossTunnelSharedNetworks", func(b *testing.B) {
		cfg := Starter(StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
		cfg.Zones = append(cfg.Zones, Zone{Name: "sites"})
		for k := range 10 {
			allowed := make([]string, 3000)
			for i := range allowed {
				allowed[i] = fmt.Sprintf("10.%d.%d.%d/32", 10+k, i/256, i%256)
			}
			cfg.Interfaces = append(cfg.Interfaces, Interface{
				Name: fmt.Sprintf("wg%d", k), Zone: "sites", Enabled: true,
				IPv4: IPv4{Mode: AddrStatic, Address: fmt.Sprintf("198.18.%d.1/24", k)},
				IPv6: IPv6{Mode: AddrNone},
				WireGuard: &WireGuard{
					PrivateKey: newKey(b),
					Peers:      []WireGuardPeer{{Name: "p", Enabled: true, PublicKey: newKey(b), AllowedIPs: allowed}},
				},
			})
		}
		b.ResetTimer()
		for b.Loop() {
			if err := cfg.Validate(); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("ProxyAllowFrom", func(b *testing.B) {
		entries := make([]string, 20000)
		for i := range entries {
			entries[i] = fmt.Sprintf("198.18.%d.%d/32", i/256, i%256)
		}
		allowFrom := make([]string, 5000)
		for i := range allowFrom {
			allowFrom[i] = "big_hosts"
		}
		cfg := proxyStarter()
		cfg.Services.Proxy = workingProxy()
		cfg.Aliases = []Alias{{Name: "big_hosts", Type: AliasHosts, Entries: entries}}
		cfg.Services.Proxy.Sites[0].AllowFrom = allowFrom
		b.ResetTimer()
		for b.Loop() {
			if err := cfg.Validate(); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("BlockingDenyDelegated", func(b *testing.B) {
		cfg := Starter(StarterOptions{Hostname: "fw", LAN: "eth1", LANAddress: "192.168.1.1/24", WAN: "eth0"})
		cfg.Services.DNS.DomainOverrides = make([]DomainOverride, 5000)
		for i := range cfg.Services.DNS.DomainOverrides {
			cfg.Services.DNS.DomainOverrides[i] = DomainOverride{
				Domain: fmt.Sprintf("sub%d.corp.example", i), Servers: []string{"192.168.1.53"},
			}
		}
		cfg.Blocking.Deny = make([]string, 10000)
		for i := range cfg.Blocking.Deny {
			cfg.Blocking.Deny[i] = fmt.Sprintf("ads%d.other.example", i)
		}
		b.ResetTimer()
		for b.Loop() {
			if err := cfg.Validate(); err != nil {
				b.Fatal(err)
			}
		}
	})
}
