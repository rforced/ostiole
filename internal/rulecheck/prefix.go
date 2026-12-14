package rulecheck

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"

	"ostiole/internal/model"
)

// isUnreadableAddr reports an address entry the shadowing proof refuses to
// read: a zoned address (holds '%'), an IPv4-mapped IPv6 address or prefix,
// or anything model.ParseAddress rejects. Callers pass non-URL entries only.
func isUnreadableAddr(s string) bool {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "%") {
		return true
	}
	if raw, err := netip.ParsePrefix(s); err == nil && raw.Addr().Is4In6() {
		return true
	}
	p, err := model.ParseAddress(s)
	if err != nil {
		return true
	}
	return p.Addr().Is4In6()
}

// parsePrefixes parses non-URL address entries into sorted, deduplicated IPv4
// and IPv6 prefix lists. unreadable is true if any non-URL entry is one the
// proof refuses to read.
func parsePrefixes(entries []string) (v4, v6 []netip.Prefix, unreadable bool) {
	for _, e := range entries {
		if model.IsURLEntry(e) {
			continue
		}
		if isUnreadableAddr(e) {
			return nil, nil, true
		}
		p, _ := model.ParseAddress(e)
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return canonPrefixes(v4), canonPrefixes(v6), false
}

func canonPrefixes(ps []netip.Prefix) []netip.Prefix {
	if len(ps) < 2 {
		return ps
	}
	slices.SortFunc(ps, comparePrefix)
	return slices.Compact(ps)
}

func comparePrefix(a, b netip.Prefix) int {
	return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
}

// prefixSet holds a literal prefix map together with the sorted distinct prefix
// lengths present in it, so parent walks only probe lengths that exist in it.
type prefixSet struct {
	set  map[netip.Prefix]struct{}
	lens []int
}

func makePrefixSet(ps []netip.Prefix) prefixSet {
	if len(ps) == 0 {
		return prefixSet{}
	}
	m := make(map[netip.Prefix]struct{}, len(ps))
	var seen [129]bool
	var lens []int
	for _, p := range ps {
		m[p] = struct{}{}
		if b := p.Bits(); !seen[b] {
			seen[b] = true
			lens = append(lens, b)
		}
	}
	slices.Sort(lens)
	return prefixSet{set: m, lens: lens}
}

// prefixesCovered reports whether every prefix in inner lies inside at least
// one prefix in outer by walking only the prefix lengths present in outer at or
// below each inner prefix's length. No union of outer prefixes is worked out.
// Each set lookup increments *lookups; crossing maxLookups stops immediately
// with exhausted = true.
func prefixesCovered(outer prefixSet, inner []netip.Prefix, lookups *int, maxLookups int) (covered, exhausted bool) {
	if len(inner) == 0 || len(outer.set) == 0 {
		return false, false
	}
	for _, bp := range inner {
		hit := false
		addr := bp.Addr()
		bpBits := bp.Bits()
		for _, bits := range outer.lens {
			if bits > bpBits {
				break
			}
			if lookups != nil {
				*lookups++
				if *lookups > maxLookups {
					return false, true
				}
			}
			if _, ok := outer.set[netip.PrefixFrom(addr, bits).Masked()]; ok {
				hit = true
				break
			}
		}
		if !hit {
			return false, false
		}
	}
	return true, false
}

// parsePortRanges parses port entries into sorted, merged intervals.
func parsePortRanges(entries []string) ([]model.PortRange, bool) {
	if len(entries) == 0 {
		return nil, true
	}
	ps := make([]model.PortRange, 0, len(entries))
	for _, e := range entries {
		pr, err := model.ParsePortRange(e)
		if err != nil {
			return nil, false
		}
		ps = append(ps, pr)
	}
	slices.SortFunc(ps, func(a, b model.PortRange) int {
		return cmp.Or(cmp.Compare(a.Lo, b.Lo), cmp.Compare(a.Hi, b.Hi))
	})
	merged := ps[:1]
	for _, next := range ps[1:] {
		last := &merged[len(merged)-1]
		if int(next.Lo) <= int(last.Hi)+1 {
			if next.Hi > last.Hi {
				last.Hi = next.Hi
			}
			continue
		}
		merged = append(merged, next)
	}
	return merged, true
}

// portRangesCovered reports whether every port range in inner lies inside
// outer. Both slices must be canonical merged intervals from parsePortRanges.
// Each binary search increments *lookups; crossing maxLookups stops immediately
// with exhausted = true.
func portRangesCovered(outer, inner []model.PortRange, lookups *int, maxLookups int) (covered, exhausted bool) {
	if len(inner) == 0 || len(outer) == 0 {
		return false, false
	}
	for _, b := range inner {
		if lookups != nil {
			*lookups++
			if *lookups > maxLookups {
				return false, true
			}
		}
		i, found := slices.BinarySearchFunc(outer, b.Lo, func(a model.PortRange, lo uint16) int {
			return cmp.Compare(a.Lo, lo)
		})
		if !found {
			i--
		}
		if i < 0 || b.Hi > outer[i].Hi {
			return false, false
		}
	}
	return true, false
}

// portInRanges reports whether port lies inside any canonical merged range.
func portInRanges(ranges []model.PortRange, port uint16) bool {
	if len(ranges) == 0 {
		return false
	}
	i, found := slices.BinarySearchFunc(ranges, port, func(a model.PortRange, p uint16) int {
		return cmp.Compare(a.Lo, p)
	})
	if !found {
		i--
	}
	return i >= 0 && port <= ranges[i].Hi
}
