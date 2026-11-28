// Package iprange parses and matches an IP allow-list.
//
// Tokens may be exact IPs ("1.2.3.4", "::1") or CIDR prefixes
// ("10.0.0.0/8", "2001:db8::/32"). The Set type is immutable after
// construction and safe for concurrent reads.
package iprange

import (
	"fmt"
	"net/netip"
	"strings"
)

// Set is a parsed allow-list. Callers should treat nil or empty as
// "feature disabled" and skip the check entirely.
type Set struct {
	exact  map[netip.Addr]struct{}
	prefix []netip.Prefix
}

// Parse parses a comma-separated allow list. Empty input yields a
// valid empty Set. The first invalid token produces an error rather
// than being silently dropped — fail-closed on misconfig.
func Parse(spec string) (*Set, error) {
	s := &Set{exact: map[netip.Addr]struct{}{}}
	for i, raw := range strings.Split(spec, ",") {
		tok := strings.TrimSpace(raw)
		if tok == "" {
			continue
		}
		if strings.Contains(tok, "/") {
			p, err := netip.ParsePrefix(tok)
			if err != nil {
				return nil, fmt.Errorf("iprange: entry %d %q: %w", i+1, tok, err)
			}
			s.prefix = append(s.prefix, p)
			continue
		}
		addr, err := netip.ParseAddr(tok)
		if err != nil {
			return nil, fmt.Errorf("iprange: entry %d %q: %w", i+1, tok, err)
		}
		s.exact[addr] = struct{}{}
	}
	return s, nil
}

func (s *Set) IsEmpty() bool {
	return s == nil || (len(s.exact) == 0 && len(s.prefix) == 0)
}

// Size returns the total number of entries (exact IPs + CIDR prefixes).
func (s *Set) Size() int {
	if s == nil {
		return 0
	}
	return len(s.exact) + len(s.prefix)
}

// Allow reports whether ip is permitted by the set. An empty set
// allows everything. IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) are
// normalised so they match a plain IPv4 entry, which matters for
// dual-stack listeners.
func (s *Set) Allow(ip netip.Addr) bool {
	if s == nil || s.IsEmpty() {
		return true
	}
	ip = ip.Unmap()
	if _, ok := s.exact[ip]; ok {
		return true
	}
	for _, p := range s.prefix {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
