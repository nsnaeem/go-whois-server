package iprange

import (
	"net/netip"
	"strings"
	"testing"
)

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("ParseAddr(%q) failed: %v", s, err)
	}
	return a
}

func TestParse_Valid(t *testing.T) {
	cases := []string{
		"",
		"1.2.3.4",
		"1.2.3.4/32",
		"10.0.0.0/8",
		"::1",
		"2001:db8::/32",
		"  1.2.3.4 , 10.0.0.0/8 , ::1  ",
		",,",
		"1.2.3.4,10.0.0.0/8,2001:db8::/32,::1",
	}
	for _, spec := range cases {
		t.Run(spec, func(t *testing.T) {
			s, err := Parse(spec)
			if err != nil {
				t.Fatalf("Parse(%q) = %v, want nil", spec, err)
			}
			if s == nil {
				t.Fatalf("Parse(%q) returned nil Set", spec)
			}
		})
	}
}

func TestParse_Invalid(t *testing.T) {
	cases := []string{
		"not-an-ip",
		"1.2.3.999",
		"10.0.0.0/99",
		"2001:db8::/200",
		"1.2.3.4,not-an-ip,10.0.0.0/8",
	}
	for _, spec := range cases {
		t.Run(spec, func(t *testing.T) {
			s, err := Parse(spec)
			if err == nil {
				t.Fatalf("Parse(%q) = %v, want error", spec, s)
			}
			if s != nil {
				t.Errorf("Parse(%q) returned non-nil Set on error: %+v", spec, s)
			}
			if !strings.Contains(err.Error(), "iprange:") {
				t.Errorf("err = %q, want prefix 'iprange:'", err)
			}
		})
	}
}

func TestIsEmpty(t *testing.T) {
	cases := []struct {
		spec string
		want bool
	}{
		{"", true},
		{",, ,", true},
		{"1.2.3.4", false},
		{"10.0.0.0/8", false},
		{"1.2.3.4,10.0.0.0/8", false},
	}
	for _, c := range cases {
		t.Run(c.spec, func(t *testing.T) {
			s, err := Parse(c.spec)
			if err != nil {
				t.Fatal(err)
			}
			if got := s.IsEmpty(); got != c.want {
				t.Errorf("IsEmpty() = %v, want %v", got, c.want)
			}
		})
	}
}

func TestAllow_EmptyAlwaysAllows(t *testing.T) {
	s, err := Parse("")
	if err != nil {
		t.Fatal(err)
	}
	anyIP := mustAddr(t, "203.0.113.42")
	if !s.Allow(anyIP) {
		t.Errorf("empty set should allow everything, denied %v", anyIP)
	}
}

func TestAllow_ExactMatch(t *testing.T) {
	s, err := Parse("1.2.3.4")
	if err != nil {
		t.Fatal(err)
	}
	if !s.Allow(mustAddr(t, "1.2.3.4")) {
		t.Error("exact match denied")
	}
	if s.Allow(mustAddr(t, "1.2.3.5")) {
		t.Error("non-match should be denied")
	}
}

func TestAllow_CIDRMatch(t *testing.T) {
	s, err := Parse("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	for _, ok := range []string{"10.0.0.1", "10.255.255.254", "10.123.45.67"} {
		if !s.Allow(mustAddr(t, ok)) {
			t.Errorf("in-range IP %s denied", ok)
		}
	}
	for _, denied := range []string{"11.0.0.1", "192.168.1.1", "9.255.255.255"} {
		if s.Allow(mustAddr(t, denied)) {
			t.Errorf("out-of-range IP %s allowed", denied)
		}
	}
}

func TestAllow_IPv6(t *testing.T) {
	s, err := Parse("2001:db8::/32,::1")
	if err != nil {
		t.Fatal(err)
	}
	for _, ok := range []string{"2001:db8::1", "2001:db8:1234::5", "::1"} {
		if !s.Allow(mustAddr(t, ok)) {
			t.Errorf("expected %s allowed", ok)
		}
	}
	for _, denied := range []string{"2001:db9::1", "::2", "fe80::1"} {
		if s.Allow(mustAddr(t, denied)) {
			t.Errorf("expected %s denied", denied)
		}
	}
}

func TestAllow_IPv4MappedIPv6MatchesIPv4(t *testing.T) {
	// A dual-stack listener may report IPv4 clients as
	// ::ffff:a.b.c.d. They should still match a plain IPv4 entry.
	s, err := Parse("1.2.3.4")
	if err != nil {
		t.Fatal(err)
	}
	mapped := netip.AddrFrom16([16]byte{
		0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0xff, 0xff, 1, 2, 3, 4,
	}).Unmap()
	if mapped.String() != "1.2.3.4" {
		t.Fatalf("Unmap() = %s, want 1.2.3.4", mapped)
	}
	if !s.Allow(mapped) {
		t.Error("IPv4-mapped IPv6 should match plain IPv4 entry")
	}
}

func TestAllow_MixedEntries(t *testing.T) {
	s, err := Parse("1.2.3.4,10.0.0.0/8,2001:db8::/32,::1")
	if err != nil {
		t.Fatal(err)
	}
	allowed := []string{"1.2.3.4", "10.5.5.5", "2001:db8::1", "::1"}
	denied := []string{"1.2.3.5", "11.0.0.1", "2001:db9::1", "::2"}
	for _, a := range allowed {
		if !s.Allow(mustAddr(t, a)) {
			t.Errorf("expected %s allowed", a)
		}
	}
	for _, d := range denied {
		if s.Allow(mustAddr(t, d)) {
			t.Errorf("expected %s denied", d)
		}
	}
}

func TestAllow_NilSetAllows(t *testing.T) {
	var s *Set
	if !s.Allow(mustAddr(t, "1.2.3.4")) {
		t.Error("nil Set should allow everything")
	}
}
