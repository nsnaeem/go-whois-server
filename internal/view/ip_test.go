package view

import (
	"testing"
	"time"

	"github.com/openrdap/rdap"
)

func TestBuildIP_RDAP_Populates(t *testing.T) {
	net := &rdap.IPNetwork{
		StartAddress: "1.1.1.0",
		EndAddress:   "1.1.1.255",
		Name:         "APNIC-LABS",
		Country:      "AU",
		Remarks: []rdap.Remark{
			{Title: "description", Description: []string{"Routed globally by AS13335/Cloudflare"}},
		},
		Entities: []rdap.Entity{
			{
				Roles: []string{"registrant"},
				VCard: vcard(map[string]string{
					"fn":  "APNIC Research and Development",
					"org": "APNIC Research and Development",
				}),
			},
			{
				Roles: []string{"administrative"},
				VCard: vcard(map[string]string{
					"fn":  "APNICRANDNET Infrastructure Contact",
					"adr": "6 Cordelia St\nSouth Brisbane QLD 4101\nAustralia",
				}),
			},
		},
	}
	res := Input{
		Source:    SourceRDAP,
		IPNet:     net,
		Cached:    false,
		QueriedAt: time.Date(2026, 6, 28, 10, 0, 0, 0, time.UTC),
	}
	v := BuildIP(res, "1.1.1.1", "one.one.one.one")
	if v == nil {
		t.Fatal("View is nil")
	}
	if v.Domain != "1.1.1.1" {
		t.Errorf("Domain = %q", v.Domain)
	}
	if v.Info == nil {
		t.Fatal("Info is nil")
	}
	if v.Info.IP != "1.1.1.1" {
		t.Errorf("IP = %q", v.Info.IP)
	}
	if v.Info.Decimal != "16843009" {
		t.Errorf("Decimal = %q, want 16843009", v.Info.Decimal)
	}
	if v.Info.Hostname != "one.one.one.one" {
		t.Errorf("Hostname = %q", v.Info.Hostname)
	}
	if v.Info.Route != "1.1.1.0/24" {
		t.Errorf("Route = %q, want 1.1.1.0/24", v.Info.Route)
	}
	if v.Info.ASN != "AS13335" {
		t.Errorf("ASN = %q, want AS13335", v.Info.ASN)
	}
	if v.Info.ISP != "APNICRANDNET Infrastructure Contact" {
		t.Errorf("ISP = %q", v.Info.ISP)
	}
	if v.Info.Organization != "APNIC Research and Development" {
		t.Errorf("Organization = %q", v.Info.Organization)
	}
	if v.Info.Country != "AU" {
		t.Errorf("Country = %q", v.Info.Country)
	}
}

func TestBuildIP_IPv6_DecimalEmpty(t *testing.T) {
	res := Input{
		Source: SourceRDAP,
		IPNet: &rdap.IPNetwork{
			StartAddress: "2001:dc7::/32",
			Country:      "CN",
		},
	}
	v := BuildIP(res, "2001:dc7::1", "a.dns.cn")
	if v == nil || v.Info == nil {
		t.Fatal("view/info nil")
	}
	if v.Info.Decimal != "" {
		t.Errorf("IPv6 Decimal should be empty, got %q", v.Info.Decimal)
	}
	if v.Info.Route != "2001:dc7::/32" {
		t.Errorf("Route = %q", v.Info.Route)
	}
}

func TestBuildIP_OnlyIPAndDecimal(t *testing.T) {
	// Bare target with no RDAP — should still return the IP and decimal
	// (the derived fields); other fields are empty.
	res := Input{Source: SourceWHOIS}
	v := BuildIP(res, "8.8.8.8", "")
	if v == nil || v.Info == nil {
		t.Fatal("view/info nil")
	}
	if v.Info.IP != "8.8.8.8" {
		t.Errorf("IP = %q", v.Info.IP)
	}
	if v.Info.Decimal != "134744072" {
		t.Errorf("Decimal = %q, want 134744072", v.Info.Decimal)
	}
}

func TestBuildIP_NilIPNet(t *testing.T) {
	res := Input{Source: SourceRDAP}
	v := BuildIP(res, "1.1.1.1", "")
	if v == nil || v.Info == nil {
		t.Fatal("view/info nil")
	}
	if v.Info.Route != "" {
		t.Errorf("Route = %q, want empty", v.Info.Route)
	}
}

func TestIpDecimal(t *testing.T) {
	cases := map[string]string{
		"1.1.1.1":         "16843009",
		"255.255.255.255": "4294967295",
		"0.0.0.0":         "0",
		"2001:dc7::1":     "",
		"":                "",
		"not-an-ip":       "",
	}
	for in, want := range cases {
		if got := ipDecimal(in); got != want {
			t.Errorf("ipDecimal(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRangeToCIDR(t *testing.T) {
	cases := []struct{ lo, hi, want string }{
		{"1.1.1.0", "1.1.1.255", "1.1.1.0/24"},
		{"10.0.0.0", "10.255.255.255", "10.0.0.0/8"},
		{"192.0.2.0", "192.0.2.127", "192.0.2.0/25"},
		{"192.0.2.128", "192.0.2.255", "192.0.2.128/25"},
		{"2001:dc7::", "2001:dc7:ffff:ffff:ffff:ffff:ffff:ffff", "2001:dc7:: - 2001:dc7:ffff:ffff:ffff:ffff:ffff:ffff"},
		{"1.1.1.0/24", "1.1.1.0/24", "1.1.1.0/24"},
	}
	for _, c := range cases {
		if got := rangeToCIDR(c.lo, c.hi); got != c.want {
			t.Errorf("rangeToCIDR(%q, %q) = %q, want %q", c.lo, c.hi, got, c.want)
		}
	}
}

func TestExtractASN(t *testing.T) {
	cases := map[string]string{
		"Routed globally by AS13335/Cloudflare": "AS13335",
		"AS15169 is Google's ASN":               "AS15169",
		"no number here":                        "",
		"AS":                                    "",
		"":                                      "",
	}
	for in, want := range cases {
		if got := extractASN(in); got != want {
			t.Errorf("extractASN(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIPCIDR_AlreadyCIDR(t *testing.T) {
	n := &rdap.IPNetwork{StartAddress: "2001:dc7::/32"}
	if got := ipCIDR(n); got != "2001:dc7::/32" {
		t.Errorf("got %q", got)
	}
}

func TestIPCIDR_SingleAddress(t *testing.T) {
	n := &rdap.IPNetwork{StartAddress: "1.1.1.1", EndAddress: "1.1.1.1"}
	if got := ipCIDR(n); got != "1.1.1.1/32" {
		t.Errorf("got %q", got)
	}
}
func TestRangeToCIDR_NonAligned(t *testing.T) {
	cases := []struct{ lo, hi, want string }{
		{"1.1.1.0", "1.1.2.255", "1.1.1.0 - 1.1.2.255"}, // spans two /24s, not one prefix
		{"10.0.0.5", "10.0.0.6", "10.0.0.5 - 10.0.0.6"},
		{"10.0.0.0", "10.0.3.255", "10.0.0.0/22"},
		{"10.0.0.7", "10.0.0.7", "10.0.0.7/32"},
		{"10.0.3.255", "10.0.0.0", "10.0.0.0/22"}, // reversed input
	}
	for _, c := range cases {
		if got := rangeToCIDR(c.lo, c.hi); got != c.want {
			t.Errorf("rangeToCIDR(%q, %q) = %q, want %q", c.lo, c.hi, got, c.want)
		}
	}
}

func TestIPCIDR_SingleIPv6(t *testing.T) {
	n := &rdap.IPNetwork{StartAddress: "2001:db8::1"}
	if got := ipCIDR(n); got != "2001:db8::1/128" {
		t.Errorf("ipCIDR = %q, want 2001:db8::1/128", got)
	}
}

func TestExtractASN_WordBoundary(t *testing.T) {
	cases := map[string]string{
		"Routed globally by AS13335/Cloudflare": "AS13335",
		"AS64500":                               "AS64500",
		"origin (AS64501)":                      "AS64501",
		"CLASS1 network":                        "",
		"GAS123 pipeline":                       "",
		"CLASS1 then AS64502":                   "AS64502",
	}
	for in, want := range cases {
		if got := extractASN(in); got != want {
			t.Errorf("extractASN(%q) = %q, want %q", in, got, want)
		}
	}
}
