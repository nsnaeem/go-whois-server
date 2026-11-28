package whoisparse

import "testing"

func TestParseIP_APNICShape(t *testing.T) {
	raw := `% APNIC Whois data
inetnum:        1.1.1.0 - 1.1.1.255
netname:        APNIC-LABS
descr:          APNIC and Cloudflare DNS Resolver project
descr:          Routed globally by AS13335/Cloudflare
country:        AU
org:            ORG-ARAD1-AP
organisation:   ORG-ARAD1-AP
org-name:       APNIC Research and Development
address:        PO Box 3646
address:        South Brisbane, QLD 4101
address:        Australia
`
	info, err := ParseIP(raw)
	if err != nil {
		t.Fatal(err)
	}
	if info.Route != "1.1.1.0/24" {
		t.Errorf("Route = %q, want 1.1.1.0/24", info.Route)
	}
	if info.ISP != "APNIC-LABS" {
		t.Errorf("ISP = %q, want APNIC-LABS", info.ISP)
	}
	if info.Organization != "APNIC Research and Development" {
		t.Errorf("Organization = %q, want APNIC Research and Development", info.Organization)
	}
	if info.Country != "AU" {
		t.Errorf("Country = %q, want AU", info.Country)
	}
	if info.Address != "PO Box 3646, South Brisbane, QLD 4101, Australia" {
		t.Errorf("Address = %q", info.Address)
	}
}

func TestParseIP_IPv6AlreadyCIDR(t *testing.T) {
	raw := `inet6num:       2001:dc7::/32
netname:        CNNIC-CN-20040913
country:        CN
`
	info, err := ParseIP(raw)
	if err != nil {
		t.Fatal(err)
	}
	if info.Route != "2001:dc7::/32" {
		t.Errorf("Route = %q, want 2001:dc7::/32", info.Route)
	}
	if info.ISP != "CNNIC-CN-20040913" {
		t.Errorf("ISP = %q", info.ISP)
	}
	if info.Country != "CN" {
		t.Errorf("Country = %q, want CN", info.Country)
	}
}

func TestParseIP_ARINShape(t *testing.T) {
	raw := `NetHandle:      NET-1-1-1-0-1
Parent:         NET-1-0-0-0-0
NetType:        Direct Allocation
OriginAS:       AS13335
Organization:   Cloudflare, Inc. (CLOUD14)
RegDate:        2017-09-21
Updated:        2020-01-09
Comment:        APNIC Research and Development
Country:        US
`
	info, err := ParseIP(raw)
	if err != nil {
		t.Fatal(err)
	}
	if info.Organization != "Cloudflare, Inc. (CLOUD14)" {
		t.Errorf("Organization = %q", info.Organization)
	}
	if info.Country != "US" {
		t.Errorf("Country = %q", info.Country)
	}
}

func TestParseIP_ASNumber(t *testing.T) {
	raw := `inetnum:        1.1.1.0 - 1.1.1.255
origin:         AS13335
country:        AU
`
	info, _ := ParseIP(raw)
	if info.ASN != "AS13335" {
		t.Errorf("ASN = %q, want AS13335", info.ASN)
	}
}

func TestParseIP_Empty(t *testing.T) {
	info, err := ParseIP("")
	if err != nil {
		t.Fatal(err)
	}
	if info.Route != "" || info.ISP != "" {
		t.Errorf("expected empty info, got %+v", info)
	}
}

func TestExtractCIDR_IPv4Range(t *testing.T) {
	cases := map[string]string{
		"1.1.1.0 - 1.1.1.255":     "1.1.1.0/24",
		"10.0.0.0 - 10.0.0.1":     "10.0.0.0/31",
		"10.0.0.0 - 10.0.0.255":   "10.0.0.0/24",
		"10.0.0.5 - 10.0.0.5":     "10.0.0.5/32",
		"192.0.2.0 - 192.0.2.127": "192.0.2.0/25",
	}
	for in, want := range cases {
		if got := extractCIDR(in); got != want {
			t.Errorf("extractCIDR(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestExtractCIDR_AlreadyCIDR(t *testing.T) {
	if got := extractCIDR("1.1.1.1/32"); got != "1.1.1.1/32" {
		t.Errorf("got %q", got)
	}
	if got := extractCIDR("2001:dc7::/32"); got != "2001:dc7::/32" {
		t.Errorf("got %q", got)
	}
}

func TestNormaliseASN(t *testing.T) {
	cases := map[string]string{
		"15169":   "AS15169",
		"AS15169": "AS15169",
		"as15169": "AS15169",
		"":        "",
		"  ":      "",
	}
	for in, want := range cases {
		if got := normaliseASN(in); got != want {
			t.Errorf("normaliseASN(%q) = %q, want %q", in, got, want)
		}
	}
}
