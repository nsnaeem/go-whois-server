package whoisparse

import "testing"

func TestParseASN_ARINShape(t *testing.T) {
	raw := `ASNumber:       15169
ASName:         GOOGLE
ASHandle:       AS15169
RegDate:        2000-03-30
Updated:        2012-02-24

OrgName:        Google LLC
OrgId:          GOGL
Address:        1600 Amphitheatre Parkway
City:           Mountain View
StateProv:      CA
PostalCode:     94043
Country:        US
`
	info, err := ParseASN(raw)
	if err != nil {
		t.Fatal(err)
	}
	if info.ASN != "AS15169" {
		t.Errorf("ASN = %q, want AS15169", info.ASN)
	}
	if info.Name != "GOOGLE" {
		t.Errorf("Name = %q, want GOOGLE", info.Name)
	}
	if info.Organization != "Google LLC" {
		t.Errorf("Organization = %q, want Google LLC", info.Organization)
	}
	if info.Country != "US" {
		t.Errorf("Country = %q, want US", info.Country)
	}
	if info.Address != "1600 Amphitheatre Parkway" {
		t.Errorf("Address = %q", info.Address)
	}
	if info.AllocatedOn != "2000-03-30" {
		t.Errorf("AllocatedOn = %q, want 2000-03-30", info.AllocatedOn)
	}
}

func TestParseASN_RIPEShape(t *testing.T) {
	raw := `aut-num:        AS3333
as-name:        RIPE-NCC-AS
descr:          Reseaux IP Europeens Network Coordination Centre (RIPE NCC)
country:        NL
address:        Singel 258
`
	info, _ := ParseASN(raw)
	if info.ASN != "AS3333" {
		t.Errorf("ASN = %q, want AS3333", info.ASN)
	}
	if info.Name != "RIPE-NCC-AS" {
		t.Errorf("Name = %q", info.Name)
	}
	if info.Organization != "Reseaux IP Europeens Network Coordination Centre (RIPE NCC)" {
		t.Errorf("Organization = %q", info.Organization)
	}
	if info.Country != "NL" {
		t.Errorf("Country = %q", info.Country)
	}
}

func TestParseASN_Empty(t *testing.T) {
	info, err := ParseASN("")
	if err != nil {
		t.Fatal(err)
	}
	if info.ASN != "" || info.Name != "" {
		t.Errorf("expected empty, got %+v", info)
	}
}
