package view

import (
	"testing"
	"time"

	"github.com/openrdap/rdap"
)

func TestBuildASN_RDAP_Populates(t *testing.T) {
	a := &rdap.Autnum{
		Name:    "GOOGLE",
		Country: "US",
		Entities: []rdap.Entity{
			{
				Roles: []string{"registrant"},
				VCard: vcard(map[string]string{
					"fn":         "Google LLC",
					"adr":        "1600 Amphitheatre Parkway\nMountain View\nCA\n94043\nUS",
				}),
			},
		},
	}
	res := Input{
		Source:    SourceRDAP,
		Autnum:    a,
		Cached:    false,
		QueriedAt: time.Date(2026, 6, 28, 10, 0, 0, 0, time.UTC),
	}
	v := BuildASN(res, "AS15169")
	if v == nil {
		t.Fatal("view nil")
	}
	if v.Domain != "AS15169" {
		t.Errorf("Domain = %q", v.Domain)
	}
	if v.Info == nil {
		t.Fatal("Info nil")
	}
	if v.Info.ASN != "AS15169" {
		t.Errorf("ASN = %q", v.Info.ASN)
	}
	if v.Info.ISP != "GOOGLE" {
		t.Errorf("ISP = %q, want GOOGLE", v.Info.ISP)
	}
	if v.Info.Country != "US" {
		t.Errorf("Country = %q", v.Info.Country)
	}
}

func TestBuildASN_NormalisesInput(t *testing.T) {
	res := Input{Source: SourceWHOIS}
	if v := BuildASN(res, "15169"); v == nil || v.Info.ASN != "AS15169" {
		t.Errorf("got %+v, want AS15169", v)
	}
	if v := BuildASN(res, "AS15169"); v == nil || v.Info.ASN != "AS15169" {
		t.Errorf("got %+v, want AS15169", v)
	}
	if v := BuildASN(res, "as15169"); v == nil || v.Info.ASN != "AS15169" {
		t.Errorf("got %+v, want AS15169", v)
	}
}

func TestBuildASN_NilAutnum(t *testing.T) {
	res := Input{Source: SourceRDAP}
	v := BuildASN(res, "AS15169")
	if v == nil || v.Info == nil {
		t.Fatal("view/info nil")
	}
	if v.Info.ISP != "" {
		t.Errorf("ISP = %q, want empty", v.Info.ISP)
	}
}