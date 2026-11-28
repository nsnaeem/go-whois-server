package view

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	whoisparser "github.com/likexian/whois-parser"
	"github.com/openrdap/rdap"
)

func TestBuild_WHOIS_HosteverLike(t *testing.T) {
	created, _ := time.Parse(time.RFC3339, "2007-02-06T08:27:03Z")
	res := Input{
		Raw:       "Domain Name: HOSTEVER.COM\n...",
		Source:    SourceWHOIS,
		DNSHost:   "172.67.135.119 (0ms)",
		Cached:    false,
		QueriedAt: time.Date(2026, 6, 28, 10, 0, 0, 0, time.UTC),
		Parsed: &whoisparser.WhoisInfo{
			Domain: &whoisparser.Domain{
				Name:              "HOSTEVER",
				Extension:         "COM",
				Status:            []string{"clientTransferProhibited"},
				NameServers:       []string{"miles.ns.cloudflare.com", "zita.ns.cloudflare.com"},
				CreatedDate:       "2007-02-06T08:27:03Z",
				CreatedDateInTime: &created,
				ExpirationDate:    "2035-01-18T08:07:30Z",
				UpdatedDate:       "2026-05-02T17:32:37Z",
			},
			Registrar: &whoisparser.Contact{Name: "Purple IT Ltd"},
			Registrant: &whoisparser.Contact{
				Name:         "Domain Admin",
				Organization: "CodeforHost Inc",
				Street:       "8th Floor, KA-181/3, Baitul View Holding, Bottola",
				City:         "Khilkhet",
				Province:     "Dhaka",
				PostalCode:   "1229",
				Country:      "BD",
				Phone:        "+880.1866668855",
				Email:        "support@codeforhost.com",
			},
			Administrative: &whoisparser.Contact{
				Name: "Domain Admin", Organization: "CodeforHost Inc",
				Email: "support@codeforhost.com",
			},
			Technical: &whoisparser.Contact{
				Name: "Domain Admin", Organization: "CodeforHost Inc",
				Email: "support@codeforhost.com",
			},
		},
	}

	v := Build(res, "hostever.com")

	if v.Domain != "hostever.com" {
		t.Errorf("Domain = %q, want hostever.com", v.Domain)
	}
	if v.Source != "whois" {
		t.Errorf("Source = %q, want whois", v.Source)
	}
	if v.Cached {
		t.Error("Cached = true, want false")
	}
	if v.Info == nil {
		t.Fatal("Info is nil")
	}
	if v.Info.DomainName != "HOSTEVER.COM" {
		t.Errorf("DomainName = %q, want HOSTEVER.COM", v.Info.DomainName)
	}
	if v.Info.HostIP != "172.67.135.119 (0ms)" {
		t.Errorf("HostIP = %q", v.Info.HostIP)
	}
	if v.Info.Registrar != "Purple IT Ltd" {
		t.Errorf("Registrar = %q, want Purple IT Ltd", v.Info.Registrar)
	}
	if v.Info.ServiceProvider != "CodeforHost Inc" {
		t.Errorf("ServiceProvider = %q, want CodeforHost Inc", v.Info.ServiceProvider)
	}
	if v.Info.RegisteredOn != "2007-02-06T08:27:03Z" {
		t.Errorf("RegisteredOn = %q", v.Info.RegisteredOn)
	}
	if !strings.HasSuffix(v.Info.Age, "Years") {
		t.Errorf("Age = %q, want to end in 'Years'", v.Info.Age)
	}
	if v.Info.ExpiresOn != "2035-01-18T08:07:30Z" {
		t.Errorf("ExpiresOn = %q", v.Info.ExpiresOn)
	}
	if v.Info.UpdatedOn != "2026-05-02T17:32:37Z" {
		t.Errorf("UpdatedOn = %q", v.Info.UpdatedOn)
	}
	if got := v.Info.Status; len(got) != 1 || got[0] != "clientTransferProhibited" {
		t.Errorf("Status = %v", got)
	}
	if got := v.Info.NameServers; len(got) != 2 {
		t.Errorf("NameServers = %v", got)
	}
	if want := "https://image.thum.io/get/width/300/crop/600/http://hostever.com"; v.Info.SiteView != want {
		t.Errorf("SiteView = %q, want %q", v.Info.SiteView, want)
	}

	if v.Registrant == nil {
		t.Fatal("Registrant is nil")
	}
	if v.Registrant.Name != "Domain Admin" {
		t.Errorf("Registrant.Name = %q", v.Registrant.Name)
	}
	if v.Registrant.State != "Dhaka" {
		t.Errorf("Registrant.State = %q, want Dhaka (mapped from Province)", v.Registrant.State)
	}
	if v.Registrant.PostalCode != "1229" {
		t.Errorf("Registrant.PostalCode = %q", v.Registrant.PostalCode)
	}
	if v.Registrant.Country != "BD" {
		t.Errorf("Registrant.Country = %q", v.Registrant.Country)
	}
	if v.Admin == nil || v.Technical == nil {
		t.Error("Admin or Technical contact missing")
	}
}

func TestBuild_WHOIS_OmitsEmptyFields(t *testing.T) {
	// Minimal WHOIS: only the domain name is populated. All other
	// fields should be absent from the marshalled JSON.
	res := Input{
		Raw:    "Domain Name: EXAMPLE.COM\n",
		Source: SourceWHOIS,
		Parsed: &whoisparser.WhoisInfo{
			Domain: &whoisparser.Domain{Name: "EXAMPLE", Extension: "COM"},
		},
	}
	v := Build(res, "example.com")

	js, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	for _, wantAbsent := range []string{
		`"host_ip"`, `"registrar"`, `"service_provider"`, `"registered_on"`,
		`"expires_on"`, `"updated_on"`, `"age"`,
		`"status"`, `"name_servers"`, `"registrant"`, `"admin"`, `"technical"`,
	} {
		if strings.Contains(string(js), wantAbsent) {
			t.Errorf("JSON contains %s but should be omitted: %s", wantAbsent, js)
		}
	}
	// domain_name and site_view should be present for a domain target.
	if !strings.Contains(string(js), `"domain_name":"EXAMPLE.COM"`) {
		t.Errorf("JSON missing domain_name: %s", js)
	}
	if !strings.Contains(string(js), `"site_view"`) {
		t.Errorf("JSON missing site_view for domain target: %s", js)
	}
}

func TestBuild_WHOIS_NilParsed(t *testing.T) {
	// Should not panic when Parsed is nil (raw-only path).
	res := Input{Raw: "raw text", Source: SourceWHOIS, DNSHost: "1.2.3.4 (5ms)"}
	v := Build(res, "example.com")
	if v == nil || v.Domain != "example.com" || v.Raw != "raw text" {
		t.Errorf("View = %+v", v)
	}
	if v.Info == nil {
		t.Fatal("Info is nil")
	}
}

func TestBuild_RDAP_FieldsMapped(t *testing.T) {
	rdapJSON := `{
		"objectClassName": "domain",
		"ldhName": "iana.info",
		"status": ["client transfer prohibited"],
		"nameservers": [{"ldhName": "ns1.example.com"}, {"ldhName": "ns2.example.com"}],
		"events": [
			{"eventAction": "registration", "eventDate": "2001-01-15T00:00:00Z"},
			{"eventAction": "expiration", "eventDate": "2030-01-15T00:00:00Z"},
			{"eventAction": "last changed", "eventDate": "2024-06-01T00:00:00Z"}
		],
		"entities": [
			{
				"objectClassName": "entity",
				"roles": ["registrar"],
				"vcardArray": ["vcard", [
					["version", {}, "text", "4.0"],
					["fn", {}, "text", "Identity Digital Limited"]
				]]
			},
			{
				"objectClassName": "entity",
				"roles": ["registrant"],
				"vcardArray": ["vcard", [
					["version", {}, "text", "4.0"],
					["fn", {}, "text", "IANA"],
					["org", {}, "text", "Internet Assigned Numbers Authority"],
					["email", {}, "text", "noc@iana.org"]
				]]
			}
		]
	}`
	// Use the rdap library's own decoder — encoding/json doesn't
	// understand the rdap: tags the library uses.
	decoded, err := rdap.NewDecoder([]byte(rdapJSON)).Decode()
	if err != nil {
		t.Fatal(err)
	}
	d, ok := decoded.(*rdap.Domain)
	if !ok {
		t.Fatalf("decoded = %T, want *rdap.Domain", decoded)
	}
	res := Input{
		Raw:    rdapJSON,
		RDAP:   d,
		Source: SourceRDAP,
	}
	v := Build(res, "iana.info")

	if v.Source != "rdap" {
		t.Errorf("Source = %q, want rdap", v.Source)
	}
	if v.Info == nil {
		t.Fatal("Info is nil")
	}
	if v.Info.DomainName != "iana.info" {
		t.Errorf("DomainName = %q, want iana.info", v.Info.DomainName)
	}
	if v.Info.Registrar != "Identity Digital Limited" {
		t.Errorf("Registrar = %q, want Identity Digital Limited", v.Info.Registrar)
	}
	if v.Info.RegisteredOn != "2001-01-15T00:00:00Z" {
		t.Errorf("RegisteredOn = %q", v.Info.RegisteredOn)
	}
	if v.Info.ExpiresOn != "2030-01-15T00:00:00Z" {
		t.Errorf("ExpiresOn = %q", v.Info.ExpiresOn)
	}
	if v.Info.UpdatedOn != "2024-06-01T00:00:00Z" {
		t.Errorf("UpdatedOn = %q", v.Info.UpdatedOn)
	}
	if v.Info.Age == "" {
		t.Error("Age is empty, want computed from 2001")
	}
	if got := v.Info.NameServers; len(got) != 2 {
		t.Errorf("NameServers = %v, want 2", got)
	}
	if v.Info.ServiceProvider != "Internet Assigned Numbers Authority" {
		t.Errorf("ServiceProvider = %q", v.Info.ServiceProvider)
	}
	if v.Registrant == nil {
		t.Fatal("Registrant is nil")
	}
	if v.Registrant.Name != "IANA" {
		t.Errorf("Registrant.Name = %q", v.Registrant.Name)
	}
	if v.Registrant.Email != "noc@iana.org" {
		t.Errorf("Registrant.Email = %q", v.Registrant.Email)
	}
	// No admin/technical entities in the fixture.
	if v.Admin != nil {
		t.Errorf("Admin = %+v, want nil", v.Admin)
	}
	if v.Technical != nil {
		t.Errorf("Technical = %+v, want nil", v.Technical)
	}
}

func TestBuild_RDAP_NilDomain(t *testing.T) {
	// RDAP source but no RDAP object — should not panic.
	res := Input{Raw: "{}", Source: SourceRDAP}
	v := Build(res, "iana.info")
	if v == nil || v.Source != "rdap" {
		t.Errorf("View = %+v", v)
	}
}

func TestFormatAge(t *testing.T) {
	if got := formatAge(time.Time{}); got != "" {
		t.Errorf("zero time = %q, want empty", got)
	}
	recent := time.Now().Add(-30 * 24 * time.Hour)
	if got := formatAge(recent); !strings.HasSuffix(got, "Years") {
		t.Errorf("recent = %q, want suffix 'Years'", got)
	}
	old := time.Now().Add(-10 * 365 * 24 * time.Hour)
	if got := formatAge(old); !strings.HasPrefix(got, "10.") {
		t.Errorf("old = %q, want prefix '10.'", got)
	}
}

func TestSiteView(t *testing.T) {
	cases := map[string]string{
		"hostever.com":    "https://image.thum.io/get/width/300/crop/600/http://hostever.com",
		"sub.example.com": "https://image.thum.io/get/width/300/crop/600/http://sub.example.com",
		"example.io":      "https://image.thum.io/get/width/300/crop/600/http://example.io",
		"1.1.1.1":         "",
		"2001:dc7::1":     "",
		"AS15169":         "",
		"":                "",
		"notadomain":      "",
	}
	for in, want := range cases {
		t.Run(in, func(t *testing.T) {
			if got := siteViewFor(in); got != want {
				t.Errorf("siteViewFor(%q) = %q, want %q", in, got, want)
			}
		})
	}
}

func TestContactFromWHOIS_NilContactReturnsNil(t *testing.T) {
	if got := contactFromWHOIS(nil); got != nil {
		t.Errorf("got %+v, want nil", got)
	}
}

func TestContactFromWHOIS_AllEmptyReturnsNil(t *testing.T) {
	if got := contactFromWHOIS(&whoisparser.Contact{}); got != nil {
		t.Errorf("got %+v, want nil", got)
	}
}

func TestContactFromVCard_NilReturnsNil(t *testing.T) {
	if got := contactFromVCard(nil); got != nil {
		t.Errorf("got %+v, want nil", got)
	}
}
func TestSiteViewFor_EscapesTarget(t *testing.T) {
	got := siteViewFor("evil.com/../../x?y=1#z")
	want := "https://image.thum.io/get/width/300/crop/600/http://evil.com%2F..%2F..%2Fx%3Fy=1%23z"
	if got != want {
		t.Errorf("siteViewFor = %q, want %q", got, want)
	}
	if got := siteViewFor("example.com"); got != "https://image.thum.io/get/width/300/crop/600/http://example.com" {
		t.Errorf("plain domain changed: %q", got)
	}
}
