package whois

import (
	"strings"
	"testing"
)

const comTail = "\r\n>>> Last update of whois database: 2026-11-28T18:24:36Z <<<\r\n\r\n" +
	"NOTICE: The expiration date displayed in this record is the date the\r\n" +
	"registrar's sponsorship of the domain name registration in the registry is\r\n" +
	"currently set to expire.\r\n"

// whois-parser mistakes the word "domain" inside a quoted name for a field
// label and misses the "No match" reply, so unregistered names such as
// mydomainshop.com came back as found.
func TestParseNotFoundReplies(t *testing.T) {
	replies := map[string]string{
		"com, name contains 'domain'": "No match for \"THIS-DOMAIN-IS-FREE-ZZ91.COM\"." + comTail,
		"com, hosting-style name":     "No match for \"MYDOMAINSHOP-ZZ91.COM\"." + comTail,
		"com, plain name":             "No match for \"NONEXISTENT-ZZZZ-QQ9871.COM\"." + comTail,
		"leading blank lines":         "\r\n\r\nNo match for \"DOMAINS-ZZ.NET\".\r\n",
		"percent comment":             "% No entries found for the selected source(s).\n",
		"RIPE-style error":            "%ERROR:101: no entries found\n%\n% No entries found in source RIPE.\n",
		"queried object":              "The queried object does not exist: DOMAIN NOT FOUND\n",
		"domain not found":            "Domain not found.\n",
		"status free":                 "Domain: mydomain-zz.eu\nStatus: AVAILABLE\n",
	}
	for name, raw := range replies {
		if _, err := Parse(raw); !IsNotFound(err) {
			t.Errorf("%s: Parse err = %v, want not found", name, err)
		}
	}
}

// Registered records must still parse, even when the name itself contains
// words like "notfound" or "nomatch".
func TestParseRegisteredNamesWithNotFoundWords(t *testing.T) {
	for _, name := range []string{"NOTFOUND-SHOP.COM", "NOMATCH-DOMAINS.COM", "FREEDOMAIN.COM"} {
		raw := "   Domain Name: " + name + "\r\n   Registrar: Example Registrar, Inc.\r\n" +
			"   Creation Date: 2001-02-03T00:00:00Z\r\n   Registry Expiry Date: 2030-02-03T00:00:00Z\r\n" +
			"   Name Server: NS1.EXAMPLE.NET\r\n" + comTail
		info, err := Parse(raw)
		if err != nil {
			t.Errorf("%s: Parse err = %v, want parsed record", name, err)
			continue
		}
		if !strings.EqualFold(info.Domain.Domain, name) {
			t.Errorf("%s: parsed domain %q", name, info.Domain.Domain)
		}
	}
}
