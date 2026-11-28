package server

import (
	"regexp"
	"strings"
)

// schemePrefix matches what people paste in front of a host: a URL
// scheme ("https://"), its common typos ("http:/", "http//", "https:"),
// or a protocol-relative "//". Bare "scheme:" is only stripped for
// http/https/ftp so IPv6 addresses are never touched.
var schemePrefix = regexp.MustCompile(`(?i)^(?:[a-z][a-z0-9+.-]*://|(?:https?|ftp):/*|(?:https?|ftp)//|//)`)

// normalizeTarget turns a pasted URL or host into the bare lookup
// target: it drops the scheme, credentials, port, path, query, fragment,
// IPv6 brackets and a trailing dot. Plain domains, IPs and ASNs come back
// unchanged apart from surrounding whitespace.
func normalizeTarget(raw string) string {
	s := strings.TrimSpace(raw)
	s = schemePrefix.ReplaceAllString(s, "")
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if strings.HasPrefix(s, "[") {
		if end := strings.Index(s, "]"); end > 0 {
			s = s[1:end] // "[2001:db8::1]:8080"
		}
	} else if strings.Count(s, ":") == 1 {
		s = s[:strings.Index(s, ":")] // "example.com:8080"; IPv6 has 2+ colons
	}
	return strings.TrimRight(s, ".")
}
