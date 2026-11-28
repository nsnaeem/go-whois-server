// Package whoisparse extracts IP and ASN-shaped fields from raw WHOIS
// text. The view package prefers RDAP when available (structured,
// consistent across registries); this package is a fallback for the
// cases where RDAP fails or isn't available.
package whoisparse

import (
	"bufio"
	"fmt"
	"strconv"
	"strings"
)

// IPInfo is the best-effort, regex-derived view of an IP WHOIS record.
// Field semantics mirror view.IPInfo so callers can pass it through
// directly. Fields are zero-valued when the upstream didn't expose them.
type IPInfo struct {
	IP           string
	Route        string // inetnum/inet6num as CIDR (e.g. "1.1.1.0/24")
	ASN          string
	ISP          string // netname (APNIC/RIPE) or OrgName (ARIN)
	Organization string
	Country      string
	Address      string
}

// ParseIP scans raw WHOIS text and returns the first record's IPInfo.
// It recognises APNIC/RIPE/ARIN/AFRINIC/LACNIC shapes; unknown fields
// are simply skipped.
func ParseIP(raw string) (IPInfo, error) {
	var info IPInfo
	scanner := bufio.NewScanner(strings.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var descrLines []string
	var addressLines []string
	inAddress := false

	for scanner.Scan() {
		line := scanner.Text()
		key, val, ok := splitKeyVal(line)
		if !ok {
			if inAddress {
				// Continuation lines (indented) belong to the address block.
				if strings.HasPrefix(line, "        ") || strings.HasPrefix(line, "\t") {
					if s := strings.TrimSpace(line); s != "" {
						addressLines = append(addressLines, s)
					}
					continue
				}
				inAddress = false
			}
			continue
		}

		switch strings.ToLower(key) {
		case "inetnum", "inet6num":
			info.Route = extractCIDR(val)
		case "netname":
			info.ISP = val
		case "descr":
			descrLines = append(descrLines, val)
		case "country":
			if info.Country == "" {
				info.Country = val
			}
		case "org-name", "organization", "orgname", "owner":
			// Prefer descriptive org names; skip the bare "ORG-ARAD1-AP"
			// APNIC handle that often precedes the real name.
			if info.Organization == "" || isAPNICOrgHandle(info.Organization) {
				info.Organization = val
			}
		case "organisation":
			// RIPE uses "organisation:" as the field; same precedence as
			// the descriptive APNIC keys.
			if info.Organization == "" {
				info.Organization = val
			}
		case "address":
			inAddress = true
			addressLines = append(addressLines, val)
		case "asnumber", "origin":
			if info.ASN == "" {
				info.ASN = normaliseASN(val)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return IPInfo{}, fmt.Errorf("whoisparse: scan: %w", err)
	}

	// If no explicit address block, use the first descr line as a fallback
	// (APNIC LIR records describe the org here).
	if len(addressLines) == 0 && len(descrLines) > 0 {
		addressLines = descrLines
	}
	if len(addressLines) > 0 {
		info.Address = strings.Join(addressLines, ", ")
	}
	return info, nil
}

// extractCIDR converts an APNIC inetnum "1.1.1.0 - 1.1.1.255" into the
// matching CIDR "1.1.1.0/24". Already-CIDR input (inet6num, single /32)
// is returned unchanged.
func extractCIDR(s string) string {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		return s
	}
	parts := strings.Split(s, "-")
	if len(parts) != 2 {
		return s
	}
	lo := strings.TrimSpace(parts[0])
	hi := strings.TrimSpace(parts[1])
	// For IPv6 ranges, we don't try to compute the CIDR — fall back to
	// the raw range string.
	if strings.Contains(lo, ":") || strings.Contains(hi, ":") {
		return s
	}
	return lo + "/" + ipv4RangeToPrefix(lo, hi)
}

// ipv4RangeToPrefix returns the smallest CIDR prefix length that covers
// [lo, hi]. Assumes both are valid dotted-quad IPv4 addresses.
func ipv4RangeToPrefix(lo, hi string) string {
	l, lok := parseIPv4(lo)
	h, hok := parseIPv4(hi)
	if !lok || !hok {
		return "32"
	}
	if l > h {
		l, h = h, l
	}
	// Find the highest bit that differs.
	xor := l ^ h
	prefix := 32
	for xor > 0 {
		prefix--
		xor >>= 1
	}
	return strconv.Itoa(prefix)
}

func parseIPv4(s string) (uint32, bool) {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return 0, false
	}
	var n uint32
	for _, p := range parts {
		v, err := strconv.ParseUint(p, 10, 8)
		if err != nil {
			return 0, false
		}
		n = n<<8 | uint32(v)
	}
	return n, true
}

// splitKeyVal splits "key:   value" (WHOIS standard) into (key, value).
// Returns ok=false for comments and continuation lines.
func splitKeyVal(line string) (string, string, bool) {
	if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "%") {
		return "", "", false
	}
	// Strip leading whitespace.
	line = strings.TrimLeft(line, " \t")
	if line == "" {
		return "", "", false
	}
	idx := strings.IndexByte(line, ':')
	if idx < 0 {
		return "", "", false
	}
	key := line[:idx]
	val := strings.TrimSpace(line[idx+1:])
	if key == "" {
		return "", "", false
	}
	return key, val, true
}

func normaliseASN(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	upper := strings.ToUpper(s)
	if strings.HasPrefix(upper, "AS") {
		return upper
	}
	return "AS" + upper
}

// isAPNICOrgHandle matches APNIC's bare handle form like "ORG-ARAD1-AP"
// — these are not human-readable org names, so we replace them if a
// later field provides a better value.
func isAPNICOrgHandle(s string) bool {
	return strings.HasPrefix(s, "ORG-") && strings.HasSuffix(s, "-AP")
}
