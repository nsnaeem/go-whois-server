package whoisparse

import (
	"bufio"
	"fmt"
	"strings"
)

// ASNInfo is the best-effort, regex-derived view of an ASN WHOIS record.
type ASNInfo struct {
	ASN          string
	Name         string
	Organization string
	Country      string
	City         string
	State        string
	PostalCode   string
	Address      string
	AllocatedOn  string
}

// ParseASN scans raw WHOIS text and returns the ASNInfo. ARIN and RIPE
// have somewhat different shapes; the parser captures common fields.
func ParseASN(raw string) (ASNInfo, error) {
	var info ASNInfo
	scanner := bufio.NewScanner(strings.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var addressParts []string
	inOrgAddress := false

	for scanner.Scan() {
		line := scanner.Text()
		key, val, ok := splitKeyVal(line)
		if !ok {
			if inOrgAddress {
				if s := strings.TrimSpace(line); s != "" {
					addressParts = append(addressParts, s)
				}
			}
			continue
		}

		switch strings.ToLower(key) {
		case "asnumber", "aut-num":
			if info.ASN == "" {
				info.ASN = normaliseASN(val)
			}
		case "asname", "as-name":
			if info.Name == "" {
				info.Name = val
			}
		case "orgname", "descr", "organisation":
			if info.Organization == "" {
				info.Organization = val
			}
		case "country":
			if info.Country == "" {
				info.Country = val
			}
		case "address":
			inOrgAddress = true
			addressParts = append(addressParts, val)
		case "city":
			if info.City == "" {
				info.City = val
			}
		case "stateprov", "state":
			if info.State == "" {
				info.State = val
			}
		case "postalcode":
			if info.PostalCode == "" {
				info.PostalCode = val
			}
		case "regdate":
			if info.AllocatedOn == "" {
				info.AllocatedOn = val
			}
		default:
			inOrgAddress = false
		}
	}
	if err := scanner.Err(); err != nil {
		return ASNInfo{}, fmt.Errorf("whoisparse: scan: %w", err)
	}
	if len(addressParts) > 0 {
		info.Address = strings.Join(addressParts, ", ")
	}
	return info, nil
}
