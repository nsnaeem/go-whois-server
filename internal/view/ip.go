package view

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/openrdap/rdap"
)

// IPView is the JSON shape returned by /whois/ip/{addr} and (when the
// legacy ?domain= form targets an IP) by /whois.
type IPView struct {
	Domain    string    `json:"domain"`
	Source    string    `json:"source"`
	Cached    bool      `json:"cached"`
	QueriedAt time.Time `json:"queried_at"`
	Raw       string    `json:"raw"`
	Info      *IPInfo   `json:"info,omitempty"`
}

// IPInfo groups IP-shaped fields. Every field is optional and is
// omitted from JSON when empty.
type IPInfo struct {
	IP           string `json:"ip,omitempty"`
	Decimal      string `json:"decimal,omitempty"`
	Hostname     string `json:"hostname,omitempty"`
	Route        string `json:"route,omitempty"`
	ASN          string `json:"asn,omitempty"`
	ISP          string `json:"isp,omitempty"`
	Organization string `json:"organization,omitempty"`
	Country      string `json:"country,omitempty"`
	Address      string `json:"address,omitempty"`
}

// BuildIP constructs an IPView from a Lookup result. Caller is
// responsible for DNS reverse lookup (filling Hostname) and stamping
// QueriedAt so cache hits report the original fetch time.
func BuildIP(in Input, target, reverseDNS string) *IPView {
	v := &IPView{
		Domain:    target,
		Source:    in.Source,
		Cached:    in.Cached,
		QueriedAt: in.QueriedAt,
		Raw:       in.Raw,
	}
	info := &IPInfo{IP: target, Hostname: reverseDNS, Decimal: ipDecimal(target)}

	switch in.Source {
	case SourceRDAP:
		if in.IPNet != nil {
			fillIPInfoFromRDAP(info, in.IPNet)
		}
	case SourceWHOIS:
		// No parser; the handler may have set up a fallback view from
		// whoisparse. For now, leave the IP/Decimal/Hostname derived
		// fields and let the caller fill more.
	}

	if info.isEmpty() {
		return nil
	}
	v.Info = info
	return v
}

func (i *IPInfo) isEmpty() bool {
	return i.IP == "" && i.Decimal == "" && i.Hostname == "" &&
		i.Route == "" && i.ASN == "" && i.ISP == "" &&
		i.Organization == "" && i.Country == "" && i.Address == ""
}

// ipDecimal returns the IPv4 dotted-quad as its decimal uint32 form
// ("16843009" for 1.1.1.1). For IPv6 it returns "" — the 128-bit value
// would be a wall of digits and is rarely useful.
func ipDecimal(s string) string {
	ip := net.ParseIP(s)
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		n := uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3])
		return strconv.FormatUint(uint64(n), 10)
	}
	return ""
}

// ipCIDR builds a CIDR string from RDAP StartAddress/EndAddress, or
// returns whatever string RDAP gave us when it's already a CIDR (IPv6).
func ipCIDR(n *rdap.IPNetwork) string {
	if n.StartAddress == "" {
		return ""
	}
	// IPv6 often comes back with a single "2001:dc7::/32" in
	// StartAddress — detect the slash.
	if strings.Contains(n.StartAddress, "/") {
		return n.StartAddress
	}
	if n.EndAddress == "" || n.EndAddress == n.StartAddress {
		if strings.Contains(n.StartAddress, ":") {
			return n.StartAddress + "/128"
		}
		return n.StartAddress + "/32"
	}
	return rangeToCIDR(n.StartAddress, n.EndAddress)
}

// rangeToCIDR converts "1.1.1.0 - 1.1.1.255" → "1.1.1.0/24". Already
// CIDR input is returned unchanged. IPv6 ranges fall back to the raw
// "lo - hi" form since CIDR computation on IPv6 is non-trivial and
// most RDAP responses already include the slash.
func rangeToCIDR(lo, hi string) string {
	lo = strings.TrimSpace(lo)
	hi = strings.TrimSpace(hi)
	if strings.Contains(lo, "/") {
		return lo
	}
	if strings.Contains(lo, ":") || strings.Contains(hi, ":") {
		return lo + " - " + hi
	}
	l, lok := parseIPv4(lo)
	h, hok := parseIPv4(hi)
	if !lok || !hok {
		return lo + " - " + hi
	}
	if l > h {
		l, h = h, l
		lo, hi = hi, lo
	}
	xor := l ^ h
	prefix := 32
	for xor > 0 {
		prefix--
		xor >>= 1
	}
	// Only a real prefix if lo is the network address and hi the last
	// address of that block; otherwise report the range as-is.
	hostBits := uint32(1)<<(32-prefix) - 1
	if prefix == 0 {
		hostBits = ^uint32(0)
	}
	if l&hostBits != 0 || h&hostBits != hostBits {
		return lo + " - " + hi
	}
	return fmt.Sprintf("%s/%d", lo, prefix)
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

// fillIPInfoFromRDAP maps an RDAP IPNetwork onto the IPInfo fields.
func fillIPInfoFromRDAP(info *IPInfo, n *rdap.IPNetwork) {
	info.Route = ipCIDR(n)
	info.Country = n.Country

	// Pull ISP / Organization / Address / ASN from entities.
	for i := range n.Entities {
		entity := &n.Entities[i]
		c := contactFromVCard(entity.VCard)
		for _, role := range entity.Roles {
			switch role {
			case roleRegistrant:
				if info.Organization == "" && c != nil {
					info.Organization = c.Name
				}
			case "abuse", "technical", "administrative":
				if info.ISP == "" && c != nil {
					info.ISP = c.Name
				}
			}
			if info.Address == "" && c != nil {
				info.Address = formatAddress(c)
			}
		}
	}

	// ASN: scan remarks descriptions for an AS\d+ pattern. Some
	// registries (e.g. APNIC) put the origin AS in a free-text remark
	// like "Routed globally by AS13335/Cloudflare" rather than a
	// dedicated field.
	for _, rem := range n.Remarks {
		if info.ASN != "" {
			break
		}
		for _, line := range rem.Description {
			if asn := extractASN(line); asn != "" {
				info.ASN = asn
				break
			}
		}
	}
	if info.ASN != "" && !strings.HasPrefix(strings.ToUpper(info.ASN), "AS") {
		info.ASN = "AS" + info.ASN
	}
}

// extractASN finds the first AS-number token in a remark line.
// Returns "" if none.
func extractASN(line string) string {
	for i := 0; i < len(line)-2; i++ {
		if line[i] == 'A' && line[i+1] == 'S' && (i == 0 || !isAlnum(line[i-1])) {
			j := i + 2
			for j < len(line) && line[j] >= '0' && line[j] <= '9' {
				j++
			}
			if j > i+2 {
				return "AS" + line[i+2:j]
			}
		}
	}
	return ""
}

func isAlnum(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z'
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

// formatAddress joins a Contact's street/city/state/postal/country into
// a single comma-separated string suitable for display.
func formatAddress(c *Contact) string {
	if c == nil {
		return ""
	}
	var parts []string
	for _, p := range []string{c.Street, c.City, c.State, c.PostalCode, c.Country} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, ", ")
}
