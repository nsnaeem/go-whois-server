package view

import (
	"strings"
	"time"

	"github.com/openrdap/rdap"
)

// ASNView is the JSON shape returned by /whois/as/{asn}.
type ASNView struct {
	Domain    string    `json:"domain"`
	Source    string    `json:"source"`
	Cached    bool      `json:"cached"`
	QueriedAt time.Time `json:"queried_at"`
	Raw       string    `json:"raw"`
	Info      *ASNInfo  `json:"info,omitempty"`
}

// ASNInfo groups ASN-shaped fields. Mirrors the user-provided
// asn_output.txt reference.
type ASNInfo struct {
	ASN         string `json:"asn,omitempty"`
	ISP         string `json:"isp,omitempty"`
	Country     string `json:"country,omitempty"`
	City        string `json:"city,omitempty"`
	Address     string `json:"address,omitempty"`
	PostalZip   string `json:"postal_zip,omitempty"`
}

// BuildASN constructs an ASNView from a Lookup result.
func BuildASN(in Input, target string) *ASNView {
	v := &ASNView{
		Domain:    target,
		Source:    in.Source,
		Cached:    in.Cached,
		QueriedAt: in.QueriedAt,
		Raw:       in.Raw,
	}
	info := &ASNInfo{ASN: normaliseASNField(target)}

	switch in.Source {
	case SourceRDAP:
		if in.Autnum != nil {
			fillASNInfoFromRDAP(info, in.Autnum)
		}
	}

	if info.isEmpty() {
		return nil
	}
	v.Info = info
	return v
}

func (i *ASNInfo) isEmpty() bool {
	return i.ASN == "" && i.ISP == "" && i.Country == "" &&
		i.City == "" && i.Address == "" && i.PostalZip == ""
}

func fillASNInfoFromRDAP(info *ASNInfo, a *rdap.Autnum) {
	if a.Name != "" {
		info.ISP = a.Name
	}
	info.Country = a.Country

	// Pull City/Address/PostalZip from entities. Prefer registrant, then
	// any other contact that has a populated address.
	for i := range a.Entities {
		entity := &a.Entities[i]
		c := contactFromVCard(entity.VCard)
		if c == nil {
			continue
		}
		isRegistrant := false
		for _, role := range entity.Roles {
			if role == roleRegistrant {
				isRegistrant = true
				break
			}
		}
		if isRegistrant || info.ISP == "" {
			if info.ISP == "" {
				info.ISP = c.Name
			}
		}
		if info.City == "" {
			info.City = c.City
		}
		if info.Address == "" {
			info.Address = c.Street
		}
		if info.PostalZip == "" {
			info.PostalZip = c.PostalCode
		}
	}
}

func normaliseASNField(s string) string {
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