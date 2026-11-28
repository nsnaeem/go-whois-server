// Package view renders the public JSON shape returned by /whois.
//
// Build is pure — no I/O — so it's straightforward to unit-test.
// The handler is responsible for DNS resolution, time stamping,
// and forwarding the cache-hit flag.
package view

import (
	"fmt"
	"net/url"
	"time"

	whoisparser "github.com/likexian/whois-parser"
	"github.com/openrdap/rdap"

	rdappkg "go-whois-server/internal/rdap"
)

// Source identifiers for the upstream protocol that answered.
const (
	SourceWHOIS = "whois"
	SourceRDAP  = "rdap"
)

// RDAP event actions we map onto Info fields.
const (
	eventRegistration = "registration"
	eventExpiration   = "expiration"
	eventLastChanged  = "last changed"
	eventLastUpdate   = "last update"
)

// RDAP entity roles we map onto Contact sections.
const (
	roleRegistrar      = "registrar"
	roleRegistrant     = "registrant"
	roleAdministrative = "administrative"
	roleTechnical      = "technical"
)

// View is the JSON shape returned by /whois.
type View struct {
	Domain     string    `json:"domain"`
	Source     string    `json:"source"`
	Cached     bool      `json:"cached"`
	QueriedAt  time.Time `json:"queried_at"`
	Raw        string    `json:"raw"`
	Info       *Info     `json:"info,omitempty"`
	Registrant *Contact  `json:"registrant,omitempty"`
	Admin      *Contact  `json:"admin,omitempty"`
	Technical  *Contact  `json:"technical,omitempty"`
}

// Info groups the top-level domain fields. Every field is optional;
// the section is omitted from JSON if everything inside is empty.
type Info struct {
	DomainName      string   `json:"domain_name,omitempty"`
	HostIP          string   `json:"host_ip,omitempty"`
	Registrar       string   `json:"registrar,omitempty"`
	ServiceProvider string   `json:"service_provider,omitempty"`
	RegisteredOn    string   `json:"registered_on,omitempty"`
	Age             string   `json:"age,omitempty"`
	ExpiresOn       string   `json:"expires_on,omitempty"`
	UpdatedOn       string   `json:"updated_on,omitempty"`
	Status          []string `json:"status,omitempty"`
	NameServers     []string `json:"name_servers,omitempty"`
	SiteView        string   `json:"site_view,omitempty"`
}

// Contact is the flat representation of a registrant/admin/technical
// record. WHOIS uses Province for state/province; the field is
// renamed to State for the public API.
type Contact struct {
	Name         string `json:"name,omitempty"`
	Organization string `json:"organization,omitempty"`
	Street       string `json:"street,omitempty"`
	City         string `json:"city,omitempty"`
	State        string `json:"state,omitempty"`
	PostalCode   string `json:"postal_code,omitempty"`
	Country      string `json:"country,omitempty"`
	Phone        string `json:"phone,omitempty"`
	Email        string `json:"email,omitempty"`
}

// Input is the data Build needs. The server package assembles one
// from its CachedResult; tests build one directly to avoid an import
// cycle between view and server.
type Input struct {
	Raw       string
	Source    string
	Parsed    *whoisparser.WhoisInfo
	RDAP      *rdap.Domain
	IPNet     *rdap.IPNetwork
	Autnum    *rdap.Autnum
	DNSHost   string
	Cached    bool
	QueriedAt time.Time
}

// Build constructs a View. The handler is responsible for DNS
// resolution and stamping QueriedAt so cache hits report the original
// fetch time.
func Build(in Input, target string) *View {
	v := &View{
		Domain:    target,
		Source:    in.Source,
		Cached:    in.Cached,
		QueriedAt: in.QueriedAt,
		Raw:       in.Raw,
	}
	info := &Info{DomainName: target, HostIP: in.DNSHost, SiteView: siteViewFor(target)}
	switch in.Source {
	case SourceWHOIS:
		if in.Parsed != nil {
			fillInfoFromWHOIS(info, in.Parsed)
			v.Registrant = contactFromWHOIS(in.Parsed.Registrant)
			v.Admin = contactFromWHOIS(in.Parsed.Administrative)
			v.Technical = contactFromWHOIS(in.Parsed.Technical)
			if info.ServiceProvider == "" && in.Parsed.Registrant != nil {
				info.ServiceProvider = in.Parsed.Registrant.Organization
			}
		}
	case SourceRDAP:
		if in.RDAP != nil {
			fillInfoFromRDAP(info, in.RDAP)
			contacts := contactsFromRDAP(in.RDAP)
			v.Registrant = contacts.registrant
			v.Admin = contacts.admin
			v.Technical = contacts.technical
			if info.Registrar == "" {
				info.Registrar = contacts.registrarName
			}
			if info.ServiceProvider == "" && contacts.registrant != nil {
				info.ServiceProvider = contacts.registrant.Organization
			}
		}
	}
	if info.isEmpty() {
		info = nil
	}
	v.Info = info
	return v
}

func (i *Info) isEmpty() bool {
	return i.DomainName == "" && i.HostIP == "" && i.Registrar == "" &&
		i.ServiceProvider == "" && i.RegisteredOn == "" && i.Age == "" &&
		i.ExpiresOn == "" && i.UpdatedOn == "" && len(i.Status) == 0 &&
		len(i.NameServers) == 0 && i.SiteView == ""
}

func fillInfoFromWHOIS(info *Info, p *whoisparser.WhoisInfo) {
	if p.Domain != nil {
		if p.Domain.Name != "" && p.Domain.Extension != "" {
			info.DomainName = p.Domain.Name + "." + p.Domain.Extension
		}
		info.Status = p.Domain.Status
		info.NameServers = p.Domain.NameServers
		info.RegisteredOn = p.Domain.CreatedDate
		info.ExpiresOn = p.Domain.ExpirationDate
		info.UpdatedOn = p.Domain.UpdatedDate
		if p.Domain.CreatedDateInTime != nil {
			info.Age = formatAge(*p.Domain.CreatedDateInTime)
		}
	}
	if p.Registrar != nil {
		info.Registrar = p.Registrar.Name
	}
}

func fillInfoFromRDAP(info *Info, d *rdap.Domain) {
	if d.LDHName != "" {
		info.DomainName = d.LDHName
	}
	info.Status = d.Status
	info.NameServers = nameserversFromRDAP(d.Nameservers)
	var regTime time.Time
	for _, ev := range d.Events {
		switch ev.Action {
		case eventRegistration:
			info.RegisteredOn = ev.Date
			if t, err := time.Parse(time.RFC3339, ev.Date); err == nil {
				regTime = t
			}
		case eventExpiration:
			info.ExpiresOn = ev.Date
		case eventLastChanged, eventLastUpdate:
			if info.UpdatedOn == "" {
				info.UpdatedOn = ev.Date
			}
		}
	}
	if !regTime.IsZero() {
		info.Age = formatAge(regTime)
	}
}

func nameserversFromRDAP(ns []rdap.Nameserver) []string {
	if len(ns) == 0 {
		return nil
	}
	out := make([]string, 0, len(ns))
	for _, n := range ns {
		if n.LDHName != "" {
			out = append(out, n.LDHName)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

type rdapContacts struct {
	registrant    *Contact
	admin         *Contact
	technical     *Contact
	registrarName string
}

func contactsFromRDAP(d *rdap.Domain) rdapContacts {
	var out rdapContacts
	for i := range d.Entities {
		entity := &d.Entities[i]
		c := contactFromVCard(entity.VCard)
		for _, role := range entity.Roles {
			switch role {
			case roleRegistrar:
				if out.registrarName == "" && entity.VCard != nil {
					out.registrarName = entity.VCard.Name()
				}
			case roleRegistrant:
				if out.registrant == nil {
					out.registrant = c
				}
			case roleAdministrative:
				if out.admin == nil {
					out.admin = c
				}
			case roleTechnical:
				if out.technical == nil {
					out.technical = c
				}
			}
		}
	}
	return out
}

func contactFromVCard(v *rdap.VCard) *Contact {
	if v == nil {
		return nil
	}
	c := &Contact{
		Name:       v.Name(),
		Street:     v.StreetAddress(),
		City:       v.Locality(),
		State:      v.Region(),
		PostalCode: v.PostalCode(),
		Country:    v.Country(),
		Phone:      v.Tel(),
		Email:      v.Email(),
	}
	if org := v.GetFirst("org"); org != nil {
		if vals := org.Values(); len(vals) > 0 {
			c.Organization = vals[0]
		}
	}
	if c.isEmpty() {
		return nil
	}
	return c
}

func contactFromWHOIS(c *whoisparser.Contact) *Contact {
	if c == nil {
		return nil
	}
	out := &Contact{
		Name:         c.Name,
		Organization: c.Organization,
		Street:       c.Street,
		City:         c.City,
		State:        c.Province, // rename Province → State for the public API
		PostalCode:   c.PostalCode,
		Country:      c.Country,
		Phone:        c.Phone,
		Email:        c.Email,
	}
	if out.isEmpty() {
		return nil
	}
	return out
}

func (c *Contact) isEmpty() bool {
	return c.Name == "" && c.Organization == "" && c.Street == "" &&
		c.City == "" && c.State == "" && c.PostalCode == "" &&
		c.Country == "" && c.Phone == "" && c.Email == ""
}

func formatAge(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	years := time.Since(t).Hours() / 8760
	if years < 0 {
		return ""
	}
	return fmt.Sprintf("%.1f Years", years)
}

// siteViewFor builds the thumbnail URL. Only domain-shaped targets
// get one — IPs, ASNs, and empty strings don't.
func siteViewFor(target string) string {
	if !rdappkg.IsDomainTarget(target) {
		return ""
	}
	// thum.io needs a full URL; without a scheme it answers 404.
	return "https://image.thum.io/get/width/300/crop/600/http://" + url.PathEscape(target)
}
