package view

import "github.com/openrdap/rdap"

// vcard is a test helper that builds an rdap.VCard from a flat map of
// property-name → string-value. Multi-value properties (adr) collapse
// to the first value via rdap's existing accessor methods.
func vcard(m map[string]string) *rdap.VCard {
	props := make([]*rdap.VCardProperty, 0, len(m))
	for name, val := range m {
		props = append(props, &rdap.VCardProperty{
			Name:  name,
			Type:  "text",
			Value: val,
		})
	}
	return &rdap.VCard{Properties: props}
}
